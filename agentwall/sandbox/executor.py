"""
Verified Runtime Execution Sandbox (`agentwall/sandbox/executor.py`).

Executes subprocess commands in an isolated, verified sandbox with:
  1. Scrubbed environment (strips secrets/API keys; only allow-listed env vars pass through)
  2. Working-directory confinement (`allowed_roots` realpath verification, rejecting escapes)
  3. Strict wall-clock timeout with entire process-tree termination
  4. OS-enforced resource limits:
       - POSIX: `resource.setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`/`RLIMIT_DATA`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`)
       - Windows: Win32 Job Object via `ctypes` (`CreateJobObjectW`,
         `SetInformationJobObject` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` +
         `JOB_OBJECT_LIMIT_JOB_MEMORY`, `AssignProcessToJobObject`)
  5. Bounded stdout/stderr byte caps so runaway output cannot exhaust host memory
"""

from __future__ import annotations

import ctypes
import importlib
import os
import subprocess  # nosec B404
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Safe default environment variables kept in the sandboxed subprocess.
DEFAULT_ALLOWED_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "PYTHONIOENCODING",
)


@dataclass
class SandboxConfig:
    """Configuration for `SandboxExecutor`."""

    allowed_roots: list[str | Path] = field(default_factory=list)
    timeout_seconds: float = 10.0
    max_stdout_bytes: int = 65_536
    max_stderr_bytes: int = 65_536
    max_memory_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_cpu_seconds: int = 10
    max_file_bytes: int = 16 * 1024 * 1024  # 16 MiB
    max_processes: int = 32
    allowed_env_keys: tuple[str, ...] = DEFAULT_ALLOWED_ENV_KEYS
    extra_env: dict[str, str] = field(default_factory=dict)


@dataclass
class SandboxResult:
    """Execution outcome from `SandboxExecutor.run()`."""

    ok: bool
    returncode: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    duration_ms: float = 0.0
    sandbox_backend: str = "basic"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "timed_out": self.timed_out,
            "duration_ms": round(self.duration_ms, 2),
            "sandbox_backend": self.sandbox_backend,
            "error": self.error,
        }


# -- Windows Job Object bindings via ctypes -----------------------------------

_JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WindowsJobObject:
    """Context manager wrapping a Win32 Job Object with KILL_ON_JOB_CLOSE and optional memory limit."""

    def __init__(self, max_memory_bytes: int = 0):
        self.max_memory_bytes = max_memory_bytes
        self.handle: int | None = None
        self.active: bool = False

    def _kernel32(self) -> Any:
        windll = getattr(ctypes, "windll", None)
        return getattr(windll, "kernel32", None) if windll is not None else None

    def create(self) -> bool:
        if os.name != "nt":
            return False
        try:
            k32 = self._kernel32()
            if k32 is None:
                return False
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.SetInformationJobObject.argtypes = [
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_uint32,
            ]
            k32.SetInformationJobObject.restype = ctypes.c_int
            k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            k32.AssignProcessToJobObject.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int

            job = k32.CreateJobObjectW(None, None)
            if not job:
                return False

            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if self.max_memory_bytes > 0:
                flags |= _JOB_OBJECT_LIMIT_JOB_MEMORY
                info.JobMemoryLimit = int(self.max_memory_bytes)
            info.BasicLimitInformation.LimitFlags = flags

            ok = k32.SetInformationJobObject(
                job,
                _JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                k32.CloseHandle(job)
                return False

            self.handle = int(job)
            self.active = True
            return True
        except (OSError, AttributeError, ValueError):
            self.close()
            return False

    def assign(self, process_handle: int) -> bool:
        if not self.handle or os.name != "nt":
            return False
        try:
            k32 = self._kernel32()
            if k32 is None:
                return False
            return bool(k32.AssignProcessToJobObject(ctypes.c_void_p(self.handle), ctypes.c_void_p(process_handle)))
        except (OSError, AttributeError, ValueError):
            return False

    def close(self) -> None:
        if self.handle and os.name == "nt":
            try:
                k32 = self._kernel32()
                if k32 is not None:
                    k32.CloseHandle(ctypes.c_void_p(self.handle))
            except (OSError, AttributeError):
                pass
        self.handle = None
        self.active = False


def _read_stream_capped(stream: Any, max_bytes: int, sink: dict[str, Any]) -> None:
    """Drain a subprocess byte stream while storing at most `max_bytes` bytes."""
    buf = bytearray()
    truncated = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if len(buf) < max_bytes:
                remaining = max_bytes - len(buf)
                if len(chunk) <= remaining:
                    buf.extend(chunk)
                else:
                    buf.extend(chunk[:remaining])
                    truncated = True
            else:
                truncated = True
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
    sink["data"] = bytes(buf)
    sink["truncated"] = truncated


class SandboxExecutor:
    """Executes commands inside a confined, resource-limited, env-scrubbed subprocess sandbox."""

    def __init__(self, config: SandboxConfig | None = None):
        self.config = config or SandboxConfig()

    def build_scrubbed_env(self) -> dict[str, str]:
        """Construct a minimal environment containing only allow-listed keys + explicit `extra_env`."""
        env: dict[str, str] = {}
        allowed = {k.upper() for k in self.config.allowed_env_keys}
        for k, v in os.environ.items():
            if k.upper() in allowed:
                env[k] = v
        for k, v in self.config.extra_env.items():
            env[str(k)] = str(v)
        return env

    def resolve_confined_cwd(self, cwd: str | Path | None) -> Path:
        """Verify that `cwd` resolves strictly inside one of `config.allowed_roots`."""
        if not self.config.allowed_roots:
            target = Path(cwd).resolve() if cwd is not None else Path.cwd().resolve()
            if not target.is_dir():
                raise ValueError(f"Sandbox working directory does not exist: {target}")
            return target

        resolved_roots = [Path(os.path.realpath(str(r))) for r in self.config.allowed_roots]
        target = Path(os.path.realpath(str(cwd))) if cwd is not None else resolved_roots[0]
        if not target.is_dir():
            raise ValueError(f"Sandbox working directory does not exist: {target}")

        target_str = os.path.normcase(str(target))
        for root in resolved_roots:
            root_str = os.path.normcase(str(root))
            try:
                common = os.path.commonpath([root_str, target_str])
            except ValueError:
                continue
            if common == root_str:
                return target

        raise PermissionError(
            f"Sandbox cwd '{target}' escapes allowed_roots ({[str(r) for r in resolved_roots]})"
        )

    def _make_posix_preexec(self) -> Any:
        if os.name != "posix":
            return None
        cfg = self.config

        def _apply_limits() -> None:
            resource: Any = importlib.import_module("resource")
            setsid_fn = getattr(os, "setsid", None)
            if callable(setsid_fn):
                setsid_fn()
            if cfg.max_cpu_seconds > 0:
                resource.setrlimit(resource.RLIMIT_CPU, (cfg.max_cpu_seconds, cfg.max_cpu_seconds))
            if cfg.max_memory_bytes > 0:
                for lim_name in ("RLIMIT_AS", "RLIMIT_DATA"):
                    lim = getattr(resource, lim_name, None)
                    if lim is not None:
                        try:
                            resource.setrlimit(lim, (cfg.max_memory_bytes, cfg.max_memory_bytes))
                            break
                        except (OSError, ValueError):
                            continue
            if cfg.max_file_bytes > 0 and hasattr(resource, "RLIMIT_FSIZE"):
                try:
                    resource.setrlimit(resource.RLIMIT_FSIZE, (cfg.max_file_bytes, cfg.max_file_bytes))
                except (OSError, ValueError):
                    pass
            if cfg.max_processes > 0 and hasattr(resource, "RLIMIT_NPROC"):
                try:
                    resource.setrlimit(resource.RLIMIT_NPROC, (cfg.max_processes, cfg.max_processes))
                except (OSError, ValueError):
                    pass

        return _apply_limits

    def run(
        self,
        command: list[str],
        *,
        cwd: str | Path | None = None,
        timeout: float | None = None,
    ) -> SandboxResult:
        """Run `command` (argv list, never `shell=True`) inside the verified sandbox."""
        t0 = time.perf_counter()
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            return SandboxResult(
                ok=False,
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=(time.perf_counter() - t0) * 1000,
                error="Sandbox command must be a non-empty list[str] (shell=True is forbidden)",
            )

        try:
            confined_cwd = self.resolve_confined_cwd(cwd)
        except (PermissionError, ValueError) as exc:
            return SandboxResult(
                ok=False,
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=(time.perf_counter() - t0) * 1000,
                error=str(exc),
            )

        effective_timeout = float(self.config.timeout_seconds if timeout is None else timeout)
        env = self.build_scrubbed_env()
        job: _WindowsJobObject | None = None
        backend = "basic"

        popen_kwargs: dict[str, Any] = {
            "cwd": str(confined_cwd),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
        }

        if os.name == "posix":
            popen_kwargs["preexec_fn"] = self._make_posix_preexec()
            backend = "posix_rlimit"
        elif os.name == "nt":
            job = _WindowsJobObject(max_memory_bytes=self.config.max_memory_bytes)
            if job.create():
                backend = "windows_job_object"

        try:
            proc = subprocess.Popen(command, **popen_kwargs)  # nosec B603
        except OSError as exc:
            if job is not None:
                job.close()
            return SandboxResult(
                ok=False,
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=(time.perf_counter() - t0) * 1000,
                sandbox_backend=backend,
                error=f"Failed to launch sandboxed process: {exc}",
            )

        if job is not None and job.active:
            proc_handle = getattr(proc, "_handle", None)
            if proc_handle is not None:
                job.assign(int(proc_handle))

        out_sink: dict[str, Any] = {"data": b"", "truncated": False}
        err_sink: dict[str, Any] = {"data": b"", "truncated": False}
        t_out = threading.Thread(
            target=_read_stream_capped,
            args=(proc.stdout, self.config.max_stdout_bytes, out_sink),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_read_stream_capped,
            args=(proc.stderr, self.config.max_stderr_bytes, err_sink),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        try:
            proc.wait(timeout=effective_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass
            if job is not None:
                job.close()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        finally:
            if job is not None:
                job.close()
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

        duration_ms = (time.perf_counter() - t0) * 1000
        stdout_text = out_sink["data"].decode("utf-8", errors="replace")
        stderr_text = err_sink["data"].decode("utf-8", errors="replace")
        rc = proc.returncode
        return SandboxResult(
            ok=(not timed_out and rc == 0),
            returncode=rc,
            stdout=stdout_text,
            stderr=stderr_text,
            stdout_truncated=bool(out_sink["truncated"]),
            stderr_truncated=bool(err_sink["truncated"]),
            timed_out=timed_out,
            duration_ms=duration_ms,
            sandbox_backend=backend,
            error=f"Command timed out after {effective_timeout:.2f}s" if timed_out else None,
        )
