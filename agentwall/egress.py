"""
Outbound Destination, Host/IP Normalization, DNS Rebinding & Redirect Security.

Provides deterministic egress protection against SSRF, cloud metadata access,
obfuscated IP bypasses, subdomain confusion, DNS rebinding, and malicious HTTP
3xx redirects, with distinct internal vs. external destination policies and
per-agent egress restrictions.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Well-known cloud metadata hostnames and IPs.
CLOUD_METADATA_HOSTS: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "metadata.alibaba.internal",
})

CLOUD_METADATA_IPS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),  # AWS / GCP / Azure / DigitalOcean IMDS
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS Task Metadata
    ipaddress.ip_network("169.254.169.253/32"),  # AWS DNS / TimeSync
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
)

RESTRICTED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),       # RFC 1122 "this network"
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918 private
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918 private
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved
    ipaddress.ip_network("::/128"),          # Unspecified
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),        # IPv6 Unique Local (includes fd00::/8)
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),        # IPv6 multicast
)

_ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})
_DOT_EQUIVALENTS_RE = re.compile(r"[\u3002\uff0e\uff61]")
_URL_EXTRACT_RE = re.compile(r"(?:https?|ftp|gopher|file|dict|ws|wss)://[^\s'\"<>]+", re.IGNORECASE)


# -- Normalization & Obfuscated IP Parsing ------------------------------------


def _clean_invisible(text: str) -> str:
    s = unicodedata.normalize("NFKC", text)
    return "".join(c for c in s if unicodedata.category(c) != "Cf")


def _parse_int_part(part: str) -> int | None:
    """Parse one IPv4 component in decimal, hex (`0x...`), or octal (`0...`) notation."""
    if not part:
        return None
    p = part.lower()
    try:
        if p.startswith("0x"):
            if len(p) <= 2 or not re.fullmatch(r"0x[0-9a-f]+", p):
                return None
            return int(p, 16)
        if len(p) > 1 and p.startswith("0"):
            if not re.fullmatch(r"0[0-7]+", p):
                return None
            return int(p, 8)
        if not re.fullmatch(r"[0-9]+", p):
            return None
        return int(p, 10)
    except ValueError:
        return None


def parse_obfuscated_ip(raw_host: str) -> IPAddress | None:
    """Parse standard, IPv4-mapped IPv6, decimal, hex, octal, and shorthand IP notations.

    Examples:
      - `2130706433`         -> `IPv4Address('127.0.0.1')`
      - `0x7f000001`         -> `IPv4Address('127.0.0.1')`
      - `0177.0.0.1`         -> `IPv4Address('127.0.0.1')`
      - `127.1`              -> `IPv4Address('127.0.0.1')`
      - `::ffff:127.0.0.1`   -> `IPv4Address('127.0.0.1')` (unwrapped IPv4-mapped)
      - `[::ffff:7f00:1]`    -> `IPv4Address('127.0.0.1')`
    """
    h = _clean_invisible(raw_host).strip().rstrip(".")
    if not h:
        return None
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
    if "%" in h and ":" in h:
        h = h.split("%", 1)[0]

    # 1. Direct stdlib parse (handles IPv4 and IPv6, including ::ffff:127.0.0.1).
    try:
        ip_obj = ipaddress.ip_address(h)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # 2. POSIX inet_aton-style IPv4 notations: 1, 2, 3, or 4 dot-separated decimal/hex/octal parts.
    if ":" not in h:
        parts = h.split(".")
        if 1 <= len(parts) <= 4:
            nums: list[int] = []
            for p in parts:
                n = _parse_int_part(p)
                if n is None:
                    return None
                nums.append(n)
            if len(nums) == 1:
                val = nums[0]
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            elif len(nums) == 2:
                a, b = nums
                if 0 <= a <= 0xFF and 0 <= b <= 0xFFFFFF:
                    return ipaddress.IPv4Address((a << 24) | b)
            elif len(nums) == 3:
                a, b, c = nums
                if 0 <= a <= 0xFF and 0 <= b <= 0xFF and 0 <= c <= 0xFFFF:
                    return ipaddress.IPv4Address((a << 24) | (b << 16) | c)
            elif len(nums) == 4:
                a, b, c, d = nums
                if all(0 <= x <= 0xFF for x in (a, b, c, d)):
                    return ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)
    return None


def normalize_host(raw_host: str) -> tuple[str, IPAddress | None]:
    """Normalize a hostname or IP into `(canonical_ascii_host, parsed_ip_or_None)`.

    Handles trailing dots, Unicode dot equivalents, invisible characters, bracketed IPv6,
    IDNA Punycode encoding, and obfuscated IPv4/IPv6 representations.
    Raises `ValueError` on malformed/invalid IDNA hostnames.
    """
    cleaned = _DOT_EQUIVALENTS_RE.sub(".", _clean_invisible(raw_host).strip())
    if not cleaned:
        raise ValueError("Empty destination host")

    # Reject control chars, spaces, slashes, or embedded '@' inside host itself.
    if any(ord(c) < 32 or c in " /\\@" for c in cleaned):
        raise ValueError(f"Invalid characters in host: {raw_host!r}")

    ip_obj = parse_obfuscated_ip(cleaned)
    if ip_obj is not None:
        return str(ip_obj), ip_obj

    stripped = cleaned.rstrip(".").lower()
    if not stripped:
        raise ValueError("Empty destination host after stripping trailing dots")

    # Convert Unicode domains to ASCII Punycode via IDNA.
    try:
        ascii_host = stripped.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA hostname {raw_host!r}: {exc}") from exc

    # Re-check IP after IDNA (e.g. full-width digits normalized to ASCII)
    ip_after = parse_obfuscated_ip(ascii_host)
    if ip_after is not None:
        return str(ip_after), ip_after

    return ascii_host, None


def is_metadata_ip(ip: IPAddress) -> bool:
    check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
    return any(check_ip in net for net in CLOUD_METADATA_IPS)


def is_restricted_ip(ip: IPAddress) -> bool:
    """True for loopback, private RFC1918, link-local, metadata, CGNAT, ULA, multicast, or reserved IPs."""
    check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
    if any(check_ip in net for net in RESTRICTED_NETWORKS):
        return True
    return bool(
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_reserved
        or check_ip.is_unspecified
    )


def is_localhost_name(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h == "localhost" or h.endswith(".localhost")


def is_metadata_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h in CLOUD_METADATA_HOSTS


def domain_matches_pattern(host: str, pattern: str) -> bool:
    """Strict domain/subdomain matching.

    - `api.corp.com` matches ONLY `api.corp.com`
    - `*.corp.com` matches `api.corp.com`, `a.b.corp.com` and NEVER `corp.com.evil.com`,
      `evilcorp.com`, or bare `corp.com`
    - CIDR patterns (e.g. `10.20.0.0/16`) match parsed IPs inside that network
    """
    pat_raw = pattern.strip()
    if not pat_raw:
        return False

    # CIDR pattern check
    if "/" in pat_raw:
        try:
            net = ipaddress.ip_network(pat_raw, strict=False)
            ip_obj = parse_obfuscated_ip(host)
            return ip_obj is not None and ip_obj in net
        except ValueError:
            return False

    try:
        norm_host, _ = normalize_host(host)
    except ValueError:
        return False

    if pat_raw.startswith("*."):
        suffix = pat_raw[2:].strip()
        if not suffix or "*" in suffix:
            return False
        try:
            norm_suffix, _ = normalize_host(suffix)
        except ValueError:
            return False
        # Must be a strict subdomain label boundary (not bare suffix, not evilcorp.com, not corp.com.evil.com).
        return norm_host.endswith("." + norm_suffix) and len(norm_host) > len(norm_suffix) + 1

    if "*" in pat_raw:
        return False

    try:
        norm_pat, _ = normalize_host(pat_raw)
    except ValueError:
        return False
    return norm_host == norm_pat


# -- DNS Rebinding Protection -------------------------------------------------


def _default_dns_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_str = str(sockaddr[0])
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


@dataclass
class DNSCheckResult:
    allowed: bool
    host: str
    resolved_ips: list[str] = field(default_factory=list)
    reason: str = ""
    code: str = "OK"


class DNSRebindingGuard:
    """Tracks resolved IP sets per hostname with TTL to block private resolutions and DNS rebinding."""

    def __init__(
        self,
        *,
        resolver: Callable[[str], list[str]] | None = None,
        ttl_seconds: float = 300.0,
        detect_public_ip_flip: bool = False,
    ):
        self._resolver = resolver or _default_dns_resolver
        self.ttl_seconds = ttl_seconds
        self.detect_public_ip_flip = detect_public_ip_flip
        self._lock = threading.Lock()
        # host -> (first_seen_ts, last_seen_ts, seen_public_ips, last_ips)
        self._history: dict[str, tuple[float, float, set[str], set[str]]] = {}

    def check_host(
        self,
        host: str,
        *,
        allow_internal_ips: bool = False,
        internal_allowed_nets: list[IPNetwork] | None = None,
        now: float | None = None,
    ) -> DNSCheckResult:
        t = time.time() if now is None else now
        try:
            norm_host, ip_obj = normalize_host(host)
        except ValueError as exc:
            return DNSCheckResult(allowed=False, host=host, reason=str(exc), code="INVALID_HOST")

        if ip_obj is not None:
            ips = [str(ip_obj)]
        else:
            try:
                raw_ips = self._resolver(norm_host)
            except OSError as exc:
                return DNSCheckResult(
                    allowed=False,
                    host=norm_host,
                    reason=f"DNS resolution failed for '{norm_host}': {exc}",
                    code="DNS_RESOLUTION_FAILED",
                )
            if not raw_ips:
                return DNSCheckResult(
                    allowed=False,
                    host=norm_host,
                    reason=f"DNS returned no records for '{norm_host}'",
                    code="DNS_NO_RECORDS",
                )
            ips = []
            for r in raw_ips:
                parsed = parse_obfuscated_ip(r)
                if parsed is not None and str(parsed) not in ips:
                    ips.append(str(parsed))

        parsed_ips = [ipaddress.ip_address(s) for s in ips]
        private_ips = [str(p) for p in parsed_ips if is_restricted_ip(p)]
        public_ips = [str(p) for p in parsed_ips if not is_restricted_ip(p)]

        # Check metadata IPs first (ALWAYS blocked even if internal IPs are allowed!).
        meta_ips = [str(p) for p in parsed_ips if is_metadata_ip(p)]
        if meta_ips:
            return DNSCheckResult(
                allowed=False,
                host=norm_host,
                resolved_ips=ips,
                reason=f"Host '{norm_host}' resolves to cloud metadata IP(s): {', '.join(meta_ips)}",
                code="CLOUD_METADATA_BLOCKED",
            )

        with self._lock:
            self._evict_locked(t)
            prev = self._history.get(norm_host)

            # Rebinding check 1: previously resolved to public IP(s), now resolves to private/restricted IP(s)!
            if prev is not None and prev[2] and private_ips:
                return DNSCheckResult(
                    allowed=False,
                    host=norm_host,
                    resolved_ips=ips,
                    reason=(
                        f"DNS rebinding detected for '{norm_host}': previously resolved to public IP(s) "
                        f"{sorted(prev[2])}, now resolves to private IP(s) {private_ips}"
                    ),
                    code="DNS_REBINDING_DETECTED",
                )

            # Rebinding check 2: simultaneous public + private A/AAAA records in one response.
            if public_ips and private_ips:
                return DNSCheckResult(
                    allowed=False,
                    host=norm_host,
                    resolved_ips=ips,
                    reason=(
                        f"DNS rebinding risk for '{norm_host}': mixed public ({public_ips}) and "
                        f"private ({private_ips}) IP addresses returned"
                    ),
                    code="DNS_REBINDING_MIXED",
                )

            # Private IP check
            if private_ips:
                if not allow_internal_ips:
                    return DNSCheckResult(
                        allowed=False,
                        host=norm_host,
                        resolved_ips=ips,
                        reason=f"Host '{norm_host}' resolves to restricted private/loopback IP(s): {', '.join(private_ips)}",
                        code="DNS_PRIVATE_IP",
                    )
                if internal_allowed_nets:
                    disallowed = [
                        str(p) for p in parsed_ips
                        if is_restricted_ip(p) and not any(p in net for net in internal_allowed_nets)
                    ]
                    if disallowed:
                        return DNSCheckResult(
                            allowed=False,
                            host=norm_host,
                            resolved_ips=ips,
                            reason=f"Host '{norm_host}' resolves to private IP(s) outside internal allowlist: {', '.join(disallowed)}",
                            code="DNS_PRIVATE_IP_OUT_OF_SCOPE",
                        )

            # Optional strict public IP flip check within TTL
            if self.detect_public_ip_flip and prev is not None and public_ips:
                prev_last = prev[3]
                if prev_last and not (set(public_ips) & prev_last) and (t - prev[1]) <= self.ttl_seconds:
                    return DNSCheckResult(
                        allowed=False,
                        host=norm_host,
                        resolved_ips=ips,
                        reason=(
                            f"DNS rebinding/flip detected for '{norm_host}': IP set changed from "
                            f"{sorted(prev_last)} to {sorted(public_ips)} within TTL"
                        ),
                        code="DNS_IP_FLIP",
                    )

            seen_pub = set(prev[2]) if prev is not None else set()
            seen_pub.update(public_ips)
            first_ts = prev[0] if prev is not None else t
            self._history[norm_host] = (first_ts, t, seen_pub, set(ips))

        return DNSCheckResult(allowed=True, host=norm_host, resolved_ips=ips, reason="DNS check passed", code="OK")

    def _evict_locked(self, now: float) -> None:
        # Keep public-IP rebinding history for 2x TTL so rapid TTL=0 rebinding attempts are still caught.
        window = max(60.0, self.ttl_seconds * 2.0)
        expired = [h for h, (_, last_ts, _, _) in self._history.items() if now - last_ts > window]
        for h in expired:
            del self._history[h]

    def reset(self) -> None:
        with self._lock:
            self._history.clear()


# -- Egress Policy & Controller -----------------------------------------------


@dataclass
class AgentEgressRule:
    """Per-agent egress overrides and restrictions."""

    allow_domains: list[str] = field(default_factory=list)
    deny_domains: list[str] = field(default_factory=list)
    allow_internal: bool = False
    allow_external: bool = True
    internal_allowlist: list[str] = field(default_factory=list)


@dataclass
class EgressPolicy:
    """Global + per-agent outbound destination policy."""

    external_allowlist: list[str] = field(default_factory=list)
    internal_allowlist: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)
    block_private_networks: bool = True
    block_metadata: bool = True
    allow_schemes: tuple[str, ...] = ("http", "https")
    agent_policies: dict[str, AgentEgressRule] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> EgressPolicy:
        if not isinstance(data, dict):
            return cls()
        agents: dict[str, AgentEgressRule] = {}
        raw_agents = data.get("agents") or data.get("agent_policies") or {}
        if isinstance(raw_agents, dict):
            for aid, cfg in raw_agents.items():
                if not isinstance(cfg, dict):
                    continue
                agents[str(aid)] = AgentEgressRule(
                    allow_domains=[str(x) for x in (cfg.get("allow_domains") or cfg.get("allowlist") or [])],
                    deny_domains=[str(x) for x in (cfg.get("deny_domains") or cfg.get("denylist") or [])],
                    allow_internal=bool(cfg.get("allow_internal", False)),
                    allow_external=bool(cfg.get("allow_external", True)),
                    internal_allowlist=[str(x) for x in (cfg.get("internal_allowlist") or [])],
                )
        return cls(
            external_allowlist=[str(x) for x in (data.get("external_allowlist") or data.get("allowlist") or [])],
            internal_allowlist=[str(x) for x in (data.get("internal_allowlist") or [])],
            denylist=[str(x) for x in (data.get("denylist") or [])],
            block_private_networks=bool(data.get("block_private_networks", True)),
            block_metadata=bool(data.get("block_metadata", True)),
            allow_schemes=tuple(str(s).lower() for s in (data.get("allow_schemes") or ("http", "https"))),
            agent_policies=agents,
        )


@dataclass
class EgressDecision:
    allowed: bool
    code: str
    reason: str
    normalized_host: str = ""
    destination_class: str = "external"  # "internal" | "external" | "metadata" | "invalid"
    resolved_ips: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "normalized_host": self.normalized_host,
            "destination_class": self.destination_class,
            "resolved_ips": list(self.resolved_ips),
        }


def _extract_cidr_nets(patterns: list[str]) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for p in patterns:
        if "/" in p:
            try:
                nets.append(ipaddress.ip_network(p.strip(), strict=False))
            except ValueError:
                continue
    return nets


class EgressController:
    """Enforces outbound URL/host/IP policies, DNS rebinding protection, and redirect validation."""

    def __init__(
        self,
        policy: EgressPolicy | None = None,
        *,
        dns_guard: DNSRebindingGuard | None = None,
    ):
        self.policy = policy or EgressPolicy()
        self.dns_guard = dns_guard or DNSRebindingGuard()

    def check_host(
        self,
        raw_host: str,
        *,
        agent_id: str | None = None,
        resolve_dns: bool = False,
        now: float | None = None,
    ) -> EgressDecision:
        try:
            norm_host, ip_obj = normalize_host(raw_host)
        except ValueError as exc:
            return EgressDecision(
                allowed=False,
                code="INVALID_HOST",
                reason=f"Blocked invalid egress host '{raw_host}': {exc}",
                destination_class="invalid",
            )

        agent_rule = self.policy.agent_policies.get(agent_id) if agent_id else None

        # 1. Cloud metadata endpoints are ALWAYS blocked when block_metadata is True.
        if self.policy.block_metadata and (
            is_metadata_host(norm_host) or (ip_obj is not None and is_metadata_ip(ip_obj))
        ):
            return EgressDecision(
                allowed=False,
                code="CLOUD_METADATA_BLOCKED",
                reason=f"Access to cloud metadata endpoint '{norm_host}' is blocked",
                normalized_host=norm_host,
                destination_class="metadata",
            )

        # 2. Global & per-agent denylists take precedence.
        for pat in self.policy.denylist:
            if domain_matches_pattern(norm_host, pat):
                return EgressDecision(
                    allowed=False,
                    code="DENYLISTED_DESTINATION",
                    reason=f"Destination '{norm_host}' is explicitly denied by egress denylist ('{pat}')",
                    normalized_host=norm_host,
                )
        if agent_rule:
            for pat in agent_rule.deny_domains:
                if domain_matches_pattern(norm_host, pat):
                    return EgressDecision(
                        allowed=False,
                        code="AGENT_DENYLISTED_DESTINATION",
                        reason=f"Agent '{agent_id}' is denied access to '{norm_host}' ('{pat}')",
                        normalized_host=norm_host,
                    )

        # 3. Determine whether destination is internal vs. external.
        effective_internal = list(self.policy.internal_allowlist)
        if agent_rule and agent_rule.internal_allowlist:
            effective_internal = list(agent_rule.internal_allowlist)

        matches_internal_allow = any(domain_matches_pattern(norm_host, p) for p in effective_internal)
        is_internal = bool(
            is_localhost_name(norm_host)
            or (ip_obj is not None and is_restricted_ip(ip_obj))
            or norm_host.endswith((".internal", ".local", ".lan", ".corp.internal", ".svc.cluster.local"))
            or matches_internal_allow
        )
        dest_class = "internal" if is_internal else "external"

        # 4. Internal destination checks
        if is_internal:
            if agent_rule is not None and not agent_rule.allow_internal:
                return EgressDecision(
                    allowed=False,
                    code="AGENT_INTERNAL_DENIED",
                    reason=f"Agent '{agent_id}' is not permitted to reach internal destination '{norm_host}'",
                    normalized_host=norm_host,
                    destination_class="internal",
                )
            if self.policy.block_private_networks and not matches_internal_allow:
                return EgressDecision(
                    allowed=False,
                    code="PRIVATE_NETWORK_BLOCKED",
                    reason=f"Outbound access to private/loopback/internal destination '{norm_host}' is blocked",
                    normalized_host=norm_host,
                    destination_class="internal",
                )
            # Even when internal host is allowlisted, optionally verify DNS does not point to metadata/out-of-scope.
            if resolve_dns and ip_obj is None:
                dns_res = self.dns_guard.check_host(
                    norm_host,
                    allow_internal_ips=True,
                    internal_allowed_nets=_extract_cidr_nets(effective_internal),
                    now=now,
                )
                if not dns_res.allowed:
                    return EgressDecision(
                        allowed=False,
                        code=dns_res.code,
                        reason=dns_res.reason,
                        normalized_host=norm_host,
                        destination_class="internal",
                        resolved_ips=dns_res.resolved_ips,
                    )
                return EgressDecision(
                    allowed=True,
                    code="OK",
                    reason=f"Internal destination '{norm_host}' explicitly allowed",
                    normalized_host=norm_host,
                    destination_class="internal",
                    resolved_ips=dns_res.resolved_ips,
                )
            return EgressDecision(
                allowed=True,
                code="OK",
                reason=f"Internal destination '{norm_host}' explicitly allowed",
                normalized_host=norm_host,
                destination_class="internal",
                resolved_ips=[str(ip_obj)] if ip_obj else [],
            )

        # 5. External destination checks
        if agent_rule is not None and not agent_rule.allow_external:
            return EgressDecision(
                allowed=False,
                code="AGENT_EXTERNAL_DENIED",
                reason=f"Agent '{agent_id}' is restricted from external network egress ('{norm_host}')",
                normalized_host=norm_host,
                destination_class="external",
            )

        # Agent-specific allowlist (if set) AND global external allowlist (if set).
        if (
            agent_rule is not None
            and agent_rule.allow_domains
            and not any(domain_matches_pattern(norm_host, pat) for pat in agent_rule.allow_domains)
        ):
            return EgressDecision(
                allowed=False,
                code="AGENT_ALLOWLIST_VIOLATION",
                reason=f"Destination '{norm_host}' is not in agent '{agent_id}' egress allowlist",
                normalized_host=norm_host,
                destination_class="external",
            )
        if self.policy.external_allowlist and not any(
            domain_matches_pattern(norm_host, pat) for pat in self.policy.external_allowlist
        ):
            return EgressDecision(
                allowed=False,
                code="ALLOWLIST_VIOLATION",
                reason=f"Destination '{norm_host}' is not in egress allowlist",
                normalized_host=norm_host,
                destination_class="external",
            )

        # 6. DNS resolution & rebinding protection for external hostnames
        resolved_ips: list[str] = [str(ip_obj)] if ip_obj else []
        if resolve_dns and ip_obj is None:
            dns_res = self.dns_guard.check_host(norm_host, allow_internal_ips=False, now=now)
            if not dns_res.allowed:
                return EgressDecision(
                    allowed=False,
                    code=dns_res.code,
                    reason=dns_res.reason,
                    normalized_host=norm_host,
                    destination_class="external",
                    resolved_ips=dns_res.resolved_ips,
                )
            resolved_ips = dns_res.resolved_ips

        return EgressDecision(
            allowed=True,
            code="OK",
            reason=f"External destination '{norm_host}' permitted",
            normalized_host=norm_host,
            destination_class=dest_class,
            resolved_ips=resolved_ips,
        )

    def check_url(
        self,
        raw_url: str,
        *,
        agent_id: str | None = None,
        resolve_dns: bool = False,
        now: float | None = None,
    ) -> EgressDecision:
        cleaned = _clean_invisible(str(raw_url or "")).strip()
        if not cleaned:
            return EgressDecision(allowed=False, code="INVALID_URL", reason="Empty URL", destination_class="invalid")
        if "\\" in cleaned:
            return EgressDecision(
                allowed=False,
                code="URL_BACKSLASH_CONFUSION",
                reason=f"URL contains backslash authority confusion: '{raw_url}'",
                destination_class="invalid",
            )
        parsed = urllib.parse.urlparse(cleaned)
        scheme = (parsed.scheme or "").lower()
        if scheme not in self.policy.allow_schemes:
            return EgressDecision(
                allowed=False,
                code="DISALLOWED_SCHEME",
                reason=f"URL scheme '{scheme}' is not permitted (allowed: {', '.join(self.policy.allow_schemes)})",
                destination_class="invalid",
            )
        if parsed.username or parsed.password:
            return EgressDecision(
                allowed=False,
                code="URL_USERINFO_BLOCKED",
                reason=f"Embedded userinfo/credentials in URL authority are blocked: '{raw_url}'",
                destination_class="invalid",
            )
        # Extract raw host preserving bracketed IPv6 / obfuscated IP before urlparse lowercases
        netloc = parsed.netloc
        if not netloc:
            return EgressDecision(allowed=False, code="MISSING_HOST", reason="URL missing host", destination_class="invalid")
        if netloc.startswith("["):
            end_bracket = netloc.find("]")
            if end_bracket < 0:
                return EgressDecision(allowed=False, code="INVALID_HOST", reason="Unclosed IPv6 bracket", destination_class="invalid")
            host_part = netloc[: end_bracket + 1]
        else:
            host_part = netloc.rsplit(":", 1)[0] if ":" in netloc else netloc

        return self.check_host(host_part, agent_id=agent_id, resolve_dns=resolve_dns, now=now)

    def validate_redirect_hop(
        self,
        current_url: str,
        location_header: str,
        *,
        agent_id: str | None = None,
        resolve_dns: bool = False,
        now: float | None = None,
    ) -> tuple[str, EgressDecision]:
        """Resolve an HTTP 3xx `Location` header relative to `current_url` and validate it before following."""
        loc = _clean_invisible(str(location_header or "")).strip()
        if not loc:
            return "", EgressDecision(
                allowed=False,
                code="EMPTY_REDIRECT",
                reason="HTTP redirect missing Location target",
                destination_class="invalid",
            )
        resolved_url = urllib.parse.urljoin(current_url, loc)
        decision = self.check_url(resolved_url, agent_id=agent_id, resolve_dns=resolve_dns, now=now)
        if not decision.allowed:
            return resolved_url, EgressDecision(
                allowed=False,
                code=f"REDIRECT_{decision.code}",
                reason=f"Redirect to '{resolved_url}' blocked: {decision.reason}",
                normalized_host=decision.normalized_host,
                destination_class=decision.destination_class,
                resolved_ips=decision.resolved_ips,
            )
        return resolved_url, decision

    def validate_redirect_chain(
        self,
        initial_url: str,
        location_hops: list[str],
        *,
        max_hops: int = 5,
        agent_id: str | None = None,
        resolve_dns: bool = False,
    ) -> EgressDecision:
        """Validate an entire sequence of HTTP 3xx redirect `Location` hops."""
        if len(location_hops) > max_hops:
            return EgressDecision(
                allowed=False,
                code="TOO_MANY_REDIRECTS",
                reason=f"Redirect chain length ({len(location_hops)}) exceeds max_hops ({max_hops})",
                destination_class="invalid",
            )
        cur_dec = self.check_url(initial_url, agent_id=agent_id, resolve_dns=resolve_dns)
        if not cur_dec.allowed:
            return cur_dec
        cur_url = initial_url
        for loc in location_hops:
            cur_url, hop_dec = self.validate_redirect_hop(
                cur_url, loc, agent_id=agent_id, resolve_dns=resolve_dns
            )
            if not hop_dec.allowed:
                return hop_dec
            cur_dec = hop_dec
        return cur_dec

    def check_tool_args(
        self,
        args: dict[str, Any],
        *,
        agent_id: str | None = None,
        resolve_dns: bool = False,
    ) -> EgressDecision | None:
        """Inspect URL/host arguments inside a tool call; returns first blocked `EgressDecision` or None."""
        if not isinstance(args, dict):
            return None
        host_keys = {"host", "hostname", "domain", "server", "target_host"}
        url_keys = {"url", "uri", "endpoint", "webhook", "target_url", "redirect_url"}

        def _walk(obj: Any, key: str = "") -> EgressDecision | None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    res = _walk(v, str(k).lower())
                    if res is not None:
                        return res
                return None
            if isinstance(obj, (list, tuple)):
                for item in obj:
                    res = _walk(item, key)
                    if res is not None:
                        return res
                return None
            if not isinstance(obj, str) or not obj.strip():
                return None
            s = obj.strip()
            # Explicit URL fields
            if key in url_keys:
                dec = self.check_url(s, agent_id=agent_id, resolve_dns=resolve_dns)
                return None if dec.allowed else dec
            # Explicit host fields
            if key in host_keys:
                dec = self.check_host(s, agent_id=agent_id, resolve_dns=resolve_dns)
                return None if dec.allowed else dec
            # Scan any embedded URLs in string values (e.g. shell commands like `curl http://169.254.169.254/...`)
            for m in _URL_EXTRACT_RE.finditer(s):
                u = m.group(0).rstrip(".,;)]}\"'")
                dec = self.check_url(u, agent_id=agent_id, resolve_dns=resolve_dns)
                if not dec.allowed:
                    return dec
            return None

        return _walk(args)
