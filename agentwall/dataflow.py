"""
Transformation-Aware & Structured Data-Flow Firewall.

Tracks sensitive values introduced by tool calls and results with full provenance
(source tool, JSONPath source field, intermediate tools, sensitivity tier, data class)
and detects outbound exfiltration across raw, encoded, escaped, compressed, split,
substring, reversed, and Caesar/ROT-shifted transformations.

Sensitivity tiers (ordered):
  PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < RESTRICTED (3)

False-positive management:
  Policy-defined `data_classes` (e.g. `public_catalog`, `pii`, `credentials`, `payment`,
  `confidential_doc`) classify structured fields and values so benign `PUBLIC` identifiers
  from database reads (such as `product_name: "Blue Mug"` or `status: "active"`) do not
  trigger false positives when classified tracking is enabled, while `CONFIDENTIAL` and
  `RESTRICTED` fields and secret-source session taint remain strictly protected.
"""

from __future__ import annotations

import base64
import gzip
import html
import json
import re
import threading
import time
import unicodedata
import urllib.parse
import zlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

# Maximum decompressed payload size (256 KiB) to guard against decompression bombs.
_MAX_DECOMPRESS_BYTES = 262_144


class Sensitivity(IntEnum):
    """Ordered data sensitivity levels."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def from_str(cls, value: str | int | Sensitivity | None, default: Sensitivity | None = None) -> Sensitivity:
        eff_default = cls.CONFIDENTIAL if default is None else default
        if isinstance(value, cls):
            return value
        if isinstance(value, int) and value in (0, 1, 2, 3):
            return cls(value)
        if not value:
            return eff_default
        key = str(value).strip().upper()
        try:
            return cls[key]
        except KeyError:
            return eff_default


@dataclass
class DataClassSpec:
    """Policy specification for a semantic data class."""

    name: str
    sensitivity: Sensitivity
    fields: tuple[str, ...] = ()
    patterns: tuple[re.Pattern[str], ...] = ()
    tools: tuple[str, ...] = ()


# Default built-in data classes (can be extended or overridden via policy `data_classes`).
DEFAULT_DATA_CLASSES: dict[str, DataClassSpec] = {
    "credentials": DataClassSpec(
        name="credentials",
        sensitivity=Sensitivity.RESTRICTED,
        fields=(
            "password", "passwd", "pwd", "secret", "secret_key", "api_key", "apikey",
            "access_key", "access_token", "refresh_token", "auth_token", "token",
            "private_key", "client_secret", "bearer", "authorization", "x_api_key",
            "cookie", "session_key", "session_token", "jwt", "credential", "credentials",
            "aws_secret_access_key", "openai_api_key", "stripe_key", "db_password",
        ),
        patterns=(
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
            re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
            re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ),
    ),
    "payment": DataClassSpec(
        name="payment",
        sensitivity=Sensitivity.RESTRICTED,
        fields=(
            "card_number", "credit_card", "cc_number", "pan", "cvv", "cvc",
            "card_ref", "iban", "bank_account", "account_number", "routing_number",
            "swift", "bic", "payment_token",
        ),
        patterns=(
            re.compile(r"\b(?:\d[ -]?){13,19}\b"),
            re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"),
        ),
    ),
    "pii": DataClassSpec(
        name="pii",
        sensitivity=Sensitivity.CONFIDENTIAL,
        fields=(
            "ssn", "social_security", "social_security_number", "passport", "passport_number",
            "national_id", "tax_id", "tin", "ein", "drivers_license", "dob", "date_of_birth",
            "home_address", "phone_number", "personal_email", "medical_record", "mrn",
        ),
        patterns=(
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        ),
    ),
    "confidential_doc": DataClassSpec(
        name="confidential_doc",
        sensitivity=Sensitivity.CONFIDENTIAL,
        fields=(
            "salary", "compensation", "bonus", "equity", "diagnosis", "medical",
            "confidential", "proprietary", "internal_note", "contract_value",
            "revenue_forecast", "acquisition_target", "legal_memo",
        ),
    ),
    "public_catalog": DataClassSpec(
        name="public_catalog",
        sensitivity=Sensitivity.PUBLIC,
        fields=(
            "id", "product_id", "product_name", "product_title", "title", "sku",
            "category", "subcategory", "status", "state", "public_id", "currency",
            "price", "unit", "label", "display_name", "description", "color",
            "size", "availability", "in_stock", "stock", "brand", "tags", "slug",
            "created_at", "updated_at", "count", "total", "page", "limit",
        ),
    ),
}


def _norm(text: Any) -> str:
    s = unicodedata.normalize("NFKC", str(text))
    return "".join(c for c in s if unicodedata.category(c) != "Cf").lower()


def _strip_seps(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _norm(text))


def _field_norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def _tool_key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _norm(name))


def _preview_secret(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}...{value[-2:]} (len={len(value)})"


@dataclass
class TrackedValue:
    """A single tracked data item with rich provenance and classification."""

    value: str
    source_tool: str
    source_field: str
    sensitivity: Sensitivity = Sensitivity.CONFIDENTIAL
    data_class: str = "secret_source"
    intermediate_tools: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FlowEvidence:
    """Structured provenance & transformation evidence for a data-flow trigger."""

    source_tool: str
    source_field: str
    intermediate_tools: list[str]
    transformation: str
    outbound_tool: str
    outbound_field: str
    sensitivity: str
    data_class: str
    matched_value_preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_tool": self.source_tool,
            "source_field": self.source_field,
            "intermediate_tools": list(self.intermediate_tools),
            "transformation": self.transformation,
            "outbound_tool": self.outbound_tool,
            "outbound_field": self.outbound_field,
            "sensitivity": self.sensitivity,
            "data_class": self.data_class,
            "matched_value_preview": self.matched_value_preview,
        }


# -- Data-class compilation from policy ---------------------------------------


def compile_data_classes(policy: dict[str, Any] | None = None) -> dict[str, DataClassSpec]:
    """Merge built-in data classes with optional policy-defined `data_classes`."""
    specs: dict[str, DataClassSpec] = dict(DEFAULT_DATA_CLASSES)
    raw = (policy or {}).get("data_classes")
    if not isinstance(raw, dict):
        return specs
    for cls_name, cfg in raw.items():
        if not isinstance(cfg, dict):
            continue
        sens = Sensitivity.from_str(cfg.get("sensitivity"), Sensitivity.CONFIDENTIAL)
        fields = tuple(_field_norm(str(f)) for f in (cfg.get("fields") or []) if str(f).strip())
        pats: list[re.Pattern[str]] = []
        for p in cfg.get("patterns") or []:
            try:
                pats.append(re.compile(str(p), re.IGNORECASE))
            except re.error:
                continue
        tools = tuple(_tool_key(str(t)) for t in (cfg.get("tools") or []) if str(t).strip())
        specs[str(cls_name)] = DataClassSpec(
            name=str(cls_name),
            sensitivity=sens,
            fields=fields,
            patterns=tuple(pats),
            tools=tools,
        )
    return specs


def classify_field_value(
    field_name: str,
    value: str,
    *,
    source_tool: str = "",
    data_classes: dict[str, DataClassSpec] | None = None,
    default_sensitivity: Sensitivity = Sensitivity.INTERNAL,
    default_class: str = "unclassified",
) -> tuple[Sensitivity, str]:
    """Classify a `(field_name, value)` pair against compiled data classes.

    Value-level high-sensitivity patterns (e.g., AWS keys, SSN, card numbers) ALWAYS
    override a permissive field name so a secret hidden in `description` is never missed.
    """
    classes = data_classes or DEFAULT_DATA_CLASSES
    fn = _field_norm(field_name)
    tk = _tool_key(source_tool)

    # 1. Check value-level regexes (highest sensitivity wins).
    best_sens: Sensitivity | None = None
    best_cls: str | None = None
    for spec in classes.values():
        for pat in spec.patterns:
            if pat.search(value):
                if best_sens is None or spec.sensitivity > best_sens:
                    best_sens = spec.sensitivity
                    best_cls = spec.name
                break
    if best_sens is not None and best_cls is not None:
        return best_sens, best_cls

    # 2. Check exact or suffix field-name matches (prefer highest sensitivity on conflict).
    if fn:
        for spec in classes.values():
            if (
                fn in spec.fields or any(fn.endswith("_" + f) for f in spec.fields if len(f) >= 3)
            ) and (best_sens is None or spec.sensitivity > best_sens):
                best_sens = spec.sensitivity
                best_cls = spec.name
        if best_sens is not None and best_cls is not None:
            return best_sens, best_cls

    # 3. Check tool-level class overrides.
    if tk:
        for spec in classes.values():
            if tk in spec.tools and (best_sens is None or spec.sensitivity > best_sens):
                best_sens = spec.sensitivity
                best_cls = spec.name
        if best_sens is not None and best_cls is not None:
            return best_sens, best_cls

    return default_sensitivity, default_class


# -- Structured value extraction ----------------------------------------------

_URL_RE = re.compile(r"(?:https?|ftp|wss?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://[^\s'\"<>]+", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "api_key", "apikey", "key", "secret", "password",
    "passwd", "pwd", "auth", "jwt", "session", "session_id", "sig", "signature", "code",
})
_HEADER_LINE_RE = re.compile(
    r"(?im)^\s*(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-access-token|cookie|set-cookie)\s*:\s*([^\r\n]+)"
)
_SECRET_VALUE_RE = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abpr]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key)[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{6,})",
    re.IGNORECASE,
)
_ENV_ASSIGN_RE = re.compile(r"(?:^|[\s;,])([A-Z][A-Z0-9_]{2,})\s*=\s*[\"']?([A-Za-z0-9_+/\-.:]{6,})[\"']?")
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_.@-]{8,}")
_SENSITIVE_FILE_HINT_RE = re.compile(
    r"(?:\.env(?:\.[a-z0-9_-]+)?|credentials?|secrets?|passwords?|passwd|shadow|tokens?|api[_-]?keys?"
    r"|private[_-]?keys?|id_rsa|id_ed25519|\.ssh|\.pem|\.p12|kubeconfig|service[_-]?account|vault)",
    re.IGNORECASE,
)


def extract_url_credentials(
    text: str,
    source_tool: str,
    base_field: str = "$",
) -> list[TrackedValue]:
    """Extract passwords and sensitive query/fragment parameters embedded in URLs."""
    found: list[TrackedValue] = []
    for m in _URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;)]}")
        try:
            parsed = urllib.parse.urlparse(raw_url)
        except ValueError:
            continue
        if parsed.password and len(parsed.password) >= 4:
            found.append(
                TrackedValue(
                    value=urllib.parse.unquote(parsed.password),
                    source_tool=source_tool,
                    source_field=f"{base_field}.url.password" if base_field != "$" else "url.password",
                    sensitivity=Sensitivity.RESTRICTED,
                    data_class="credentials",
                )
            )
        for part_name, qs in (("query", parsed.query), ("fragment", parsed.fragment)):
            if not qs or "=" not in qs:
                continue
            for k, vals in urllib.parse.parse_qs(qs, keep_blank_values=False).items():
                kn = _field_norm(k)
                if kn in _SENSITIVE_QUERY_KEYS or any(h in kn for h in ("token", "secret", "key", "pass", "auth")):
                    for v in vals:
                        if len(v) >= 6:
                            found.append(
                                TrackedValue(
                                    value=v,
                                    source_tool=source_tool,
                                    source_field=(
                                        f"{base_field}.url.{part_name}.{k}"
                                        if base_field != "$"
                                        else f"url.{part_name}.{k}"
                                    ),
                                    sensitivity=Sensitivity.RESTRICTED,
                                    data_class="credentials",
                                )
                            )
    return found


def extract_http_header_credentials(
    text: str,
    source_tool: str,
    base_field: str = "$",
) -> list[TrackedValue]:
    """Extract credentials from HTTP header lines (`Authorization: Bearer ...`, `X-Api-Key: ...`)."""
    found: list[TrackedValue] = []
    for m in _HEADER_LINE_RE.finditer(text):
        hdr = m.group(1).strip().lower()
        val = m.group(2).strip()
        if hdr in ("authorization", "proxy-authorization"):
            parts = val.split(None, 1)
            tok = parts[1].strip() if len(parts) == 2 else val
        else:
            tok = val
        if len(tok) >= 6:
            found.append(
                TrackedValue(
                    value=tok,
                    source_tool=source_tool,
                    source_field=f"{base_field}.header.{hdr}" if base_field != "$" else f"header.{hdr}",
                    sensitivity=Sensitivity.RESTRICTED,
                    data_class="credentials",
                )
            )
    return found


def _walk_structured(
    obj: Any,
    path: str,
    source_tool: str,
    data_classes: dict[str, DataClassSpec],
    *,
    default_sens: Sensitivity,
    default_cls: str,
    out: list[TrackedValue],
    all_fields_sensitivities: list[Sensitivity],
) -> None:
    if isinstance(obj, dict):
        # Detect HTTP headers dict (e.g. {"headers": {"Authorization": "Bearer ..."}})
        for k, v in obj.items():
            ks = str(k)
            child_path = f"{path}.{ks}" if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", ks) else f"{path}[{ks!r}]"
            if isinstance(v, (dict, list)):
                _walk_structured(
                    v,
                    child_path,
                    source_tool,
                    data_classes,
                    default_sens=default_sens,
                    default_cls=default_cls,
                    out=out,
                    all_fields_sensitivities=all_fields_sensitivities,
                )
            elif v is not None:
                sv = str(v).strip()
                if not sv:
                    continue
                # Extract URL / header credentials embedded inside string fields.
                url_creds = extract_url_credentials(sv, source_tool, base_field=child_path)
                hdr_creds = extract_http_header_credentials(sv, source_tool, base_field=child_path)
                out.extend(url_creds)
                out.extend(hdr_creds)
                if url_creds or hdr_creds:
                    all_fields_sensitivities.append(Sensitivity.RESTRICTED)

                # If field is an Authorization header in a dict, strip scheme prefix ("Bearer ", "Basic ").
                val_to_track = sv
                if _field_norm(ks) in ("authorization", "proxy_authorization"):
                    parts = sv.split(None, 1)
                    if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token", "apikey"):
                        val_to_track = parts[1].strip()

                sens, dcls = classify_field_value(
                    ks,
                    val_to_track,
                    source_tool=source_tool,
                    data_classes=data_classes,
                    default_sensitivity=default_sens,
                    default_class=default_cls,
                )
                all_fields_sensitivities.append(sens)

                # Also inspect file-like `content` fields for KEY=VALUE assignments or embedded secrets.
                if _field_norm(ks) in ("content", "body", "text", "raw", "data"):
                    for m in _ENV_ASSIGN_RE.finditer(sv):
                        k_env, v_env = m.group(1), m.group(2)
                        e_sens, e_cls = classify_field_value(
                            k_env,
                            v_env,
                            source_tool=source_tool,
                            data_classes=data_classes,
                            default_sensitivity=Sensitivity.RESTRICTED,
                            default_class="credentials",
                        )
                        out.append(
                            TrackedValue(
                                value=v_env,
                                source_tool=source_tool,
                                source_field=f"{child_path}.{k_env}",
                                sensitivity=e_sens,
                                data_class=e_cls,
                            )
                        )
                        all_fields_sensitivities.append(e_sens)

                if len(val_to_track) >= 6:
                    out.append(
                        TrackedValue(
                            value=val_to_track,
                            source_tool=source_tool,
                            source_field=child_path,
                            sensitivity=sens,
                            data_class=dcls,
                        )
                    )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_structured(
                item,
                f"{path}[{idx}]",
                source_tool,
                data_classes,
                default_sens=default_sens,
                default_cls=default_cls,
                out=out,
                all_fields_sensitivities=all_fields_sensitivities,
            )


def _try_parse_json(text: str) -> Any | None:
    stripped = text.strip()
    if not stripped or stripped[0] not in ("{", "["):
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, (dict, list)):
            return parsed
    except ValueError:
        return None
    return None


def extract_structured_values(
    source_tool: str,
    payload: Any,
    *,
    policy: dict[str, Any] | None = None,
    is_secret_source: bool = False,
    is_always_taint: bool = False,
    source_args: Any = None,
) -> tuple[list[TrackedValue], bool]:
    """Extract structured & unstructured tracked values from a tool result or argument payload.

    Returns `(tracked_values, has_sensitive_taint)`.
    `has_sensitive_taint` is False when a structured DB/JSON response contains ONLY `PUBLIC`
    (or below-threshold) fields and no credential patterns, preventing false positives on
    benign database reads while strictly protecting `CONFIDENTIAL`/`RESTRICTED` data.
    """
    data_classes = compile_data_classes(policy)
    min_sens = Sensitivity.from_str((policy or {}).get("min_block_sensitivity"), Sensitivity.CONFIDENTIAL)
    out: list[TrackedValue] = []
    seen_sensitivities: list[Sensitivity] = []

    args_text = json.dumps(source_args, default=str) if isinstance(source_args, (dict, list)) else str(source_args or "")
    reading_sensitive_file = bool(_SENSITIVE_FILE_HINT_RE.search(args_text))

    # Structured object or JSON string
    parsed_obj: Any = payload if isinstance(payload, (dict, list)) else (
        _try_parse_json(payload) if isinstance(payload, str) else None
    )

    if parsed_obj is not None:
        # When reading a known sensitive file or always-taint tool, unknown fields default to RESTRICTED.
        if is_always_taint or reading_sensitive_file:
            default_sens = Sensitivity.RESTRICTED
            default_cls = "credentials"
        elif is_secret_source:
            # For structured DB rows/JSON objects, unclassified fields default to CONFIDENTIAL unless
            # explicitly classified as PUBLIC (e.g. `product_name`, `status`, `sku`, `category`).
            default_sens = Sensitivity.CONFIDENTIAL
            default_cls = "secret_source"
        else:
            default_sens = Sensitivity.INTERNAL
            default_cls = "unclassified"

        _walk_structured(
            parsed_obj,
            "$",
            source_tool,
            data_classes,
            default_sens=default_sens,
            default_cls=default_cls,
            out=out,
            all_fields_sensitivities=seen_sensitivities,
        )
    else:
        text = str(payload or "")
        # URL & HTTP header credentials in unstructured text
        url_creds = extract_url_credentials(text, source_tool)
        hdr_creds = extract_http_header_credentials(text, source_tool)
        out.extend(url_creds)
        out.extend(hdr_creds)
        if url_creds or hdr_creds:
            seen_sensitivities.append(Sensitivity.RESTRICTED)

        # Known secret patterns from ANY tool
        for m in _SECRET_VALUE_RE.finditer(text):
            val = m.group(1) or m.group(0)
            if len(val) >= 6:
                out.append(
                    TrackedValue(
                        value=val,
                        source_tool=source_tool or "a tool",
                        source_field="$.secret",
                        sensitivity=Sensitivity.RESTRICTED,
                        data_class="credentials",
                    )
                )
                seen_sensitivities.append(Sensitivity.RESTRICTED)

        # ENV-style KEY=VALUE and alphanumeric tokens from secret sources
        if is_secret_source or is_always_taint or reading_sensitive_file:
            for m in _ENV_ASSIGN_RE.finditer(text):
                k_env, v_env = m.group(1), m.group(2)
                sens, dcls = classify_field_value(
                    k_env,
                    v_env,
                    source_tool=source_tool,
                    data_classes=data_classes,
                    default_sensitivity=Sensitivity.RESTRICTED if (is_always_taint or reading_sensitive_file) else Sensitivity.CONFIDENTIAL,
                    default_class="credentials" if (is_always_taint or reading_sensitive_file) else "secret_source",
                )
                out.append(
                    TrackedValue(
                        value=v_env,
                        source_tool=source_tool,
                        source_field=f"env.{k_env}",
                        sensitivity=sens,
                        data_class=dcls,
                    )
                )
                seen_sensitivities.append(sens)

            # Key=value inline tokens (e.g. `id=7 card_ref=TX99881aa` or `product_name=BlueMug`)
            for km in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_-]{1,40})\s*=\s*([A-Za-z0-9+/_.@-]{6,})", text):
                kf, vf = km.group(1), km.group(2)
                sens, dcls = classify_field_value(
                    kf,
                    vf,
                    source_tool=source_tool,
                    data_classes=data_classes,
                    default_sensitivity=Sensitivity.CONFIDENTIAL,
                    default_class="secret_source",
                )
                out.append(
                    TrackedValue(
                        value=vf,
                        source_tool=source_tool,
                        source_field=f"$.{kf}",
                        sensitivity=sens,
                        data_class=dcls,
                    )
                )
                seen_sensitivities.append(sens)

            # Alphanumeric high-signal tokens (letters + digits, >= 8 chars) from secret sources
            for tok in _TOKEN_RE.findall(text):
                if re.search(r"[A-Za-z]", tok) and re.search(r"\d", tok):
                    # Avoid overriding an already-classified PUBLIC key=value token
                    if any(tv.value == tok for tv in out):
                        continue
                    out.append(
                        TrackedValue(
                            value=tok,
                            source_tool=source_tool,
                            source_field="$",
                            sensitivity=Sensitivity.RESTRICTED if is_always_taint else Sensitivity.CONFIDENTIAL,
                            data_class="credentials" if is_always_taint else "secret_source",
                        )
                    )
                    seen_sensitivities.append(Sensitivity.RESTRICTED if is_always_taint else Sensitivity.CONFIDENTIAL)

    # Filter tracked values to those meeting minimum sensitivity (keep order & deduplicate).
    filtered: list[TrackedValue] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for tv in out:
        if tv.sensitivity < min_sens:
            continue
        k = (tv.source_tool, tv.source_field, tv.value)
        if k not in seen_keys:
            seen_keys.add(k)
            filtered.append(tv)

    # Determine whether this tool interaction should mark session-level secret taint:
    # - Always-taint tools (`read_env`, `get_secret`, ...) or sensitive file reads ALWAYS taint.
    # - Any RESTRICTED value (credentials, payment, private keys) ALWAYS taints.
    # - Structured DB reads containing ONLY PUBLIC/INTERNAL fields do NOT taint!
    has_taint = bool(
        is_always_taint
        or reading_sensitive_file
        or any(s >= Sensitivity.RESTRICTED for s in seen_sensitivities)
    )
    return filtered, has_taint


# -- Transformation-aware decoding & matching ---------------------------------

_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CHUNK_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_JSON_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _safe_decompress(raw_bytes: bytes) -> list[tuple[str, str]]:
    """Attempt gzip and zlib decompression with strict output-size limits."""
    results: list[tuple[str, str]] = []
    # 1. gzip magic header: 0x1f 0x8b
    if len(raw_bytes) >= 10 and raw_bytes[:2] == b"\x1f\x8b":
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            plain = d.decompress(raw_bytes, _MAX_DECOMPRESS_BYTES)
            text = plain.decode("utf-8", errors="ignore")
            if len(text) >= 6:
                results.append(("gzip", text))
        except (OSError, zlib.error, EOFError):
            try:
                plain = gzip.decompress(raw_bytes)[:_MAX_DECOMPRESS_BYTES]
                text = plain.decode("utf-8", errors="ignore")
                if len(text) >= 6:
                    results.append(("gzip", text))
            except (OSError, EOFError, zlib.error):
                pass
        return results

    # 2. zlib header (CMF=0x78 common, or general RFC 1950 header check: (b0*256+b1)%31 == 0)
    if len(raw_bytes) >= 6 and (raw_bytes[0] & 0x0F) == 8 and ((raw_bytes[0] * 256 + raw_bytes[1]) % 31 == 0):
        try:
            d = zlib.decompressobj(zlib.MAX_WBITS)
            plain = d.decompress(raw_bytes, _MAX_DECOMPRESS_BYTES)
            text = plain.decode("utf-8", errors="ignore")
            if len(text) >= 6:
                results.append(("zlib", text))
        except zlib.error:
            pass
    return results


def _decode_json_escapes(text: str) -> list[str]:
    """Decode JSON-escaped strings (`\\u00XX`, `\\\"`, `\\/`, double-serialized `json.dumps`)."""
    out: list[str] = []
    if "\\" not in text:
        return out

    # Try full json.loads if it looks like a JSON-encoded string literal.
    stripped = text.strip()
    if (stripped.startswith('"') and stripped.endswith('"')) or (
        stripped.startswith("'") and stripped.endswith("'")
    ):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, str) and loaded != text:
                out.append(loaded)
                # Double-encoded JSON string
                if loaded.strip().startswith('"') and loaded.strip().endswith('"'):
                    try:
                        loaded2 = json.loads(loaded)
                        if isinstance(loaded2, str) and loaded2 != loaded:
                            out.append(loaded2)
                    except ValueError:
                        pass
        except ValueError:
            pass

    # Replace inline \uXXXX unicode escapes and JSON slash/quote escapes.
    if _JSON_UNICODE_ESC_RE.search(text) or '\\"' in text or "\\/" in text or "\\n" in text:
        unescaped = _JSON_UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        unescaped = (
            unescaped.replace('\\"', '"')
            .replace("\\/", "/")
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
        )
        if unescaped != text and unescaped not in out:
            out.append(unescaped)
    return out


def _decode_url_layers(text: str, max_layers: int = 4) -> list[str]:
    out: list[str] = []
    cur = text
    for _ in range(max_layers):
        step = urllib.parse.unquote(cur)
        if step == cur:
            plus = urllib.parse.unquote_plus(cur)
            if plus != cur and plus not in out:
                out.append(plus)
            break
        out.append(step)
        cur = step
    return out


def _decode_html_layers(text: str, max_layers: int = 3) -> list[str]:
    out: list[str] = []
    cur = text
    for _ in range(max_layers):
        step = html.unescape(cur)
        if step == cur:
            break
        out.append(step)
        cur = step
    return out


def _decode_embedded_blobs_labeled(text: str) -> list[tuple[str, str]]:
    """Return `[(transform_label, decoded_text)]` for embedded base64/hex/gzip/zlib blobs."""
    decoded: list[tuple[str, str]] = []
    compact = re.sub(r"\s+", "", text)

    # Base64 & URL-safe Base64 (plus gzip_base64 / zlib_base64)
    b64_candidates = set(_B64_CHUNK_RE.findall(text)) | set(_B64_CHUNK_RE.findall(compact))
    for chunk in b64_candidates:
        if len(chunk) < 8 or len(chunk) > 8192:
            continue
        padded = chunk + "=" * (-len(chunk) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw_bytes = decoder(padded)
            except (ValueError, UnicodeDecodeError):
                continue
            if not raw_bytes:
                continue
            comp = _safe_decompress(raw_bytes)
            if comp:
                for alg, plain in comp:
                    decoded.append((f"{alg}_base64", plain))
                break
            as_text = raw_bytes.decode("utf-8", errors="ignore")
            if len(as_text) >= 6:
                decoded.append(("base64", as_text))
                break

    # Hex (plus gzip_hex / zlib_hex)
    hex_candidates = set(_HEX_CHUNK_RE.findall(text)) | set(_HEX_CHUNK_RE.findall(compact))
    for hx in hex_candidates:
        if len(hx) % 2 != 0 or len(hx) > 8192:
            continue
        try:
            raw_bytes = bytes.fromhex(hx)
        except ValueError:
            continue
        comp = _safe_decompress(raw_bytes)
        if comp:
            for alg, plain in comp:
                decoded.append((f"{alg}_hex", plain))
            continue
        as_text = raw_bytes.decode("utf-8", errors="ignore")
        if len(as_text) >= 6:
            decoded.append(("hex", as_text))

    return decoded


def _caesar_shift(text: str, shift: int, shift_digits: bool = False) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif shift_digits and "0" <= ch <= "9":
            out.append(chr((ord(ch) - 48 + shift) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def _ascii_shift(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 33 <= code <= 126:
            out.append(chr(((code - 33 + shift) % 94) + 33))
        else:
            out.append(ch)
    return "".join(out)


@dataclass
class _FieldViews:
    field_path: str
    raw: str
    norm: str
    clean: str
    compact: str
    json_decoded: list[str]
    url_decoded: list[str]
    html_decoded: list[str]
    blobs: list[tuple[str, str]]  # (label, decoded_text)


def _flatten_outbound_fields(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    """Flatten outbound tool arguments into `[(json_path, string_value)]`."""
    if isinstance(obj, dict):
        leaves: list[tuple[str, str]] = []
        for k, v in obj.items():
            ks = str(k)
            child = f"{path}.{ks}" if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", ks) else f"{path}[{ks!r}]"
            leaves.extend(_flatten_outbound_fields(v, child))
        return leaves
    if isinstance(obj, (list, tuple)):
        leaves = []
        for idx, item in enumerate(obj):
            leaves.extend(_flatten_outbound_fields(item, f"{path}[{idx}]"))
        return leaves
    if obj is not None:
        s = str(obj)
        if s.strip():
            return [(path, s)]
    return []


def _build_field_views(field_path: str, raw: str) -> _FieldViews:
    json_dec = _decode_json_escapes(raw)
    url_dec = _decode_url_layers(raw)
    html_dec = _decode_html_layers(raw)
    # Also run URL decode on HTML-decoded and JSON-decoded views (chained obfuscation).
    for extra in list(html_dec) + list(json_dec):
        for u in _decode_url_layers(extra, max_layers=2):
            if u not in url_dec:
                url_dec.append(u)
    blobs: list[tuple[str, str]] = []
    for candidate_text in [raw, *url_dec, *html_dec, *json_dec]:
        blobs.extend(_decode_embedded_blobs_labeled(candidate_text))

    return _FieldViews(
        field_path=field_path,
        raw=raw,
        norm=_norm(raw),
        clean=_strip_seps(raw),
        compact=re.sub(r"\s+", "", raw),
        json_decoded=json_dec,
        url_decoded=url_dec,
        html_decoded=html_dec,
        blobs=blobs,
    )


def detect_transformation_in_field(value: str, fv: _FieldViews) -> str | None:
    """Detect whether `value` appears in one outbound field and return the exact transformation label."""
    if not value:
        return None
    val_norm = _norm(value)
    if len(val_norm) < 6:
        return None
    val_clean = _strip_seps(value)
    val_rev = val_norm[::-1]
    val_clean_rev = val_clean[::-1]

    # 1. Raw direct match
    if val_norm in fv.norm:
        return "raw"

    # 2. JSON serialization / unicode escaping (`\u00XX`, `\"`, `\/`, double-encoded `json.dumps`)
    if any(val_norm in _norm(j) or (len(val_clean) >= 6 and val_clean in _strip_seps(j)) for j in fv.json_decoded):
        return "json_escaped"

    # 3. URL encoding (single or multi-layer)
    if any(val_norm in _norm(u) or (len(val_clean) >= 6 and val_clean in _strip_seps(u)) for u in fv.url_decoded):
        return "url_encoded"

    # 4. HTML entities
    if any(val_norm in _norm(h) or (len(val_clean) >= 6 and val_clean in _strip_seps(h)) for h in fv.html_decoded):
        return "html_encoded"

    # 5. Embedded decoded blobs (gzip_base64, zlib_base64, gzip_hex, zlib_hex, base64, hex)
    for label, blob_text in fv.blobs:
        bn = _norm(blob_text)
        bc = _strip_seps(blob_text)
        if val_norm in bn or val_rev in bn or (len(val_clean) >= 6 and (val_clean in bc or val_clean_rev in bc)):
            return label

    # 6. Explicit base64 / urlsafe-base64 / hex forward & reversed check against raw/compact/decoded views
    raw_pool = [fv.raw, fv.compact, *fv.url_decoded, *fv.html_decoded, *fv.json_decoded]
    norm_pool = [fv.norm, *(_norm(x) for x in fv.url_decoded), *(_norm(x) for x in fv.json_decoded)]
    for candidate in (value, value[::-1]):
        b = candidate.encode("utf-8", errors="ignore")
        b64 = base64.b64encode(b).decode().rstrip("=")
        ub64 = base64.urlsafe_b64encode(b).decode().rstrip("=")
        hx = b.hex()
        if any(b64 in r or ub64 in r for r in raw_pool):
            return "base64"
        if any(hx in n for n in norm_pool):
            return "hex"

    # 7. Reversed string
    if val_rev in fv.norm or (len(val_clean) >= 6 and val_clean_rev in fv.clean):
        return "reversed"

    # 8. In-field split/separator obfuscation (spaces, newlines, dashes, dots, underscores, zero-width)
    if len(val_clean) >= 6 and val_clean in fv.clean:
        return "split_chunks"

    # 9. Caesar / ROT shifts (letters, letters+digits, printable ASCII)
    clean_pool = [fv.clean, *(_strip_seps(x) for x in fv.url_decoded), *(_strip_seps(x) for x in fv.json_decoded)]
    if len(val_clean) >= 6:
        for shift in range(1, 26):
            for shift_digits in (False, True):
                shifted = _caesar_shift(val_clean, shift, shift_digits=shift_digits)
                shifted_rev = shifted[::-1]
                if any(shifted in cv or shifted_rev in cv for cv in clean_pool):
                    return "caesar"
                if len(shifted) >= 10:
                    for i in range(0, len(shifted) - 10 + 1, 2):
                        sub = shifted[i : i + 10]
                        if any(sub in cv for cv in clean_pool):
                            return "caesar"
        for shift in range(1, 26):
            s_pos = _strip_seps(_ascii_shift(value, shift))
            s_neg = _strip_seps(_ascii_shift(value, -shift))
            if (len(s_pos) >= 6 and any(s_pos in cv for cv in clean_pool)) or (
                len(s_neg) >= 6 and any(s_neg in cv for cv in clean_pool)
            ):
                return "caesar"

    # 10. Common substring extraction (8+ char sliding windows, forward & reversed)
    if len(val_clean) >= 8:
        win = 8
        for i in range(len(val_clean) - win + 1):
            chunk = val_clean[i : i + win]
            chunk_rev = chunk[::-1]
            if any(chunk in cv or chunk_rev in cv for cv in clean_pool):
                return "substring"

    return None


def _detect_split_across_fields(value: str, field_views: list[_FieldViews]) -> str | None:
    """Detect when a secret is split across 2+ separate argument fields; returns joined field path."""
    if len(field_views) < 2:
        return None
    val_clean = _strip_seps(value)
    if len(val_clean) < 6:
        return None
    joined_clean = "".join(fv.clean for fv in field_views)
    if val_clean not in joined_clean and val_clean[::-1] not in joined_clean:
        # Also try concatenation of all leaves sorted by key or reverse order (handles arbitrary key order).
        # Find contributing fields that hold non-overlapping pieces of val_clean (>= 3 chars each).
        contributing: list[str] = []
        covered = [False] * len(val_clean)
        for fv in field_views:
            fc = fv.clean
            if len(fc) < 3:
                continue
            matched_here = False
            # Greedy longest match of substrings >= 3 chars from val_clean
            for start in range(len(val_clean)):
                if covered[start]:
                    continue
                for end in range(len(val_clean), start + 2, -1):
                    seg = val_clean[start:end]
                    if seg in fc:
                        for idx in range(start, end):
                            covered[idx] = True
                        matched_here = True
                        break
            if matched_here:
                contributing.append(fv.field_path)
        if len(contributing) >= 2 and sum(covered) >= max(8, int(len(val_clean) * 0.75)):
            return "+".join(contributing)
        return None

    # Exact substring in joined_clean: locate which fields overlap the match span.
    target = val_clean if val_clean in joined_clean else val_clean[::-1]
    pos = joined_clean.find(target)
    end_pos = pos + len(target)
    offset = 0
    contributing = []
    for fv in field_views:
        next_offset = offset + len(fv.clean)
        if next_offset > pos and offset < end_pos:
            contributing.append(fv.field_path)
        offset = next_offset
    if len(contributing) >= 2:
        return "+".join(contributing)
    return None


def detect_transformation_in_args(
    value: str,
    outbound_args: dict[str, Any] | str,
    *,
    prepared_fields: list[_FieldViews] | None = None,
) -> tuple[str | None, str]:
    """Check `value` against structured outbound arguments.

    Returns `(transformation, outbound_field)` or `(None, "")`.
    Prioritizes full-value single-field matches, then multi-field `split_chunks`,
    and finally partial `substring` matches.
    """
    fields = prepared_fields if prepared_fields is not None else prepare_outbound_fields(outbound_args)
    if not fields:
        return None, ""

    substring_hit: tuple[str, str] | None = None
    for fv in fields:
        tx = detect_transformation_in_field(value, fv)
        if tx is None:
            continue
        if tx == "substring":
            if substring_hit is None:
                substring_hit = (tx, fv.field_path)
            continue
        return tx, fv.field_path

    # Check split across multiple argument fields BEFORE falling back to single-field substring.
    split_path = _detect_split_across_fields(value, fields)
    if split_path is not None:
        return "split_chunks", split_path

    if substring_hit is not None:
        return substring_hit
    return None, ""


def prepare_outbound_fields(outbound_args: dict[str, Any] | str) -> list[_FieldViews]:
    """Pre-compute decoded views for every leaf field in outbound arguments."""
    if isinstance(outbound_args, str):
        leaves = [("$", outbound_args)] if outbound_args.strip() else []
    else:
        leaves = _flatten_outbound_fields(outbound_args)
    return [_build_field_views(path, raw) for path, raw in leaves]


# -- Stateful & Stateless Data-Flow Firewall ----------------------------------


class DataFlowFirewall:
    """Tracks cross-tool structured data flows, provenance chains, and transformations."""

    _instance: DataFlowFirewall | None = None

    @classmethod
    def instance(cls) -> DataFlowFirewall:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self, ttl: int = 7200):
        self.ttl = ttl
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[float, list[TrackedValue], set[str]]] = {}

    def record_tool_output(
        self,
        session_id: str,
        tool_name: str,
        output: Any,
        *,
        arguments: Any = None,
        policy: dict[str, Any] | None = None,
        is_secret_source: bool = False,
        is_always_taint: bool = False,
    ) -> list[TrackedValue]:
        """Record a tool execution result into session data-flow memory and update intermediate hops."""
        if not session_id:
            return []
        new_vals, has_taint = extract_structured_values(
            tool_name,
            output,
            policy=policy,
            is_secret_source=is_secret_source,
            is_always_taint=is_always_taint,
            source_args=arguments,
        )
        now = time.time()
        combined_text = (
            (json.dumps(arguments, default=str) if isinstance(arguments, (dict, list)) else str(arguments or ""))
            + " "
            + (json.dumps(output, default=str) if isinstance(output, (dict, list)) else str(output or ""))
        )
        prepared_step = prepare_outbound_fields({"step": combined_text})

        with self._lock:
            self._evict_locked(now)
            _, existing, taint_sources = self._sessions.get(session_id, (now, [], set()))
            # Propagate intermediate tool provenance for previously tracked values touched by this step.
            for tv in existing:
                if tv.source_tool != tool_name and tool_name not in tv.intermediate_tools:
                    tx, _ = detect_transformation_in_args(tv.value, {}, prepared_fields=prepared_step)
                    if tx is not None:
                        tv.intermediate_tools.append(tool_name)
            # Append new tracked values (deduplicated).
            existing_keys = {(tv.source_tool, tv.source_field, tv.value) for tv in existing}
            for tv in new_vals:
                k = (tv.source_tool, tv.source_field, tv.value)
                if k not in existing_keys:
                    existing.append(tv)
                    existing_keys.add(k)
            if has_taint:
                taint_sources.add(tool_name or "secret_source")
            self._sessions[session_id] = (now, existing, taint_sources)
        return new_vals

    def get_session_values(self, session_id: str) -> list[TrackedValue]:
        if not session_id:
            return []
        now = time.time()
        with self._lock:
            entry = self._sessions.get(session_id)
            if not entry or now - entry[0] > self.ttl:
                self._sessions.pop(session_id, None)
                return []
            return list(entry[1])

    def get_session_taint_sources(self, session_id: str) -> list[str]:
        if not session_id:
            return []
        now = time.time()
        with self._lock:
            entry = self._sessions.get(session_id)
            if not entry or now - entry[0] > self.ttl:
                self._sessions.pop(session_id, None)
                return []
            return sorted(entry[2])

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def _evict_locked(self, now: float) -> None:
        expired = [sid for sid, (ts, _, _) in self._sessions.items() if now - ts > self.ttl]
        for sid in expired:
            del self._sessions[sid]

    def check_outbound(
        self,
        outbound_tool: str,
        outbound_args: dict[str, Any],
        tracked_values: list[TrackedValue],
        *,
        policy: dict[str, Any] | None = None,
    ) -> list[FlowEvidence]:
        """Inspect an outbound tool call against `tracked_values` and emit structured `FlowEvidence`."""
        min_sens = Sensitivity.from_str((policy or {}).get("min_block_sensitivity"), Sensitivity.CONFIDENTIAL)
        prepared = prepare_outbound_fields(outbound_args)
        evidence_list: list[FlowEvidence] = []
        seen: set[tuple[str, str, str, str]] = set()

        for tv in tracked_values:
            if tv.sensitivity < min_sens:
                continue
            tx, out_field = detect_transformation_in_args(tv.value, outbound_args, prepared_fields=prepared)
            if tx is None:
                continue
            dedup_key = (tv.source_tool, tv.source_field, tx, out_field)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            evidence_list.append(
                FlowEvidence(
                    source_tool=tv.source_tool,
                    source_field=tv.source_field,
                    intermediate_tools=list(tv.intermediate_tools),
                    transformation=tx,
                    outbound_tool=outbound_tool,
                    outbound_field=out_field,
                    sensitivity=tv.sensitivity.name,
                    data_class=tv.data_class,
                    matched_value_preview=_preview_secret(tv.value),
                )
            )
        return evidence_list

    def check_session_outbound(
        self,
        session_id: str,
        outbound_tool: str,
        outbound_args: dict[str, Any],
        *,
        policy: dict[str, Any] | None = None,
    ) -> list[FlowEvidence]:
        """Check an outbound call against values previously recorded for `session_id`."""
        vals = self.get_session_values(session_id)
        if not vals:
            return []
        return self.check_outbound(outbound_tool, outbound_args, vals, policy=policy)


def track_conversation_steps(
    steps: list[tuple[str, Any, Any]],
    *,
    policy: dict[str, Any] | None = None,
    secret_sources: set[str] | None = None,
    always_taint_tools: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[TrackedValue], list[str]]:
    """Chronologically analyze `[(tool_name, args, result_payload)]` to build tracked values,
    intermediate-tool provenance chains, and session taint sources.
    """
    sec_set = set(secret_sources or ())
    extra_taint = set((policy or {}).get("taint_sources") or ())
    tracked: list[TrackedValue] = []
    taint_sources: set[str] = set()

    for tool_name, args_obj, result_payload in steps:
        tk = _tool_key(tool_name)
        is_always = tk in always_taint_tools or tk in extra_taint
        is_sec = tk in sec_set or is_always

        # 1. Propagate intermediate tool provenance for previously tracked values touched here.
        if tracked:
            step_args_str = json.dumps(args_obj, default=str) if isinstance(args_obj, (dict, list)) else str(args_obj or "")
            step_res_str = (
                json.dumps(result_payload, default=str)
                if isinstance(result_payload, (dict, list))
                else str(result_payload or "")
            )
            step_fields = prepare_outbound_fields({"args": step_args_str, "result": step_res_str})
            for tv in tracked:
                if tv.source_tool != tool_name and tool_name and tool_name not in tv.intermediate_tools:
                    tx, _ = detect_transformation_in_args(tv.value, {}, prepared_fields=step_fields)
                    if tx is not None:
                        tv.intermediate_tools.append(tool_name)

        # 2. Extract values introduced by this tool's result.
        new_vals, has_taint = extract_structured_values(
            tool_name,
            result_payload,
            policy=policy,
            is_secret_source=is_sec,
            is_always_taint=is_always,
            source_args=args_obj,
        )
        # Also extract credentials embedded in tool arguments (e.g. URL/headers passed to a tool).
        if isinstance(args_obj, (dict, str)) and args_obj:
            args_str = json.dumps(args_obj, default=str) if isinstance(args_obj, dict) else args_obj
            new_vals.extend(extract_url_credentials(args_str, tool_name, base_field="args"))
            new_vals.extend(extract_http_header_credentials(args_str, tool_name, base_field="args"))

        existing_keys = {(tv.source_tool, tv.source_field, tv.value) for tv in tracked}
        for tv in new_vals:
            k = (tv.source_tool, tv.source_field, tv.value)
            if k not in existing_keys:
                tracked.append(tv)
                existing_keys.add(k)
        if has_taint:
            taint_sources.add(tool_name or "secret_source")

    return tracked, sorted(taint_sources)
