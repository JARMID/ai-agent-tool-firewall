"""
Zero-Trust Tool-Call & MCP Firewall for Autonomous AI Agents (Python 3.10+ Stdlib).

Hardened dual-runtime reference implementation with 100% parity to TypeScript:
  1. Pre-serialization structural validation, deep cloning, nested-key bidi/length
     checks, node/depth/key/byte limits, NaN/Infinity & circular reference rejection.
  2. Anchored HTTPS URL parser defeating CPython urlparse bracket smuggling,
     WHATWG unanchored '://' confusion, percent-encoded host smuggling, empty '@'
     userinfo, non-443 ports, and IPv4/IPv6 obfuscation (decimal/octal/hex/NAT64/6to4).
  3. Bounded-hop symlink-aware workspace path confinement defeating circular (ELOOP),
     dangling (ENOENT), and unreadable (EACCES) symlinks, NTFS ADS (::$DATA),
     trailing dots/spaces, Windows reserved devices, and secret file reads.
  4. Strict CLI binary allowlist, safe-argv regex, combined/attached short flag blocks.
  5. Outbound secret scanner inspecting raw, NFKC, 1x/2x URL-decoded, and Base64
     (including query/path/prefixed/long blobs) payloads after canonicalization.
  6. Per-session tool budgets, bounded LRU session map, and denial circuit breaker.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import re
import stat
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_plus, urlparse, urlunparse

MAX_PAYLOAD_BYTES = 8192
MAX_NESTING_DEPTH = 6
MAX_STRING_LEN = 2048
MAX_TOTAL_NODES = 256
MAX_OBJECT_KEYS = 64
MAX_LIST_ITEMS = 64
MAX_SESSION_ID_LEN = 128
MAX_SYMLINK_HOPS = 40
MAX_B64_CANDIDATES = 1024

VALID_KINDS = frozenset({"http_fetch", "file_read", "exec_cli", "generic"})

BIDI_AND_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
FORBIDDEN_KEYS = frozenset(
    {"__proto__", "constructor", "prototype", "__class__", "__globals__", "toJSON"}
)

ANCHORED_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$")
ASCII_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
WINDOWS_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9]|LPT[0-9])$", re.IGNORECASE
)

SECRET_FILENAME_PATTERNS = (
    re.compile(r"(^|/)\.env(?:$|[/\._-].*)", re.IGNORECASE),
    re.compile(r"(^|/)[^/]*\.env(?:$|[/\._-].*)", re.IGNORECASE),
    re.compile(r"(^|/)\.envrc$", re.IGNORECASE),
    re.compile(r"(^|/)\.ssh(?:/|$)", re.IGNORECASE),
    re.compile(r"(^|/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|known_hosts|authorized_keys)(?:[\._-].*)?$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore|ppk|tfvars)$", re.IGNORECASE),
    re.compile(r"(^|/)terraform\.tfstate(?:\.backup)?$", re.IGNORECASE),
    re.compile(r"(^|/)\.git/(?:config|credentials)$", re.IGNORECASE),
    re.compile(r"(^|/)\.git-credentials$", re.IGNORECASE),
    re.compile(r"(^|/)(?:\.npmrc|\.pypirc|\.netrc|_netrc|\.pgpass|\.my\.cnf|\.vault-token)$", re.IGNORECASE),
    re.compile(r"(^|/)\.aws/(?:credentials|config)$", re.IGNORECASE),
    re.compile(r"(^|/)\.kube/config$", re.IGNORECASE),
    re.compile(r"(^|/)\.docker/config\.json$", re.IGNORECASE),
    re.compile(r"(^|/)[^/]*credentials[^/]*\.(?:json|ya?ml|toml|ini)$", re.IGNORECASE),
    re.compile(r"(^|/)[^/]*secrets?[^/]*\.(?:json|ya?ml|toml|ini|env)$", re.IGNORECASE),
)

OUTBOUND_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("stripe_or_llm_secret", re.compile(r"(?<![A-Za-z0-9])(?:sk_live_|sk_test_|sk-proj-|sk-ant-)[A-Za-z0-9_\-]{16,}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])(?:xox[bpas]-[A-Za-z0-9\-]{10,}|xapp-[A-Za-z0-9\-]{10,})")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9\-_])")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt_token", re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("bearer_token", re.compile(r"(?i)(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9_\-\.=+/~]{24,}")),
    ("basic_auth", re.compile(r"(?i)(?<![A-Za-z0-9])basic\s+[A-Za-z0-9+/=]{16,}")),
)

BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")

SHELL_META_RE = re.compile(r"[;&|`$><\r\n\t\x00%^!(){}\[\]*?~\\'\" ]")
SAFE_ARGV_RE = re.compile(r"^[A-Za-z0-9._/@:=+,-]+$")
BLOCKED_EXEC_FLAG_HEADS = frozenset({
    "-c",
    "-e",
    "--eval",
    "--exec",
    "-exec",
    "--config",
    "/c",
    "/k",
    "-command",
    "-cmd",
    "-encodedcommand",
    "-encoded",
    "-enc",
    "-ec",
    "-executionpolicy",
    "-ep",
})

METADATA_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata",
})

EXTRA_NON_PUBLIC_V6_NETWORKS = (
    ipaddress.IPv6Network("64:ff9b::/96"),       # NAT64 well-known
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # NAT64 local-use
    ipaddress.IPv6Network("2002::/16"),          # 6to4
    ipaddress.IPv6Network("2001::/32"),          # Teredo
    ipaddress.IPv6Network("fec0::/10"),          # deprecated site-local
    ipaddress.IPv6Network("::/96"),              # IPv4-compatible
    ipaddress.IPv6Network("::ffff:0:0:0/96"),    # IPv4-translated
)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    allowed_args: frozenset[str]
    required_args: frozenset[str] = frozenset()
    kind: str = "generic"  # "http_fetch" | "file_read" | "exec_cli" | "generic"
    allowed_domains: frozenset[str] = frozenset()
    allowed_binaries: frozenset[str] = frozenset()
    max_calls_per_session: int = 20
    scan_secrets: bool | None = None


@dataclass(frozen=True)
class FirewallDecision:
    allowed: bool
    reason_code: str
    detail: str
    sanitized_args: dict[str, Any] | None = None


@dataclass
class SessionState:
    calls_by_tool: dict[str, int] = field(default_factory=dict)
    consecutive_denials: int = 0
    circuit_open: bool = False


def _normalize_text(value: str) -> str:
    return unicodedata.normalize("NFKC", value)


def _is_valid_positive_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def _validate_and_clone(obj: Any, depth: int, counter: list[int], seen: set[int]) -> tuple[bool, str, Any]:
    counter[0] += 1
    if counter[0] > MAX_TOTAL_NODES:
        return False, "MAX_NODES_EXCEEDED", None
    if depth > MAX_NESTING_DEPTH:
        return False, "MAX_DEPTH_EXCEEDED", None

    if obj is None or isinstance(obj, bool):
        return True, "OK", obj
    if isinstance(obj, int):
        return True, "OK", obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return False, "NON_FINITE_NUMBER", None
        return True, "OK", obj
    if isinstance(obj, str):
        if len(obj) > MAX_STRING_LEN:
            return False, "STRING_TOO_LONG", None
        if BIDI_AND_CONTROL_RE.search(obj):
            return False, "CONTROL_OR_BIDI_CHAR", None
        return True, "OK", obj
    if isinstance(obj, list):
        oid = id(obj)
        if oid in seen:
            return False, "CIRCULAR_REFERENCE", None
        if len(obj) > MAX_LIST_ITEMS:
            return False, "LIST_TOO_LARGE", None
        seen.add(oid)
        cloned_list: list[Any] = []
        try:
            for item in obj:
                ok, code, c_item = _validate_and_clone(item, depth + 1, counter, seen)
                if not ok:
                    return False, code, None
                cloned_list.append(c_item)
        finally:
            seen.discard(oid)
        return True, "OK", cloned_list
    if type(obj) is dict:
        oid = id(obj)
        if oid in seen:
            return False, "CIRCULAR_REFERENCE", None
        if len(obj) > MAX_OBJECT_KEYS:
            return False, "TOO_MANY_KEYS", None
        seen.add(oid)
        cloned_dict: dict[str, Any] = {}
        try:
            for k, v in obj.items():
                if not isinstance(k, str):
                    return False, "NON_STRING_KEY", None
                if k in FORBIDDEN_KEYS:
                    return False, f"FORBIDDEN_KEY:{k}", None
                if len(k) > MAX_STRING_LEN:
                    return False, "STRING_TOO_LONG", None
                if BIDI_AND_CONTROL_RE.search(k):
                    return False, "CONTROL_OR_BIDI_CHAR", None
                ok, code, c_val = _validate_and_clone(v, depth + 1, counter, seen)
                if not ok:
                    return False, code, None
                cloned_dict[k] = c_val
        finally:
            seen.discard(oid)
        return True, "OK", cloned_dict

    return False, "UNSUPPORTED_TYPE", None


def _parse_int_auto(token: str) -> int | None:
    if re.fullmatch(r"0x[0-9a-fA-F]+", token):
        return int(token[2:], 16)
    if re.fullmatch(r"0[0-7]+", token):
        return int(token, 8)
    if re.fullmatch(r"[0-9]+", token):
        return int(token, 10)
    return None


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]+|[0-9]+)", cleaned):
        num = _parse_int_auto(cleaned)
        if num is not None and 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num)

    parts = cleaned.split(".")
    if 2 <= len(parts) <= 4:
        vals = [_parse_int_auto(p) for p in parts]
        if all(v is not None and v >= 0 for v in vals):
            iv = [v for v in vals if v is not None]
            if len(iv) == 2 and iv[0] <= 255 and iv[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((iv[0] << 24) | iv[1])
            if len(iv) == 3 and iv[0] <= 255 and iv[1] <= 255 and iv[2] <= 0xFFFF:
                return ipaddress.IPv4Address((iv[0] << 24) | (iv[1] << 16) | iv[2])
            if len(iv) == 4 and all(v <= 255 for v in iv):
                return ipaddress.IPv4Address(bytes(iv))
    return None


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_non_public_ip(ip_obj.ipv4_mapped)
        for net in EXTRA_NON_PUBLIC_V6_NETWORKS:
            if ip_obj in net:
                return True
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return False


def _domain_matches(host: str, allowed_domains: frozenset[str]) -> bool:
    norm = host.lower()
    if norm.endswith("."):
        norm = norm[:-1]
    for allowed in allowed_domains:
        a = allowed.lower().rstrip(".")
        if norm == a or norm.endswith("." + a):
            return True
    return False


def validate_outbound_url(raw_url: str, allowed_domains: frozenset[str]) -> tuple[bool, str, str]:
    url = _normalize_text(raw_url).strip()
    if len(url) > MAX_STRING_LEN:
        return False, "STRING_TOO_LONG", "Normalized URL exceeds maximum length."
    if not url or any(ch.isspace() for ch in url):
        return False, "INVALID_URL_FORMAT", "URL must be non-empty without whitespace."
    if "\\" in url:
        return False, "URL_BACKSLASH_SMUGGLING", "Backslashes are prohibited in outbound URLs."

    # Anchor scheme parsing at index 0 to defeat WHATWG/CPython unanchored '://' confusion
    scheme_match = ANCHORED_SCHEME_RE.match(url)
    if not scheme_match:
        return False, "INVALID_URL_SYNTAX", "URL must start with '<scheme>://'."
    raw_scheme, after_scheme = scheme_match.group(1).lower(), scheme_match.group(2)
    if raw_scheme != "https":
        return False, "SCHEME_NOT_HTTPS", f"Only HTTPS is permitted, got '{raw_scheme}'."

    raw_authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
    if not raw_authority:
        return False, "MISSING_HOSTNAME", "URL lacks a valid authority."
    if "@" in raw_authority:
        return False, "URL_CREDENTIALS_FORBIDDEN", "Embedded credentials or '@' in authority are blocked."
    if "%" in raw_authority:
        return False, "INVALID_HOSTNAME", "Percent-encoded characters are prohibited in hostnames."
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in raw_authority):
        return False, "INVALID_HOSTNAME", "Non-ASCII characters in authority are blocked."

    has_bracket = "[" in raw_authority or "]" in raw_authority
    if has_bracket and not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", raw_authority):
        return False, "INVALID_URL_SYNTAX", "Malformed bracketed authority."

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False, "INVALID_URL_SYNTAX", "Malformed URL syntax or port."

    if parsed.username is not None or parsed.password is not None:
        return False, "URL_CREDENTIALS_FORBIDDEN", "Embedded credentials in URLs are blocked."
    if port is not None and port != 443:
        return False, "PORT_NOT_ALLOWED", f"Only HTTPS port 443 is permitted, got {port}."

    raw_host = (parsed.hostname or "").lower()
    if not raw_host:
        return False, "MISSING_HOSTNAME", "URL lacks a valid hostname."
    if raw_host.endswith(".."):
        return False, "INVALID_HOSTNAME", "Multiple trailing dots in hostname are blocked."
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host

    if (
        host in METADATA_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        return False, "SSRF_METADATA_HOST", f"Blocked internal/metadata hostname '{host}'."

    ip_obj = _parse_obfuscated_ip(host)
    if ip_obj is not None:
        if _is_non_public_ip(ip_obj):
            return False, "SSRF_PRIVATE_OR_LOOPBACK_IP", f"Blocked non-public IP literal '{host}'."
        return False, "RAW_IP_NOT_ALLOWED", "Raw IP literals are blocked; use an allowlisted HTTPS domain."

    if not ASCII_HOST_RE.fullmatch(host):
        return False, "INVALID_HOSTNAME", f"Invalid hostname characters in '{host}'."

    if not allowed_domains or not _domain_matches(host, allowed_domains):
        return False, "DOMAIN_NOT_ALLOWLISTED", f"Host '{host}' is outside the tool's domain allowlist."

    canonical = urlunparse(("https", host, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))
    if len(canonical) > MAX_STRING_LEN:
        return False, "STRING_TOO_LONG", "Canonicalized URL exceeds maximum length."
    return True, "OK", canonical


def _resolve_with_symlink_guard(root_path: Path, segments: list[str]) -> Path:
    """
    Bounded-hop, lstat+readlink path resolver that catches:
      - Circular symlinks (ELOOP) even when Path.resolve(strict=False) would allow them
      - Dangling symlinks escaping the workspace (resolves target lexically)
      - Unreadable intermediate symlinks (propagates OSError -> PATH_RESOLUTION_ERROR)
    """
    root_abs = Path(os.path.realpath(str(root_path), strict=False))
    current = root_abs
    queue = list(segments)
    hops = 0
    seen_links: set[str] = set()

    while queue:
        seg = queue.pop(0)
        if seg in ("", "."):
            continue
        if seg == "..":
            current = current.parent
            continue
        nxt = current / seg
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            current = nxt
            continue
        except (OSError, ValueError) as exc:
            raise OSError(f"lstat failed for {nxt}") from exc

        if stat.S_ISLNK(st.st_mode):
            link_key = os.path.normcase(os.path.abspath(str(nxt)))
            hops += 1
            if hops > MAX_SYMLINK_HOPS or link_key in seen_links:
                raise OSError("Circular or excessive symlink indirection (ELOOP).")
            seen_links.add(link_key)
            target = os.readlink(nxt)
            if re.match(r"^[\\/]{2}\?[\\/]unc[\\/]", target, re.IGNORECASE):
                raise OSError("UNC symlink target blocked.")
            if re.match(r"^\\\\\?\\[A-Za-z]:\\", target):
                target = target[4:]
            elif re.match(r"^(?:[\\/]{2}|\\\?\?[\\/])", target):
                raise OSError("UNC or device symlink target blocked.")
            if re.match(r"^[A-Za-z]:(?![\\/])", target):
                raise OSError("Drive-relative symlink target blocked.")
            target_path = Path(target)
            if target_path.is_absolute():
                drive = target_path.anchor
                current = Path(drive)
                rem = [p for p in target_path.parts[1:] if p]
            else:
                rem = [p for p in target_path.parts if p]
            queue = rem + queue
        else:
            current = nxt

    return Path(os.path.normpath(str(current)))


def validate_workspace_path(raw_path: str, workspace_root: Path) -> tuple[bool, str, str]:
    if any(ch in raw_path for ch in ("\x00", "\r", "\n", "\t")):
        return False, "CONTROL_OR_BIDI_CHAR", "Control/newline/tab characters are prohibited in path."
    norm_raw = _normalize_text(raw_path).strip()
    if not norm_raw:
        return False, "EMPTY_PATH", "Path cannot be empty."
    if len(norm_raw) > MAX_STRING_LEN:
        return False, "STRING_TOO_LONG", "Normalized path exceeds maximum length."
    if re.match(r"^[\\/]{2}", norm_raw):
        return False, "UNC_PATH_BLOCKED", "Network UNC paths are blocked."
    if re.match(r"^[A-Za-z]:", norm_raw) or norm_raw.startswith(("/", "\\")):
        return False, "ABSOLUTE_PATH_BLOCKED", "Only workspace-relative paths are accepted."
    if ":" in norm_raw:
        return False, "INVALID_PATH_CHAR", "Colons (including NTFS alternate data streams) are blocked."

    posix_norm = norm_raw.replace("\\", "/")
    raw_segments = [p for p in posix_norm.split("/") if p]
    if not raw_segments:
        return False, "EMPTY_OR_ROOT_PATH", "Workspace root access is blocked."

    stripped_segments: list[str] = []
    for seg in raw_segments:
        if seg == "..":
            return False, "PATH_TRAVERSAL_BLOCKED", "Parent directory traversal ('..') is blocked."
        if seg == ".":
            return False, "EMPTY_OR_ROOT_PATH", "Dot segments are prohibited in canonical paths."
        if seg != seg.rstrip(". "):
            return False, "TRAILING_DOT_OR_SPACE_BLOCKED", f"Trailing dot or space in path segment '{seg}' is blocked."
        base_name = seg.split(".", 1)[0].rstrip(" ")
        if WINDOWS_RESERVED_DEVICE_RE.fullmatch(base_name):
            return False, "RESERVED_DEVICE_BLOCKED", f"Reserved Windows device name '{seg}' is blocked."
        stripped_segments.append(seg)

    try:
        root_resolved = Path(os.path.realpath(str(workspace_root), strict=False))
        candidate = _resolve_with_symlink_guard(root_resolved, stripped_segments)
    except (OSError, ValueError):
        return False, "PATH_RESOLUTION_ERROR", "Unable to resolve path safely (symlink loop or OS error)."

    try:
        rel_path_obj = candidate.relative_to(root_resolved)
    except ValueError:
        return False, "WORKSPACE_ESCAPE_BLOCKED", "Resolved path escapes workspace root."

    rel_posix = rel_path_obj.as_posix().replace("\\", "/")
    if not rel_posix or rel_posix == ".":
        return False, "EMPTY_OR_ROOT_PATH", "Workspace root access is blocked."
    norm_rel = _normalize_text(rel_posix)
    if len(rel_posix) > MAX_STRING_LEN or len(norm_rel) > MAX_STRING_LEN:
        return False, "STRING_TOO_LONG", "Resolved path exceeds maximum length."
    if re.match(r"^[\\/]{2}", norm_rel):
        return False, "UNC_PATH_BLOCKED", "Resolved path normalizes to UNC path."
    if re.match(r"^[A-Za-z]:", norm_rel) or norm_rel.startswith(("/", "\\")):
        return False, "ABSOLUTE_PATH_BLOCKED", "Resolved path normalizes to absolute path."
    if ":" in rel_posix or ":" in norm_rel:
        return False, "INVALID_PATH_CHAR", "Resolved path contains prohibited colon/NTFS stream."
    if (
        BIDI_AND_CONTROL_RE.search(rel_posix)
        or BIDI_AND_CONTROL_RE.search(norm_rel)
        or any(ch in rel_posix for ch in ("\r", "\n", "\t"))
        or any(ch in norm_rel for ch in ("\r", "\n", "\t"))
    ):
        return False, "CONTROL_OR_BIDI_CHAR", "Resolved path contains control, newline, or bidi characters."
    norm_rel_posix = norm_rel.replace("\\", "/")
    for rseg in (*rel_posix.split("/"), *(p for p in norm_rel_posix.split("/") if p)):
        nrseg = _normalize_text(rseg)
        if nrseg == "..":
            return False, "PATH_TRAVERSAL_BLOCKED", "Resolved path normalizes to parent traversal."
        if nrseg == ".":
            return False, "EMPTY_OR_ROOT_PATH", "Resolved path normalizes to dot segment."
        if nrseg != nrseg.rstrip(". "):
            return False, "TRAILING_DOT_OR_SPACE_BLOCKED", f"Resolved path segment '{rseg}' has trailing dot or space."
        rbase = nrseg.split(".", 1)[0].rstrip(" ")
        if WINDOWS_RESERVED_DEVICE_RE.fullmatch(rbase):
            return False, "RESERVED_DEVICE_BLOCKED", f"Resolved path targets reserved Windows device '{rseg}'."

    norm_joined = "/".join(stripped_segments)
    for pat in SECRET_FILENAME_PATTERNS:
        if pat.search(rel_posix) or pat.search(norm_rel) or pat.search(norm_rel_posix) or pat.search(norm_joined):
            return False, "SECRET_FILE_BLOCKED", f"Access to sensitive file '{rel_posix}' is denied."

    return True, "OK", rel_posix


def validate_exec_args(
    binary: str, argv: Any, allowed_binaries: frozenset[str]
) -> tuple[bool, str, tuple[str, list[str]] | str]:
    norm_bin = _normalize_text(binary).strip()
    if "/" in norm_bin or "\\" in norm_bin or norm_bin not in allowed_binaries:
        return False, "BINARY_NOT_ALLOWLISTED", f"Binary '{norm_bin}' is not allowlisted."
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        return False, "INVALID_ARGV", "Arguments must be a flat list of strings."

    clean_argv: list[str] = []
    for arg in argv:
        norm_arg = _normalize_text(arg).strip()
        if not norm_arg:
            return False, "INVALID_ARGV", "Empty CLI arguments are blocked."
        if len(norm_arg) > MAX_STRING_LEN:
            return False, "STRING_TOO_LONG", "Normalized CLI argument exceeds maximum length."
        if SHELL_META_RE.search(norm_arg) or not SAFE_ARGV_RE.fullmatch(norm_arg):
            return False, "SHELL_METACHAR_BLOCKED", f"Blocked unsafe character in arg '{norm_arg}'."

        low = norm_arg.lower()
        flag_head = re.split(r"[=:]", low, maxsplit=1)[0]
        if flag_head in BLOCKED_EXEC_FLAG_HEADS:
            return False, "DANGEROUS_FLAG_BLOCKED", f"Blocked dangerous execution flag '{norm_arg}'."
        if not flag_head.startswith("--"):
            short_match = re.match(r"^-([a-z]+)", flag_head)
            if short_match and ("c" in short_match.group(1) or "e" in short_match.group(1)):
                return False, "DANGEROUS_FLAG_BLOCKED", f"Blocked combined/attached short execution flag '{norm_arg}'."
        clean_argv.append(norm_arg)

    return True, "OK", (norm_bin, clean_argv)


def _match_secret_text(text: str) -> str | None:
    for label, pattern in OUTBOUND_SECRET_PATTERNS:
        if pattern.search(text):
            return f"SECRET_EXFILTRATION_BLOCKED:{label}"
    return None


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
        return
    if isinstance(value, list):
        for item in value:
            _collect_strings(item, out)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)
            _collect_strings(v, out)


def _decode_base64_candidates(text: str, seen_toks: set[str], ops: list[int]) -> tuple[bool, list[str]]:
    decoded_chunks: list[str] = []
    new_tokens: list[str] = []

    for m in BASE64_CANDIDATE_RE.finditer(text):
        full = m.group(0)
        if len(full) > MAX_STRING_LEN:
            return False, []
        bounds = [-1]
        for idx, ch in enumerate(full):
            if ch in ("/", "_", "-", "+"):
                bounds.append(idx)
        bounds.append(len(full))

        for bi in range(len(bounds)):
            start = bounds[bi] + 1
            for bj in range(bi + 1, len(bounds)):
                end = bounds[bj]
                if end - start < 20:
                    continue
                ops[0] += 1
                if ops[0] > MAX_B64_CANDIDATES * 4:
                    return False, []
                tok = full[start:end]
                if tok not in seen_toks:
                    seen_toks.add(tok)
                    if len(seen_toks) > MAX_B64_CANDIDATES:
                        return False, []
                    new_tokens.append(tok)

    for token in new_tokens:
        for urlsafe in (False, True):
            core = token.rstrip("=")
            if len(core) % 4 == 1:
                core = core[:-1]
            if len(core) < 20:
                continue
            padded = core + ("=" * ((4 - len(core) % 4) % 4))
            try:
                raw = base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=False)
                chunk = raw.decode("utf-8", errors="replace")
                if chunk and len(chunk) >= 8:
                    decoded_chunks.append(chunk)
            except Exception:
                pass
    return True, decoded_chunks


def scan_outbound_secrets(args: dict[str, Any]) -> tuple[bool, str]:
    """Scan raw unescaped keys/values across NFKC, RFC-3986 & form 1x/2x URL-decoded, and Base64 forms."""
    raw_strings: list[str] = []
    _collect_strings(args, raw_strings)
    seen_b64: set[str] = set()
    b64_ops = [0]

    for s in raw_strings:
        nfkc = _normalize_text(s)
        rfc1 = unquote(s)
        rfc2 = unquote(rfc1)
        plus1 = unquote_plus(s)
        plus2 = unquote_plus(plus1)
        nfkc_rfc1 = unquote(nfkc)
        nfkc_rfc2 = unquote(nfkc_rfc1)
        nfkc_plus1 = unquote_plus(nfkc)
        nfkc_plus2 = unquote_plus(nfkc_plus1)

        raw_forms = [
            s, nfkc,
            rfc1, _normalize_text(rfc1),
            rfc2, _normalize_text(rfc2),
            plus1, _normalize_text(plus1),
            plus2, _normalize_text(plus2),
            nfkc_rfc1, _normalize_text(nfkc_rfc1),
            nfkc_rfc2, _normalize_text(nfkc_rfc2),
            nfkc_plus1, _normalize_text(nfkc_plus1),
            nfkc_plus2, _normalize_text(nfkc_plus2),
        ]
        candidates: list[str] = []
        for item in raw_forms:
            if item and item not in candidates:
                candidates.append(item)

        for text in candidates:
            hit = _match_secret_text(text)
            if hit:
                return False, hit
            ok_b64, b64_chunks = _decode_base64_candidates(text, seen_b64, b64_ops)
            if not ok_b64:
                return False, "SECRET_SCAN_LIMIT_EXCEEDED"
            for b64_text in b64_chunks:
                b64_hit = _match_secret_text(b64_text) or _match_secret_text(_normalize_text(b64_text))
                if b64_hit:
                    return False, b64_hit
    return True, "OK"


class ToolCallFirewall:
    """Zero-trust policy engine sitting between an LLM agent and its MCP/tool runtime."""

    def __init__(
        self,
        tools: list[ToolSpec],
        workspace_root: Path,
        max_consecutive_denials: int = 5,
        max_sessions: int = 10_000,
    ) -> None:
        if not _is_valid_positive_int(max_consecutive_denials):
            raise ValueError("max_consecutive_denials must be a positive integer >= 1.")
        if not _is_valid_positive_int(max_sessions):
            raise ValueError("max_sessions must be a positive integer >= 1.")

        self._tools: dict[str, ToolSpec] = {}
        for t in tools:
            if t.name in self._tools:
                raise ValueError(f"Duplicate tool name '{t.name}'.")
            if t.kind not in VALID_KINDS:
                raise ValueError(f"Unsupported tool kind '{t.kind}'.")
            if not _is_valid_positive_int(t.max_calls_per_session):
                raise ValueError(f"Tool '{t.name}' max_calls_per_session must be >= 1.")
            self._tools[t.name] = t

        self._workspace_root = Path(os.path.realpath(str(workspace_root), strict=False))
        self._max_consecutive_denials = max_consecutive_denials
        self._max_sessions = max_sessions
        self._sessions: OrderedDict[str, SessionState] = OrderedDict()

    def clear_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    def _session(self, session_id: str) -> SessionState:
        if session_id in self._sessions:
            self._sessions.move_to_end(session_id)
            return self._sessions[session_id]
        if len(self._sessions) >= self._max_sessions:
            self._sessions.popitem(last=False)
        state = SessionState()
        self._sessions[session_id] = state
        return state

    def _deny(self, state: SessionState, code: str, detail: str) -> FirewallDecision:
        state.consecutive_denials += 1
        if state.consecutive_denials >= self._max_consecutive_denials:
            state.circuit_open = True
        return FirewallDecision(allowed=False, reason_code=code, detail=detail)

    def evaluate(self, session_id: Any, tool_name: Any, raw_args: Any) -> FirewallDecision:
        if not isinstance(session_id, str) or not session_id.strip() or len(session_id) > MAX_SESSION_ID_LEN:
            return FirewallDecision(
                allowed=False,
                reason_code="INVALID_SESSION_ID",
                detail="session_id must be a non-empty string <= 128 chars.",
            )

        state = self._session(session_id)
        if state.circuit_open:
            return FirewallDecision(
                allowed=False,
                reason_code="CIRCUIT_BREAKER_OPEN",
                detail="Session halted after repeated policy violations.",
            )

        if not isinstance(tool_name, str) or tool_name not in self._tools:
            return self._deny(state, "UNKNOWN_TOOL", f"Tool '{tool_name}' is not registered.")

        if type(raw_args) is not dict:
            return self._deny(state, "ARGS_NOT_OBJECT", "Tool arguments must be a plain JSON object.")

        ok_struct, struct_code, sanitized = _validate_and_clone(raw_args, 0, [0], set())
        if not ok_struct or not isinstance(sanitized, dict):
            return self._deny(state, struct_code, f"Structural validation failed: {struct_code}.")

        try:
            encoded = json.dumps(sanitized, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            return self._deny(state, "SERIALIZATION_ERROR", "Arguments failed strict JSON serialization.")
        if len(encoded) > MAX_PAYLOAD_BYTES:
            return self._deny(state, "PAYLOAD_TOO_LARGE", f"Payload {len(encoded)} bytes exceeds {MAX_PAYLOAD_BYTES}.")

        spec = self._tools[tool_name]
        used = state.calls_by_tool.get(tool_name, 0)
        if used >= spec.max_calls_per_session:
            return self._deny(state, "TOOL_BUDGET_EXCEEDED", f"Tool '{tool_name}' exceeded {spec.max_calls_per_session} calls.")

        keys = set(sanitized.keys())
        unknown = keys - set(spec.allowed_args)
        if unknown:
            return self._deny(state, "UNKNOWN_ARGUMENTS", f"Unexpected keys: {sorted(unknown)}.")
        missing = set(spec.required_args) - keys
        if missing:
            return self._deny(state, "MISSING_ARGUMENTS", f"Missing required keys: {sorted(missing)}.")

        if spec.kind == "http_fetch":
            url_val = sanitized.get("url")
            if not isinstance(url_val, str):
                return self._deny(state, "INVALID_URL_TYPE", "URL must be a string.")
            ok_url, url_code, clean_url = validate_outbound_url(url_val, spec.allowed_domains)
            if not ok_url:
                return self._deny(state, url_code, clean_url)
            sanitized["url"] = clean_url

        elif spec.kind == "file_read":
            path_val = sanitized.get("path")
            if not isinstance(path_val, str):
                return self._deny(state, "INVALID_PATH_TYPE", "Path must be a string.")
            ok_path, path_code, rel_path = validate_workspace_path(path_val, self._workspace_root)
            if not ok_path:
                return self._deny(state, path_code, rel_path)
            sanitized["path"] = rel_path

        elif spec.kind == "exec_cli":
            bin_val = sanitized.get("binary")
            argv_val = sanitized.get("argv", [])
            if not isinstance(bin_val, str):
                return self._deny(state, "INVALID_BINARY_TYPE", "Binary must be a string.")
            ok_exec, exec_code, exec_out = validate_exec_args(bin_val, argv_val, spec.allowed_binaries)
            if not ok_exec or not isinstance(exec_out, tuple):
                return self._deny(state, exec_code, str(exec_out))
            sanitized["binary"], sanitized["argv"] = exec_out

        # Scan canonicalized sanitized args for outbound secret exfiltration
        should_scan_secrets = (
            spec.scan_secrets if spec.scan_secrets is not None else spec.kind in ("http_fetch", "generic", "exec_cli")
        )
        if should_scan_secrets:
            ok_sec, sec_code = scan_outbound_secrets(sanitized)
            if not ok_sec:
                return self._deny(state, sec_code, "Blocked potential secret exfiltration in tool arguments.")

        state.calls_by_tool[tool_name] = used + 1
        state.consecutive_denials = 0
        return FirewallDecision(
            allowed=True,
            reason_code="ALLOW",
            detail=f"Approved call to '{tool_name}'.",
            sanitized_args=sanitized,
        )
