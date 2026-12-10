"""Deterministic scope matching. Pure functions only (imported by workflows).

Semantics
- Deny by default: a target matches only if some allow-entry matches it.
- Excludes always win: an excluded target is out of scope even if allowed.
- `*.example.com` matches any subdomain at any depth, never the apex `example.com`.
- Hostnames are NOT resolved here (that would be I/O). A hostname can only be in scope via
  `domains`; an IP literal only via `cidrs`. CIDR excludes therefore cannot block a hostname;
  list hostnames in `excludes` explicitly. (Resolved-IP re-checks are an M1 item.)
- Ambiguous numeric hosts (e.g. `2130706433`, `0x7f.1`) are rejected outright.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from praetor.domain.models import IMAGE_REF_RE, Scope

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class TargetKind(StrEnum):
    HOST = "host"
    IP = "ip"
    REPO = "repo"
    ACCOUNT = "account"
    IMAGE = "image"


@dataclass(frozen=True, slots=True)
class ParsedTarget:
    kind: TargetKind
    value: str  # normalized hostname / IP string / "org/repo" / account id
    ip: IPAddress | None = None


class InvalidTargetError(ValueError):
    pass


_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERICISH = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*$")
_REPO = re.compile(r"^[a-z0-9_.-]+/[a-z0-9_.-]+$")
_ACCOUNT = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f%\\]")


def _to_ip(s: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_target(target: str) -> ParsedTarget:
    """Normalize a target string. Raises InvalidTargetError on anything ambiguous."""
    t = target  # no strip(): surrounding whitespace/control chars are rejected, not repaired
    if not t or _BAD_CHARS.search(t):
        raise InvalidTargetError("empty target or illegal characters")

    if t.startswith("repo:"):
        repo = t[5:].lower()
        if not _REPO.match(repo):
            raise InvalidTargetError(f"bad repo target {t!r}")
        return ParsedTarget(TargetKind.REPO, repo)
    if t.startswith("image:"):
        img = t[6:].lower()
        if not IMAGE_REF_RE.match(img) or (":" not in img.rsplit("/", 1)[-1] and "@" not in img):
            raise InvalidTargetError(f"image targets must be pinned (tag or digest): {t!r}")
        return ParsedTarget(TargetKind.IMAGE, img)
    if t.startswith("account:"):
        acct = t[8:]
        if not _ACCOUNT.match(acct):
            raise InvalidTargetError(f"bad account target {t!r}")
        return ParsedTarget(TargetKind.ACCOUNT, acct)

    if "://" in t:
        parts = urlsplit(t)
        if parts.scheme not in ("http", "https"):
            raise InvalidTargetError(f"unsupported scheme {parts.scheme!r}")
        if parts.username is not None or parts.password is not None:
            raise InvalidTargetError("userinfo in URL targets is not allowed")
        host = parts.hostname
        try:
            _ = parts.port  # validates the port
        except ValueError as e:
            raise InvalidTargetError(str(e)) from e
    else:
        host = t
        if host.startswith("["):  # [v6]:port
            host = host[1 : host.find("]")] if "]" in host else ""
        elif host.count(":") == 1:  # host:port
            host, _, port = host.partition(":")
            if not port.isdigit() or not 0 < int(port) < 65536:
                raise InvalidTargetError(f"bad port in {t!r}")
        if "/" in host or "@" in host:
            raise InvalidTargetError(f"bare targets must be host[:port], got {t!r}")

    if not host:
        raise InvalidTargetError(f"no host in {t!r}")
    host = host.lower().rstrip(".")

    ip = _to_ip(host)
    if ip is not None:
        return ParsedTarget(TargetKind.IP, str(ip), ip)

    if _NUMERICISH.match(host):
        raise InvalidTargetError(f"ambiguous numeric host {host!r}")
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL.match(lbl) for lbl in labels):
        raise InvalidTargetError(f"invalid hostname {host!r}")
    return ParsedTarget(TargetKind.HOST, host)


def domain_matches(host: str, pattern: str) -> bool:
    """`pattern` is an exact domain or `*.suffix` (any depth below suffix, not the apex)."""
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pattern


def _image_repo(ref: str) -> str:
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    return ref[: len(ref) - len(last)] + last.split(":", 1)[0]


def image_matches(ref: str, pattern: str) -> bool:
    """`pattern` is an exact ref, or `repo:*` meaning any tag/digest of exactly that repo."""
    if pattern.endswith(":*"):
        return _image_repo(ref) == pattern[:-2]
    return ref == pattern


def ip_in(ip: IPAddress, entry: str) -> bool:
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False
    return ip.version == net.version and ip in net


def is_excluded(t: ParsedTarget, scope: Scope) -> str | None:
    """Return the matching exclude entry, if any."""
    for ex in scope.excludes:
        match t.kind:
            case TargetKind.IP:
                assert t.ip is not None
                if ip_in(t.ip, ex):
                    return ex
            case TargetKind.HOST:
                if domain_matches(t.value, ex):
                    return ex
            case TargetKind.REPO | TargetKind.ACCOUNT:
                if t.value.lower() == ex.lower():
                    return ex
            case TargetKind.IMAGE:
                if image_matches(t.value, ex.lower()):
                    return ex
    return None


def is_allowed(t: ParsedTarget, scope: Scope) -> str | None:
    """Return the matching allow entry, if any."""
    match t.kind:
        case TargetKind.IP:
            assert t.ip is not None
            return next((c for c in scope.cidrs if ip_in(t.ip, c)), None)
        case TargetKind.HOST:
            return next((d for d in scope.domains if domain_matches(t.value, d)), None)
        case TargetKind.REPO:
            return next((r for r in scope.repos if r.lower() == t.value), None)
        case TargetKind.ACCOUNT:
            return next((a for a in scope.account_ids if a == t.value), None)
        case TargetKind.IMAGE:
            return next((i for i in scope.images if image_matches(t.value, i)), None)
    return None  # pragma: no cover


def check_scope(target: str, scope: Scope) -> tuple[bool, str]:
    """(in_scope, reason). Excludes are evaluated first and always win."""
    try:
        t = parse_target(target)
    except InvalidTargetError as e:
        return False, f"invalid target: {e}"
    if (ex := is_excluded(t, scope)) is not None:
        return False, f"target {t.value!r} matches exclude {ex!r}"
    if (allow := is_allowed(t, scope)) is None:
        return False, f"target {t.value!r} is not in scope (deny by default)"
    return True, f"target {t.value!r} matches scope entry {allow!r}"
