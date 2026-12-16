"""Input validation, URL normalization, sensitive data redaction, and SSRF protection."""

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import tldextract


SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "auth_token",
    "session",
    "sessionid",
    "sid",
    "phpsessid",
    "jsessionid",
    "key",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "pwd",
    "pass",
    "jwt",
    "code",
    "otp",
    "pin",
    "ssn",
    "email",
    "mail",
    "user",
    "username",
    "credit_card",
    "cc",
    "cvv",
    "signature",
    "sig",
}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}

CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
EMAIL_VALUE_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass
class ValidatedURL:
    """Normalized and validated URL components."""

    raw_url: str
    normalized_url: str
    redacted_url: str
    scheme: str
    hostname: str
    port: Optional[int]
    registered_domain: str
    subdomain: str
    tld: str
    path: str
    query: str
    had_userinfo_at_symbol: bool
    sensitive_params_found: List[str]


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if ip_str in CLOUD_METADATA_IPS:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    # IPv4-mapped IPv6 check
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return is_public_ip(str(ip_obj.ipv4_mapped))
    return ip_obj.is_global


def is_ssrf_blocked_host(hostname: str) -> Tuple[bool, Optional[str]]:
    """Check whether a hostname is an explicit local/internal/metadata SSRF target."""
    clean_host = hostname.strip().lower().rstrip(".")
    if not clean_host:
        return True, "Empty hostname"
    if clean_host in BLOCKED_HOSTNAMES or clean_host.endswith(".local") or clean_host.endswith(".internal"):
        return True, f"Blocked internal or metadata hostname: {clean_host}"

    # Check if hostname is an IP literal
    stripped_ip = clean_host.strip("[]")
    try:
        ipaddress.ip_address(stripped_ip)
        if not is_public_ip(stripped_ip):
            return True, f"Blocked non-public IP address: {stripped_ip}"
    except ValueError:
        pass

    return False, None


def resolve_public_ips(hostname: str, timeout_sec: float = 3.0) -> Tuple[List[str], bool, Optional[str]]:
    """
    Resolve hostname via DNS and verify ALL returned IPs are public.
    Returns (public_ips, blocked_by_ssrf, error_note).
    """
    blocked, reason = is_ssrf_blocked_host(hostname)
    if blocked:
        return [], True, reason

    # If IP literal and already verified public
    stripped_ip = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped_ip)
        return [stripped_ip], False, None
    except ValueError:
        pass

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout_sec)
    try:
        addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ips = sorted({item[4][0] for item in addr_info if item[4]})
        if not ips:
            return [], False, "DNS returned no IP addresses"
        for ip in ips:
            if not is_public_ip(ip):
                return [], True, f"Hostname resolved to non-public IP ({ip}); outbound lookup blocked"
        return ips, False, None
    except socket.gaierror as exc:
        return [], False, f"DNS resolution failed: {exc}"
    except OSError as exc:
        return [], False, f"DNS lookup error: {exc}"
    finally:
        socket.setdefaulttimeout(old_timeout)


def redact_sensitive_query(query: str) -> Tuple[str, List[str]]:
    """Redact sensitive query parameter values and return (redacted_query, redacted_keys)."""
    if not query:
        return "", []
    pairs = parse_qsl(query, keep_blank_values=True)
    redacted_pairs = []
    redacted_keys: List[str] = []

    for key, val in pairs:
        key_lower = key.lower().strip()
        is_sensitive = (
            key_lower in SENSITIVE_QUERY_KEYS
            or any(s in key_lower for s in ("token", "secret", "passwd", "password", "apikey", "api_key", "session"))
            or bool(EMAIL_VALUE_RE.match(val))
        )
        if is_sensitive:
            redacted_pairs.append((key, "[REDACTED]"))
            if key not in redacted_keys:
                redacted_keys.append(key)
        else:
            redacted_pairs.append((key, val))

    return urlencode(redacted_pairs, doseq=True), redacted_keys


def validate_and_normalize_url(raw_url: str) -> ValidatedURL:
    """
    Validate and normalize a user-submitted URL.
    Only HTTP and HTTPS schemes are permitted.
    Raises ValueError on invalid input.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length of 2048 characters.")
    if CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL contains invalid control characters.")

    # Add http:// only if user omitted scheme? Better to require or default cleanly;
    # If no scheme present, reject or normalize? Requirement says "Only accept HTTP and HTTPS URLs."
    if "://" not in cleaned:
        raise ValueError("URL must include an explicit http:// or https:// scheme.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")

    if not parsed.netloc:
        raise ValueError("URL is missing a valid host.")

    had_userinfo_at = "@" in parsed.netloc or "@" in cleaned.split("?")[0]

    # Extract hostname without userinfo
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("Unable to extract a valid hostname from URL.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port specified in URL.") from exc

    # Extract domain parts using tldextract (offline suffix list, no network call)
    ext = tldextract.extract(hostname)
    registered_domain = ext.registered_domain or hostname
    subdomain = ext.subdomain or ""
    tld = ext.suffix or ""

    # Redact sensitive query parameters
    redacted_query, redacted_keys = redact_sensitive_query(parsed.query)

    # Reconstruct normalized URL (without userinfo credentials for safe display/storage)
    host_port = f"{hostname}:{port}" if port else hostname
    normalized_url = urlunparse((scheme, host_port, parsed.path or "/", parsed.params, parsed.query, ""))
    redacted_url = urlunparse((scheme, host_port, parsed.path or "/", parsed.params, redacted_query, ""))

    return ValidatedURL(
        raw_url=cleaned,
        normalized_url=normalized_url,
        redacted_url=redacted_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        registered_domain=registered_domain,
        subdomain=subdomain,
        tld=tld,
        path=parsed.path or "/",
        query=parsed.query,
        had_userinfo_at_symbol=had_userinfo_at,
        sensitive_params_found=redacted_keys,
    )
