"""Passive SSL/TLS certificate analyzer (TLS handshake only, no HTTP requests)."""

import socket
import ssl
from datetime import datetime, timezone
from typing import Optional

from app.config import settings
from app.models import SSLTLSResult
from app.security import ValidatedURL, resolve_public_ips


ENCRYPTION_TRUST_DISCLAIMER = (
    "HTTPS encrypts traffic in transit between your browser and the server, "
    "but it does NOT guarantee that a website is legitimate or safe. "
    "Many phishing sites use free, valid TLS certificates."
)


def _format_x509_name(name_tuples) -> str:
    """Format an X.509 subject/issuer tuple into a readable string."""
    parts = []
    for rdn in name_tuples or ():
        for key, value in rdn:
            if key in ("commonName", "organizationName", "O", "CN"):
                parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else "Unknown"


def _parse_cert_time(cert_time_str: Optional[str]) -> Optional[datetime]:
    """Parse OpenSSL certificate time format (e.g., 'Dec 16 09:00:00 2026 GMT')."""
    if not cert_time_str:
        return None
    try:
        return datetime.strptime(cert_time_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def analyze_ssl_tls(vurl: ValidatedURL) -> SSLTLSResult:
    """
    Inspect TLS certificate metadata for HTTPS URLs without sending any HTTP request.
    Enforces SSRF protection by verifying resolved IPs are public before connecting.
    """
    if vurl.scheme != "https":
        return SSLTLSResult(
            uses_https=False,
            status="not_applicable",
            encryption_note=(
                "URL uses unencrypted HTTP. Traffic can be intercepted or modified in transit. "
                + ENCRYPTION_TRUST_DISCLAIMER
            ),
        )

    public_ips, blocked_ssrf, err = resolve_public_ips(
        vurl.hostname, timeout_sec=settings.dns_timeout_seconds
    )
    if blocked_ssrf:
        return SSLTLSResult(
            uses_https=True,
            status="blocked_ssrf",
            encryption_note=f"TLS inspection skipped: {err}. {ENCRYPTION_TRUST_DISCLAIMER}",
        )
    if not public_ips:
        return SSLTLSResult(
            uses_https=True,
            status="unavailable",
            encryption_note=f"TLS inspection unavailable ({err or 'DNS failed'}). {ENCRYPTION_TRUST_DISCLAIMER}",
        )

    port = vurl.port or 443
    target_ip = public_ips[0]
    context = ssl.create_default_context()

    try:
        with socket.create_connection((target_ip, port), timeout=settings.tls_timeout_seconds) as sock:
            with context.wrap_socket(sock, server_hostname=vurl.hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return SSLTLSResult(
                        uses_https=True,
                        status="unavailable",
                        encryption_note=f"No peer certificate returned. {ENCRYPTION_TRUST_DISCLAIMER}",
                    )

                issuer = _format_x509_name(cert.get("issuer"))
                subject = _format_x509_name(cert.get("subject"))
                not_before = _parse_cert_time(cert.get("notBefore"))
                not_after = _parse_cert_time(cert.get("notAfter"))
                san_list = cert.get("subjectAltName", ())

                now = datetime.now(timezone.utc)
                days_until_expiry: Optional[int] = None
                status = "valid"
                if not_after:
                    days_until_expiry = (not_after - now).days
                    if days_until_expiry < 0:
                        status = "expired"

                return SSLTLSResult(
                    uses_https=True,
                    status=status,
                    issuer=issuer,
                    subject=subject,
                    valid_from=not_before.isoformat() if not_before else None,
                    valid_until=not_after.isoformat() if not_after else None,
                    days_until_expiry=days_until_expiry,
                    san_count=len(san_list),
                    encryption_note=ENCRYPTION_TRUST_DISCLAIMER,
                )
    except ssl.SSLCertVerificationError as exc:
        return SSLTLSResult(
            uses_https=True,
            status="invalid",
            encryption_note=f"TLS certificate verification failed: {exc.verify_message}. {ENCRYPTION_TRUST_DISCLAIMER}",
        )
    except (socket.timeout, TimeoutError):
        return SSLTLSResult(
            uses_https=True,
            status="unavailable",
            encryption_note=f"TLS handshake timed out. {ENCRYPTION_TRUST_DISCLAIMER}",
        )
    except OSError as exc:
        return SSLTLSResult(
            uses_https=True,
            status="unavailable",
            encryption_note=f"TLS connection unavailable: {exc.strerror or 'connection error'}. {ENCRYPTION_TRUST_DISCLAIMER}",
        )
