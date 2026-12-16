"""Domain intelligence analyzer using SSRF-safe DNS and RDAP lookups."""

from datetime import datetime, timezone
from typing import List, Optional, Tuple

import dns.exception
import dns.resolver
import httpx

from app.config import settings
from app.models import DomainIntelResult
from app.security import ValidatedURL, resolve_public_ips


def _parse_iso_datetime(date_str: Optional[str]) -> Optional[datetime]:
    """Parse ISO-8601 RDAP timestamp into UTC-aware datetime."""
    if not date_str:
        return None
    try:
        cleaned = date_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_registrar(rdap_data: dict) -> Optional[str]:
    """Extract registrar name from RDAP entities list."""
    for entity in rdap_data.get("entities", []):
        roles = [r.lower() for r in entity.get("roles", [])]
        if "registrar" in roles:
            vcard = entity.get("vcardArray", [])
            if len(vcard) == 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        return str(item[3])
            handle = entity.get("handle")
            if handle:
                return str(handle)
    return None


def _query_dns_records(domain: str, timeout_sec: float) -> Tuple[List[str], List[str]]:
    """Query NS and MX records using dnspython with strict timeouts."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout_sec
    resolver.timeout = timeout_sec

    nameservers: List[str] = []
    mx_records: List[str] = []

    try:
        ns_ans = resolver.resolve(domain, "NS")
        nameservers = sorted({str(r.target).rstrip(".").lower() for r in ns_ans})
    except (dns.exception.DNSException, Exception):
        pass

    try:
        mx_ans = resolver.resolve(domain, "MX")
        mx_records = sorted({str(r.exchange).rstrip(".").lower() for r in mx_ans})
    except (dns.exception.DNSException, Exception):
        pass

    return nameservers, mx_records


async def analyze_domain_intel(vurl: ValidatedURL) -> DomainIntelResult:
    """
    Gather DNS and RDAP registration intelligence for a validated URL.
    Strictly enforces SSRF protection before making any outbound lookup.
    """
    public_ips, blocked_ssrf, dns_error = resolve_public_ips(
        vurl.hostname, timeout_sec=settings.dns_timeout_seconds
    )

    if blocked_ssrf:
        return DomainIntelResult(
            status="blocked_ssrf",
            registered_domain=vurl.registered_domain,
            dns_resolved=False,
            notes=dns_error or "Outbound lookup blocked by SSRF protection.",
        )

    dns_resolved = len(public_ips) > 0
    nameservers, mx_records = _query_dns_records(
        vurl.registered_domain, timeout_sec=settings.dns_timeout_seconds
    )

    # RDAP lookup against rdap.org (public bootstrap aggregator)
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    rdap_source: Optional[str] = None
    notes_list: List[str] = []

    if dns_error:
        notes_list.append(dns_error)

    # Only query RDAP for domain names (not raw IP addresses)
    if vurl.registered_domain and vurl.registered_domain != vurl.hostname or "." in vurl.registered_domain:
        rdap_url = f"https://rdap.org/domain/{vurl.registered_domain}"
        try:
            async with httpx.AsyncClient(
                timeout=settings.rdap_timeout_seconds,
                follow_redirects=True,
                max_redirects=3,
            ) as client:
                resp = await client.get(rdap_url, headers={"Accept": "application/rdap+json, application/json"})
                if resp.status_code == 200:
                    data = resp.json()
                    rdap_source = str(resp.url)
                    registrar = _extract_registrar(data)

                    for event in data.get("events", []):
                        action = (event.get("eventAction") or "").lower()
                        event_date = event.get("eventDate")
                        if action in ("registration", "created") and not creation_date:
                            creation_date = event_date
                        elif action == "expiration" and not expiration_date:
                            expiration_date = event_date

                    if not nameservers:
                        nameservers = sorted(
                            {
                                ns.get("ldhName", "").lower().rstrip(".")
                                for ns in data.get("nameservers", [])
                                if ns.get("ldhName")
                            }
                        )

                    created_dt = _parse_iso_datetime(creation_date)
                    if created_dt:
                        age = (datetime.now(timezone.utc) - created_dt).days
                        domain_age_days = max(0, age)
                else:
                    notes_list.append(f"RDAP lookup returned HTTP {resp.status_code}; registration data unavailable.")
        except httpx.TimeoutException:
            notes_list.append("RDAP lookup timed out; registration data unavailable.")
        except Exception:
            notes_list.append("RDAP lookup failed; registration data unavailable.")

    if registrar or creation_date or domain_age_days is not None:
        status = "available"
    elif dns_resolved or nameservers:
        status = "partial"
    else:
        status = "unavailable"

    return DomainIntelResult(
        status=status,
        registered_domain=vurl.registered_domain,
        registrar=registrar,
        creation_date=creation_date,
        expiration_date=expiration_date,
        domain_age_days=domain_age_days,
        dns_resolved=dns_resolved,
        resolved_ips=public_ips[:10],
        nameservers=nameservers[:10],
        mx_records=mx_records[:10],
        rdap_source=rdap_source,
        notes="; ".join(notes_list) if notes_list else None,
    )
