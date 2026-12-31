"""Domain DNS, SSL/TLS certificate, and WHOIS inspection."""

import socket
import ssl
import urllib.request
from typing import Any

try:
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

try:
    import whois
except ImportError:  # pragma: no cover
    whois = None  # type: ignore[assignment]


def _query_dns(domain: str, record_type: str) -> list[str]:
    """Query DNS records of a given type, returning string values."""
    if dns is None:
        return []
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=5.0)
        return [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        return []


def get_tls_info(domain: str, port: int = 443) -> dict[str, Any]:
    """Fetch basic SSL/TLS certificate metadata for a domain."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"available": False, "error": "No certificate returned"}
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                return {
                    "available": True,
                    "subject_cn": subject.get("commonName"),
                    "issuer_cn": issuer.get("commonName"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def get_whois_info(domain: str) -> dict[str, Any]:
    """Fetch public WHOIS registration metadata for a domain."""
    if whois is None:
        return {"available": False, "error": "python-whois not installed"}
    try:
        w = whois.whois(domain)
        return {
            "available": True,
            "registrar": getattr(w, "registrar", None),
            "creation_date": str(getattr(w, "creation_date", None)),
            "updated_date": str(getattr(w, "updated_date", None)),
            "expiration_date": str(getattr(w, "expiration_date", None)),
            "status": getattr(w, "status", None),
            "country": getattr(w, "country", None),
            "name_servers": list(getattr(w, "name_servers", []) or []),
        }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def get_security_headers(domain: str) -> dict[str, Any]:
    """Fetch common HTTP security headers over HTTPS for a domain."""
    url = f"https://{domain}"
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "CyberValidator/1.0"})
    target_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ]
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            headers = {h: resp.headers.get(h) for h in target_headers}
            return {"available": True, "status": resp.status, "headers": headers}
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def check_domain(domain: str) -> dict[str, Any]:
    """Run DNS, TLS, WHOIS, and HTTP security header checks on a domain."""
    domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    txt_records = _query_dns(domain, "TXT")
    dmarc_records = _query_dns(f"_dmarc.{domain}", "TXT")

    return {
        "domain": domain,
        "dns": {
            "available": dns is not None,
            "A": _query_dns(domain, "A"),
            "AAAA": _query_dns(domain, "AAAA"),
            "MX": _query_dns(domain, "MX"),
            "NS": _query_dns(domain, "NS"),
            "SPF": [r for r in txt_records if "v=spf1" in r.lower()],
            "DMARC": [r for r in dmarc_records if "v=dmarc1" in r.lower()],
        },
        "tls": get_tls_info(domain),
        "whois": get_whois_info(domain),
        "security_headers": get_security_headers(domain),
    }
