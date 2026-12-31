"""Email syntax, disposable domain, MX, and email security policy checks."""

import re
from typing import Any

try:
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

DISPOSABLE_DOMAINS = {
    "10minutemail.com",
    "guerrillamail.com",
    "mailinator.com",
    "tempmail.com",
    "temp-mail.org",
    "throwawaymail.com",
    "yopmail.com",
    "trashmail.com",
    "getnada.com",
    "sharklasers.com",
}


def _resolve_txt(domain: str) -> list[str]:
    """Return TXT record strings for a domain, or an empty list on failure."""
    if dns is None:
        return []
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5.0)
        return [b"".join(rdata.strings).decode("utf-8", errors="ignore") for rdata in answers]
    except Exception:
        return []


def check_email(email: str) -> dict[str, Any]:
    """Validate an email address's syntax, disposable status, MX, SPF, and DMARC."""
    email = email.strip()
    syntax_valid = bool(EMAIL_REGEX.match(email))
    result: dict[str, Any] = {
        "email": email,
        "syntax_valid": syntax_valid,
        "domain": None,
        "is_disposable": False,
        "mx_records": [],
        "has_mx": False,
        "has_spf": False,
        "has_dmarc": False,
        "dns_available": dns is not None,
    }

    if not syntax_valid:
        return result

    domain = email.rsplit("@", 1)[1].lower()
    result["domain"] = domain
    result["is_disposable"] = domain in DISPOSABLE_DOMAINS

    if dns is not None:
        try:
            mx_answers = dns.resolver.resolve(domain, "MX", lifetime=5.0)
            mx_records = sorted(
                (rdata.preference, str(rdata.exchange).rstrip("."))
                for rdata in mx_answers
            )
            result["mx_records"] = [f"{pref} {host}" for pref, host in mx_records]
            result["has_mx"] = len(mx_records) > 0
        except Exception:
            result["mx_records"] = []
            result["has_mx"] = False

        txt_records = _resolve_txt(domain)
        result["has_spf"] = any(rec.lower().startswith("v=spf1") for rec in txt_records)

        dmarc_records = _resolve_txt(f"_dmarc.{domain}")
        result["has_dmarc"] = any(rec.lower().startswith("v=dmarc1") for rec in dmarc_records)

    return result
