"""Batch file scanning for emails, domains, or phone numbers."""

from pathlib import Path
from typing import Any

from cyber_validator.domain_check import check_domain
from cyber_validator.email_check import check_email
from cyber_validator.phone_check import check_phone

_CHECKERS = {
    "email": check_email,
    "domain": check_domain,
    "phone": check_phone,
}


def run_batch(input_path: str, check_type: str) -> list[dict[str, Any]]:
    """Run a validator on each non-empty, non-comment line in a text file."""
    checker = _CHECKERS.get(check_type)
    if checker is None:
        raise ValueError(f"Unsupported check_type: {check_type}")

    lines = Path(input_path).read_text(encoding="utf-8").splitlines()
    results: list[dict[str, Any]] = []
    for raw in lines:
        target = raw.strip()
        if not target or target.startswith("#"):
            continue
        results.append(checker(target))
    return results
