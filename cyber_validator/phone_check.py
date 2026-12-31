"""Phone number validation, formatting, and carrier/region metadata."""

from typing import Any

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, number_type, PhoneNumberType
except ImportError:  # pragma: no cover
    phonenumbers = None  # type: ignore[assignment]

_TYPE_NAMES = {
    0: "FIXED_LINE",
    1: "MOBILE",
    2: "FIXED_LINE_OR_MOBILE",
    3: "TOLL_FREE",
    4: "PREMIUM_RATE",
    5: "SHARED_COST",
    6: "VOIP",
    7: "PERSONAL_NUMBER",
    8: "PAGER",
    9: "UAN",
    10: "VOICEMAIL",
    99: "UNKNOWN",
}


def check_phone(number: str, default_region: str | None = None) -> dict[str, Any]:
    """Validate a phone number and extract format, region, carrier, and line type."""
    if phonenumbers is None:
        return {"number": number, "available": False, "error": "phonenumbers not installed"}

    try:
        parsed = phonenumbers.parse(number.strip(), default_region)
    except phonenumbers.NumberParseException as exc:
        return {"number": number, "available": True, "valid": False, "error": str(exc)}

    is_valid = phonenumbers.is_valid_number(parsed)
    num_type = number_type(parsed)

    return {
        "number": number,
        "available": True,
        "valid": is_valid,
        "possible": phonenumbers.is_possible_number(parsed),
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        if is_valid
        else None,
        "international": phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        ),
        "country_code": parsed.country_code,
        "region": geocoder.description_for_number(parsed, "en") or None,
        "carrier": carrier.name_for_number(parsed, "en") or None,
        "line_type": _TYPE_NAMES.get(num_type, "UNKNOWN"),
    }
