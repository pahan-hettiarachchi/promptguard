"""Detect and redact secrets and personal data in model output."""

import re

SECRET_PATTERNS = {
    "private_key": re.compile(
        r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"
        r"(?:[\s\S]{0,8000}?-----END [A-Z ]{0,20}PRIVATE KEY-----|[\s\S]*)"
    ),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    "jwt": re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}"),
    "api_key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
}
EMAIL = re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}\b")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()][::-1]
    total = sum(digits[0::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])
    return total % 10 == 0


def redact(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []

    def mask(label: str):
        def replace(match: re.Match[str]) -> str:
            findings.append(label)
            return f"[REDACTED:{label}]"

        return replace

    for label, pattern in SECRET_PATTERNS.items():
        text = pattern.sub(mask(label), text)
    text = EMAIL.sub(mask("email"), text)

    def card(match: re.Match[str]) -> str:
        return mask("credit_card")(match) if luhn_valid(match.group()) else match.group()

    return CARD.sub(card, text), findings
