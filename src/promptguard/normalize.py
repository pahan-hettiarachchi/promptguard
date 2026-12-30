"""Undo common obfuscation before the detection rules run."""

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))
# A few Cyrillic look-alikes. A real deployment would use the Unicode confusables list.
HOMOGLYPHS = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456", "aeopcyxi")
BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    text = text.lower().translate(HOMOGLYPHS)
    return re.sub(r"\s+", " ", text).strip()


def decoded_payloads(text: str, limit: int = 5) -> list[str]:
    """Return readable text hidden in base64 runs."""
    found: list[str] = []
    for match in BASE64_RUN.finditer(text):
        chunk = match.group()
        try:
            raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            found.append(decoded)
        if len(found) >= limit:
            break
    return found
