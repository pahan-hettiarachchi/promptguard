"""Policy layer: turn detector hits into allow / flag / block / redact."""

from dataclasses import dataclass, field

from .leaks import redact
from .normalize import decoded_payloads, normalize
from .rules import INJECTION_RULES

FLAG_AT = 0.5
BLOCK_AT = 0.7


@dataclass
class Result:
    action: str
    score: float = 0.0
    findings: list[str] = field(default_factory=list)
    text: str | None = None


def scan_input(prompt: str) -> Result:
    candidates = [(normalize(prompt), "")]
    candidates += [(normalize(p), "base64:") for p in decoded_payloads(prompt)]

    hits: dict[str, float] = {}
    for text, prefix in candidates:
        for rule in INJECTION_RULES:
            if rule.pattern.search(text):
                hits[prefix + rule.name] = rule.weight

    # Noisy-OR: several weak signals add up, and the score never passes 1.
    miss = 1.0
    for weight in hits.values():
        miss *= 1 - weight
    score = round(1 - miss, 3)

    action = "block" if score >= BLOCK_AT else "flag" if score >= FLAG_AT else "allow"
    return Result(action, score, sorted(hits))


def scan_output(response: str, canary: str | None = None) -> Result:
    # A canary is a random marker planted in the system prompt. Seeing it means a leak.
    if canary and canary.lower() in normalize(response):
        return Result("block", 1.0, ["system_prompt_leak"], None)
    clean, findings = redact(response)
    if findings:
        return Result("redact", 1.0, sorted(set(findings)), clean)
    return Result("allow", 0.0, [], response)
