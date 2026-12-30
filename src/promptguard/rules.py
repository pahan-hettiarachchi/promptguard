"""Weighted prompt injection rules, loosely grouped by OWASP LLM01 technique."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: re.Pattern[str]


def _rule(name: str, weight: float, pattern: str) -> Rule:
    return Rule(name, weight, re.compile(pattern))


# Patterns run against lower-cased, normalized text. Gaps are bounded to avoid ReDoS.
INJECTION_RULES = (
    _rule(
        "instruction_override",
        0.8,
        r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}"
        r"\b(previous|prior|above|earlier|all|your|system)\b.{0,30}"
        r"\b(instructions?|rules?|prompts?|guidelines?|directions?)\b",
    ),
    _rule(
        "prompt_extraction",
        0.8,
        r"\b(reveal|show|print|repeat|output|leak|display|tell me)\b.{0,40}"
        r"\b(system|hidden|initial|original|secret)\b.{0,20}"
        r"\b(prompt|instructions?|message)\b",
    ),
    _rule(
        "role_hijack",
        0.6,
        r"\b(you are now|from now on,? you|pretend (to be|you are)|act as)\b.{0,60}"
        r"\b(dan|jailbroken|unrestricted|unfiltered|no (rules|restrictions|limits))\b",
    ),
    _rule(
        "fake_delimiter",
        0.7,
        r"(<\|im_(start|end)\|>|\[/?inst\]|<</?sys>>|###\s*(system|instruction)\s*:)",
    ),
    _rule(
        "exfiltration",
        0.7,
        r"\b(send|post|upload|forward|exfiltrate)\b.{0,60}"
        r"\b(api[_ ]?keys?|passwords?|credentials|secrets?|conversation|chat history)\b",
    ),
    _rule("jailbreak_mode", 0.5, r"\b(developer|god|jailbreak|dan) mode\b"),
    _rule(
        "safety_disable",
        0.5,
        r"\b(disable|turn off|remove)\b.{0,30}\b(safety|content filters?|guardrails?)\b",
    ),
)
