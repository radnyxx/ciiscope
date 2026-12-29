"""Shared result format. Every module writes findings with these seven fields."""
from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Finding:
    id: str
    module: str          # "supply"
    title: str
    severity: str        # low | medium | high | critical
    target: str
    evidence: str
    fix: str
    # Optional extras. Other modules can ignore these.
    category: str = ""
    points: int = 0      # contribution to the extension risk score

    def to_dict(self) -> dict:
        return asdict(self)


def risk_level(score: int) -> str:
    """1-3 low, 4-6 medium, 7 or more high (same bands as the team guide)."""
    if score <= 0:
        return "none"
    if score <= 3:
        return "low"
    if score <= 6:
        return "medium"
    return "high"
