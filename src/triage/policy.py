"""Scoring and routing rules. Pure functions: easy to test and to tune."""

from __future__ import annotations

from dataclasses import dataclass, field

from .asff import Finding

BASE_SCORE = {"CRITICAL": 100, "HIGH": 80, "MEDIUM": 50, "LOW": 20, "INFORMATIONAL": 5}

# Finding types / title fragments that indicate active attacker behaviour.
ACTIVE_THREAT_MARKERS = (
    "exfiltration",
    "backdoor",
    "credentialaccess",
    "instancecredentialexfiltration",
    "trojan",
    "cryptocurrency",
    "unauthorizedaccess",
)


@dataclass(frozen=True)
class Policy:
    prod_accounts: frozenset[str] = field(default_factory=frozenset)
    page_threshold: int = 80
    ticket_threshold: int = 50


@dataclass(frozen=True)
class Decision:
    score: int
    route: str  # "page" | "ticket" | "digest" | "ignore"
    reasons: tuple[str, ...]


def score(finding: Finding, policy: Policy) -> tuple[int, list[str]]:
    value = BASE_SCORE[finding.severity]
    reasons = [f"severity {finding.severity} = {value}"]

    haystack = " ".join((finding.title, *finding.finding_types)).lower().replace(" ", "")
    if any(marker in haystack for marker in ACTIVE_THREAT_MARKERS):
        value += 15
        reasons.append("+15 active threat indicator")

    if finding.account in policy.prod_accounts:
        value += 10
        reasons.append("+10 production account")

    return min(value, 100), reasons


def decide(finding: Finding, policy: Policy | None = None) -> Decision:
    policy = policy or Policy()
    if not finding.is_actionable:
        return Decision(0, "ignore", ("not actionable (resolved, suppressed, archived or passing)",))

    value, reasons = score(finding, policy)
    if value >= policy.page_threshold:
        route = "page"
    elif value >= policy.ticket_threshold:
        route = "ticket"
    else:
        route = "digest"
    return Decision(value, route, tuple(reasons))
