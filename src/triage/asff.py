"""Normalize AWS Security Finding Format (ASFF) findings into a small, stable record."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    account: str
    region: str
    resource_type: str
    resource_id: str
    product: str
    generator_id: str
    finding_types: tuple[str, ...]
    compliance_status: str | None
    workflow_status: str
    record_state: str

    @property
    def is_actionable(self) -> bool:
        """False for findings that are already handled, archived, or passing."""
        if self.record_state == "ARCHIVED":
            return False
        if self.workflow_status in ("RESOLVED", "SUPPRESSED"):
            return False
        return self.compliance_status not in ("PASSED", "NOT_AVAILABLE")


def normalize(raw: dict) -> Finding:
    """Convert one raw ASFF finding dict to a ``Finding``. Missing fields get safe defaults."""
    resources = raw.get("Resources") or [{}]
    first = resources[0]
    severity = (raw.get("Severity") or {}).get("Label", "INFORMATIONAL").upper()
    if severity not in SEVERITY_ORDER:
        severity = "INFORMATIONAL"
    return Finding(
        id=raw.get("Id", "unknown"),
        title=raw.get("Title", "(no title)"),
        severity=severity,
        account=raw.get("AwsAccountId", "unknown"),
        region=raw.get("Region", "unknown"),
        resource_type=first.get("Type", "Unknown"),
        resource_id=first.get("Id", "unknown"),
        product=raw.get("ProductName", "unknown"),
        generator_id=raw.get("GeneratorId", ""),
        finding_types=tuple(raw.get("Types") or ()),
        compliance_status=(raw.get("Compliance") or {}).get("Status"),
        workflow_status=(raw.get("Workflow") or {}).get("Status", "NEW"),
        record_state=raw.get("RecordState", "ACTIVE"),
    )


def findings_from_event(event: dict) -> list[Finding]:
    """Extract findings from an EventBridge "Security Hub Findings - Imported" event."""
    detail = event.get("detail") or {}
    return [normalize(f) for f in detail.get("findings", [])]
