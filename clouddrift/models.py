"""
CloudDrift — Core Data Models

Every misconfiguration found across any cloud provider
is represented as a Finding. Clean, typed, serializable.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional
import json


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Provider(str, Enum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"


class FindingStatus(str, Enum):
    OPEN = "open"
    FIXED = "fixed"
    SUPPRESSED = "suppressed"


@dataclass
class Finding:
    """
    A single cloud misconfiguration finding.

    Every finding includes:
    - What is wrong (title + description in plain English)
    - How bad it is (severity)
    - Where it is (service + resource_id)
    - How to fix it (fix_cli = exact command, fix_console = URL)
    - Which compliance frameworks it violates (compliance)
    """
    title: str
    description: str
    severity: Severity
    provider: Provider
    service: str
    resource_id: str
    resource_name: str = ""
    region: str = ""
    fix_cli: str = ""               # Exact CLI command to fix this
    fix_console: str = ""           # URL to the console page to fix manually
    fix_terraform: str = ""         # Terraform snippet to fix in IaC
    compliance: list[str] = field(default_factory=list)  # e.g. ["CIS 1.1", "SOC2 CC6.1"]
    risk_detail: str = ""           # Extra technical context
    references: list[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.OPEN
    timestamp: datetime = field(default_factory=datetime.utcnow)
    tags: list[str] = field(default_factory=list)

    @property
    def has_fix(self) -> bool:
        return bool(self.fix_cli or self.fix_console)

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "provider": self.provider.value,
            "service": self.service,
            "resource_id": self.resource_id,
            "resource_name": self.resource_name,
            "region": self.region,
            "fix_cli": self.fix_cli,
            "fix_console": self.fix_console,
            "fix_terraform": self.fix_terraform,
            "compliance": self.compliance,
            "risk_detail": self.risk_detail,
            "status": self.status.value,
            "timestamp": self.timestamp.isoformat(),
            "tags": self.tags,
        }


@dataclass
class ScannerResult:
    """Results from one scanner (e.g. S3Scanner, IAMScanner)."""
    scanner_name: str
    provider: Provider
    findings: list[Finding] = field(default_factory=list)
    resources_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def critical_count(self) -> int:
        return len([f for f in self.findings if f.severity == Severity.CRITICAL])

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner_name,
            "provider": self.provider.value,
            "resources_scanned": self.resources_scanned,
            "findings": self.finding_count,
            "critical": self.critical_count(),
            "duration_seconds": round(self.duration_seconds, 2),
        }


@dataclass
class ScanReport:
    """Complete output of a CloudDrift scan."""
    provider: Provider
    region: str = ""
    project_id: str = ""
    scanner_results: list[ScannerResult] = field(default_factory=list)
    risk_score: int = 0
    risk_label: str = "CLEAN"
    total_findings: int = 0
    total_resources_scanned: int = 0
    scan_start: datetime = field(default_factory=datetime.utcnow)
    scan_end: Optional[datetime] = None
    errors: list[dict] = field(default_factory=list)

    def all_findings(self) -> list[Finding]:
        findings = []
        for sr in self.scanner_results:
            findings.extend(sr.findings)
        return findings

    def findings_by_severity(self, sev: Severity) -> list[Finding]:
        return [f for f in self.all_findings() if f.severity == sev]

    def add_scanner_result(self, result: ScannerResult) -> None:
        self.scanner_results.append(result)
        self.total_findings += result.finding_count
        self.total_resources_scanned += result.resources_scanned

    def to_dict(self) -> dict:
        return {
            "meta": {
                "provider": self.provider.value,
                "region": self.region,
                "project_id": self.project_id,
                "scan_start": self.scan_start.isoformat(),
                "scan_end": self.scan_end.isoformat() if self.scan_end else None,
                "clouddrift_version": "1.0.0",
            },
            "risk": {
                "score": self.risk_score,
                "label": self.risk_label,
                "total_findings": self.total_findings,
                "total_resources_scanned": self.total_resources_scanned,
            },
            "summary": {
                "critical": len(self.findings_by_severity(Severity.CRITICAL)),
                "high": len(self.findings_by_severity(Severity.HIGH)),
                "medium": len(self.findings_by_severity(Severity.MEDIUM)),
                "low": len(self.findings_by_severity(Severity.LOW)),
            },
            "scanners": [sr.to_dict() for sr in self.scanner_results],
            "findings": [f.to_dict() for f in self.all_findings()],
            "errors": self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
