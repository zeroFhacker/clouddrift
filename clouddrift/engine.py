"""
CloudDrift — Scan Engine

Orchestrates all scanners and computes the final risk score.
Each scanner runs independently so one failure never stops the scan.
"""
from __future__ import annotations
import logging
from datetime import datetime
from clouddrift.models import ScanReport, Provider, Severity

logger = logging.getLogger("clouddrift.engine")

RISK_THRESHOLDS = [
    (80, "CRITICAL"),
    (60, "HIGH"),
    (40, "MEDIUM"),
    (20, "LOW"),
    (0,  "CLEAN"),
]


def run_scan(
    provider: str,
    config: dict,
    services: list[str] | None = None,
    region: str = "",
    project_id: str = "",
) -> ScanReport:
    p = Provider(provider.lower())
    report = ScanReport(
        provider=p,
        region=region,
        project_id=project_id,
        scan_start=datetime.utcnow(),
    )

    scanners = _get_scanners(p, services, config, report)
    logger.info(f"Running {len(scanners)} scanners against {provider.upper()}...")

    for scanner in scanners:
        result = scanner.safe_run()
        if result:
            report.add_scanner_result(result)

    # Compute risk score
    crits = len(report.findings_by_severity(Severity.CRITICAL))
    highs = len(report.findings_by_severity(Severity.HIGH))
    meds = len(report.findings_by_severity(Severity.MEDIUM))
    lows = len(report.findings_by_severity(Severity.LOW))

    score = min(100, crits * 25 + highs * 12 + meds * 5 + lows * 2)
    report.risk_score = score

    for threshold, label in RISK_THRESHOLDS:
        if score >= threshold:
            report.risk_label = label
            break

    report.scan_end = datetime.utcnow()
    logger.info(
        f"Scan complete — {report.total_findings} findings, "
        f"score: {report.risk_score}/100 ({report.risk_label})"
    )
    return report


def _get_scanners(provider: Provider, services, config, report):
    scanners = []
    if provider == Provider.AWS:
        from clouddrift.scanners.aws.s3_scanner import S3Scanner
        from clouddrift.scanners.aws.iam_scanner import IAMScanner
        from clouddrift.scanners.aws.ec2_scanner import EC2Scanner

        available = {
            "s3": S3Scanner,
            "iam": IAMScanner,
            "ec2": EC2Scanner,
        }
        selected = services or list(available.keys())
        for name in selected:
            cls = available.get(name.lower())
            if cls:
                scanners.append(cls(config=config, report=report))
            else:
                logger.warning(f"Unknown AWS service: {name}")

    elif provider == Provider.GCP:
        logger.info("GCP scanning — ensure gcloud auth application-default login is configured")

    return scanners
