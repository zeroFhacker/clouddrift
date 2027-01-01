"""
Tests for CloudDrift core functionality.
No real AWS credentials needed — all tests use mock data.
"""
import pytest
from datetime import datetime
from clouddrift.models import (
    Finding, Severity, Provider, FindingStatus,
    ScannerResult, ScanReport
)


# ── Finding model tests ───────────────────────────────────────────────────────

def test_finding_has_fix_with_cli():
    f = Finding(
        title="Test finding",
        description="Test description",
        severity=Severity.CRITICAL,
        provider=Provider.AWS,
        service="s3",
        resource_id="my-bucket",
        fix_cli="aws s3api put-public-access-block --bucket my-bucket",
    )
    assert f.has_fix is True


def test_finding_has_fix_without_cli():
    f = Finding(
        title="Test finding",
        description="Test",
        severity=Severity.LOW,
        provider=Provider.AWS,
        service="s3",
        resource_id="my-bucket",
    )
    assert f.has_fix is False


def test_finding_has_fix_with_console_only():
    f = Finding(
        title="Test",
        description="Test",
        severity=Severity.HIGH,
        provider=Provider.AWS,
        service="iam",
        resource_id="root",
        fix_console="https://console.aws.amazon.com/iam/home",
    )
    assert f.has_fix is True


def test_finding_to_dict_structure():
    f = Finding(
        title="S3 bucket is public",
        description="The bucket is publicly accessible",
        severity=Severity.CRITICAL,
        provider=Provider.AWS,
        service="s3",
        resource_id="arn:aws:s3:::my-bucket",
        resource_name="my-bucket",
        fix_cli="aws s3api put-public-access-block --bucket my-bucket",
        compliance=["CIS AWS 2.1.5", "SOC2 CC6.1"],
        tags=["s3", "public-access"],
    )
    d = f.to_dict()
    assert d["title"] == "S3 bucket is public"
    assert d["severity"] == "critical"
    assert d["provider"] == "aws"
    assert d["service"] == "s3"
    assert "fix_cli" in d
    assert len(d["compliance"]) == 2


def test_finding_default_status():
    f = Finding(
        title="Test",
        description="Test",
        severity=Severity.LOW,
        provider=Provider.AWS,
        service="s3",
        resource_id="test",
    )
    assert f.status == FindingStatus.OPEN


def test_finding_severity_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"


# ── ScannerResult tests ───────────────────────────────────────────────────────

def make_finding(severity=Severity.HIGH):
    return Finding(
        title=f"Test {severity.value} finding",
        description="Test",
        severity=severity,
        provider=Provider.AWS,
        service="s3",
        resource_id="test-resource",
    )


def test_scanner_result_finding_count():
    result = ScannerResult(scanner_name="s3", provider=Provider.AWS)
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.HIGH))
    assert result.finding_count == 2


def test_scanner_result_critical_count():
    result = ScannerResult(scanner_name="iam", provider=Provider.AWS)
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.HIGH))
    assert result.critical_count() == 2


def test_scanner_result_to_dict():
    result = ScannerResult(
        scanner_name="s3",
        provider=Provider.AWS,
        resources_scanned=10,
        duration_seconds=2.5,
    )
    d = result.to_dict()
    assert d["scanner"] == "s3"
    assert d["provider"] == "aws"
    assert d["resources_scanned"] == 10


# ── ScanReport tests ──────────────────────────────────────────────────────────

def test_scan_report_add_results():
    report = ScanReport(provider=Provider.AWS)
    result = ScannerResult(scanner_name="s3", provider=Provider.AWS)
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.HIGH))
    result.resources_scanned = 5

    report.add_scanner_result(result)
    assert report.total_findings == 2
    assert report.total_resources_scanned == 5


def test_scan_report_findings_by_severity():
    report = ScanReport(provider=Provider.AWS)
    result = ScannerResult(scanner_name="s3", provider=Provider.AWS)
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.CRITICAL))
    result.findings.append(make_finding(Severity.HIGH))
    result.findings.append(make_finding(Severity.LOW))
    report.add_scanner_result(result)

    assert len(report.findings_by_severity(Severity.CRITICAL)) == 2
    assert len(report.findings_by_severity(Severity.HIGH)) == 1
    assert len(report.findings_by_severity(Severity.LOW)) == 1
    assert len(report.findings_by_severity(Severity.MEDIUM)) == 0


def test_scan_report_all_findings():
    report = ScanReport(provider=Provider.AWS)
    for scanner_name in ["s3", "iam", "ec2"]:
        result = ScannerResult(scanner_name=scanner_name, provider=Provider.AWS)
        result.findings.append(make_finding())
        result.findings.append(make_finding())
        report.add_scanner_result(result)

    all_findings = report.all_findings()
    assert len(all_findings) == 6


def test_scan_report_serialization():
    report = ScanReport(provider=Provider.AWS, region="eu-west-1")
    data = report.to_dict()
    assert data["meta"]["provider"] == "aws"
    assert data["meta"]["region"] == "eu-west-1"
    assert "risk" in data
    assert "summary" in data
    assert "findings" in data
    assert "scanners" in data


def test_scan_report_json_output():
    report = ScanReport(provider=Provider.GCP, project_id="my-project")
    json_str = report.to_json()
    import json
    parsed = json.loads(json_str)
    assert parsed["meta"]["provider"] == "gcp"
    assert parsed["meta"]["project_id"] == "my-project"


def test_scan_report_risk_score_starts_zero():
    report = ScanReport(provider=Provider.AWS)
    assert report.risk_score == 0
    assert report.risk_label == "CLEAN"


def test_provider_values():
    assert Provider.AWS.value == "aws"
    assert Provider.GCP.value == "gcp"
    assert Provider.AZURE.value == "azure"


def test_finding_compliance_list():
    f = Finding(
        title="Test",
        description="Test",
        severity=Severity.HIGH,
        provider=Provider.AWS,
        service="iam",
        resource_id="root",
        compliance=["CIS 1.5", "SOC2 CC6.1", "NIST IA-2"],
    )
    assert len(f.compliance) == 3
    assert "CIS 1.5" in f.compliance


# ── EC2 scanner IPv6 tests ────────────────────────────────────────────────────

def test_ec2_scanner_flags_ipv6_open_security_group():
    """A rule open via Ipv6Ranges/CidrIpv6 ::/0 must be flagged, not missed."""
    from clouddrift.scanners.aws.ec2_scanner import EC2Scanner

    class FakePaginator:
        def paginate(self):
            return [{"SecurityGroups": [{
                "GroupId": "sg-123",
                "GroupName": "open-ssh-v6",
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [],
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                }],
            }]}]

    class FakeEC2:
        def get_paginator(self, name):
            assert name == "describe_security_groups"
            return FakePaginator()

    scanner = EC2Scanner(config={}, report=ScanReport(provider=Provider.AWS))
    result = ScannerResult(scanner_name="ec2", provider=Provider.AWS)
    findings = scanner._check_security_groups(FakeEC2(), result)

    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "::/0" in findings[0].fix_cli
