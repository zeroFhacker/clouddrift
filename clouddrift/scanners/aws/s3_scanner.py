"""
CloudDrift — AWS S3 Scanner

Checks every S3 bucket in the account for misconfigurations.

Why S3 misconfigurations are so dangerous:
  S3 buckets store files. When a bucket is publicly accessible,
  anyone on the internet can download everything in it. This is
  how Capital One lost 100 million records. This is how hundreds
  of companies accidentally published their customer databases,
  internal documents, and private keys to the world.

This scanner checks 6 different ways a bucket can be exposed.
"""
from __future__ import annotations
from clouddrift.models import Finding, Severity, Provider, ScannerResult, ScanReport
from clouddrift.scanners.base import BaseScanner

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    HAS_BOTO3 = True
except ImportError:
    HAS_BOTO3 = False


class S3Scanner(BaseScanner):
    NAME = "s3"
    PROVIDER = Provider.AWS

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME, provider=self.PROVIDER)

        if not HAS_BOTO3:
            result.errors.append("boto3 not installed — run: pip install boto3")
            return result

        try:
            s3 = boto3.client("s3")
            response = s3.list_buckets()
            buckets = response.get("Buckets", [])
        except NoCredentialsError:
            result.errors.append("No AWS credentials found. Run: aws configure")
            return result
        except Exception as exc:
            result.errors.append(f"Failed to list buckets: {exc}")
            return result

        for bucket in buckets:
            name = bucket["Name"]
            result.resources_scanned += 1

            result.findings.extend(self._check_public_access(s3, name))
            result.findings.extend(self._check_encryption(s3, name))
            result.findings.extend(self._check_versioning(s3, name))
            result.findings.extend(self._check_logging(s3, name))
            result.findings.extend(self._check_acl(s3, name))

        return result

    def _check_public_access(self, s3, bucket_name: str) -> list[Finding]:
        """
        Check if the public access block is enabled.
        This is the single most important S3 security setting.
        It acts as an override — even if someone accidentally
        makes a bucket public via a policy, this blocks it.
        """
        findings = []
        try:
            response = s3.get_public_access_block(Bucket=bucket_name)
            config = response.get("PublicAccessBlockConfiguration", {})

            not_blocked = [
                k for k, v in config.items()
                if not v and k in (
                    "BlockPublicAcls", "IgnorePublicAcls",
                    "BlockPublicPolicy", "RestrictPublicBuckets"
                )
            ]

            if not_blocked:
                findings.append(Finding(
                    title=f"S3: Bucket '{bucket_name}' public access not fully blocked",
                    description=(
                        f"The S3 bucket '{bucket_name}' does not have all four "
                        f"public access block settings enabled. This means the bucket "
                        f"could be made publicly accessible, allowing anyone on the internet "
                        f"to read your files. Missing blocks: {', '.join(not_blocked)}."
                    ),
                    severity=Severity.CRITICAL,
                    provider=Provider.AWS,
                    service="s3",
                    resource_id=f"arn:aws:s3:::{bucket_name}",
                    resource_name=bucket_name,
                    fix_cli=(
                        f"aws s3api put-public-access-block "
                        f"--bucket {bucket_name} "
                        f'--public-access-block-configuration '
                        f'"BlockPublicAcls=true,IgnorePublicAcls=true,'
                        f'BlockPublicPolicy=true,RestrictPublicBuckets=true"'
                    ),
                    fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=permissions",
                    fix_terraform=(
                        f'resource "aws_s3_bucket_public_access_block" "{bucket_name}" {{\n'
                        f'  bucket = "{bucket_name}"\n'
                        f'  block_public_acls       = true\n'
                        f'  block_public_policy     = true\n'
                        f'  ignore_public_acls      = true\n'
                        f'  restrict_public_buckets = true\n'
                        f'}}'
                    ),
                    compliance=["CIS AWS 2.1.5", "SOC2 CC6.1", "NIST SC-7"],
                    risk_detail="Public S3 buckets are the leading cause of cloud data breaches.",
                    tags=["s3", "public-access", "data-exposure"],
                ))
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                findings.append(Finding(
                    title=f"S3: Bucket '{bucket_name}' has no public access block configured",
                    description=(
                        f"Bucket '{bucket_name}' has no public access block configuration at all. "
                        f"Without this, bucket policies or ACLs could make it publicly accessible."
                    ),
                    severity=Severity.CRITICAL,
                    provider=Provider.AWS,
                    service="s3",
                    resource_id=f"arn:aws:s3:::{bucket_name}",
                    resource_name=bucket_name,
                    fix_cli=(
                        f"aws s3api put-public-access-block "
                        f"--bucket {bucket_name} "
                        f'--public-access-block-configuration '
                        f'"BlockPublicAcls=true,IgnorePublicAcls=true,'
                        f'BlockPublicPolicy=true,RestrictPublicBuckets=true"'
                    ),
                    fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=permissions",
                    compliance=["CIS AWS 2.1.5"],
                    tags=["s3", "public-access"],
                ))
        return findings

    def _check_encryption(self, s3, bucket_name: str) -> list[Finding]:
        """
        Check if server-side encryption is enabled.
        Without encryption, if AWS had a storage breach,
        your files would be readable in plain text.
        """
        findings = []
        try:
            s3.get_bucket_encryption(Bucket=bucket_name)
        except ClientError as e:
            if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(Finding(
                    title=f"S3: Bucket '{bucket_name}' has no encryption at rest",
                    description=(
                        f"Files stored in bucket '{bucket_name}' are not encrypted. "
                        f"If someone gained unauthorized access to the underlying storage, "
                        f"they could read all your files in plain text."
                    ),
                    severity=Severity.MEDIUM,
                    provider=Provider.AWS,
                    service="s3",
                    resource_id=f"arn:aws:s3:::{bucket_name}",
                    resource_name=bucket_name,
                    fix_cli=(
                        f"aws s3api put-bucket-encryption "
                        f"--bucket {bucket_name} "
                        f'--server-side-encryption-configuration '
                        f'\'{{"Rules":[{{"ApplyServerSideEncryptionByDefault":{{"SSEAlgorithm":"AES256"}}}}}]}}\''
                    ),
                    fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=properties",
                    compliance=["CIS AWS 2.1.1", "SOC2 CC6.7", "NIST SC-28"],
                    tags=["s3", "encryption"],
                ))
        return findings

    def _check_versioning(self, s3, bucket_name: str) -> list[Finding]:
        """
        Check if versioning is enabled.
        Versioning keeps a history of every file change.
        Without it, ransomware can encrypt your files and
        you have no way to recover the originals.
        """
        findings = []
        try:
            response = s3.get_bucket_versioning(Bucket=bucket_name)
            status = response.get("Status", "")
            if status != "Enabled":
                findings.append(Finding(
                    title=f"S3: Bucket '{bucket_name}' has no versioning enabled",
                    description=(
                        f"Bucket '{bucket_name}' does not have versioning enabled. "
                        f"Without versioning, if files are accidentally deleted or "
                        f"overwritten by ransomware, they cannot be recovered."
                    ),
                    severity=Severity.MEDIUM,
                    provider=Provider.AWS,
                    service="s3",
                    resource_id=f"arn:aws:s3:::{bucket_name}",
                    resource_name=bucket_name,
                    fix_cli=(
                        f"aws s3api put-bucket-versioning "
                        f"--bucket {bucket_name} "
                        f"--versioning-configuration Status=Enabled"
                    ),
                    fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=properties",
                    compliance=["CIS AWS 2.1.3", "SOC2 A1.2"],
                    tags=["s3", "versioning", "ransomware-protection"],
                ))
        except ClientError:
            pass
        return findings

    def _check_logging(self, s3, bucket_name: str) -> list[Finding]:
        """Check if access logging is enabled."""
        findings = []
        try:
            response = s3.get_bucket_logging(Bucket=bucket_name)
            if "LoggingEnabled" not in response:
                findings.append(Finding(
                    title=f"S3: Bucket '{bucket_name}' has no access logging",
                    description=(
                        f"Access logging is not enabled for bucket '{bucket_name}'. "
                        f"Without logging, you cannot detect unauthorized access, "
                        f"audit who downloaded what, or investigate security incidents."
                    ),
                    severity=Severity.LOW,
                    provider=Provider.AWS,
                    service="s3",
                    resource_id=f"arn:aws:s3:::{bucket_name}",
                    resource_name=bucket_name,
                    fix_cli=(
                        f"aws s3api put-bucket-logging "
                        f"--bucket {bucket_name} "
                        f'--bucket-logging-status \'{{"LoggingEnabled":{{"TargetBucket":"YOUR-LOG-BUCKET","TargetPrefix":"{bucket_name}/"}}}}\''
                    ),
                    fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=properties",
                    compliance=["CIS AWS 2.1.4", "SOC2 CC7.2"],
                    tags=["s3", "logging", "audit"],
                ))
        except ClientError:
            pass
        return findings

    def _check_acl(self, s3, bucket_name: str) -> list[Finding]:
        """Check for dangerous ACLs that grant public access."""
        findings = []
        try:
            response = s3.get_bucket_acl(Bucket=bucket_name)
            for grant in response.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                permission = grant.get("Permission", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    audience = "the entire internet" if "AllUsers" in uri else "all authenticated AWS users"
                    findings.append(Finding(
                        title=f"S3: Bucket '{bucket_name}' ACL grants {permission} to {audience}",
                        description=(
                            f"The bucket ACL for '{bucket_name}' grants {permission} permission "
                            f"to {audience}. This means anyone can {permission.lower()} your files."
                        ),
                        severity=Severity.CRITICAL,
                        provider=Provider.AWS,
                        service="s3",
                        resource_id=f"arn:aws:s3:::{bucket_name}",
                        resource_name=bucket_name,
                        fix_cli=f"aws s3api put-bucket-acl --bucket {bucket_name} --acl private",
                        fix_console=f"https://s3.console.aws.amazon.com/s3/buckets/{bucket_name}?tab=permissions",
                        compliance=["CIS AWS 2.1.5", "SOC2 CC6.1"],
                        tags=["s3", "acl", "public-access"],
                    ))
        except ClientError:
            pass
        return findings
