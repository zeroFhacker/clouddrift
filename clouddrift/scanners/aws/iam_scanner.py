"""
CloudDrift — AWS IAM Scanner

IAM (Identity and Access Management) controls who can do what
in your AWS account. Misconfigured IAM is the #1 cause of
cloud account takeovers.

Key checks:
  - Root account: The god-mode account. Should never be used day-to-day.
  - MFA: Without it, a stolen password = full account access.
  - Access keys: Long-lived credentials that never expire = permanent backdoor.
  - Password policy: Weak passwords = easy brute force.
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


class IAMScanner(BaseScanner):
    NAME = "iam"
    PROVIDER = Provider.AWS

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME, provider=self.PROVIDER)

        if not HAS_BOTO3:
            result.errors.append("boto3 not installed — run: pip install boto3")
            return result

        try:
            iam = boto3.client("iam")
        except NoCredentialsError:
            result.errors.append("No AWS credentials found. Run: aws configure")
            return result

        result.findings.extend(self._check_root_mfa(iam, result))
        result.findings.extend(self._check_root_access_keys(iam, result))
        result.findings.extend(self._check_password_policy(iam, result))
        result.findings.extend(self._check_user_mfa(iam, result))
        result.findings.extend(self._check_old_access_keys(iam, result))

        return result

    def _check_root_mfa(self, iam, result: ScannerResult) -> list[Finding]:
        """
        The root account is like the master key to your entire AWS kingdom.
        Without MFA, anyone who knows the root email and password can do
        absolutely anything — delete everything, create backdoor accounts,
        transfer all your data out.
        """
        findings = []
        try:
            summary = iam.get_account_summary()["SummaryMap"]
            result.resources_scanned += 1

            if not summary.get("AccountMFAEnabled", 0):
                findings.append(Finding(
                    title="IAM: Root account has no MFA enabled",
                    description=(
                        "The AWS root account does not have Multi-Factor Authentication (MFA) enabled. "
                        "MFA requires a second verification step (like a code from your phone) "
                        "in addition to a password. Without it, anyone who steals your root "
                        "password has complete control over your entire AWS account."
                    ),
                    severity=Severity.CRITICAL,
                    provider=Provider.AWS,
                    service="iam",
                    resource_id="root",
                    resource_name="AWS Root Account",
                    fix_cli="# MFA must be enabled via the AWS Console — cannot be done via CLI for root",
                    fix_console="https://console.aws.amazon.com/iam/home#security_credential",
                    compliance=["CIS AWS 1.5", "SOC2 CC6.1", "NIST IA-2"],
                    risk_detail="Root account compromise gives attackers unlimited access to all AWS resources.",
                    tags=["iam", "mfa", "root", "critical"],
                ))
        except ClientError as e:
            result.errors.append(f"Could not check root MFA: {e}")
        return findings

    def _check_root_access_keys(self, iam, result: ScannerResult) -> list[Finding]:
        """Root access keys should never exist. They provide programmatic
        god-mode access with no MFA requirement."""
        findings = []
        try:
            summary = iam.get_account_summary()["SummaryMap"]
            if summary.get("AccountAccessKeysPresent", 0) > 0:
                findings.append(Finding(
                    title="IAM: Root account has active access keys",
                    description=(
                        "The root account has programmatic access keys. "
                        "These keys never expire and bypass MFA requirements. "
                        "If leaked in code or logs, anyone can use them to access "
                        "your entire AWS account programmatically forever."
                    ),
                    severity=Severity.CRITICAL,
                    provider=Provider.AWS,
                    service="iam",
                    resource_id="root",
                    resource_name="AWS Root Account",
                    fix_cli="# Delete root access keys via console — CLI cannot access root key operations",
                    fix_console="https://console.aws.amazon.com/iam/home#security_credential",
                    compliance=["CIS AWS 1.4", "SOC2 CC6.1", "NIST AC-2"],
                    tags=["iam", "root", "access-keys"],
                ))
        except ClientError as e:
            result.errors.append(f"Could not check root access keys: {e}")
        return findings

    def _check_password_policy(self, iam, result: ScannerResult) -> list[Finding]:
        """Check if a strong password policy is enforced for all IAM users."""
        findings = []
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
            result.resources_scanned += 1

            if policy.get("MinimumPasswordLength", 0) < 14:
                findings.append(Finding(
                    title=f"IAM: Password policy requires only {policy.get('MinimumPasswordLength', 8)} characters",
                    description=(
                        "The IAM password policy allows passwords shorter than 14 characters. "
                        "Short passwords are easier to brute-force. "
                        "CIS recommends a minimum of 14 characters."
                    ),
                    severity=Severity.MEDIUM,
                    provider=Provider.AWS,
                    service="iam",
                    resource_id="password-policy",
                    resource_name="Account Password Policy",
                    fix_cli=(
                        "aws iam update-account-password-policy "
                        "--minimum-password-length 14 "
                        "--require-symbols "
                        "--require-numbers "
                        "--require-uppercase-characters "
                        "--require-lowercase-characters "
                        "--allow-users-to-change-password "
                        "--max-password-age 90 "
                        "--password-reuse-prevention 24"
                    ),
                    fix_console="https://console.aws.amazon.com/iam/home#account_settings",
                    compliance=["CIS AWS 1.8", "SOC2 CC6.1", "NIST IA-5"],
                    tags=["iam", "password-policy"],
                ))

            if not policy.get("ExpirePasswords", False):
                findings.append(Finding(
                    title="IAM: Passwords never expire",
                    description=(
                        "The IAM password policy does not force password rotation. "
                        "Old passwords that have been stolen may be used indefinitely."
                    ),
                    severity=Severity.LOW,
                    provider=Provider.AWS,
                    service="iam",
                    resource_id="password-policy",
                    resource_name="Account Password Policy",
                    fix_cli="aws iam update-account-password-policy --max-password-age 90",
                    fix_console="https://console.aws.amazon.com/iam/home#account_settings",
                    compliance=["CIS AWS 1.11", "NIST IA-5"],
                    tags=["iam", "password-policy", "rotation"],
                ))
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                findings.append(Finding(
                    title="IAM: No password policy configured",
                    description=(
                        "No IAM password policy exists. AWS defaults allow very weak passwords. "
                        "Without a policy, users can set passwords like '123456'."
                    ),
                    severity=Severity.HIGH,
                    provider=Provider.AWS,
                    service="iam",
                    resource_id="password-policy",
                    resource_name="Account Password Policy",
                    fix_cli=(
                        "aws iam update-account-password-policy "
                        "--minimum-password-length 14 "
                        "--require-symbols --require-numbers "
                        "--require-uppercase-characters --require-lowercase-characters "
                        "--max-password-age 90 --password-reuse-prevention 24"
                    ),
                    fix_console="https://console.aws.amazon.com/iam/home#account_settings",
                    compliance=["CIS AWS 1.8", "SOC2 CC6.1"],
                    tags=["iam", "password-policy"],
                ))
        return findings

    def _check_user_mfa(self, iam, result: ScannerResult) -> list[Finding]:
        """Check all IAM users with console access have MFA enabled."""
        findings = []
        try:
            users = iam.list_users()["Users"]
            for user in users:
                result.resources_scanned += 1
                username = user["UserName"]
                login_profile_exists = False
                try:
                    iam.get_login_profile(UserName=username)
                    login_profile_exists = True
                except ClientError:
                    pass

                if login_profile_exists:
                    mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
                    if not mfa_devices:
                        findings.append(Finding(
                            title=f"IAM: User '{username}' has console access but no MFA",
                            description=(
                                f"IAM user '{username}' can log into the AWS console "
                                f"but has no MFA device registered. If their password is "
                                f"stolen, an attacker gets full console access immediately."
                            ),
                            severity=Severity.HIGH,
                            provider=Provider.AWS,
                            service="iam",
                            resource_id=user["Arn"],
                            resource_name=username,
                            fix_cli=f"# MFA must be assigned via console or by the user themselves",
                            fix_console=f"https://console.aws.amazon.com/iam/home#users/{username}",
                            compliance=["CIS AWS 1.10", "SOC2 CC6.1", "NIST IA-2"],
                            tags=["iam", "mfa", "user"],
                        ))
        except ClientError as e:
            result.errors.append(f"Could not check user MFA: {e}")
        return findings

    def _check_old_access_keys(self, iam, result: ScannerResult) -> list[Finding]:
        """Check for access keys older than 90 days — stale credentials."""
        from datetime import timezone
        findings = []
        try:
            users = iam.list_users()["Users"]
            import datetime
            now = datetime.datetime.now(timezone.utc)
            for user in users:
                username = user["UserName"]
                keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in keys:
                    if key["Status"] == "Active":
                        age_days = (now - key["CreateDate"]).days
                        if age_days > 90:
                            findings.append(Finding(
                                title=f"IAM: Access key for '{username}' is {age_days} days old",
                                description=(
                                    f"Access key '{key['AccessKeyId']}' for user '{username}' "
                                    f"is {age_days} days old. Old access keys increase the risk "
                                    f"that a leaked key is still valid and actively being abused."
                                ),
                                severity=Severity.MEDIUM if age_days < 180 else Severity.HIGH,
                                provider=Provider.AWS,
                                service="iam",
                                resource_id=key["AccessKeyId"],
                                resource_name=username,
                                fix_cli=(
                                    f"# Create new key first, then delete old one:\n"
                                    f"aws iam create-access-key --user-name {username}\n"
                                    f"aws iam delete-access-key --user-name {username} --access-key-id {key['AccessKeyId']}"
                                ),
                                fix_console=f"https://console.aws.amazon.com/iam/home#users/{username}",
                                compliance=["CIS AWS 1.14", "SOC2 CC6.1", "NIST AC-2"],
                                tags=["iam", "access-keys", "rotation"],
                            ))
        except ClientError as e:
            result.errors.append(f"Could not check access key age: {e}")
        return findings
