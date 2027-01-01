"""
CloudDrift — AWS EC2 Scanner

Checks EC2 instances and security groups for dangerous configurations.

The most common EC2 misconfiguration is a security group that allows
SSH (port 22) or RDP (port 3389) access from the entire internet (0.0.0.0/0).
This means any attacker on the internet can try to brute-force their way in.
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

DANGEROUS_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP (Remote Desktop)",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    2375: "Docker API (unauthenticated)",
    5900: "VNC",
}


class EC2Scanner(BaseScanner):
    NAME = "ec2"
    PROVIDER = Provider.AWS

    def run(self) -> ScannerResult:
        result = ScannerResult(scanner_name=self.NAME, provider=self.PROVIDER)

        if not HAS_BOTO3:
            result.errors.append("boto3 not installed — run: pip install boto3")
            return result

        try:
            ec2 = boto3.client("ec2")
        except NoCredentialsError:
            result.errors.append("No AWS credentials. Run: aws configure")
            return result

        result.findings.extend(self._check_security_groups(ec2, result))
        result.findings.extend(self._check_default_vpc(ec2, result))

        return result

    def _check_security_groups(self, ec2, result: ScannerResult) -> list[Finding]:
        """
        Security groups are like firewalls for your EC2 instances.
        A rule that allows a port from 0.0.0.0/0 means the entire
        internet can connect to that port on your server.
        """
        findings = []
        try:
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page["SecurityGroups"]:
                    result.resources_scanned += 1
                    sg_id = sg["GroupId"]
                    sg_name = sg.get("GroupName", sg_id)

                    for rule in sg.get("IpPermissions", []):
                        from_port = rule.get("FromPort", 0)
                        to_port = rule.get("ToPort", 65535)
                        protocol = rule.get("IpProtocol", "-1")

                        # IPv4 ranges come back under IpRanges/CidrIp, IPv6
                        # ranges under Ipv6Ranges/CidrIpv6 -- check both, or
                        # a group open via ::/0 is never flagged.
                        cidrs = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]
                        cidrs += [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]
                        for cidr in cidrs:
                            if cidr in ("0.0.0.0/0", "::/0"):
                                if protocol == "-1":
                                    findings.append(Finding(
                                        title=f"EC2: Security group '{sg_name}' allows ALL traffic from internet",
                                        description=(
                                            f"Security group '{sg_name}' ({sg_id}) has a rule allowing "
                                            f"ALL inbound traffic from the entire internet. "
                                            f"This is like leaving every door and window wide open."
                                        ),
                                        severity=Severity.CRITICAL,
                                        provider=Provider.AWS,
                                        service="ec2",
                                        resource_id=sg_id,
                                        resource_name=sg_name,
                                        fix_cli=f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol all --cidr {cidr}",
                                        fix_console=f"https://console.aws.amazon.com/ec2/v2/home#SecurityGroups:groupId={sg_id}",
                                        compliance=["CIS AWS 5.2", "SOC2 CC6.6", "NIST SC-7"],
                                        tags=["ec2", "security-group", "open-access"],
                                    ))
                                else:
                                    port_range = f"{from_port}-{to_port}" if from_port != to_port else str(from_port)
                                    for dangerous_port, service_name in DANGEROUS_PORTS.items():
                                        if from_port <= dangerous_port <= to_port:
                                            severity = Severity.CRITICAL if dangerous_port in (22, 3389, 2375) else Severity.HIGH
                                            findings.append(Finding(
                                                title=f"EC2: {service_name} (port {dangerous_port}) open to internet in '{sg_name}'",
                                                description=(
                                                    f"Security group '{sg_name}' allows {service_name} access "
                                                    f"(port {dangerous_port}) from the entire internet ({cidr}). "
                                                    f"This means any attacker on the internet can attempt to connect."
                                                ),
                                                severity=severity,
                                                provider=Provider.AWS,
                                                service="ec2",
                                                resource_id=sg_id,
                                                resource_name=sg_name,
                                                fix_cli=(
                                                    f"aws ec2 revoke-security-group-ingress "
                                                    f"--group-id {sg_id} "
                                                    f"--protocol tcp --port {dangerous_port} --cidr {cidr}"
                                                ),
                                                fix_console=f"https://console.aws.amazon.com/ec2/v2/home#SecurityGroups:groupId={sg_id}",
                                                compliance=["CIS AWS 5.2", "SOC2 CC6.6"],
                                                risk_detail=f"Restrict access to specific IP addresses that need {service_name} access.",
                                                tags=["ec2", "security-group", service_name.lower().replace(" ", "-")],
                                            ))
        except ClientError as e:
            result.errors.append(f"Could not check security groups: {e}")
        return findings

    def _check_default_vpc(self, ec2, result: ScannerResult) -> list[Finding]:
        """
        The default VPC is a network AWS creates automatically.
        It has permissive settings that are fine for experimenting
        but dangerous for production. Best practice is to delete it.
        """
        findings = []
        try:
            vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
            result.resources_scanned += len(vpcs)
            for vpc in vpcs:
                findings.append(Finding(
                    title=f"EC2: Default VPC exists in this region",
                    description=(
                        f"The default VPC ({vpc['VpcId']}) exists. "
                        f"Resources accidentally launched into the default VPC may have "
                        f"overly permissive network access. Best practice is to delete "
                        f"the default VPC and use custom VPCs with proper security controls."
                    ),
                    severity=Severity.LOW,
                    provider=Provider.AWS,
                    service="ec2",
                    resource_id=vpc["VpcId"],
                    resource_name="Default VPC",
                    fix_cli=f"aws ec2 delete-vpc --vpc-id {vpc['VpcId']}",
                    fix_console="https://console.aws.amazon.com/vpc/home#vpcs:",
                    compliance=["CIS AWS 5.3", "NIST SC-7"],
                    tags=["ec2", "vpc", "default"],
                ))
        except ClientError as e:
            result.errors.append(f"Could not check default VPC: {e}")
        return findings
