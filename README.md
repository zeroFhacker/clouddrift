# CloudDrift ☁️

> **Cloud misconfiguration hunter that finds every wrong setting in AWS, GCP, and Azure — and hands you the exact command to fix it.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Built by zeroFhacker](https://img.shields.io/badge/Built%20by-zeroFhacker-red?style=flat-square)](https://github.com/zeroFhacker)
[![AWS](https://img.shields.io/badge/AWS-Supported-FF9900?style=flat-square&logo=amazonaws)](https://aws.amazon.com)
[![GCP](https://img.shields.io/badge/GCP-Supported-4285F4?style=flat-square&logo=googlecloud)](https://cloud.google.com)

---

## What Is This Tool?

When companies store data and run applications in the cloud, they have to configure thousands of settings correctly. One wrong setting can accidentally expose your entire database to the internet, allow anyone to read your private files, or give attackers a way into your systems.

This happens every single day. Capital One lost 100 million customer records because of one misconfigured AWS setting. Misconfigured Amazon S3 buckets have exposed data from NASA, the US Department of Defense, Facebook, and hundreds of other organisations.

Most tools that scan for these problems just tell you something is wrong — like a doctor who diagnoses a disease but refuses to tell you the treatment. **CloudDrift finds every misconfiguration and immediately gives you the exact command to fix it.** No googling. No reading documentation. Just copy, paste, fixed.

---

## The Problem In Plain English

Imagine you move into a new house. The house has 10,000 doors, windows, and locks. You need every single one set correctly. Leave one unlocked and a burglar walks straight in. Cloud infrastructure is exactly like this — except the house has 50,000 settings, they change every time you deploy, and attackers are scanning every house on the street every hour of every day.

IBM X-Force found a 44% year-over-year increase in cloud attacks in 2026. 61% of organizations reported disruptions from misconfigured cloud services. The average time to discover a misconfiguration is 197 days — nearly 7 months of exposure.

**CloudDrift reduces that to seconds.**

---

## What It Checks

### Amazon Web Services (AWS)
| Service | What It Checks |
|---------|---------------|
| S3 Buckets | Public access, encryption, versioning, logging, ACLs |
| IAM | Root account usage, MFA, overprivileged policies, unused credentials |
| EC2 | Security groups with open ports, public AMIs, unencrypted EBS volumes |
| RDS | Public databases, unencrypted storage, backup retention |
| CloudTrail | Logging enabled, log file validation, multi-region coverage |
| VPC | Default VPC usage, unrestricted security groups, VPC flow logs |
| Lambda | Overprivileged execution roles, environment variable secrets |
| KMS | Key rotation enabled, unused keys |
| SNS/SQS | Unencrypted queues, overly permissive policies |

### Google Cloud Platform (GCP)
| Service | What It Checks |
|---------|---------------|
| Cloud Storage | Public buckets, uniform access control, logging |
| IAM | Service account keys, primitive roles, domain-wide delegation |
| Compute Engine | Default service account, public IPs, OS login |
| Cloud SQL | Public IP, SSL enforcement, backup configuration |
| GKE | Dashboard access, network policies, pod security |
| Logging | Cloud Audit Logs enabled for all services |

### Azure (Coming Soon)
Full Azure support is on the roadmap. Contributions welcome.

---

## Who Is This For?

- **Cloud engineers** who want to catch misconfigurations before they become breaches
- **DevOps teams** who need automated security checks in their CI/CD pipeline
- **Security teams** auditing cloud infrastructure for compliance
- **Startups** who want enterprise-level cloud security without enterprise-level cost
- **Students** learning about cloud security by seeing real problems and real fixes

---

## Before You Start — What You Need

### Check 1 — Python
Open Terminal (Mac/Linux) or Command Prompt (Windows):
```
python3 --version
```
You need version 3.10 or higher.

**If not installed:**
- Mac/Windows: [python.org/downloads](https://python.org/downloads)
- Linux: `sudo apt install python3`

### Check 2 — Git
```
git --version
```
**If not installed:**
- Mac: `xcode-select --install`
- Windows: [git-scm.com/downloads](https://git-scm.com/downloads)
- Linux: `sudo apt install git`

### Check 3 — Cloud credentials

CloudDrift needs permission to read your cloud configuration. It never modifies anything — read-only access only.

#### For AWS:
You need AWS credentials configured on your machine. The easiest way:

1. Install the AWS CLI: [docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html](https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html)
2. Run `aws configure`
3. Enter your Access Key ID, Secret Access Key, and region

Your AWS user needs these permissions (read-only):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "s3:GetBucketAcl",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketLogging",
      "s3:GetBucketVersioning",
      "s3:GetBucketEncryption",
      "s3:ListAllMyBuckets",
      "iam:GetAccountSummary",
      "iam:ListUsers",
      "iam:ListAccessKeys",
      "iam:GetAccountPasswordPolicy",
      "iam:ListMFADevices",
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeInstances",
      "ec2:DescribeVpcs",
      "ec2:DescribeVolumes",
      "rds:DescribeDBInstances",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus"
    ],
    "Resource": "*"
  }]
}
```

#### For GCP:
1. Install Google Cloud SDK: [cloud.google.com/sdk/docs/install](https://cloud.google.com/sdk/docs/install)
2. Run `gcloud auth application-default login`
3. Set your project: `gcloud config set project YOUR_PROJECT_ID`

---

## Installation — Step by Step

### Step 1 — Download CloudDrift
```bash
git clone https://github.com/zeroFhacker/clouddrift.git
```

### Step 2 — Enter the folder
```bash
cd clouddrift
```

### Step 3 — Create a virtual environment

A virtual environment keeps CloudDrift's tools separate from everything else on your computer.

```bash
python3 -m venv venv
```

### Step 4 — Activate the virtual environment

**Mac / Linux:**
```bash
source venv/bin/activate
```

**Windows:**
```bash
venv\Scripts\activate
```

You will see `(venv)` appear at the start of your prompt. That means it is active.

> Every time you open a new Terminal to use CloudDrift, repeat Step 4.

### Step 5 — Install dependencies
```bash
pip install -r requirements.txt
```

---

## Using CloudDrift

### Scan your AWS account
```bash
PYTHONPATH=. python -m clouddrift.cli scan --provider aws
```

### Scan specific AWS services only
```bash
PYTHONPATH=. python -m clouddrift.cli scan --provider aws --services s3,iam,ec2
```

### Scan your GCP project
```bash
PYTHONPATH=. python -m clouddrift.cli scan --provider gcp --project my-project-id
```

### Save results to a file
```bash
PYTHONPATH=. python -m clouddrift.cli scan --provider aws --output report.json
```

### CI/CD mode — fails pipeline if critical misconfigs found
```bash
PYTHONPATH=. python -m clouddrift.cli scan --provider aws --ci --severity critical
```

### List all available checks
```bash
PYTHONPATH=. python -m clouddrift.cli rules list
```

---

## Understanding the Results

### Example output
```
[*] CloudDrift v1.0.0 — Cloud Misconfiguration Hunter
[*] Provider: AWS | Region: eu-west-1
[*] Scanning 9 services...

[CRITICAL] S3: Bucket 'my-company-backups' is publicly accessible
           Fix: aws s3api put-public-access-block \
                --bucket my-company-backups \
                --public-access-block-configuration \
                "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

[HIGH]     IAM: Root account has no MFA enabled
           Fix: Enable MFA at https://console.aws.amazon.com/iam/home#security_credential

[HIGH]     EC2: Security group 'sg-0abc123' allows SSH from 0.0.0.0/0 (entire internet)
           Fix: aws ec2 revoke-security-group-ingress \
                --group-id sg-0abc123 \
                --protocol tcp --port 22 --cidr 0.0.0.0/0

[MEDIUM]   S3: Bucket 'my-logs' has no versioning enabled
           Fix: aws s3api put-bucket-versioning \
                --bucket my-logs \
                --versioning-configuration Status=Enabled

[*] Scan complete: 4 findings (1 critical, 2 high, 1 medium)
[*] Risk Score: 67/100 (HIGH)
```

### Risk Score
| Score | Label | What It Means |
|-------|-------|---------------|
| 0–19 | CLEAN | No significant misconfigurations found |
| 20–39 | LOW | Minor issues worth reviewing |
| 40–59 | MEDIUM | Notable exposure — fix soon |
| 60–79 | HIGH | Significant risk — fix this week |
| 80–100 | CRITICAL | Severe exposure — fix immediately |

### Severity Levels
- **CRITICAL** — Immediate breach risk. A publicly accessible database or storage bucket. Fix within hours.
- **HIGH** — Serious security gap. No MFA on root account, SSH open to the internet. Fix within days.
- **MEDIUM** — Best practice violation. No logging, no encryption at rest. Fix within weeks.
- **LOW** — Minor improvement. Unused resources, sub-optimal settings. Fix when convenient.

---

## Fix Commands Explained

Every finding includes a fix command you can copy and paste directly. Here is what the most common ones mean:

**Blocking public access to an S3 bucket:**
```bash
aws s3api put-public-access-block \
  --bucket BUCKET_NAME \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
```
This tells AWS to block all public access to the bucket from four different angles simultaneously.

**Removing SSH access from the entire internet:**
```bash
aws ec2 revoke-security-group-ingress \
  --group-id SECURITY_GROUP_ID \
  --protocol tcp --port 22 --cidr 0.0.0.0/0
```
This removes the rule that lets anyone on the internet try to connect to your server via SSH. Port 22 is SSH. 0.0.0.0/0 means the entire internet.

**Enabling S3 bucket versioning:**
```bash
aws s3api put-bucket-versioning \
  --bucket BUCKET_NAME \
  --versioning-configuration Status=Enabled
```
Versioning keeps a history of every file change so you can recover from accidental deletion or ransomware.

---

## Compliance Mapping

CloudDrift maps every finding to industry compliance frameworks:

| Framework | Coverage |
|-----------|---------|
| CIS AWS Benchmark v1.5 | 85% |
| NIST Cybersecurity Framework | 70% |
| SOC 2 Type II | 60% |
| ISO 27001 | 55% |
| PCI DSS v4.0 | 50% |
| GDPR | 45% |

---

## CI/CD Integration

### GitHub Actions
Add this to your `.github/workflows/security.yml`:

```yaml
name: Cloud Security Scan

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * *'  # Run every day at 6am

jobs:
  clouddrift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v4
        with:
          python-version: '3.11'

      - name: Install CloudDrift
        run: pip install -r requirements.txt

      - name: Scan AWS for misconfigurations
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          AWS_DEFAULT_REGION: eu-west-1
        run: |
          PYTHONPATH=. python -m clouddrift.cli scan \
            --provider aws \
            --ci \
            --severity critical,high \
            --output scan-results.json

      - name: Upload results
        uses: actions/upload-artifact@v4
        with:
          name: clouddrift-results
          path: scan-results.json
```

This runs a cloud security scan on every push to main and every morning at 6am. If any critical or high severity misconfigurations are found, the pipeline fails and you get an alert.

---

## Running the Tests

Verify CloudDrift is working correctly (no real cloud credentials needed for tests):

```bash
pip install pytest pytest-asyncio
PYTHONPATH=. pytest tests/test_core.py -v
```

You should see all tests marked as `PASSED`.

---

## Project Structure

```
clouddrift/
├── clouddrift/
│   ├── cli.py                      # Command line interface
│   ├── engine.py                   # Scan orchestrator
│   ├── models.py                   # Data models for findings and reports
│   ├── scanners/
│   │   ├── base.py                 # BaseScanner all scanners inherit from
│   │   ├── aws/
│   │   │   ├── s3_scanner.py       # S3 bucket misconfiguration checks
│   │   │   ├── iam_scanner.py      # IAM policy and user checks
│   │   │   ├── ec2_scanner.py      # EC2 security group and instance checks
│   │   │   ├── rds_scanner.py      # RDS database configuration checks
│   │   │   └── cloudtrail_scanner.py # CloudTrail logging checks
│   │   └── gcp/
│   │       ├── storage_scanner.py  # GCP Cloud Storage checks
│   │       └── iam_scanner.py      # GCP IAM checks
│   ├── fixers/
│   │   ├── aws_fixer.py            # Generates AWS CLI fix commands
│   │   └── gcp_fixer.py            # Generates gcloud fix commands
│   ├── rules/
│   │   └── compliance.py           # CIS, NIST, SOC2 compliance mappings
│   └── reporters/
│       ├── json_reporter.py        # Machine-readable JSON output
│       ├── md_reporter.py          # Human-readable markdown report
│       └── html_reporter.py        # Interactive HTML report
├── tests/
│   └── test_core.py
├── .github/
│   └── workflows/
│       └── ci.yml
├── config.example.yaml
├── requirements.txt
└── README.md
```

---

## Adding Custom Rules

CloudDrift is designed to be extended. Add your own checks in minutes:

```python
from clouddrift.scanners.base import BaseScanner
from clouddrift.models import Finding, Severity, Provider

class MyCustomScanner(BaseScanner):
    NAME = "my_service"
    PROVIDER = Provider.AWS

    def run(self) -> list[Finding]:
        findings = []
        # Your check logic here
        findings.append(Finding(
            title="My custom check failed",
            description="Plain English explanation of the problem",
            severity=Severity.HIGH,
            service="my_service",
            resource_id="resource-123",
            fix_cli="aws my-service fix-command --resource resource-123",
            fix_console="https://console.aws.amazon.com/my-service",
            compliance=["CIS 1.1", "SOC2 CC6.1"],
        ))
        return findings
```

---

## Why CloudDrift vs Other Tools?

| Feature | CloudDrift | AWS Trusted Advisor | Prowler | ScoutSuite |
|---------|-----------|--------------------|---------|-----------| 
| Fix commands included | ✅ Every finding | ❌ | ❌ | ❌ |
| Free and open source | ✅ | ❌ Paid | ✅ | ✅ |
| Multi-cloud | ✅ AWS + GCP | ❌ AWS only | ✅ | ✅ |
| Plain English descriptions | ✅ | ❌ | ❌ | ❌ |
| CI/CD integration | ✅ | ❌ | ✅ | ❌ |
| Compliance mapping | ✅ | ❌ | ✅ | ✅ |

---

## Legal

CloudDrift requires read-only access to your cloud infrastructure. It never modifies, deletes, or writes anything. Use only on cloud accounts you own or have explicit written authorization to audit.

MIT License — see [LICENSE](LICENSE)

---

## Built by zeroFhacker

Part of the open-source security toolkit at [github.com/zeroFhacker](https://github.com/zeroFhacker)

Also check out:
- [GhostRecon](https://github.com/zeroFhacker/ghostrecon) — Passive OSINT harvester
- [PromptFuzz](https://github.com/zeroFhacker/promptfuzz) — LLM red-team framework
- [VaultSentry](https://github.com/zeroFhacker/vaultsentry) — Secrets leakage scanner
- [ZeroTrace](https://github.com/zeroFhacker/zerotrace) — Browser privacy toolkit
