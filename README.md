# AWS Least-Privilege Compliance Checker

An automated tool for validating IAM least-privilege posture in AWS, generating audit-ready evidence mapped to **SOC 2 CC6.3** and **NIST 800-53 AC-6**.

## What This Does

This Python tool:
- Enumerates all IAM users and roles in your AWS account
- Analyzes attached managed policies and inline policies
- Detects:
  - **Wildcard permissions** (`"Action": "*"` or `"s3:*"`)
  - **Administrative access** (full service-level permissions)
  - **Privilege escalation actions** (IAM policy modifications, role assumptions)
  - **Sensitive data actions** (S3, KMS, Secrets Manager, etc.)
- Calculates a transparent risk score (0-100) per entity
- Classifies risk as CRITICAL/HIGH/MEDIUM/LOW
- Generates JSON (detailed) and CSV (summary) reports

## Compliance Mapping

| Framework | Control | Description |
|-----------|---------|-------------|
| SOC 2 | CC6.3 | Logical access controls restrict unauthorized access |
| NIST 800-53 | AC-6 | Least Privilege |
| NIST 800-53 | AC-6(1) | Authorize access to security functions |
| NIST 800-53 | AC-6(2) | Non-privileged access for non-security functions |

## Prerequisites

- Python 3.8+
- AWS Account with IAM read access
- AWS CLI configured with credentials

```bash
# Install AWS CLI if needed
pip install awscli

# Configure credentials
aws configure
```

## Installation

1. Clone or download this project

2. Install required packages:

```bash
pip install boto3
```

3. Verify your AWS credentials work:

```bash
aws sts get-caller-identity
```

## Usage

### Basic Usage

```bash
python privilege_analyzer.py
```

This will:
- Use your default AWS profile
- Scan all users and roles in the account
- Generate timestamped reports: `privilege_analysis_YYYYMMDD_HHMMSS.json` and `.csv`

### With Specific Profile

```bash
python privilege_analyzer.py --profile production
```

### With Custom Output Prefix

```bash
python privilege_analyzer.py --output-prefix my_account_scan
```

### All Options

```
--profile PROFILE      AWS profile name (default: default)
--region REGION        AWS region (default: us-east-1)
--output-prefix PREFIX Output file prefix (default: privilege_analysis)
```

## Understanding the Output

### Console Summary

```
============================================================================
EXECUTIVE SUMMARY - AWS Least-Privilege Compliance
============================================================================

Total Entities Analyzed: 25
  - Users: 12
  - Roles: 13

Risk Distribution:
  CRITICAL: 3
  HIGH:     5
  MEDIUM:   8
  LOW:      9

Compliance Rate: 68.0%
Entities with Wildcards: 4
Entities with Admin Access: 7

Top 5 Riskiest Entities:
  1. admin-role (Role) - Score: 85
  2. developer-user (User) - Score: 70
  3. lambda-exec-role (Role) - Score: 55
  ...
```

### Risk Scoring

| Score | Level | Meaning |
|-------|-------|---------|
| 70-100 | CRITICAL | Wildcards present, full admin access, or multiple priv-esc paths |
| 50-69 | HIGH | Admin actions or significant privilege escalation capability |
| 30-49 | MEDIUM | Some sensitive actions, minor over-permission |
| 0-29 | LOW | Minimal risk, follows least-privilege principles |

Risk score calculation:
- **Wildcard permissions**: +25 points each (max 50)
- **Admin actions**: +10 points each (max 30)
- **Privilege escalation actions**: +5 points each (max 20)
- **Excessive sensitive actions**: +10 points
- **Permissions boundary**: -30% (reduces risk)

### JSON Report Structure

```json
{
  "summary": {
    "scan_metadata": {...},
    "executive_summary": {...},
    "riskiest_entities": [...]
  },
  "entities": [
    {
      "type": "Role",
      "name": "admin-role",
      "arn": "arn:aws:iam::123456789012:role/admin-role",
      "risk_score": 85,
      "risk_level": "CRITICAL",
      "attached_policies": [...],
      "inline_policies": [...],
      "wildcard_permissions": [["s3:*", "*"]],
      "admin_actions": ["s3:*", "iam:*"],
      "privilege_escalation_actions": ["iam:AttachUserPolicy", ...],
      "sensitive_actions": ["s3:GetObject", ...],
      "findings": [
        {
          "type": "WILDCARD_PERMISSION",
          "severity": "CRITICAL",
          "description": "Wildcard permissions detected",
          "details": [["s3:*", "*"]],
          "remediation": "Replace wildcards with specific action and resource ARNs"
        }
      ]
    }
  ]
}
```

### CSV Report Columns

| Column | Description |
|--------|-------------|
| Entity Type | User or Role |
| Name | IAM entity name |
| ARN | Full ARN |
| Risk Score | 0-100 numerical score |
| Risk Level | CRITICAL/HIGH/MEDIUM/LOW |
| Wildcard Permissions | Count of wildcard entries found |
| Admin Actions | Count of admin-level actions |
| Priv Esc Actions | Count of privilege escalation actions |
| Sensitive Actions | Count of sensitive data actions |
| Permissions Boundary | Whether a permissions boundary is set |
| Finding Count | Total findings for this entity |

## Testing Scenarios

### Scenario 1: Test with Admin User

1. Create a test user with admin access:
```bash
aws iam create-user --user-name test-admin
aws iam attach-user-policy --user-name test-admin --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

2. Run the analyzer:
```bash
python privilege_analyzer.py
```

3. Expected result: `test-admin` should show CRITICAL risk with wildcard permissions detected.

4. Clean up:
```bash
aws iam detach-user-policy --user-name test-admin --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-user --user-name test-admin
```

### Scenario 2: Test with Least-Privilege Role

1. Create a read-only role:
```bash
aws iam create-role --role-name readonly-role --assume-role-policy-document '{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
}'
aws iam attach-role-policy --role-name readonly-role --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
```

2. Run the analyzer. Expected: MEDIUM risk (service-wide readonly still has some wildcards).

### Scenario 3: Create Specific Policy

Replace admin access with specific actions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::my-bucket",
        "arn:aws:s3:::my-bucket/*"
      ]
    }
  ]
}
```

This should result in LOW risk.

## Remediation Guidance

### For Wildcard Permissions

**Bad:**
```json
{
  "Action": "s3:*",
  "Resource": "*"
}
```

**Good:**
```json
{
  "Action": [
    "s3:GetObject",
    "s3:PutObject"
  ],
  "Resource": "arn:aws:s3:::my-bucket/*"
}
```

### For Privilege Escalation Actions

Restrict IAM actions to authorized administrators only:
- Use IAM Access Analyzer to validate public/external access
- Implement break-glass procedures for emergency admin access
- Require approval for IAM policy changes

### For Permissions Boundaries

Set a permissions boundary to limit maximum permissions:

```bash
aws iam put-role-permissions-boundary \
  --role-name my-role \
  --permissions-boundary arn:aws:iam::ACCOUNT_ID:policy/LimitPrivileges
```

## Extending the Tool

Ideas for enhancement:

1. **CloudTrail Integration** - Identify unused permissions
2. **Trust Policy Analysis** - Flag cross-account assumptions
3. **Policy Simulator** - Test policies before/after changes
4. **CI/CD Integration** - Lint policies in deployment pipelines
5. **Historical Trending** - Track risk score changes over time
6. **Automated Remediation** - Generate least-privilege policies

## Required IAM Permissions

The IAM principal running this script needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:GetUser",
        "iam:GetRole",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:ListUserPolicies",
        "iam:ListRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetUserPolicy",
        "iam:GetRolePolicy",
        "iam:ListUserTags",
        "iam:ListRoleTags"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    }
  ]
}
```

## Troubleshooting

### "AccessDenied" Error

Ensure your IAM permissions include the actions listed above.

### "NoCredentialsError"

Run `aws configure` to set up your credentials.

### "botocore.exceptions.NoRegionError"

Specify a region: `python privilege_analyzer.py --region us-east-1`

## License

This lab is exclusive to the GRC Engineering Club community.

## Resources

- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [NIST 800-53 AC-6](https://csrc.nist.gov/projects/risk-management/sp-800-53-controls/release-search#/control?section=ac-6)
- [SOC 2 Trust Services Criteria](https://www.aicpa.org/soc4so)
- [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-overview.html)
