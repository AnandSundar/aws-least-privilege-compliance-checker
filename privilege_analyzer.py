#!/usr/bin/env python3
"""
AWS Least-Privilege Compliance Checker
Analyzes IAM users and roles for excessive permissions, generates compliance evidence
mapped to SOC 2 CC6.3 and NIST 800-53 AC-6.

Usage:
    python privilege_analyzer.py [--profile AWS_PROFILE] [--region REGION]
"""

import argparse
import json
import csv
import re
from datetime import datetime
from typing import Dict, List, Set, Tuple
from collections import defaultdict

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("Error: boto3 is required. Install with: pip install boto3")
    exit(1)


# High-risk IAM actions that could lead to privilege escalation
PRIVILEGE_ESCALATION_ACTIONS = {
    'iam:AttachUserPolicy',
    'iam:AttachRolePolicy',
    'iam:AttachGroupPolicy',
    'iam:PutUserPolicy',
    'iam:PutRolePolicy',
    'iam:PutGroupPolicy',
    'iam:AddUserToGroup',
    'iam:CreateAccessKey',
    'iam:CreateLoginProfile',
    'iam:CreatePolicy',
    'iam:CreateRole',
    'iam:CreateUser',
    'iam:DeletePolicy',
    'iam:DeleteRole',
    'iam:DeleteUser',
    'iam:UpdateAssumeRolePolicy',
    'iam:UpdateLoginProfile',
    'sts:AssumeRole',
    'sts:AssumeRoleWithSAML',
    'sts:AssumeRoleWithWebIdentity',
    'sts:SetSourceIdentity',
}

# Sensitive data actions
SENSITIVE_DATA_ACTIONS = {
    's3:GetObject',
    's3:ListBucket',
    's3:PutObject',
    's3:DeleteObject',
    's3:GetBucketPolicy',
    's3:PutBucketPolicy',
    'kms:Decrypt',
    'kms:Encrypt',
    'kms:ReEncryptFrom',
    'kms:ReEncryptTo',
    'kms:GenerateDataKey',
    'secretsmanager:GetSecretValue',
    'secretsmanager:DeleteSecret',
    'ssm:GetParameter',
    'ssm:GetParameters',
    'ssm:GetParametersByPath',
    'rds:ModifyDBInstance',
    'rds:RestoreDBInstanceFromDBSnapshot',
    'ec2:ModifyImageAttribute',
    'ec2:ModifySnapshotAttribute',
    'ec2:ResetInstanceAttribute',
}

# Actions that indicate administrative access
ADMIN_ACTIONS = {
    '*:*',
    'iam:*',
    's3:*',
    'ec2:*',
    'lambda:*',
    'dynamodb:*',
    'rds:*',
    'redshift:*',
    'kms:*',
    'secretsmanager:*',
    'ssm:*',
}


class PolicyAnalyzer:
    """Analyzes IAM policies for risky permissions."""

    def __init__(self):
        self.wildcards_found = []
        self.admin_actions_found = []
        self.priv_esc_actions_found = []
        self.sensitive_actions_found = []

    def analyze_statement(self, statement: Dict, effect_filter: str = 'Allow') -> None:
        """Analyze a single policy statement for risky permissions."""
        if statement.get('Effect') != effect_filter:
            return

        actions = statement.get('Action', [])
        if not isinstance(actions, list):
            actions = [actions]

        resources = statement.get('Resource', [])
        if not isinstance(resources, list):
            resources = [resources]

        has_wildcard_resource = '*' in resources or 'arn:aws:*::*' in str(resources)

        for action in actions:
            if action == '*' or action == '*:*':
                self.admin_actions_found.append(action)
                self.wildcards_found.append((action, resources[0] if resources else '*'))
                continue

            # Check for admin-level service wildcards
            if ':*' in action:
                service = action.split(':')[0].lower()
                if any(f"{service}:*" == admin_action for admin_action in ADMIN_ACTIONS):
                    self.admin_actions_found.append(action)
                    if has_wildcard_resource:
                        self.wildcards_found.append((action, resources[0] if resources else '*'))

            # Check for privilege escalation actions
            if action in PRIVILEGE_ESCALATION_ACTIONS:
                self.priv_esc_actions_found.append(action)

            # Check for sensitive data actions
            if action in SENSITIVE_DATA_ACTIONS:
                self.sensitive_actions_found.append(action)


class IAMEntity:
    """Represents an IAM user or role with its permissions analysis."""

    def __init__(self, entity_type: str, name: str, arn: str, path: str = '/'):
        self.entity_type = entity_type  # 'User' or 'Role'
        self.name = name
        self.arn = arn
        self.path = path
        self.attached_policies = []
        self.inline_policies = []
        self.permissions_boundary = None
        self.tags = {}
        self.creation_date = None

        # Analysis results
        self.wildcard_permissions = []
        self.admin_actions = set()
        self.priv_esc_actions = set()
        self.sensitive_actions = set()
        self.risk_score = 0
        self.risk_level = 'LOW'
        self.findings = []

    def calculate_risk_score(self) -> Tuple[int, str]:
        """Calculate risk score based on findings."""
        score = 0

        # Wildcard permissions (highest risk)
        wildcard_count = len(self.wildcard_permissions)
        if wildcard_count > 0:
            score += min(wildcard_count * 25, 50)

        # Admin actions
        admin_count = len(self.admin_actions)
        if admin_count > 0:
            score += min(admin_count * 10, 30)

        # Privilege escalation actions
        priv_esc_count = len(self.priv_esc_actions)
        if priv_esc_count > 0:
            score += min(priv_esc_count * 5, 20)

        # Sensitive data actions
        sensitive_count = len(self.sensitive_actions)
        if sensitive_count > 5:
            score += 10

        # Permissions boundary (reduces risk)
        if self.permissions_boundary:
            score = int(score * 0.7)

        self.risk_score = min(score, 100)

        # Determine risk level
        if self.risk_score >= 70:
            self.risk_level = 'CRITICAL'
        elif self.risk_score >= 50:
            self.risk_level = 'HIGH'
        elif self.risk_score >= 30:
            self.risk_level = 'MEDIUM'
        else:
            self.risk_level = 'LOW'

        return self.risk_score, self.risk_level

    def generate_findings(self) -> List[Dict]:
        """Generate detailed findings for this entity."""
        findings = []

        if self.wildcard_permissions:
            findings.append({
                'type': 'WILDCARD_PERMISSION',
                'severity': 'CRITICAL',
                'description': 'Wildcard permissions detected',
                'details': self.wildcard_permissions,
                'remediation': 'Replace wildcards with specific action and resource ARNs'
            })

        if self.admin_actions:
            findings.append({
                'type': 'ADMIN_ACCESS',
                'severity': 'HIGH',
                'description': 'Administrative actions detected',
                'details': list(self.admin_actions),
                'remediation': 'Remove unnecessary admin actions, use job function policies'
            })

        if self.priv_esc_actions:
            findings.append({
                'type': 'PRIVILEGE_ESCALATION',
                'severity': 'HIGH',
                'description': 'Privilege escalation actions detected',
                'details': list(self.priv_esc_actions),
                'remediation': 'Restrict IAM actions to authorized admins only'
            })

        if self.sensitive_actions:
            findings.append({
                'type': 'SENSITIVE_DATA_ACCESS',
                'severity': 'MEDIUM',
                'description': 'Sensitive data access detected',
                'details': list(self.sensitive_actions),
                'remediation': 'Ensure sensitive actions are justified and monitored'
            })

        if not self.permissions_boundary and self.risk_score >= 30:
            findings.append({
                'type': 'NO_PERMISSIONS_BOUNDARY',
                'severity': 'LOW',
                'description': 'No permissions boundary set',
                'details': [],
                'remediation': 'Consider setting a permissions boundary to limit maximum permissions'
            })

        self.findings = findings
        return findings


class PrivilegeAnalyzer:
    """Main analyzer class that coordinates the analysis."""

    def __init__(self, iam_client, profile_name: str = 'default'):
        self.iam = iam_client
        self.profile_name = profile_name
        self.entities = []
        self.scan_timestamp = datetime.utcnow().isoformat()
        self.account_id = None

    def get_account_id(self) -> str:
        """Get the AWS account ID."""
        try:
            response = self.iam.get_user()
            return response['User']['Arn'].split(':')[4]
        except ClientError:
            # Try using STS instead
            sts = boto3.client('sts')
            return sts.get_caller_identity()['Account']

    def enumerate_users(self) -> List[Dict]:
        """Enumerate all IAM users."""
        users = []
        paginator = self.iam.get_paginator('list_users')

        for page in paginator.paginate():
            users.extend(page.get('Users', []))

        return users

    def enumerate_roles(self) -> List[Dict]:
        """Enumerate all IAM roles."""
        roles = []
        paginator = self.iam.get_paginator('list_roles')

        for page in paginator.paginate():
            roles.extend(page.get('Roles', []))

        return roles

    def get_attached_policies(self, entity_arn: str) -> List[Dict]:
        """Get all managed policies attached to an entity."""
        policies = []

        if ':user/' in entity_arn:
            paginator = self.iam.get_paginator('list_attached_user_policies')
            for page in paginator.paginate(UserName=entity_arn.split('/')[-1]):
                policies.extend(page.get('AttachedPolicies', []))
        elif ':role/' in entity_arn:
            paginator = self.iam.get_paginator('list_attached_role_policies')
            for page in paginator.paginate(RoleName=entity_arn.split('/')[-1]):
                policies.extend(page.get('AttachedPolicies', []))

        return policies

    def get_inline_policies(self, entity_type: str, entity_name: str) -> List[str]:
        """Get all inline policy names for an entity."""
        policies = []

        if entity_type == 'User':
            paginator = self.iam.get_paginator('list_user_policies')
            for page in paginator.paginate(UserName=entity_name):
                policies.extend(page.get('PolicyNames', []))
        elif entity_type == 'Role':
            paginator = self.iam.get_paginator('list_role_policies')
            for page in paginator.paginate(RoleName=entity_name):
                policies.extend(page.get('PolicyNames', []))

        return policies

    def get_policy_version(self, policy_arn: str) -> Dict:
        """Get the default version of a managed policy."""
        try:
            response = self.iam.get_policy(PolicyArn=policy_arn)
            version_id = response['Policy']['DefaultVersionId']
            version_response = self.iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=version_id
            )
            return version_response['PolicyVersion']['Document']
        except ClientError as e:
            print(f"Error getting policy version for {policy_arn}: {e}")
            return {}

    def get_inline_policy_document(self, entity_type: str, entity_name: str, policy_name: str) -> Dict:
        """Get an inline policy document."""
        try:
            if entity_type == 'User':
                response = self.iam.get_user_policy(UserName=entity_name, PolicyName=policy_name)
            else:
                response = self.iam.get_role_policy(RoleName=entity_name, PolicyName=policy_name)
            return response['PolicyDocument']
        except ClientError as e:
            print(f"Error getting inline policy {policy_name}: {e}")
            return {}

    def analyze_policies(self, entity: IAMEntity, attached_policies: List[Dict],
                        inline_policy_names: List[str]) -> None:
        """Analyze all policies for an entity."""
        analyzer = PolicyAnalyzer()

        # Analyze attached managed policies
        for policy in attached_policies:
            policy_doc = self.get_policy_version(policy['PolicyArn'])
            entity.attached_policies.append({
                'name': policy['PolicyName'],
                'arn': policy['PolicyArn']
            })

            if policy_doc:
                self._analyze_policy_document(policy_doc, analyzer, policy['PolicyName'])

        # Analyze inline policies
        for policy_name in inline_policy_names:
            policy_doc = self.get_inline_policy_document(
                entity.entity_type, entity.name, policy_name
            )
            entity.inline_policies.append({'name': policy_name})

            if policy_doc:
                self._analyze_policy_document(policy_doc, analyzer, policy_name)

        # Store results in entity
        entity.wildcard_permissions = analyzer.wildcards_found
        entity.admin_actions = analyzer.admin_actions_found
        entity.priv_esc_actions = analyzer.priv_esc_actions_found
        entity.sensitive_actions = analyzer.sensitive_actions_found

    def _analyze_policy_document(self, policy_doc: Dict, analyzer: PolicyAnalyzer,
                                 policy_name: str) -> None:
        """Analyze a policy document."""
        statements = policy_doc.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]

        for statement in statements:
            analyzer.analyze_statement(statement)

    def get_entity_tags(self, entity_type: str, entity_name: str) -> Dict:
        """Get tags for an entity."""
        try:
            if entity_type == 'User':
                response = self.iam.list_user_tags(UserName=entity_name)
            else:
                response = self.iam.list_role_tags(RoleName=entity_name)
            return {tag['Key']: tag['Value'] for tag in response.get('Tags', [])}
        except ClientError:
            return {}

    def analyze_user(self, user_info: Dict) -> IAMEntity:
        """Analyze a single IAM user."""
        entity = IAMEntity(
            entity_type='User',
            name=user_info['UserName'],
            arn=user_info['Arn'],
            path=user_info.get('Path', '/')
        )
        entity.creation_date = user_info.get('CreateDate')

        # Get permissions boundary
        if 'PermissionsBoundary' in user_info:
            entity.permissions_boundary = user_info['PermissionsBoundary']['PermissionsBoundaryArn']

        # Get tags
        entity.tags = self.get_entity_tags('User', user_info['UserName'])

        # Get and analyze policies
        attached = self.get_attached_policies(entity.arn)
        inline_names = self.get_inline_policies('User', user_info['UserName'])
        self.analyze_policies(entity, attached, inline_names)

        # Calculate risk and generate findings
        entity.calculate_risk_score()
        entity.generate_findings()

        return entity

    def analyze_role(self, role_info: Dict) -> IAMEntity:
        """Analyze a single IAM role."""
        entity = IAMEntity(
            entity_type='Role',
            name=role_info['RoleName'],
            arn=role_info['Arn'],
            path=role_info.get('Path', '/')
        )
        entity.creation_date = role_info.get('CreateDate')

        # Get permissions boundary
        if 'PermissionsBoundary' in role_info:
            entity.permissions_boundary = role_info['PermissionsBoundary']['PermissionsBoundaryArn']

        # Get tags
        entity.tags = self.get_entity_tags('Role', role_info['RoleName'])

        # Get and analyze policies
        attached = self.get_attached_policies(entity.arn)
        inline_names = self.get_inline_policies('Role', role_info['RoleName'])
        self.analyze_policies(entity, attached, inline_names)

        # Calculate risk and generate findings
        entity.calculate_risk_score()
        entity.generate_findings()

        return entity

    def run_analysis(self) -> None:
        """Run the complete analysis."""
        print(f"Starting AWS Least-Privilege Compliance Analysis...")
        print(f"Timestamp: {self.scan_timestamp}")
        print(f"Profile: {self.profile_name}\n")

        self.account_id = self.get_account_id()
        print(f"Account ID: {self.account_id}\n")

        # Analyze users
        print("Enumerating IAM users...")
        users = self.enumerate_users()
        print(f"Found {len(users)} users")

        for i, user in enumerate(users, 1):
            print(f"  Analyzing user {i}/{len(users)}: {user['UserName']}")
            entity = self.analyze_user(user)
            self.entities.append(entity)

        # Analyze roles
        print(f"\nEnumerating IAM roles...")
        roles = self.enumerate_roles()
        print(f"Found {len(roles)} roles")

        for i, role in enumerate(roles, 1):
            print(f"  Analyzing role {i}/{len(roles)}: {role['RoleName']}")
            entity = self.analyze_role(role)
            self.entities.append(entity)

        print(f"\nAnalysis complete. Total entities analyzed: {len(self.entities)}")

    def generate_summary(self) -> Dict:
        """Generate an executive summary of the analysis."""
        total = len(self.entities)
        critical = sum(1 for e in self.entities if e.risk_level == 'CRITICAL')
        high = sum(1 for e in self.entities if e.risk_level == 'HIGH')
        medium = sum(1 for e in self.entities if e.risk_level == 'MEDIUM')
        low = sum(1 for e in self.entities if e.risk_level == 'LOW')

        entities_with_wildcards = sum(1 for e in self.entities if e.wildcard_permissions)
        entities_with_admin = sum(1 for e in self.entities if e.admin_actions)

        users = [e for e in self.entities if e.entity_type == 'User']
        roles = [e for e in self.entities if e.entity_type == 'Role']

        summary = {
            'scan_metadata': {
                'timestamp': self.scan_timestamp,
                'account_id': self.account_id,
                'profile': self.profile_name,
                'compliance_mapping': {
                    'SOC_2': 'CC6.3 - Logical access controls restrict unauthorized access',
                    'NIST_800_53': ['AC-6 - Least Privilege',
                                   'AC-6(1) - Authorize access to security functions',
                                   'AC-6(2) - Non-privileged access for non-security functions']
                }
            },
            'executive_summary': {
                'total_entities': total,
                'users_analyzed': len(users),
                'roles_analyzed': len(roles),
                'risk_distribution': {
                    'critical': critical,
                    'high': high,
                    'medium': medium,
                    'low': low
                },
                'compliance_rate': round((low + medium) / total * 100, 1) if total > 0 else 0,
                'critical_violations': critical,
                'entities_with_wildcards': entities_with_wildcards,
                'entities_with_admin_access': entities_with_admin
            },
            'riskiest_entities': sorted(
                [{'name': e.name, 'type': e.entity_type, 'score': e.risk_score}
                 for e in self.entities],
                key=lambda x: x['score'], reverse=True
            )[:10]
        }

        return summary

    def export_json(self, filepath: str) -> None:
        """Export results to JSON file."""
        output = {
            'summary': self.generate_summary(),
            'entities': []
        }

        for entity in self.entities:
            entity_data = {
                'type': entity.entity_type,
                'name': entity.name,
                'arn': entity.arn,
                'path': entity.path,
                'creation_date': entity.creation_date.isoformat() if entity.creation_date else None,
                'permissions_boundary': entity.permissions_boundary,
                'tags': entity.tags,
                'risk_score': entity.risk_score,
                'risk_level': entity.risk_level,
                'attached_policies': entity.attached_policies,
                'inline_policies': entity.inline_policies,
                'wildcard_permissions': entity.wildcard_permissions,
                'admin_actions': list(entity.admin_actions),
                'privilege_escalation_actions': list(entity.priv_esc_actions),
                'sensitive_actions': list(entity.sensitive_actions),
                'findings': entity.findings
            }
            output['entities'].append(entity_data)

        with open(filepath, 'w') as f:
            json.dump(output, f, indent=2)

        print(f"JSON report exported to: {filepath}")

    def export_csv(self, filepath: str) -> None:
        """Export summary to CSV file."""
        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'Entity Type', 'Name', 'ARN', 'Risk Score', 'Risk Level',
                'Wildcard Permissions', 'Admin Actions', 'Priv Esc Actions',
                'Sensitive Actions', 'Permissions Boundary', 'Finding Count'
            ])

            for entity in self.entities:
                writer.writerow([
                    entity.entity_type,
                    entity.name,
                    entity.arn,
                    entity.risk_score,
                    entity.risk_level,
                    len(entity.wildcard_permissions),
                    len(entity.admin_actions),
                    len(entity.priv_esc_actions),
                    len(entity.sensitive_actions),
                    'Yes' if entity.permissions_boundary else 'No',
                    len(entity.findings)
                ])

        print(f"CSV report exported to: {filepath}")

    def print_summary(self) -> None:
        """Print a summary to console."""
        summary = self.generate_summary()

        print("\n" + "="*60)
        print("EXECUTIVE SUMMARY - AWS Least-Privilege Compliance")
        print("="*60)

        exec_summ = summary['executive_summary']
        print(f"\nTotal Entities Analyzed: {exec_summ['total_entities']}")
        print(f"  - Users: {exec_summ['users_analyzed']}")
        print(f"  - Roles: {exec_summ['roles_analyzed']}")

        print(f"\nRisk Distribution:")
        print(f"  CRITICAL: {exec_summ['risk_distribution']['critical']}")
        print(f"  HIGH:     {exec_summ['risk_distribution']['high']}")
        print(f"  MEDIUM:   {exec_summ['risk_distribution']['medium']}")
        print(f"  LOW:      {exec_summ['risk_distribution']['low']}")

        print(f"\nCompliance Rate: {exec_summ['compliance_rate']}%")
        print(f"Entities with Wildcards: {exec_summ['entities_with_wildcards']}")
        print(f"Entities with Admin Access: {exec_summ['entities_with_admin_access']}")

        print(f"\nTop 5 Riskiest Entities:")
        for i, entity in enumerate(summary['riskiest_entities'][:5], 1):
            print(f"  {i}. {entity['name']} ({entity['type']}) - Score: {entity['score']}")

        print("\n" + "="*60)
        print("Compliance Mapping:")
        print("  SOC 2: CC6.3 - Logical access controls")
        print("  NIST 800-53: AC-6, AC-6(1), AC-6(2)")
        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description='AWS Least-Privilege Compliance Checker'
    )
    parser.add_argument(
        '--profile',
        default='default',
        help='AWS profile name (default: default)'
    )
    parser.add_argument(
        '--region',
        default='us-east-1',
        help='AWS region (default: us-east-1)'
    )
    parser.add_argument(
        '--output-prefix',
        default='privilege_analysis',
        help='Output file prefix (default: privilege_analysis)'
    )

    args = parser.parse_args()

    # Create boto3 session
    session = boto3.Session(profile_name=args.profile, region_name=args.region)

    try:
        iam = session.client('iam')
    except Exception as e:
        print(f"Error creating IAM client: {e}")
        print("Make sure your AWS credentials are configured correctly.")
        exit(1)

    # Run analysis
    analyzer = PrivilegeAnalyzer(iam, args.profile)
    analyzer.run_analysis()
    analyzer.print_summary()

    # Generate reports
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    json_path = f"{args.output_prefix}_{timestamp}.json"
    csv_path = f"{args.output_prefix}_{timestamp}.csv"

    analyzer.export_json(json_path)
    analyzer.export_csv(csv_path)

    print(f"\nReports generated:")
    print(f"  - {json_path} (detailed findings)")
    print(f"  - {csv_path} (summary)")


if __name__ == '__main__':
    main()
