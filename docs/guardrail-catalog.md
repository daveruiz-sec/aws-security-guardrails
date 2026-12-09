# Guardrail catalog

Control mappings are indicative, not an audit determination.

| Control | File | Risk it reduces | Typical mapping |
|---|---|---|---|
| Deny root user | `scps/deny-root-user.json` | Standing use of the all-powerful root identity in member accounts | CIS AWS 1.7; NIST AC-6 |
| Deny leaving the organization | `scps/deny-leave-organization.json` | An account escaping central guardrails and logging | NIST AC-3, CM-5 |
| Protect audit logging and threat detection | `scps/protect-security-services.json` | Attacker or insider disabling CloudTrail, Config, GuardDuty or Security Hub (MITRE T1562.008) | CIS AWS 3.x; NIST AU-9, SI-4 |
| Region restriction | `scps/region-restriction.json` | Resource sprawl and crypto-mining in regions nobody monitors | NIST CM-7 |
| Require IMDSv2 | `scps/require-imdsv2.json` | SSRF-to-credential-theft via the instance metadata service v1 | CIS AWS 5.6; NIST AC-6, SC-7 |
| Protect S3 public-access-block | `scps/protect-s3-public-access-block.json` | Accidental or malicious public exposure of buckets | CIS AWS 2.1.x; NIST AC-3, SC-7 |
| No long-lived IAM credentials | `scps/deny-long-lived-credentials.json` | Leaked static access keys; pushes teams to SSO/roles | CIS AWS 1.x; NIST IA-5 |
| Require MFA | `iam/require-mfa.json` | Password-only console/API access for IAM users that still exist | CIS AWS 1.10; NIST IA-2 |
| Delegated-admin boundary | `iam/permission-boundary-delegated-admin.json` | Privilege escalation by teams allowed to create roles | NIST AC-5, AC-6 |
| GitHub OIDC trust | `iam/github-actions-oidc-trust.json` | Long-lived CI keys; overly broad role assumption from any repo | NIST IA-5, AC-6 |

## How to test each SCP in a sandbox account

| Control | Test that should now be denied |
|---|---|
| Root user | Sign in as root in a member account and call `sts:GetCallerIdentity` plus any other API |
| Protect security services | As a non-break-glass role: `aws cloudtrail stop-logging --name <trail>` and `aws guardduty update-detector --detector-id <id> --no-enable` |
| Region restriction | `aws ec2 describe-vpcs --region eu-west-1` |
| IMDSv2 | `aws ec2 run-instances ... --metadata-options HttpTokens=optional` |
| S3 public access | `aws s3api put-public-access-block --bucket <b> --public-access-block-configuration BlockPublicAcls=false,...` |
| Long-lived credentials | `aws iam create-user --user-name test` |

Use the CloudTrail event `errorCode: AccessDenied` with `errorMessage` containing "explicit deny in a service control
policy" to see SCP hits, and alert on them for the protected-service controls (an attempt to stop CloudTrail is
worth a page).
