# AWS Security Guardrails

[![CI](https://github.com/daveruiz-sec/aws-security-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/daveruiz-sec/aws-security-guardrails/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Preventive controls for multi-account AWS environments: **Service Control Policies**, **IAM policy patterns**, and
**Terraform** to deploy them, plus a small offline linter that keeps the policy library honest.

Everything here is generic and reusable. It uses placeholder account IDs and role names, contains no real
secrets, and describes no employer-specific environment. It applies equally to commercial AWS and AWS GovCloud
(swap the `arn:aws:` prefix for `arn:aws-us-gov:` where ARNs are hard-coded).

## What's inside

| Path | What it is |
|---|---|
| [`scps/`](scps) | 7 ready-to-attach SCPs (deny root, protect logging/GuardDuty/Security Hub, region lock, IMDSv2, S3 public-access-block, no long-lived IAM credentials, no leaving the org) |
| [`iam/`](iam) | MFA enforcement policy, a permission boundary for delegated admins, and a least-privilege GitHub Actions OIDC trust policy |
| [`terraform/modules/org-scps`](terraform/modules/org-scps) | Reusable module: every `scps/*.json` becomes an SCP; attachments are a simple map |
| [`terraform/examples/account-baseline`](terraform/examples/account-baseline) | Per-account baseline: CloudTrail + hardened log bucket, GuardDuty, Security Hub standards, S3 account public-access-block, EBS default encryption, password policy |
| [`scripts/validate_policies.py`](scripts/validate_policies.py) | Offline linter: JSON validity, SCP 5,120-char limit, duplicate `Sid`s, admin-by-accident, hard-coded keys |
| [`docs/guardrail-catalog.md`](docs/guardrail-catalog.md) | What each control prevents, the threat it addresses, and NIST 800-53 / CIS AWS mapping |
| [`docs/rollout.md`](docs/rollout.md) | How to roll SCPs out without taking production down |

## Quick start

```bash
# 1. Lint the policy library (no AWS credentials needed)
python scripts/validate_policies.py scps iam

# 2. Run the tests
pip install pytest && pytest

# 3. Deploy SCPs to a sandbox OU first
cd terraform/examples/org-scps
terraform init && terraform plan
```

## Design principles

1. **Deny-list SCPs on top of `FullAWSAccess`.** Easy to reason about, hard to lock yourself out of.
2. **Every deny has a break-glass exception** (`security-break-glass` role) that is itself monitored.
3. **Prevent, then detect.** SCPs stop the dangerous API calls; the baseline module turns on the services that
   notice everything else (CloudTrail, GuardDuty, Security Hub).
4. **Policies are code.** Reviewed in pull requests, linted in CI, rolled out OU by OU.
5. **Nothing here is magic.** Each control is documented with the risk it reduces and how to test it.

## Caveats

* Policies are examples. Test them in a sandbox OU and adjust principal ARNs, regions and exempted roles.
* SCPs never grant permissions and do not affect the management account.
* Placeholder values (`123456789012`, `EXAMPLE-ORG`, `security-break-glass`) must be replaced before use.

## License

[MIT](LICENSE)
