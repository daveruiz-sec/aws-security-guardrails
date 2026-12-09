# Run from the organization management account.
# Start by attaching to a sandbox OU only, then widen (see docs/rollout.md).
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

module "scps" {
  source     = "../../modules/org-scps"
  policy_dir = "${path.module}/../../../scps"

  attachments = {
    "deny-leave-organization"        = ["r-examplerootid"]
    "protect-security-services"      = ["ou-exam-sandbox01"]
    "require-imdsv2"                 = ["ou-exam-sandbox01"]
    "protect-s3-public-access-block" = ["ou-exam-sandbox01"]
  }
}

output "policy_ids" {
  value = module.scps.policy_ids
}
