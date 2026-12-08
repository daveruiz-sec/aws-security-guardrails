variable "region" {
  description = "Region for regional services."
  type        = string
  default     = "us-east-1"
}

variable "trail_bucket_name" {
  description = "Globally unique S3 bucket name for CloudTrail logs."
  type        = string
}

variable "trail_name" {
  description = "CloudTrail trail name."
  type        = string
  default     = "account-baseline-trail"
}

variable "enable_security_hub_standards" {
  description = "Security Hub standards to subscribe to (ARN suffixes under standards/)."
  type        = list(string)
  default = [
    "aws-foundational-security-best-practices/v/1.0.0",
    "cis-aws-foundations-benchmark/v/1.4.0",
  ]
}

variable "tags" {
  type    = map(string)
  default = {}
}
