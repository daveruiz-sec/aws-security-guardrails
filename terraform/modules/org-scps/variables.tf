variable "policy_dir" {
  description = "Directory containing one SCP JSON document per file (file name without .json becomes the policy name)."
  type        = string
}

variable "attachments" {
  description = <<-EOT
    Map of policy name (file name without .json) to the list of organization
    root, OU or account IDs it should be attached to. Policies that are not in
    this map are created but left unattached.
  EOT
  type        = map(list(string))
  default     = {}
}

variable "name_prefix" {
  description = "Prefix added to every SCP name."
  type        = string
  default     = "guardrail-"
}

variable "tags" {
  description = "Tags applied to every policy."
  type        = map(string)
  default     = {}
}
