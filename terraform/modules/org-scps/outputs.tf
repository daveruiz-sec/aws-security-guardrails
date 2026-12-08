output "policy_ids" {
  description = "Map of policy name to SCP id."
  value       = { for name, p in aws_organizations_policy.this : name => p.id }
}
