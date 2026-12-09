locals {
  policy_files = fileset(var.policy_dir, "*.json")
  policies = {
    for f in local.policy_files : trimsuffix(f, ".json") => file("${var.policy_dir}/${f}")
  }

  # Flatten {policy => [targets]} into one entry per attachment.
  attachments = merge([
    for policy, targets in var.attachments : {
      for target in targets : "${policy}:${target}" => {
        policy = policy
        target = target
      }
    }
  ]...)
}

resource "aws_organizations_policy" "this" {
  for_each = local.policies

  name        = "${var.name_prefix}${each.key}"
  description = "Managed in Git: ${each.key}"
  type        = "SERVICE_CONTROL_POLICY"
  content     = each.value
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "this" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.this[each.value.policy].id
  target_id = each.value.target

  lifecycle {
    precondition {
      condition     = contains(keys(local.policies), each.value.policy)
      error_message = "Attachment refers to policy '${each.value.policy}' but no ${each.value.policy}.json exists in policy_dir."
    }
  }
}
