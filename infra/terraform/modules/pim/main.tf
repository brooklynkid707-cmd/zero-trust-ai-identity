# Just-in-time admin: privileged Entra roles are granted as PIM *eligible*
# assignments. Holders activate for a limited time with justification (and
# approval for Tier 0 roles); nothing privileged is standing except break-glass.
#
# Activation rules (max duration, approval, phishing-resistant MFA on activation)
# are applied with scripts/powershell/Set-PimRoleSettings.ps1.

terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread" }
  }
}

variable "eligible_assignments" {
  type = list(object({
    principal_object_id = string
    role_template_id    = string
    justification       = string
  }))
}

resource "azuread_directory_role_eligibility_schedule_request" "this" {
  for_each = {
    for a in var.eligible_assignments : "${a.role_template_id}/${a.principal_object_id}" => a
  }

  role_definition_id = each.value.role_template_id
  principal_id       = each.value.principal_object_id
  directory_scope_id = "/"
  justification      = each.value.justification
}
