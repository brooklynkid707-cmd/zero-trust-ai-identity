variable "tenant_id" {
  type        = string
  description = "Entra ID tenant ID."
}

variable "subscription_id" {
  type        = string
  description = "Azure subscription that hosts the control plane, agent hosts and Sentinel."
}

variable "location" {
  type        = string
  default     = "southcentralus"
  description = "Azure region."
}

variable "name_prefix" {
  type        = string
  default     = "icp"
  description = "Short prefix for resource names."

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,9}$", var.name_prefix))
    error_message = "name_prefix must be 2-10 lowercase alphanumeric characters."
  }
}

variable "resource_group_name" {
  type        = string
  description = "Existing resource group for the control plane resources."
}

variable "log_analytics_workspace_id" {
  type        = string
  description = "Resource ID of the Log Analytics workspace that backs Microsoft Sentinel."
}

variable "onboard_sentinel" {
  type        = bool
  default     = false
  description = "Set true if Sentinel is not yet enabled on the workspace."
}

variable "break_glass_object_ids" {
  type        = list(string)
  description = "Object IDs of the two emergency-access accounts. Excluded from every user-targeted policy."

  validation {
    condition     = length(var.break_glass_object_ids) == 2
    error_message = "Provide exactly two break-glass accounts."
  }
}

variable "break_glass_upns" {
  type        = list(string)
  description = "UPNs of the break-glass accounts, loaded into the BreakGlassAccounts Sentinel watchlist."
}

variable "identity_reader_group_id" {
  type        = string
  description = "Group whose members get the Identity.Reader app role (SOC analysts)."
}

variable "identity_admin_group_id" {
  type        = string
  description = "Role-assignable group whose members get the Identity.Admin app role."
}

variable "spa_redirect_uris" {
  type        = list(string)
  description = "Redirect URIs for the dashboard SPA, e.g. [\"https://icp.contoso.com/\"]."
}

variable "trusted_egress_cidrs" {
  type        = list(string)
  description = "Public egress ranges of the agent hosting environment (NAT gateway). Agent tokens are blocked from anywhere else."
}

variable "pim_eligible_assignments" {
  type = list(object({
    principal_object_id = string
    role_template_id    = string
    justification       = string
  }))
  default     = []
  description = "Admin roles granted as PIM-eligible (just-in-time) instead of standing."
}

variable "ca_state" {
  type        = string
  default     = "enabledForReportingButNotEnforced"
  description = "Initial state for new Conditional Access policies. Roll out in report-only, review sign-in impact, then set to enabled."

  validation {
    condition     = contains(["enabled", "disabled", "enabledForReportingButNotEnforced"], var.ca_state)
    error_message = "ca_state must be enabled, disabled or enabledForReportingButNotEnforced."
  }
}

variable "ca_state_overrides" {
  type        = map(string)
  default     = {}
  description = "Per-policy state, keyed by policy code (CA001...). Used to promote policies one at a time."
}

variable "iac_pipeline_principal_names" {
  type        = list(string)
  default     = []
  description = "Display names of the deployment identities. CA changes made by anything else raise an alert."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to Azure resources."
}
