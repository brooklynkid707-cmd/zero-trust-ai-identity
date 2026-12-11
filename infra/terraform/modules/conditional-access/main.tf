# Conditional Access policy set.
#
#   CA001  Require MFA for all users (authentication strength)
#   CA002  Block legacy authentication
#   CA003  Admin roles require phishing-resistant MFA, 4h sign-in frequency
#   CA004  Block high sign-in risk
#   CA005  Medium sign-in risk requires MFA
#   CA006  High user risk requires MFA + secure password change
#   CA007  Admin portals require a compliant device
#   CA008  Step-up for privileged actions (authentication context c1)  -> scripts/powershell/New-StepUpAuthContext.ps1
#   CA009  AI agents: block tokens from outside trusted egress (workload identities)
#   CA010  AI agents: block medium/high workload identity risk
#
# Every user-targeted policy excludes the two break-glass accounts. New policies
# deploy in report-only (var.default_state) and are promoted individually.

terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread" }
  }
}

variable "break_glass_object_ids" { type = list(string) }
variable "agent_service_principal_ids" { type = list(string) }
variable "trusted_egress_cidrs" { type = list(string) }
variable "default_state" { type = string }
variable "state_overrides" { type = map(string) }

locals {
  codes = ["CA001", "CA002", "CA003", "CA004", "CA005", "CA006", "CA007", "CA009", "CA010"]
  state = { for c in local.codes : c => lookup(var.state_overrides, c, var.default_state) }

  strength_mfa             = "/policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000002"
  strength_phish_resistant = "/policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000004"

  privileged_roles = [
    "62e90394-69f5-4237-9190-012177145e10", # Global Administrator
    "e8611ab8-c189-46e8-94e1-60213ab1f814", # Privileged Role Administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d", # Security Administrator
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", # Conditional Access Administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", # Application Administrator
    "158c047a-c907-4556-b7ef-446551a6b5f7", # Cloud Application Administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1", # User Administrator
    "29232cdf-9323-42fd-ade2-1d097af3e4de", # Exchange Administrator
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", # Privileged Authentication Administrator
  ]
}

resource "azuread_named_location" "agent_egress" {
  display_name = "Trusted egress - AI agent hosts"
  ip {
    ip_ranges = var.trusted_egress_cidrs
    trusted   = true
  }
}

resource "azuread_conditional_access_policy" "ca001_mfa_all_users" {
  display_name = "CA001 - Require MFA for all users"
  state        = local.state["CA001"]

  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator                          = "OR"
    authentication_strength_policy_id = local.strength_mfa
  }
}

resource "azuread_conditional_access_policy" "ca002_block_legacy_auth" {
  display_name = "CA002 - Block legacy authentication"
  state        = local.state["CA002"]

  conditions {
    client_app_types = ["exchangeActiveSync", "other"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

resource "azuread_conditional_access_policy" "ca003_admins_phishing_resistant" {
  display_name = "CA003 - Admins require phishing-resistant MFA"
  state        = local.state["CA003"]

  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_roles = local.privileged_roles
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator                          = "OR"
    authentication_strength_policy_id = local.strength_phish_resistant
  }

  session_controls {
    sign_in_frequency        = 4
    sign_in_frequency_period = "hours"
  }
}

resource "azuread_conditional_access_policy" "ca004_block_high_signin_risk" {
  display_name = "CA004 - Block high sign-in risk"
  state        = local.state["CA004"]

  conditions {
    client_app_types    = ["all"]
    sign_in_risk_levels = ["high"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

resource "azuread_conditional_access_policy" "ca005_mfa_medium_signin_risk" {
  display_name = "CA005 - Require MFA for medium sign-in risk"
  state        = local.state["CA005"]

  conditions {
    client_app_types    = ["all"]
    sign_in_risk_levels = ["medium"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator                          = "OR"
    authentication_strength_policy_id = local.strength_mfa
  }
}

resource "azuread_conditional_access_policy" "ca006_high_user_risk" {
  display_name = "CA006 - High user risk requires secure password change"
  state        = local.state["CA006"]

  conditions {
    client_app_types = ["all"]
    user_risk_levels = ["high"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["All"]
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator          = "AND"
    built_in_controls = ["mfa", "passwordChange"]
  }
}

resource "azuread_conditional_access_policy" "ca007_admin_portals_compliant_device" {
  display_name = "CA007 - Admin portals require compliant device"
  state        = local.state["CA007"]

  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["MicrosoftAdminPortals"]
    }
    users {
      included_roles = local.privileged_roles
      excluded_users = var.break_glass_object_ids
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["compliantDevice"]
  }
}

# Workload identity policies. users.included_users must be "None" when targeting
# service principals. Requires Microsoft Entra Workload ID Premium.
resource "azuread_conditional_access_policy" "ca009_agents_trusted_egress_only" {
  display_name = "CA009 - Agents - allowed locations only (workload identities)"
  state        = local.state["CA009"]

  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["None"]
    }
    client_applications {
      included_service_principals = var.agent_service_principal_ids
    }
    locations {
      included_locations = ["All"]
      excluded_locations = [azuread_named_location.agent_egress.id]
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

resource "azuread_conditional_access_policy" "ca010_agents_block_risky" {
  display_name = "CA010 - Block risky agent identities"
  state        = local.state["CA010"]

  conditions {
    client_app_types              = ["all"]
    service_principal_risk_levels = ["high", "medium"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = ["None"]
    }
    client_applications {
      included_service_principals = var.agent_service_principal_ids
    }
  }

  grant_controls {
    operator          = "OR"
    built_in_controls = ["block"]
  }
}

output "policy_ids" {
  value = {
    CA001 = azuread_conditional_access_policy.ca001_mfa_all_users.id
    CA002 = azuread_conditional_access_policy.ca002_block_legacy_auth.id
    CA003 = azuread_conditional_access_policy.ca003_admins_phishing_resistant.id
    CA004 = azuread_conditional_access_policy.ca004_block_high_signin_risk.id
    CA005 = azuread_conditional_access_policy.ca005_mfa_medium_signin_risk.id
    CA006 = azuread_conditional_access_policy.ca006_high_user_risk.id
    CA007 = azuread_conditional_access_policy.ca007_admin_portals_compliant_device.id
    CA009 = azuread_conditional_access_policy.ca009_agents_trusted_egress_only.id
    CA010 = azuread_conditional_access_policy.ca010_agents_block_risky.id
  }
}
