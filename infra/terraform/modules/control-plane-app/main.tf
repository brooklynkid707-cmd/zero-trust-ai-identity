# API and SPA app registrations for the Identity Control Plane.
#
# The API exposes one delegated scope (access_as_user) and three app roles.
# app_role_assignment_required = true means Entra ID will not issue a token for
# the API to any user or workload that has not been explicitly assigned a role.

terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread" }
    random  = { source = "hashicorp/random" }
  }
}

variable "name_prefix" { type = string }
variable "spa_redirect_uris" { type = list(string) }
variable "identity_reader_group_id" { type = string }
variable "identity_admin_group_id" { type = string }

locals {
  identifier_uri = "api://${var.name_prefix}-identity-control-plane"

  app_roles = {
    "Identity.Reader" = {
      display_name = "Identity Reader"
      description  = "View identity posture, policies, agents and broker activity."
      member_types = ["User"]
    }
    "Identity.Admin" = {
      display_name = "Identity Admin"
      description  = "Approve agent actions and suspend or resume agents (requires step-up)."
      member_types = ["User"]
    }
    "Agent.Invoke" = {
      display_name = "Agent Invoke"
      description  = "Registered AI agents ask the broker for tool authorization decisions."
      member_types = ["Application"]
    }
  }
}

resource "random_uuid" "scope" {}

resource "random_uuid" "role" {
  for_each = local.app_roles
}

resource "azuread_application" "api" {
  display_name     = "${var.name_prefix}-identity-control-plane-api"
  identifier_uris  = [local.identifier_uri]
  sign_in_audience = "AzureADMyOrg"

  api {
    requested_access_token_version = 2

    oauth2_permission_scope {
      id                         = random_uuid.scope.result
      value                      = "access_as_user"
      type                       = "User"
      enabled                    = true
      admin_consent_display_name = "Access the Identity Control Plane"
      admin_consent_description  = "Allows the dashboard to call the Identity Control Plane API as the signed-in user."
      user_consent_display_name  = "Access the Identity Control Plane"
      user_consent_description   = "Allows the dashboard to call the Identity Control Plane API on your behalf."
    }
  }

  dynamic "app_role" {
    for_each = local.app_roles
    content {
      id                   = random_uuid.role[app_role.key].result
      value                = app_role.key
      display_name         = app_role.value.display_name
      description          = app_role.value.description
      allowed_member_types = app_role.value.member_types
      enabled              = true
    }
  }

  # idtyp lets the API tell app-only (agent) tokens from user tokens without guessing.
  optional_claims {
    access_token {
      name = "idtyp"
    }
  }
}

resource "azuread_service_principal" "api" {
  client_id                    = azuread_application.api.client_id
  app_role_assignment_required = true
}

resource "azuread_application" "spa" {
  display_name     = "${var.name_prefix}-identity-control-plane-dashboard"
  sign_in_audience = "AzureADMyOrg"

  single_page_application {
    redirect_uris = var.spa_redirect_uris
  }

  required_resource_access {
    resource_app_id = azuread_application.api.client_id

    resource_access {
      id   = random_uuid.scope.result
      type = "Scope"
    }
  }
}

resource "azuread_service_principal" "spa" {
  client_id                    = azuread_application.spa.client_id
  app_role_assignment_required = true
}

# Tenant-wide admin consent for the dashboard to call the API.
resource "azuread_service_principal_delegated_permission_grant" "spa_to_api" {
  service_principal_object_id          = azuread_service_principal.spa.object_id
  resource_service_principal_object_id = azuread_service_principal.api.object_id
  claim_values                         = ["access_as_user"]
}

# Group-based role assignment: membership is governed (and reviewed) in Entra ID Governance.
resource "azuread_app_role_assignment" "readers" {
  app_role_id         = azuread_application.api.app_role_ids["Identity.Reader"]
  principal_object_id = var.identity_reader_group_id
  resource_object_id  = azuread_service_principal.api.object_id
}

resource "azuread_app_role_assignment" "admins" {
  app_role_id         = azuread_application.api.app_role_ids["Identity.Admin"]
  principal_object_id = var.identity_admin_group_id
  resource_object_id  = azuread_service_principal.api.object_id
}

# The dashboard itself is restricted to the same two groups.
resource "azuread_app_role_assignment" "spa_readers" {
  app_role_id         = "00000000-0000-0000-0000-000000000000" # default access
  principal_object_id = var.identity_reader_group_id
  resource_object_id  = azuread_service_principal.spa.object_id
}

resource "azuread_app_role_assignment" "spa_admins" {
  app_role_id         = "00000000-0000-0000-0000-000000000000"
  principal_object_id = var.identity_admin_group_id
  resource_object_id  = azuread_service_principal.spa.object_id
}

output "api_client_id" {
  value = azuread_application.api.client_id
}

output "api_identifier_uri" {
  value = local.identifier_uri
}

output "api_service_principal_object_id" {
  value = azuread_service_principal.api.object_id
}

output "app_role_ids" {
  value = azuread_application.api.app_role_ids
}

output "spa_client_id" {
  value = azuread_application.spa.client_id
}
