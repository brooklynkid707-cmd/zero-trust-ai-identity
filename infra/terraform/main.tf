# Identity Control Plane: Zero Trust IAM + AI-agent identity on Microsoft Entra ID.
#
#   control-plane-app   API + SPA app registrations, app roles, group assignments
#   agent-identities    one secretless app registration per agent (federated to a host managed identity)
#   conditional-access  workforce baseline, admin, risk and workload-identity policies
#   pim                 just-in-time (eligible) admin role assignments
#   sentinel            AgentAuthz_CL ingestion pipeline, watchlist and analytics rules
#
# The agent list comes from policies/agents/agents.yaml so the broker policy and
# the tenant are defined from the same file.

locals {
  registry = yamldecode(file("${path.module}/../../policies/agents/agents.yaml"))
  agents = {
    for a in local.registry.agents : a.id => {
      display_name = a.display_name
      owner        = a.owner
      risk_tier    = a.risk_tier
    }
  }

  tags = merge(var.tags, {
    workload   = "identity-control-plane"
    managed-by = "terraform"
  })

  # Read-only Graph application permissions for the control plane's own identity.
  control_plane_graph_permissions = [
    "Application.Read.All",
    "AuditLog.Read.All",
    "IdentityRiskyUser.Read.All",
    "Policy.Read.All",
    "RoleManagement.Read.Directory",
    "User.Read.All",
  ]
}

data "azuread_service_principal" "msgraph" {
  client_id = "00000003-0000-0000-c000-000000000000"
}

# ------------------------------------------------------------------ control plane
resource "azurerm_user_assigned_identity" "control_plane" {
  name                = "mi-${var.name_prefix}-identity-control-plane"
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = local.tags
}

resource "azuread_app_role_assignment" "control_plane_graph" {
  for_each = toset(local.control_plane_graph_permissions)

  app_role_id         = data.azuread_service_principal.msgraph.app_role_ids[each.value]
  principal_object_id = azurerm_user_assigned_identity.control_plane.principal_id
  resource_object_id  = data.azuread_service_principal.msgraph.object_id
}

module "control_plane_app" {
  source = "./modules/control-plane-app"

  name_prefix              = var.name_prefix
  spa_redirect_uris        = var.spa_redirect_uris
  identity_reader_group_id = var.identity_reader_group_id
  identity_admin_group_id  = var.identity_admin_group_id
}

# ------------------------------------------------------------------- AI agents
module "agent_identities" {
  source = "./modules/agent-identities"

  tenant_id                       = var.tenant_id
  name_prefix                     = var.name_prefix
  resource_group_name             = var.resource_group_name
  location                        = var.location
  agents                          = local.agents
  api_service_principal_object_id = module.control_plane_app.api_service_principal_object_id
  agent_invoke_role_id            = module.control_plane_app.app_role_ids["Agent.Invoke"]
  tags                            = local.tags
}

# --------------------------------------------------------- Conditional Access
module "conditional_access" {
  source = "./modules/conditional-access"

  break_glass_object_ids      = var.break_glass_object_ids
  agent_service_principal_ids = values(module.agent_identities.service_principal_object_ids)
  trusted_egress_cidrs        = var.trusted_egress_cidrs
  default_state               = var.ca_state
  state_overrides             = var.ca_state_overrides
}

# ------------------------------------------------------------------------ PIM
module "pim" {
  source = "./modules/pim"

  eligible_assignments = var.pim_eligible_assignments
}

# -------------------------------------------------------------------- Sentinel
module "sentinel" {
  source = "./modules/sentinel"

  resource_group_name          = var.resource_group_name
  location                     = var.location
  log_analytics_workspace_id   = var.log_analytics_workspace_id
  onboard_sentinel             = var.onboard_sentinel
  publisher_principal_id       = azurerm_user_assigned_identity.control_plane.principal_id
  detections_path              = "${path.module}/../../detections/analytics"
  break_glass_upns             = var.break_glass_upns
  iac_pipeline_principal_names = var.iac_pipeline_principal_names
  tags                         = local.tags
}
