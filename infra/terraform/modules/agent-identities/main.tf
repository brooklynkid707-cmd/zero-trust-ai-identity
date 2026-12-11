# One identity per AI agent, with no secrets anywhere.
#
#   mi-<prefix>-agent-host-<id>   user-assigned managed identity attached to the agent's compute
#   app-agent-<id>                single-tenant app registration the agent actually runs as
#
# The app registration has a federated identity credential that trusts the
# managed identity, so the agent exchanges its MI token for an app token
# (workload identity federation). Why not use the managed identity directly?
# Conditional Access for workload identities and ID Protection workload risk
# apply to single-tenant service principals, not to managed identities.

terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread" }
    azurerm = { source = "hashicorp/azurerm" }
  }
}

variable "tenant_id" { type = string }
variable "name_prefix" { type = string }
variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "api_service_principal_object_id" { type = string }
variable "agent_invoke_role_id" { type = string }
variable "tags" { type = map(string) }

variable "agents" {
  type = map(object({
    display_name = string
    owner        = string
    risk_tier    = string
  }))
}

resource "azurerm_user_assigned_identity" "host" {
  for_each = var.agents

  name                = "mi-${var.name_prefix}-agent-host-${each.key}"
  resource_group_name = var.resource_group_name
  location            = var.location
  tags = merge(var.tags, {
    ai-agent  = each.key
    owner     = each.value.owner
    risk-tier = each.value.risk_tier
  })
}

resource "azuread_application" "agent" {
  for_each = var.agents

  display_name     = "app-agent-${each.key}"
  description      = "AI agent identity: ${each.value.display_name}. Registered in policies/agents/agents.yaml."
  sign_in_audience = "AzureADMyOrg"
  tags             = ["ai-agent", "risk-${each.value.risk_tier}"]
  notes            = "Owner: ${each.value.owner}. Secretless: authenticates only via its federated credential. Do not add passwords or certificates."
}

resource "azuread_service_principal" "agent" {
  for_each = azuread_application.agent

  client_id = each.value.client_id
  tags      = ["ai-agent", "risk-${var.agents[each.key].risk_tier}"]
}

resource "azuread_application_federated_identity_credential" "host" {
  for_each = azuread_application.agent

  application_id = each.value.id
  display_name   = "host-managed-identity"
  description    = "Trust the agent host's user-assigned managed identity."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
  subject        = azurerm_user_assigned_identity.host[each.key].principal_id
}

# The only permission an agent gets by default: ask the broker for decisions.
resource "azuread_app_role_assignment" "invoke" {
  for_each = azuread_service_principal.agent

  app_role_id         = var.agent_invoke_role_id
  principal_object_id = each.value.object_id
  resource_object_id  = var.api_service_principal_object_id
}

output "service_principal_object_ids" {
  value = { for k, sp in azuread_service_principal.agent : k => sp.object_id }
}

output "identities" {
  value = {
    for k, app in azuread_application.agent : k => {
      client_id               = app.client_id
      object_id               = azuread_service_principal.agent[k].object_id
      host_identity_id        = azurerm_user_assigned_identity.host[k].id
      host_identity_client_id = azurerm_user_assigned_identity.host[k].client_id
    }
  }
}
