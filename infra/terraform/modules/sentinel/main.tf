# Microsoft Sentinel wiring for the control plane.
#
#   AgentAuthz_CL table  <- DCR (Logs Ingestion API) <- control plane managed identity
#   BreakGlassAccounts watchlist
#   Scheduled analytics rules generated from detections/analytics/*.yaml

terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm" }
    azapi   = { source = "azure/azapi" }
  }
}

variable "resource_group_name" { type = string }
variable "location" { type = string }
variable "log_analytics_workspace_id" { type = string }
variable "onboard_sentinel" { type = bool }
variable "publisher_principal_id" { type = string }
variable "detections_path" { type = string }
variable "break_glass_upns" { type = list(string) }
variable "iac_pipeline_principal_names" { type = list(string) }
variable "tags" { type = map(string) }

locals {
  stream = "Custom-AgentAuthz_CL"

  columns = [
    { name = "TimeGenerated", type = "datetime" },
    { name = "EventType", type = "string" },
    { name = "DecisionId", type = "string" },
    { name = "AgentId", type = "string" },
    { name = "AgentObjectId", type = "string" },
    { name = "ClientAppId", type = "string" },
    { name = "Tool", type = "string" },
    { name = "Decision", type = "string" },
    { name = "Reason", type = "string" },
    { name = "Detail", type = "string" },
    { name = "RiskTier", type = "string" },
    { name = "TargetHost", type = "string" },
    { name = "ArgsHash", type = "string" },
    { name = "ApprovalId", type = "string" },
    { name = "CorrelationId", type = "string" },
    { name = "Actor", type = "string" },
    { name = "ActorObjectId", type = "string" },
  ]

  detections = {
    for f in fileset(var.detections_path, "*.yaml") :
    trimsuffix(f, ".yaml") => yamldecode(file("${var.detections_path}/${f}"))
  }

  # Detections can reference the deployment identities so IaC changes don't alert.
  pipeline_names = jsonencode(var.iac_pipeline_principal_names)

  trigger_operator = {
    gt = "GreaterThan"
    lt = "LessThan"
    eq = "Equal"
    ne = "NotEqual"
  }
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "this" {
  count        = var.onboard_sentinel ? 1 : 0
  workspace_id = var.log_analytics_workspace_id
}

# ------------------------------------------------------------ custom table
resource "azapi_resource" "agent_authz_table" {
  type      = "Microsoft.OperationalInsights/workspaces/tables@2022-10-01"
  name      = "AgentAuthz_CL"
  parent_id = var.log_analytics_workspace_id

  body = {
    properties = {
      schema = {
        name    = "AgentAuthz_CL"
        columns = local.columns
      }
      retentionInDays      = 90
      totalRetentionInDays = 730
    }
  }
}

resource "azurerm_monitor_data_collection_endpoint" "this" {
  name                          = "dce-identity-control-plane"
  resource_group_name           = var.resource_group_name
  location                      = var.location
  public_network_access_enabled = true
  tags                          = var.tags
}

resource "azurerm_monitor_data_collection_rule" "agent_authz" {
  name                        = "dcr-agent-authz"
  resource_group_name         = var.resource_group_name
  location                    = var.location
  data_collection_endpoint_id = azurerm_monitor_data_collection_endpoint.this.id
  tags                        = var.tags

  destinations {
    log_analytics {
      name                  = "sentinel"
      workspace_resource_id = var.log_analytics_workspace_id
    }
  }

  data_flow {
    streams       = [local.stream]
    destinations  = ["sentinel"]
    output_stream = local.stream
    transform_kql = "source"
  }

  stream_declaration {
    stream_name = local.stream

    dynamic "column" {
      for_each = local.columns
      content {
        name = column.value.name
        type = column.value.type
      }
    }
  }

  depends_on = [azapi_resource.agent_authz_table]
}

# The control plane can write to this one stream and nothing else.
resource "azurerm_role_assignment" "publisher" {
  scope                = azurerm_monitor_data_collection_rule.agent_authz.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = var.publisher_principal_id
  principal_type       = "ServicePrincipal"
}

# ------------------------------------------------------------- watchlist
resource "azurerm_sentinel_watchlist" "break_glass" {
  name                       = "BreakGlassAccounts"
  log_analytics_workspace_id = var.log_analytics_workspace_id
  display_name               = "Break-glass accounts"
  item_search_key            = "UPN"

  depends_on = [azurerm_sentinel_log_analytics_workspace_onboarding.this]
}

resource "azurerm_sentinel_watchlist_item" "break_glass" {
  for_each     = toset(var.break_glass_upns)
  watchlist_id = azurerm_sentinel_watchlist.break_glass.id
  properties = {
    UPN = each.value
  }
}

# ------------------------------------------------------- analytics rules
resource "azurerm_sentinel_alert_rule_scheduled" "detection" {
  for_each = local.detections

  name                       = uuidv5("url", "https://github.com/prestigearctech/zero-trust-ai-identity/${each.key}")
  log_analytics_workspace_id = var.log_analytics_workspace_id
  display_name               = "[${each.value.id}] ${each.value.name}"
  description                = trimspace(each.value.description)
  severity                   = each.value.severity
  enabled                    = true
  query                      = replace(each.value.query, "__PIPELINE_IDENTITIES__", local.pipeline_names)
  query_frequency            = each.value.frequency
  query_period               = each.value.period
  trigger_operator           = local.trigger_operator[each.value.trigger_operator]
  trigger_threshold          = each.value.trigger_threshold
  tactics                    = each.value.tactics
  techniques                 = each.value.techniques

  depends_on = [
    azurerm_sentinel_log_analytics_workspace_onboarding.this,
    azapi_resource.agent_authz_table,
  ]
}

output "logs_ingestion" {
  value = {
    endpoint         = azurerm_monitor_data_collection_endpoint.this.logs_ingestion_endpoint
    dcr_immutable_id = azurerm_monitor_data_collection_rule.agent_authz.immutable_id
    stream_name      = local.stream
  }
}
