output "api_client_id" {
  description = "API_CLIENT_ID for the control plane."
  value       = module.control_plane_app.api_client_id
}

output "api_identifier_uri" {
  description = "API_AUDIENCE for the control plane."
  value       = module.control_plane_app.api_identifier_uri
}

output "spa_client_id" {
  description = "SPA_CLIENT_ID for the dashboard."
  value       = module.control_plane_app.spa_client_id
}

output "control_plane_identity_client_id" {
  description = "MANAGED_IDENTITY_CLIENT_ID for the control plane."
  value       = azurerm_user_assigned_identity.control_plane.client_id
}

output "agent_identities" {
  description = "Per-agent workload identity IDs. Feed to scripts/sync_agent_identities.py to update agents.yaml."
  value       = module.agent_identities.identities
}

output "logs_ingestion" {
  description = "LOGS_INGESTION_ENDPOINT / LOGS_DCR_IMMUTABLE_ID / LOGS_STREAM_NAME for the control plane."
  value       = module.sentinel.logs_ingestion
}
