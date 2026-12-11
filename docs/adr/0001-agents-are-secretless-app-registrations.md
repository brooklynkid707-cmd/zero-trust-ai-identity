# ADR-0001: AI agents run as secretless app registrations, not bare managed identities

**Status:** accepted

## Context

Each AI agent needs its own identity so that its access can be scoped, monitored and revoked without
touching any other agent. The obvious choice is a user-assigned managed identity per agent: no secrets,
lifecycle tied to Azure.

However, Conditional Access for workload identities and Microsoft Entra ID Protection's workload
identity risk only apply to single-tenant service principals. Managed identities are out of scope, so
an agent running directly as a managed identity cannot be restricted by network location or blocked when
its risk is elevated.

## Decision

Every agent gets a single-tenant app registration named `app-agent-<id>` with:

- no client secret and no certificate (the app notes say so; `Get-AgentIdentityPermissions.ps1` fails if one appears)
- a federated identity credential that trusts the user-assigned managed identity of the agent's host
- exactly one app role assignment by default: `Agent.Invoke` on the control plane API

The agent exchanges its host managed identity token for an `app-agent-<id>` token (workload identity
federation), so CA009 (trusted egress only) and CA010 (block risky workload identities) apply.

## Consequences

- One extra hop at token acquisition. Tokens are cached, so the cost is negligible.
- Requires Microsoft Entra Workload ID Premium for the CA policies.
- The agent registry stores the app registration's client ID; `scripts/sync_agent_identities.py` keeps it in step with Terraform.
