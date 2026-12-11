# ADR-0005: The control plane is read-only on Microsoft Graph

**Status:** accepted

## Context

A tool that can disable identities and remove permissions tenant-wide is itself a Tier 0 asset. If the
control plane held `Application.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All`, compromising it would
be as good as compromising a Global Administrator.

## Decision

The control plane's managed identity has read-only Graph permissions (Policy.Read.All,
RoleManagement.Read.Directory, AuditLog.Read.All, User.Read.All, IdentityRiskyUser.Read.All,
Application.Read.All). Its kill switch acts at the broker: a suspended agent is refused on its next request.
Tenant-level containment (disable the service principal, strip app role assignments, remove federated
credentials) is `scripts/powershell/Invoke-AgentContainment.ps1`, run by a human after a PIM activation.

## Consequences

- The fast path (broker suspension) needs no privileged permissions and takes effect immediately.
- The thorough path is deliberate, logged under a named admin, and produces an evidence file for the incident.
