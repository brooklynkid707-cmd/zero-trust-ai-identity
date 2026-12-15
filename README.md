![Zero Trust IAM & AI Agent Identity Architecture](docs/images/cover.png)

# Zero Trust IAM & AI Agent Identity Architecture

[![ci](https://github.com/brooklynkid707-cmd/zero-trust-ai-identity/actions/workflows/ci.yml/badge.svg)](https://github.com/brooklynkid707-cmd/zero-trust-ai-identity/actions/workflows/ci.yml)

**Identity Control Plane for Microsoft Entra ID.** It applies one Zero Trust model to people and AI agents:
SSO, MFA and Conditional Access for the workforce, just-in-time admin through PIM, secretless identities
and a deny-by-default authorization broker for AI agents, and identity threat detection in Microsoft Sentinel.

This repository is the reference implementation of the identity architecture
[Prestige Arc Technologies](https://prestigearctech.com) delivered for a professional-services client
(September to December 2026), built on the Microsoft stack. Client names, tenant IDs and data have been
replaced by a synthetic tenant, **Fabrikam**, so everything here runs locally without a tenant.

![Identity posture overview](docs/images/overview.png)

## What's in the box

| Area | Implementation |
|---|---|
| **SSO, MFA, Conditional Access** | Nine CA policies as Terraform (MFA strength baseline, legacy auth block, phishing-resistant MFA for admins, sign-in and user risk, compliant device for admin portals, workload-identity policies for agents) plus an authentication-context step-up policy (CA008) deployed with Graph PowerShell |
| **PIM / least privilege** | Eligible-only admin roles, 4-hour activations with justification, step-up and Tier 0 approval; break-glass is the only standing access |
| **Identities for AI agents** | One secretless app registration per agent (`app-agent-<id>`), federated to its host's managed identity, holding a single app role. A registry (`agents.yaml`) defines each agent's owner, risk tier, tools, argument constraints, egress and budget |
| **Agent authorization broker** | Agents ask before every tool call. Deny by default, single-use human approvals bound to exact arguments, owner attestation expiry, circuit breaker that auto-suspends misbehaving agents |
| **Identity threat detection** | Broker events stream to Sentinel (`AgentAuthz_CL` via the Logs Ingestion API). 11 analytics rules and 3 hunting queries covering agent misuse, shadow agents, privilege creep outside PIM, CA tampering, MFA fatigue and break-glass use |
| **Posture engine + dashboard** | Reads Microsoft Graph (read-only), scores 11 controls, lists findings with fixes; React dashboard with step-up-protected approvals and a kill switch |

## Architecture

```mermaid
flowchart LR
  subgraph Entra["Microsoft Entra ID"]
    ca[Conditional Access]
    pim[PIM]
    idp[(Token service)]
  end
  admin[Admins & analysts] -->|MSAL + CA| idp
  host[Agent host<br/>managed identity] -->|federated exchange| idp
  agent[AI agent<br/>app-agent-*] -->|1. may I?| broker
  agent -->|2. only if allowed| biz[Business systems]
  subgraph ICP["Identity Control Plane"]
    spa[React dashboard] --> api[Flask API]
    broker[Authorization broker]
    api --- broker
  end
  admin --> spa
  api -->|read-only| graph[(Microsoft Graph)]
  broker -->|AgentAuthz_CL| sentinel[(Microsoft Sentinel)]
  idp -->|sign-in + audit logs| sentinel
```

Full diagrams, token flows and the threat model are in [docs/architecture.md](docs/architecture.md).
The key design decisions are recorded as ADRs:

1. [Agents run as secretless app registrations, not bare managed identities](docs/adr/0001-agents-are-secretless-app-registrations.md): Conditional Access for workload identities does not cover managed identities
2. [A deny-by-default broker authorizes every agent tool call](docs/adr/0002-deny-by-default-broker.md)
3. [Step-up uses Conditional Access authentication context, not app-side MFA](docs/adr/0003-step-up-with-authentication-context.md)
4. [Just-in-time admin through PIM; break-glass is the only standing access](docs/adr/0004-just-in-time-admin.md)
5. [The control plane is read-only on Microsoft Graph](docs/adr/0005-read-only-control-plane.md)

## Agent authorization in action

The simulator sends real requests to the broker using each agent's own workload token:

![Broker activity](docs/images/broker-activity.png)

| Scenario | Broker decision |
|---|---|
| Helpdesk copilot looks up an employee | `Allow` |
| Same copilot, prompt-injected to look up `ceo@attacker.example` | `Deny: argument_violation` |
| Finance RAG agent sends results to a paste site | `Deny: egress_denied` |
| SecOps agent isolates a device | `PendingApproval`, then `Allow` once after an admin approves with step-up |
| Agent whose owner attestation is overdue | `Deny: attestation_expired` |
| Unregistered "shadow" agent identity | `Deny: unregistered_identity` |

Privileged actions trigger a Conditional Access authentication-context challenge (`acrs=c1`):

![Step-up](docs/images/step-up.png)

## Quick start (local, no tenant needed)

Requires Python 3.11+ and Node 20+.

```bash
make install           # pip + npm
make api               # API on http://127.0.0.1:8000 (dev token issuer, synthetic tenant)
make ui                # dashboard on http://localhost:5173
```

Sign in as **SOC Analyst** (read-only) or **Identity Admin**, then open **Broker Activity** and run the scenarios.

Run the checks:

```bash
make test              # pytest: tokens, broker, posture rules, API authz, Graph client, detection content
make lint              # ruff + mypy --strict
make typecheck         # TypeScript
```

## Deploy to a tenant

1. **Infrastructure.** Copy `infra/terraform/terraform.tfvars.example` to `terraform.tfvars`, then:
   ```bash
   terraform -chdir=infra/terraform init -backend-config=backend.hcl
   terraform -chdir=infra/terraform apply
   ```
   This creates the API and dashboard app registrations, one identity per agent in `agents.yaml`, the
   control plane's managed identity with read-only Graph permissions, CA001-CA007, CA009 and CA010 in report-only, PIM
   eligible assignments, and the Sentinel table, DCR, watchlist and analytics rules.
2. **Agent IDs back into the registry.**
   ```bash
   terraform -chdir=infra/terraform output -json agent_identities > ids.json
   python scripts/sync_agent_identities.py ids.json
   ```
3. **Step-up and PIM rules.**
   ```powershell
   ./scripts/powershell/New-StepUpAuthContext.ps1 -BreakGlassObjectId <id1>,<id2>
   ./scripts/powershell/Set-PimRoleSettings.ps1 -ApproverGroupId <group> -WhatIf
   ```
4. **Run the control plane.** `docker build -t identity-control-plane .` and deploy to Azure Container Apps or
   App Service with the user-assigned identity attached. Set the values from `terraform output`
   (see `.env.example`).
5. **Promote policies** one at a time with `ca_state_overrides` once report-only results are clean.
   The phase plan and exit criteria are in [docs/rollout-playbook.md](docs/rollout-playbook.md).

## Detections

| ID | Detection | Source |
|---|---|---|
| ICP-001 | AI agent repeatedly denied by the broker (prompt injection / probing) | AgentAuthz_CL |
| ICP-002 | Unregistered workload identity called the broker (shadow AI) | AgentAuthz_CL |
| ICP-003 | Agent auto-suspended by the circuit breaker | AgentAuthz_CL |
| ICP-004 | Agent identity requested a token for a new resource | AADServicePrincipalSignInLogs |
| ICP-005 | High-privilege Graph permission granted to a workload identity | AuditLogs |
| ICP-006 | Privileged role assigned outside PIM | AuditLogs |
| ICP-007 | Conditional Access changed outside the IaC pipeline | AuditLogs |
| ICP-008 | MFA fatigue: repeated denials then success | SigninLogs |
| ICP-009 | Break-glass account sign-in | SigninLogs + watchlist |
| ICP-010 | Agent identity blocked by Conditional Access | AADServicePrincipalSignInLogs |
| ICP-011 | Global Administrator activated outside business hours | AuditLogs |

Each rule is a YAML file in `detections/analytics` that Terraform deploys as a scheduled analytics rule.
Response steps: [rogue AI agent](docs/runbooks/rogue-ai-agent.md), [compromised admin](docs/runbooks/compromised-admin.md).

## Operational scripts (Microsoft Graph PowerShell)

| Script | Purpose |
|---|---|
| `Get-MfaCoverage.ps1` | MFA and phishing-resistant method coverage, users still on password only |
| `Get-StandingAdmins.ps1` | Standing vs PIM eligible vs active just-in-time admin roles |
| `Export-ConditionalAccess.ps1` | Export all CA policies as JSON for review and diffing |
| `Get-AgentIdentityPermissions.ps1` | Agent identities: Graph permissions, secrets (must be none), federated credentials, registry drift |
| `Set-PimRoleSettings.ps1` | PIM activation rules: duration, justification, auth context, Tier 0 approval |
| `New-StepUpAuthContext.ps1` | Authentication context c1 and policy CA008 |
| `Invoke-AgentContainment.ps1` | Tenant-level containment of an agent identity with an evidence export (WhatIf by default) |

## Repository layout

```
backend/            Flask API: token validation, broker, posture engine, Graph collector (pytest, mypy --strict)
frontend/           React + TypeScript dashboard (Vite, MSAL.js)
policies/agents/    agents.yaml, the agent registry
infra/terraform/    Entra app registrations, agent identities, Conditional Access, PIM, Sentinel
detections/         Sentinel analytics rules (YAML + KQL) and hunting queries
scripts/            Graph PowerShell runbooks, agent ID sync, demo tenant generator
docs/               architecture, ADRs, runbooks, rollout playbook
```

## Security notes

- The development token issuer (`/dev/*`) is only registered when `AUTH_MODE=dev`; the app refuses to start
  with `AUTH_MODE=dev` when `ICP_ENV=production`.
- Tokens are validated for signature (tenant JWKS), issuer, audience, expiry and tenant before any claim is used.
- Broker events never log argument values, only a SHA-256 fingerprint of the request.
- The demo tenant is synthetic and deliberately contains gaps (a shadow agent, one standing admin, two users
  without MFA, a report-only policy) so that every posture rule has something to find.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

---

Built by **JohnPaul Scirica**, [Prestige Arc Technologies](https://prestigearctech.com) · MIT License
