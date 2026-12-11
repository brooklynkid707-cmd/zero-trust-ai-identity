# Architecture

The Identity Control Plane puts one rule in front of every person and every AI agent in the tenant:
**no identity gets standing access, and every privileged action is verified at the moment it happens.**

## Components

| Layer | What it does | Where |
|---|---|---|
| Microsoft Entra ID | Single identity provider. SSO for the workforce, app registrations for agents | `infra/terraform/modules/control-plane-app`, `agent-identities` |
| Conditional Access | MFA baseline, legacy-auth block, risk policies, admin rules, workload-identity policies for agents, step-up auth context | `infra/terraform/modules/conditional-access`, `scripts/powershell/New-StepUpAuthContext.ps1` |
| Privileged Identity Management | Admin roles are eligible, not assigned. Activation is time-boxed, justified, step-up protected, and approved for Tier 0 | `infra/terraform/modules/pim`, `scripts/powershell/Set-PimRoleSettings.ps1` |
| Agent registry | One YAML file: every agent, its identity, owner, risk tier, tools, argument constraints and egress | `policies/agents/agents.yaml` |
| Authorization broker | Agents ask before each tool call. Deny by default, human approval for risky tools, circuit breaker | `backend/icp/agents` |
| Posture engine | Scores the tenant against the controls above from a Microsoft Graph snapshot | `backend/icp/posture`, `backend/icp/graph` |
| Dashboard | Posture, CA inventory, privileged access, agent registry, approvals, kill switch | `frontend/` |
| Microsoft Sentinel | Broker events (AgentAuthz_CL), Entra logs, 11 analytics rules, hunting queries | `detections/`, `infra/terraform/modules/sentinel` |

## System view

```mermaid
flowchart LR
  subgraph Users
    analyst[SOC analyst]
    admin[Identity admin]
  end
  subgraph Entra["Microsoft Entra ID"]
    ca[Conditional Access<br/>CA001-CA010 + auth context c1]
    pim[PIM<br/>just-in-time roles]
    idp[(Token service)]
  end
  subgraph Azure["Agent hosting (Azure)"]
    host[Agent host<br/>user-assigned MI]
    agent[AI agent]
  end
  subgraph ICP["Identity Control Plane"]
    spa[Dashboard SPA]
    api[API + broker]
  end
  graph[(Microsoft Graph)]
  sentinel[(Microsoft Sentinel)]
  biz[Business systems<br/>Graph, SharePoint, Defender, ...]

  analyst & admin -->|MSAL sign-in| ca --> idp
  admin -.->|activate role| pim
  spa -->|user token, roles, acrs| api
  host -->|MI token| idp
  agent -->|federated exchange: app-agent-* token| idp
  agent -->|1. authorize tool call| api
  agent -->|2. call only if allowed| biz
  api -->|read-only, managed identity| graph
  api -->|Logs Ingestion API| sentinel
  idp -->|sign-in + audit logs| sentinel
```

## How an agent tool call is authorized

```mermaid
sequenceDiagram
  autonumber
  participant H as Agent host (managed identity)
  participant E as Entra ID
  participant A as AI agent
  participant B as Broker (/api/broker/authorize)
  participant S as Sentinel
  participant T as Target system

  H->>E: MI token (audience api://AzureADTokenExchange)
  E-->>A: exchanged for app-agent-<id> token (CA009/CA010 evaluated)
  A->>B: {tool, args, target_host} + Bearer token
  B->>B: verify signature, issuer, audience, tenant, Agent.Invoke role
  B->>B: registry lookup by azp -> owner attestation -> tool grant -> egress -> args -> budget
  alt tool requires approval
    B-->>A: PendingApproval (approval_id)
    Note over B: Identity admin approves in dashboard (step-up c1)
    A->>B: retry with approval_id (bound to tool + exact args, single use, 15 min)
  end
  B->>S: AuthorizationDecision event
  B-->>A: Allow / Deny + reason
  A->>T: call only on Allow
```

Five denials in ten minutes trip the circuit breaker, which suspends the agent until an admin resumes it.

## Step-up for privileged actions

Approving an agent action, suspending an agent, and activating a PIM role all require authentication
context `c1`. The API does not implement MFA itself. It returns the standard Entra claims challenge and
lets Conditional Access (CA008) demand phishing-resistant MFA:

```mermaid
sequenceDiagram
  participant U as Admin (browser)
  participant API as Control plane API
  participant E as Entra ID + Conditional Access
  U->>API: POST /api/agents/x/suspend (token without acrs=c1)
  API-->>U: 401 insufficient_claims, claims={"access_token":{"acrs":{"essential":true,"value":"c1"}}}
  U->>E: acquireTokenPopup(claims)
  E->>U: CA008: FIDO2 / Windows Hello, every time
  E-->>U: token with acrs=["c1"]
  U->>API: retry with new token
  API-->>U: 200 suspended
```

## Trust boundaries and threat model

| Threat | Control |
|---|---|
| Password spray, legacy protocols | CA001 MFA strength for all users, CA002 legacy auth block |
| Phished admin session | CA003 phishing-resistant MFA for admin roles, 4h sign-in frequency; PIM activation needs auth context c1 |
| Standing admin privilege | PIM eligible assignments only; ICP-006 alerts on any assignment outside PIM; posture rule PIM-001 |
| MFA fatigue | Number matching + strength policies; ICP-008 detection |
| Prompt-injected agent misusing its tools | Broker argument constraints, egress allowlist, budgets, human approval, circuit breaker; ICP-001/ICP-003 |
| Agent identity with tenant-wide Graph rights | Agents hold only Agent.Invoke; posture rule AGENT-001 and detection ICP-005 catch drift |
| Stolen agent credential | No secrets exist (federated credential only); CA009 blocks tokens outside agent egress; CA010 blocks risky workload identities; ICP-010 |
| Shadow AI agents | Naming convention + registry diff (AGENT-002), broker denies unregistered identities, ICP-002 |
| Control plane compromise | Read-only Graph permissions; tenant changes are a human PIM-gated runbook (ADR-0005); dev token issuer cannot start in production |
| Lockout | Two break-glass accounts excluded from every policy and watched by ICP-009 |

## Scaling notes

The broker keeps rate-limit windows, pending approvals and the recent-event buffer in process memory and
runs as a single Gunicorn worker with threads. That is enough for dozens of agents. To scale out, move
those three structures to Azure Cache for Redis and the suspension state (today a JSON file) to Cosmos DB
or Table Storage; nothing else in the request path is stateful.
