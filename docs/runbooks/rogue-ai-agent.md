# Runbook: AI agent behaving outside policy

**Triggers:** ICP-001 (denial burst), ICP-003 (auto-suspended), ICP-010 (agent token blocked by CA),
ICP-005 (high-privilege permission granted to an agent), or a report from the agent's owner.

## 1. Contain (minutes)

1. Open the dashboard, **AI Agents**, and press **Suspend agent**. You will be asked to step up (auth context c1).
   The broker refuses the agent's next request; nothing else needs to change for this to work.
   If ICP-003 fired, the circuit breaker has already done this.
2. If the agent's credential may be compromised (ICP-010, sign-ins from unexpected IPs, or the host is
   suspected), activate **Application Administrator** in PIM and run:

   ```powershell
   ./scripts/powershell/Invoke-AgentContainment.ps1 -AgentId <agent-id> -WhatIf
   ./scripts/powershell/Invoke-AgentContainment.ps1 -AgentId <agent-id> -RemoveFederatedCredentials -EvidencePath ./IR-<ticket>
   ```

## 2. Scope (first hour)

Run in Sentinel:

```kql
AgentAuthz_CL
| where TimeGenerated > ago(7d) and AgentId == "<agent-id>"
| project TimeGenerated, EventType, Tool, Decision, Reason, Detail, TargetHost, ApprovalId, CorrelationId
| order by TimeGenerated asc
```

- Which denials came first? `argument_violation` or `egress_denied` with outside addresses points to prompt injection.
- Were any **allowed** calls unusual (new targets, off-hours, budget near the limit)?
- Were approvals granted shortly before the incident? Use `detections/hunting/agent-approvals-audit.kql`.
- Check `AADServicePrincipalSignInLogs` for `app-agent-<id>`: IPs, resources, CA result.

## 3. Find the cause

| Evidence | Likely cause | Fix |
|---|---|---|
| Denied args contain outside addresses or instructions | Prompt injection via retrieved content or user input | Sanitise the retrieval source; tighten the argument pattern |
| Calls from outside trusted egress | Federated credential replayed from another host | Rebuild the host; rotate its managed identity; review who can deploy to it |
| New Graph permission on the identity | Someone granted access outside Terraform | Remove it; find the actor from ICP-005; re-apply Terraform |
| Legitimate new use case being denied | Registry out of date | Owner raises a change to `agents.yaml`; review and merge |

## 4. Recover

1. Fix the cause; if the registry changed, merge it through review.
2. If containment ran, re-apply Terraform to restore the identity and its `Agent.Invoke` assignment.
3. Owner re-attests: bump `review_by` in `agents.yaml`.
4. Resume the agent from the dashboard (step-up). Watch ICP-001 for the next 24 hours.
