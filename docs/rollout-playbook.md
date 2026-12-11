# Rollout playbook

How the architecture is introduced into a live tenant without locking anyone out. Each phase has an exit
criterion; the next phase does not start until it is met.

| Phase | Work | Exit criterion |
|---|---|---|
| 0. Discovery | Inventory apps and sign-in methods, export CA (`Export-ConditionalAccess.ps1`), list standing admins (`Get-StandingAdmins.ps1`), MFA coverage (`Get-MfaCoverage.ps1`), find AI agents and the credentials they use | Baseline posture report and agent inventory agreed with the client |
| 1. Identity foundation | Break-glass accounts, SSO for line-of-business apps, MFA registration campaign, CA001-CA007 deployed **report-only** | Break-glass tested; report-only shows no unexpected blocks for two weeks |
| 2. Enforce | Promote CA policies one at a time (`ca_state_overrides`), legacy auth first, then MFA baseline, risk, admins | Each policy on with no open user-impact tickets |
| 3. Least privilege | Convert standing admin assignments to PIM eligible, apply activation rules (`Set-PimRoleSettings.ps1`), auth context c1 + CA008 | Only break-glass remain standing (posture rule PIM-001 clear) |
| 4. AI agent identities | Register agents in `agents.yaml`, deploy `app-agent-*` identities with federated credentials, remove agents' direct Graph permissions, route tool calls through the broker, CA009/CA010 report-only then on | Every agent is registered, secretless, holds only Agent.Invoke (AGENT-001/002 clear) |
| 5. Detection and handover | Sentinel table, DCR, watchlist and ICP-001 to ICP-011; runbooks walked through with the SOC; owners briefed on attestation | Each analytic rule fired once in a test; SOC signed off on runbooks |

## Promotion checklist for a Conditional Access policy

1. In Sign-in logs, filter **Conditional Access > Report-only: Failure** for the policy over 14 days.
2. Every failure is either expected (legacy client to retire) or fixed (exclusion with an expiry and owner).
3. Communicate the date to affected users.
4. Set `ca_state_overrides = { CAxxx = "enabled" }`, plan, apply.
5. Watch Sign-in logs and the service desk queue for 48 hours.
