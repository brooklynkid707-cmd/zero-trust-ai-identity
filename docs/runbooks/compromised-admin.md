# Runbook: suspected compromised admin account

**Triggers:** ICP-008 (MFA fatigue) on an admin, ICP-011 (off-hours Global Admin activation),
ICP-006 (role assigned outside PIM), ICP-007 (CA changed outside the pipeline), or an Identity Protection
high-risk user that holds or is eligible for an admin role.

## 1. Contain

1. Confirm with the admin out-of-band (phone, not Teams or email).
2. If not them:
   - Revoke sessions: `Revoke-MgUserSignInSession -UserId <upn>`
   - Disable the account: `Update-MgUser -UserId <upn> -AccountEnabled:$false`
   - Remove any **active** PIM activations and eligible assignments for the user
   - Reset the password and remove MFA methods that were registered during the incident window
3. If Conditional Access or role assignments were changed, re-apply Terraform from `main`
   (CA and PIM are code; the repo is the source of truth).

## 2. Scope

```kql
let user = "<upn>";
union
  (SigninLogs | where UserPrincipalName =~ user | project TimeGenerated, Source = "SignIn", Detail = strcat(AppDisplayName, " from ", IPAddress, " result ", ResultType)),
  (AuditLogs | where tostring(InitiatedBy.user.userPrincipalName) =~ user | project TimeGenerated, Source = "Audit", Detail = OperationName)
| where TimeGenerated > ago(14d)
| order by TimeGenerated asc
```

Look for: new MFA methods, consent grants, app credentials added, role assignments, CA policy edits,
mailbox rules, and approvals of agent actions in `AgentAuthz_CL` (`EventType == "ApprovalGranted" and Actor == ...`).

## 3. Recover

1. Re-enable the account only after a fresh Temporary Access Pass registration of a FIDO2 key.
2. Restore PIM eligibility through Terraform.
3. Record the incident and check whether CA003 (phishing-resistant MFA for admins) was enforced for this user.
