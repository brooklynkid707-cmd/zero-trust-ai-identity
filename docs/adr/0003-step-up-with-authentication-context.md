# ADR-0003: Step-up uses Conditional Access authentication context, not app-side MFA

**Status:** accepted

## Context

Approving an agent action or suspending an agent should require a fresh, strong authentication even if the
admin signed in an hour ago. Building MFA prompts into the app would duplicate what Entra ID already does,
and would not show up in sign-in logs or be governed by the same policies.

## Decision

Privileged endpoints require the `acrs` claim to contain `c1`. When it is missing the API returns
`401 insufficient_claims` with the standard base64 claims challenge. MSAL re-acquires a token with those
claims and Conditional Access policy CA008 (phishing-resistant MFA, sign-in frequency every time) decides
what the user must do. PIM role activation uses the same context, so the bar is identical everywhere.

## Consequences

- One policy governs every privileged action; changing the requirement is a CA change, not a code change.
- Step-up events appear in Entra sign-in logs with the authentication context.
- In development mode the local token issuer simulates the stepped-up token so the flow can be tested without a tenant.
