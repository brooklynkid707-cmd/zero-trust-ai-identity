# ADR-0004: Just-in-time admin through PIM; break-glass is the only standing access

**Status:** accepted

## Context

Permanent admin role assignments turn every phished admin session into a tenant compromise.

## Decision

- All privileged directory roles are granted as PIM eligible assignments to role-assignable groups.
- Activation: maximum 4 hours, justification required, authentication context c1. Tier 0 roles
  (Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator) also need approval.
- Two cloud-only break-glass accounts keep standing Global Administrator, use FIDO2 keys stored offline,
  are excluded from every Conditional Access policy, and raise an incident on any sign-in (ICP-009).
- Global Administrator stays below five principals including break-glass (posture rule PIM-002).

## Consequences

- Admins activate roles a few times a day; the 4-hour window keeps that tolerable.
- Any assignment made outside PIM is detected within 15 minutes (ICP-006) and shows up as PIM-001 in the posture report.
