# ADR-0002: A deny-by-default broker authorizes every agent tool call

**Status:** accepted

## Context

Giving an agent API permissions directly (for example `User.ReadWrite.All` on Microsoft Graph) makes the
model's output the only thing standing between a prompt injection and a tenant-wide write. Microsoft Graph
permissions are coarse: there is no "reset passwords for this department only".

## Decision

Agents hold no business permissions. Before every tool call an agent asks the broker, presenting its own
workload token. The broker evaluates the agent registry: tool grant, declared arguments with regex/allow-list
constraints, egress allowlist, hourly budget, owner attestation date, and whether the tool needs a human
approval. Approvals are bound to the exact tool and arguments (SHA-256 fingerprint), single use, and
expire after 15 minutes. The service that performs the action trusts only allowed decisions.

## Consequences

- Least privilege is expressed per tool and per argument, not per API.
- All agent intent is logged in one schema (AgentAuthz_CL) whether it was allowed or not, which is what makes
  detections ICP-001 to ICP-003 possible.
- The broker is in the critical path; it is small, stateless apart from short-lived counters, and fails closed.
