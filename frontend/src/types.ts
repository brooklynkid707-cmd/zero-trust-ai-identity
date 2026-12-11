export type Severity = "critical" | "high" | "medium" | "low";

export interface PublicConfig {
  auth_mode: "dev" | "entra";
  tenant_id: string;
  spa_client_id: string;
  api_scope: string;
  step_up_auth_context: string;
  dev_personas: string[];
}

export interface Me {
  object_id: string;
  display_name: string;
  roles: string[];
  auth_contexts: string[];
  can_admin: boolean;
  stepped_up: boolean;
}

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  entity: string;
  remediation: string;
}

export interface Control {
  key: string;
  label: string;
  weight: number;
  points: number;
}

export interface Posture {
  tenant: { id: string; display_name: string; collected_at: string; source: string };
  score: number;
  metrics: Record<string, number | boolean>;
  controls: Control[];
  finding_counts: Record<Severity, number>;
  findings: Finding[];
}

export interface CaPolicy {
  id: string;
  name: string;
  state: string;
  target: string;
  conditions: string[];
  controls: string[];
  excludes_break_glass: boolean;
}

export interface RoleRow {
  principal: string;
  role: string;
  break_glass?: boolean;
  ends?: string | null;
}

export interface PrivilegedAccess {
  standing: RoleRow[];
  active_jit: RoleRow[];
  eligible: RoleRow[];
}

export interface ArgSpec {
  max_len: number;
  pattern: string | null;
  allow: string[] | null;
}

export interface ToolSpec {
  name: string;
  description: string;
  requires_approval: boolean;
  max_calls_per_hour: number;
  args: Record<string, ArgSpec>;
}

export interface Agent {
  id: string;
  display_name: string;
  description: string;
  owner: string;
  risk_tier: "low" | "medium" | "high";
  review_by: string;
  status: "active" | "suspended" | "disabled" | "attestation_expired";
  suspension: { by: string; reason: string; at: string } | null;
  identity: { client_id: string; display_name: string | null; graph_permissions: string[]; found_in_tenant: boolean };
  egress_allowlist: string[];
  tools: ToolSpec[];
}

export interface UnregisteredAgent {
  display_name: string;
  client_id: string;
  graph_permissions: string[];
}

export interface AgentsResponse {
  registered: Agent[];
  unregistered: UnregisteredAgent[];
}

export interface BrokerEvent {
  TimeGenerated: string;
  EventType: string;
  AgentId?: string;
  Tool?: string;
  Decision?: string;
  Reason?: string;
  Detail?: string;
  Actor?: string;
  TargetHost?: string;
  ApprovalId?: string;
}

export interface Approval {
  approval_id: string;
  agent_id: string;
  tool: string;
  args: Record<string, string>;
  requested_at: string;
  approved_by: string | null;
  status: "pending" | "approved";
}

export interface Decision {
  decision_id: string;
  outcome: "Allow" | "Deny" | "PendingApproval";
  allowed: boolean;
  reason: string;
  detail: string;
  agent_id: string | null;
  tool: string;
  approval_id: string | null;
  timestamp: string;
}
