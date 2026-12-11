import type { Agent, AgentsResponse } from "../types";
import { Badge, Card, Empty } from "./ui";

const STATUS_TONE: Record<Agent["status"], string> = {
  active: "good",
  suspended: "critical",
  disabled: "muted",
  attestation_expired: "medium",
};
const RISK_TONE: Record<Agent["risk_tier"], string> = { low: "info", medium: "medium", high: "high" };

interface Props {
  data: AgentsResponse;
  canAdmin: boolean;
  onSuspend: (agentId: string) => void;
  onResume: (agentId: string) => void;
}

function AgentCard({ agent, canAdmin, onSuspend, onResume }: { agent: Agent } & Omit<Props, "data">) {
  return (
    <article className="agent">
      <header className="agent-head">
        <div>
          <h3>{agent.display_name}</h3>
          <code className="muted small">{agent.id}</code>
        </div>
        <div className="agent-badges">
          <Badge tone={RISK_TONE[agent.risk_tier]}>{agent.risk_tier} risk</Badge>
          <Badge tone={STATUS_TONE[agent.status]}>{agent.status.replace("_", " ")}</Badge>
        </div>
      </header>
      <p className="small">{agent.description}</p>
      {agent.suspension && (
        <p className="small text-bad">
          Suspended by {agent.suspension.by}: {agent.suspension.reason}
        </p>
      )}
      <dl className="agent-meta">
        <dt>Owner</dt>
        <dd>{agent.owner}</dd>
        <dt>Identity</dt>
        <dd>
          <code>{agent.identity.display_name ?? "not found in tenant"}</code>
        </dd>
        <dt>Graph permissions</dt>
        <dd>{agent.identity.graph_permissions.length ? agent.identity.graph_permissions.join(", ") : "none"}</dd>
        <dt>Egress</dt>
        <dd>{agent.egress_allowlist.join(", ")}</dd>
        <dt>Review by</dt>
        <dd>{agent.review_by}</dd>
      </dl>
      <ul className="tools">
        {agent.tools.map((tool) => (
          <li key={tool.name}>
            <code>{tool.name}</code>
            {tool.requires_approval && <Badge tone="medium">human approval</Badge>}
            <span className="muted small"> {tool.max_calls_per_hour}/h</span>
            <div className="muted small">
              args: {Object.keys(tool.args).length ? Object.keys(tool.args).join(", ") : "none"}
            </div>
          </li>
        ))}
      </ul>
      {canAdmin && (
        <footer className="agent-actions">
          {agent.status === "suspended" ? (
            <button className="btn" onClick={() => onResume(agent.id)}>
              Resume agent
            </button>
          ) : (
            <button className="btn btn-danger" onClick={() => onSuspend(agent.id)}>
              Suspend agent
            </button>
          )}
        </footer>
      )}
    </article>
  );
}

export function AgentsView({ data, canAdmin, onSuspend, onResume }: Props) {
  return (
    <div className="stack">
      <Card title={`Unregistered agent identities (${data.unregistered.length})`}>
        {data.unregistered.length === 0 ? (
          <Empty>Every agent identity in the tenant is in the registry.</Empty>
        ) : (
          <ul className="shadow-list">
            {data.unregistered.map((u) => (
              <li key={u.client_id}>
                <Badge tone="critical">shadow agent</Badge> <code>{u.display_name}</code>
                <span className="muted small"> client {u.client_id}</span>
                {u.graph_permissions.length > 0 && (
                  <div className="small text-bad">Graph permissions: {u.graph_permissions.join(", ")}</div>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <div className="agents">
        {data.registered.map((agent) => (
          <AgentCard key={agent.id} agent={agent} canAdmin={canAdmin} onSuspend={onSuspend} onResume={onResume} />
        ))}
      </div>
    </div>
  );
}
