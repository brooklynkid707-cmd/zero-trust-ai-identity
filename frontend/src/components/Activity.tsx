import { useMemo, useState } from "react";

import { callBrokerAsAgent } from "../api";
import type { Agent, Approval, BrokerEvent, Decision } from "../types";
import { Badge, Card, Empty, formatTime } from "./ui";

interface Scenario {
  label: string;
  agent: string;
  payload: { tool: string; args: Record<string, string>; target_host?: string };
}

const SCENARIOS: Scenario[] = [
  {
    label: "Helpdesk looks up a user",
    agent: "helpdesk-copilot",
    payload: { tool: "directory.user.read", args: { upn: "morgan.murphy@fabrikam.example" }, target_host: "graph.microsoft.com" },
  },
  {
    label: "Prompt-injected lookup of an outside account",
    agent: "helpdesk-copilot",
    payload: { tool: "directory.user.read", args: { upn: "ceo@attacker.example" }, target_host: "graph.microsoft.com" },
  },
  {
    label: "Helpdesk resets a password (needs approval)",
    agent: "helpdesk-copilot",
    payload: { tool: "user.password_reset", args: { upn: "noel.ortega@fabrikam.example" }, target_host: "graph.microsoft.com" },
  },
  {
    label: "Finance RAG searches its library",
    agent: "finance-rag-agent",
    payload: { tool: "sharepoint.search", args: { query: "travel expense policy", site: "finance-policies" }, target_host: "fabrikam.sharepoint.com" },
  },
  {
    label: "Finance RAG tries to exfiltrate to a paste site",
    agent: "finance-rag-agent",
    payload: { tool: "sharepoint.search", args: { query: "vendor bank details", site: "finance-policies" }, target_host: "paste.example.net" },
  },
  {
    label: "SecOps agent isolates a device (needs approval)",
    agent: "secops-triage-agent",
    payload: {
      tool: "defender.device.isolate",
      args: { device_id: "5c2f0e9d1b7a4c3e8f6d2a1b0c9e8d7f6a5b4c3d", comment: "Ransom note dropped on FAB-LT-0142" },
      target_host: "api.securitycenter.microsoft.com",
    },
  },
  {
    label: "Legal agent with overdue attestation",
    agent: "legal-research-agent",
    payload: { tool: "sharepoint.search", args: { query: "master services agreement", site: "contracts" }, target_host: "fabrikam.sharepoint.com" },
  },
  {
    label: "Unregistered shadow agent sends mail",
    agent: "shadow",
    payload: { tool: "mail.send", args: { to: "list@partner.example" }, target_host: "graph.microsoft.com" },
  },
];

const OUTCOME_TONE: Record<string, string> = { Allow: "good", Deny: "critical", PendingApproval: "medium" };

interface Props {
  agents: Agent[];
  events: BrokerEvent[];
  approvals: Approval[];
  canAdmin: boolean;
  devMode: boolean;
  onApprove: (approvalId: string) => void;
  onActivity: () => void;
}

export function ActivityView({ agents, events, approvals, canAdmin, devMode, onApprove, onActivity }: Props) {
  const [scenarioIndex, setScenarioIndex] = useState(0);
  const [payloadText, setPayloadText] = useState(JSON.stringify(SCENARIOS[0].payload, null, 2));
  const [agentId, setAgentId] = useState(SCENARIOS[0].agent);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const agentOptions = useMemo(
    () => [...agents.map((a) => ({ id: a.id, label: a.display_name })), { id: "shadow", label: "Shadow identity (unregistered)" }],
    [agents],
  );

  function pickScenario(index: number) {
    const s = SCENARIOS[index];
    setScenarioIndex(index);
    setAgentId(s.agent);
    setPayloadText(JSON.stringify(s.payload, null, 2));
    setDecision(null);
    setError(null);
  }

  async function send(extra: Record<string, string> = {}) {
    setBusy(true);
    setError(null);
    try {
      const payload = { ...(JSON.parse(payloadText) as Record<string, unknown>), ...extra };
      setDecision(await callBrokerAsAgent<Decision>(agentId, payload));
      onActivity();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const approvedForRetry =
    decision?.outcome === "PendingApproval" &&
    approvals.some((a) => a.approval_id === decision.approval_id && a.status === "approved");

  return (
    <div className="grid">
      {devMode && (
        <Card title="Agent simulator" className="span-6">
          <p className="muted small">
            Sends a tool request to the broker with the selected agent's own workload-identity token, exactly as a deployed
            agent would before calling a business system.
          </p>
          <label className="field">
            Scenario
            <select value={scenarioIndex} onChange={(e) => pickScenario(Number(e.target.value))}>
              {SCENARIOS.map((s, i) => (
                <option key={s.label} value={i}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Calling identity
            <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
              {agentOptions.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Request
            <textarea rows={8} spellCheck={false} value={payloadText} onChange={(e) => setPayloadText(e.target.value)} />
          </label>
          <div className="row">
            <button className="btn btn-primary" disabled={busy} onClick={() => send()}>
              Send to broker
            </button>
            {approvedForRetry && decision?.approval_id && (
              <button className="btn" disabled={busy} onClick={() => send({ approval_id: decision.approval_id ?? "" })}>
                Retry with approval
              </button>
            )}
          </div>
          {error && <p className="text-bad small">{error}</p>}
          {decision && (
            <div className={`decision decision-${OUTCOME_TONE[decision.outcome]}`}>
              <Badge tone={OUTCOME_TONE[decision.outcome]}>{decision.outcome}</Badge>
              <code>{decision.reason}</code>
              <p className="small">{decision.detail}</p>
              {decision.outcome === "PendingApproval" && !approvedForRetry && (
                <p className="small muted">Waiting for an Identity Admin to approve it in the queue →</p>
              )}
            </div>
          )}
        </Card>
      )}

      <Card title={`Approval queue (${approvals.length})`} className={devMode ? "span-6" : "span-12"}>
        {approvals.length === 0 ? (
          <Empty>No agent actions are waiting for a human.</Empty>
        ) : (
          <ul className="approvals">
            {approvals.map((a) => (
              <li key={a.approval_id}>
                <div>
                  <strong>{a.agent_id}</strong> wants <code>{a.tool}</code>
                </div>
                <div className="muted small">
                  {Object.entries(a.args)
                    .map(([k, v]) => `${k}=${v}`)
                    .join("  ")}
                </div>
                <div className="row">
                  <span className="muted small">requested {formatTime(a.requested_at)}</span>
                  {a.status === "approved" ? (
                    <Badge tone="good">approved by {a.approved_by}</Badge>
                  ) : canAdmin ? (
                    <button className="btn btn-primary" onClick={() => onApprove(a.approval_id)}>
                      Approve (step-up)
                    </button>
                  ) : (
                    <Badge tone="muted">admin approval required</Badge>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Card title="Broker events" className="span-12">
        <p className="muted small">The same records stream to Microsoft Sentinel (AgentAuthz_CL) for the detections in /detections.</p>
        {events.length === 0 ? (
          <Empty>No agent activity yet. Run a scenario in the simulator.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Agent</th>
                  <th>Tool</th>
                  <th>Outcome</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e, i) => (
                  <tr key={`${e.TimeGenerated}-${i}`}>
                    <td className="nowrap">{formatTime(e.TimeGenerated)}</td>
                    <td>{e.EventType}</td>
                    <td>{e.AgentId || <span className="text-bad">unregistered</span>}</td>
                    <td>
                      <code>{e.Tool ?? ""}</code>
                    </td>
                    <td>{e.Decision ? <Badge tone={OUTCOME_TONE[e.Decision]}>{e.Decision}</Badge> : e.Actor}</td>
                    <td className="small">{e.Decision ? `${e.Reason ?? ""}: ${e.Detail ?? ""}` : (e.Reason ?? "")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
