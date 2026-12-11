import { useCallback, useEffect, useRef, useState } from "react";

import { Api, ApiError, StepUpRequired } from "./api";
import { createAuth, type AuthClient } from "./auth";
import { ConditionalAccessView, PrivilegedAccessView } from "./components/AccessViews";
import { ActivityView } from "./components/Activity";
import { AgentsView } from "./components/Agents";
import { Overview } from "./components/Overview";
import { StepUpDialog } from "./components/StepUpDialog";
import type {
  AgentsResponse,
  Approval,
  BrokerEvent,
  CaPolicy,
  Me,
  Posture,
  PrivilegedAccess,
  PublicConfig,
} from "./types";

type Tab = "overview" | "conditional-access" | "privileged" | "agents" | "activity";

const TABS: { id: Tab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "conditional-access", label: "Conditional Access" },
  { id: "privileged", label: "Privileged Access" },
  { id: "agents", label: "AI Agents" },
  { id: "activity", label: "Broker Activity" },
];

const PERSONA_LABEL: Record<string, string> = {
  analyst: "SOC Analyst (read-only)",
  admin: "Identity Admin",
};

interface DashboardData {
  posture: Posture;
  policies: CaPolicy[];
  privileged: PrivilegedAccess;
  agents: AgentsResponse;
}

interface PendingStepUp {
  claims: string;
  action: string;
  run: (claims: string) => Promise<void>;
}

export function App() {
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [auth, setAuth] = useState<AuthClient | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [data, setData] = useState<DashboardData | null>(null);
  const [events, setEvents] = useState<BrokerEvent[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [tab, setTab] = useState<Tab>("overview");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState<PendingStepUp | null>(null);
  const apiRef = useRef<Api | null>(null);

  useEffect(() => {
    fetch("/api/config")
      .then((r) => r.json() as Promise<PublicConfig>)
      .then(async (cfg) => {
        setConfig(cfg);
        setAuth(await createAuth(cfg));
      })
      .catch(() => setError("The API is not reachable. Start the backend on port 8000."));
  }, []);

  const loadActivity = useCallback(async () => {
    const api = apiRef.current;
    if (!api) return;
    const [ev, ap] = await Promise.all([
      api.get<{ events: BrokerEvent[] }>("/api/agents/events?limit=60"),
      api.get<{ approvals: Approval[] }>("/api/approvals"),
    ]);
    setEvents(ev.events);
    setApprovals(ap.approvals);
  }, []);

  const loadAll = useCallback(async () => {
    const api = apiRef.current;
    if (!api) return;
    try {
      const [who, posture, ca, privileged, agents] = await Promise.all([
        api.get<Me>("/api/me"),
        api.get<Posture>("/api/posture"),
        api.get<{ policies: CaPolicy[] }>("/api/conditional-access"),
        api.get<PrivilegedAccess>("/api/privileged-access"),
        api.get<AgentsResponse>("/api/agents"),
      ]);
      setMe(who);
      setData({ posture, policies: ca.policies, privileged, agents });
      await loadActivity();
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    }
  }, [loadActivity]);

  useEffect(() => {
    if (auth?.signedIn()) {
      apiRef.current = new Api(auth);
      void loadAll();
    }
  }, [auth, loadAll]);

  useEffect(() => {
    if (tab !== "activity" || !me) return;
    const timer = window.setInterval(() => void loadActivity().catch(() => undefined), 4000);
    return () => window.clearInterval(timer);
  }, [tab, me, loadActivity]);

  async function signIn(persona?: string) {
    if (!auth) return;
    await auth.signIn(persona);
    apiRef.current = new Api(auth);
    await loadAll();
  }

  async function signOut() {
    await auth?.signOut();
    setMe(null);
    setData(null);
  }

  /** Run a privileged call; if the API demands step-up, ask the user, then retry with the claims challenge. */
  async function privileged(action: string, call: (claims?: string) => Promise<void>) {
    try {
      await call();
      await loadAll();
    } catch (e) {
      if (e instanceof StepUpRequired) {
        setStepUp({ claims: e.claims, action, run: call });
      } else {
        setError(e instanceof Error ? e.message : String(e));
      }
    }
  }

  async function confirmStepUp() {
    const pending = stepUp;
    setStepUp(null);
    if (!pending) return;
    try {
      await pending.run(pending.claims);
      setNotice(`${pending.action} completed with step-up authentication.`);
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  const api = () => {
    if (!apiRef.current) throw new Error("not signed in");
    return apiRef.current;
  };

  const suspend = (agentId: string) =>
    privileged(`Suspend ${agentId}`, async (claims) => {
      await api().post(`/api/agents/${agentId}/suspend`, { reason: "Suspended from the control plane" }, claims);
    });
  const resume = (agentId: string) =>
    privileged(`Resume ${agentId}`, async (claims) => {
      await api().post(`/api/agents/${agentId}/resume`, {}, claims);
    });
  const approve = (approvalId: string) =>
    privileged("Approve agent action", async (claims) => {
      await api().post(`/api/approvals/${approvalId}/approve`, {}, claims);
    });

  if (!config || !auth) {
    return <div className="center">{error ?? "Loading…"}</div>;
  }

  if (!auth.signedIn() || !me) {
    return (
      <main className="signin">
        <div className="signin-card">
          <img src="/shield.svg" alt="" width={48} height={48} />
          <h1>Identity Control Plane</h1>
          <p className="muted">Zero Trust identity posture and AI-agent authorization for Microsoft Entra ID.</p>
          {error && <p className="text-bad small">{error}</p>}
          {config.auth_mode === "entra" ? (
            <button className="btn btn-primary" onClick={() => void signIn()}>
              Sign in with Microsoft
            </button>
          ) : (
            <>
              <p className="small muted">Development mode · choose a persona</p>
              {config.dev_personas.map((p) => (
                <button key={p} className="btn btn-primary block" onClick={() => void signIn(p)}>
                  {PERSONA_LABEL[p] ?? p}
                </button>
              ))}
            </>
          )}
        </div>
      </main>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <img src="/shield.svg" alt="" width={26} height={26} />
          <span>Identity Control Plane</span>
          {config.auth_mode === "dev" && <span className="badge badge-medium">dev mode</span>}
        </div>
        <nav className="tabs" aria-label="Sections">
          {TABS.map((t) => (
            <button key={t.id} className={`tab ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>
              {t.label}
              {t.id === "activity" && approvals.some((a) => a.status === "pending") && <span className="dot" />}
            </button>
          ))}
        </nav>
        <div className="user">
          <span title={me.roles.join(", ")}>{me.display_name}</span>
          {me.stepped_up && <span className="badge badge-good">step-up</span>}
          <button className="btn btn-ghost" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </header>

      <main className="content">
        {error && (
          <div className="banner banner-bad" role="alert">
            {error} <button className="link" onClick={() => setError(null)}>dismiss</button>
          </div>
        )}
        {notice && (
          <div className="banner banner-good" role="status">
            {notice} <button className="link" onClick={() => setNotice(null)}>dismiss</button>
          </div>
        )}
        {!data ? (
          <div className="center">Loading tenant snapshot…</div>
        ) : (
          <>
            {tab === "overview" && <Overview posture={data.posture} />}
            {tab === "conditional-access" && <ConditionalAccessView policies={data.policies} />}
            {tab === "privileged" && <PrivilegedAccessView data={data.privileged} />}
            {tab === "agents" && (
              <AgentsView
                data={data.agents}
                canAdmin={me.can_admin}
                onSuspend={(id) => void suspend(id)}
                onResume={(id) => void resume(id)}
              />
            )}
            {tab === "activity" && (
              <ActivityView
                agents={data.agents.registered}
                events={events}
                approvals={approvals}
                canAdmin={me.can_admin}
                devMode={config.auth_mode === "dev"}
                onApprove={(id) => void approve(id)}
                onActivity={() => void loadAll()}
              />
            )}
          </>
        )}
      </main>

      <StepUpDialog
        open={stepUp !== null}
        context={config.step_up_auth_context}
        action={stepUp?.action ?? ""}
        mode={config.auth_mode}
        onConfirm={() => void confirmStepUp()}
        onCancel={() => setStepUp(null)}
      />
    </div>
  );
}
