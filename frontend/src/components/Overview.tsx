import type { Posture, Severity } from "../types";
import { Badge, Card, Meter, Stat } from "./ui";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function grade(score: number): string {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

function ScoreRing({ score }: { score: number }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - score / 100);
  const tone = score >= 80 ? "good" : score >= 60 ? "warn" : "bad";
  return (
    <svg className="score-ring" viewBox="0 0 128 128" role="img" aria-label={`Identity posture score ${score} of 100`}>
      <circle cx="64" cy="64" r={radius} className="ring-track" />
      <circle
        cx="64"
        cy="64"
        r={radius}
        className={`ring-fill ring-${tone}`}
        strokeDasharray={circumference}
        strokeDashoffset={offset}
        transform="rotate(-90 64 64)"
      />
      <text x="64" y="62" textAnchor="middle" className="ring-score">
        {score}
      </text>
      <text x="64" y="84" textAnchor="middle" className="ring-grade">
        grade {grade(score)}
      </text>
    </svg>
  );
}

export function Overview({ posture }: { posture: Posture }) {
  const m = posture.metrics;
  return (
    <div className="grid">
      <Card title="Identity posture" className="span-4">
        <div className="score-block">
          <ScoreRing score={posture.score} />
          <div className="score-counts">
            {SEVERITIES.map((s) => (
              <div key={s} className="count-row">
                <Badge tone={s}>{s}</Badge>
                <strong>{posture.finding_counts[s]}</strong>
              </div>
            ))}
          </div>
        </div>
        <p className="muted small">
          {posture.tenant.display_name} · snapshot {new Date(posture.tenant.collected_at).toLocaleString()} ·
          source {posture.tenant.source}
        </p>
      </Card>

      <Card title="Controls" className="span-8">
        <div className="controls">
          {posture.controls.map((c) => (
            <Meter key={c.key} label={c.label} value={c.points} max={c.weight} />
          ))}
        </div>
      </Card>

      <Card title="Workforce" className="span-4">
        <div className="stats">
          <Stat label="MFA registered" value={`${m.mfa_registered_pct}%`} tone={Number(m.mfa_registered_pct) >= 98 ? "good" : "warn"} />
          <Stat label="Phishing-resistant" value={`${m.phishing_resistant_pct}%`} />
          <Stat label="High-risk users" value={String(m.high_risk_users)} tone={m.high_risk_users ? "bad" : "good"} />
          <Stat label="Members in scope" value={String(m.users)} />
        </div>
      </Card>

      <Card title="Privileged access" className="span-4">
        <div className="stats">
          <Stat label="Standing admins" value={String(m.privileged_standing)} tone={m.privileged_standing ? "bad" : "good"} hint="excl. break-glass" />
          <Stat label="PIM eligible" value={String(m.privileged_eligible)} tone="good" />
          <Stat label="Global Admin principals" value={String(m.global_admin_principals)} />
          <Stat label="Break-glass accounts" value={String(m.break_glass_accounts)} />
        </div>
      </Card>

      <Card title="AI agent identities" className="span-4">
        <div className="stats">
          <Stat label="Agent identities" value={String(m.agent_identities)} />
          <Stat label="Registered" value={String(m.agents_registered)} tone="good" />
          <Stat label="Over-privileged" value={String(m.agents_overprivileged)} tone={m.agents_overprivileged ? "bad" : "good"} />
          <Stat label="CA policies on" value={String(m.ca_policies_enabled)} hint={`${m.ca_policies_report_only} report-only`} />
        </div>
      </Card>

      <Card title={`Findings (${posture.findings.length})`} className="span-12">
        <ul className="findings">
          {posture.findings.map((f, i) => (
            <li key={`${f.rule}-${f.entity}-${i}`} className="finding">
              <div className="finding-head">
                <Badge tone={f.severity}>{f.severity}</Badge>
                <code>{f.rule}</code>
                <strong>{f.title}</strong>
              </div>
              <p>{f.detail}</p>
              <p className="remediation">
                <span>Fix:</span> {f.remediation}
              </p>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}
