import type { ReactNode } from "react";

export function Card(props: { title?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${props.className ?? ""}`}>
      {(props.title || props.action) && (
        <header className="card-head">
          {props.title && <h2>{props.title}</h2>}
          {props.action}
        </header>
      )}
      {props.children}
    </section>
  );
}

export function Badge(props: { tone: string; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${props.tone}`} title={props.title}>
      {props.children}
    </span>
  );
}

export function Stat(props: { label: string; value: ReactNode; hint?: string; tone?: string }) {
  return (
    <div className={`stat ${props.tone ? `stat-${props.tone}` : ""}`}>
      <div className="stat-value">{props.value}</div>
      <div className="stat-label">{props.label}</div>
      {props.hint && <div className="stat-hint">{props.hint}</div>}
    </div>
  );
}

export function Empty(props: { children: ReactNode }) {
  return <p className="empty">{props.children}</p>;
}

export function Meter(props: { value: number; max: number; label: string }) {
  const pct = props.max ? Math.round((100 * props.value) / props.max) : 0;
  const tone = pct >= 90 ? "good" : pct >= 60 ? "warn" : "bad";
  return (
    <div className="meter" role="meter" aria-valuenow={props.value} aria-valuemin={0} aria-valuemax={props.max} aria-label={props.label}>
      <div className="meter-row">
        <span>{props.label}</span>
        <span className="meter-num">
          {props.value} / {props.max}
        </span>
      </div>
      <div className="meter-track">
        <div className={`meter-fill meter-${tone}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
