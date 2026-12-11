import type { CaPolicy, PrivilegedAccess, RoleRow } from "../types";
import { Badge, Card, Empty } from "./ui";

const STATE_TONE: Record<string, string> = { On: "good", "Report-only": "medium", Off: "muted" };

export function ConditionalAccessView({ policies }: { policies: CaPolicy[] }) {
  return (
    <Card title={`Conditional Access (${policies.length} policies)`}>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Policy</th>
              <th>State</th>
              <th>Applies to</th>
              <th>When</th>
              <th>Then</th>
              <th>Break-glass excluded</th>
            </tr>
          </thead>
          <tbody>
            {policies.map((p) => (
              <tr key={p.id}>
                <td className="strong">{p.name}</td>
                <td>
                  <Badge tone={STATE_TONE[p.state] ?? "muted"}>{p.state}</Badge>
                </td>
                <td>{p.target}</td>
                <td>{p.conditions.length ? p.conditions.join(", ") : "always"}</td>
                <td>
                  {p.controls.map((c) => (
                    <Badge key={c} tone={c === "block" ? "high" : "info"}>
                      {c}
                    </Badge>
                  ))}
                </td>
                <td>{p.target.includes("workload") ? "n/a" : p.excludes_break_glass ? "yes" : "no"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function RoleTable({ rows, showEnds }: { rows: RoleRow[]; showEnds?: boolean }) {
  if (!rows.length) return <Empty>None.</Empty>;
  return (
    <table>
      <thead>
        <tr>
          <th>Principal</th>
          <th>Role</th>
          {showEnds && <th>Ends</th>}
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={`${r.principal}-${r.role}-${i}`}>
            <td>
              {r.principal} {r.break_glass && <Badge tone="info">break-glass</Badge>}
            </td>
            <td>{r.role}</td>
            {showEnds && <td>{r.ends ? new Date(r.ends).toLocaleString() : "—"}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function PrivilegedAccessView({ data }: { data: PrivilegedAccess }) {
  const risky = data.standing.filter((r) => !r.break_glass);
  return (
    <div className="grid">
      <Card title="Standing assignments" className="span-6">
        <p className="muted small">
          Permanent, always-on admin rights. Only the two monitored break-glass accounts should appear here.
          {risky.length > 0 && <strong className="text-bad"> {risky.length} should move to PIM.</strong>}
        </p>
        <RoleTable rows={data.standing} />
      </Card>
      <Card title="Active just-in-time" className="span-6">
        <p className="muted small">Roles activated through PIM with approval, justification and an expiry.</p>
        <RoleTable rows={data.active_jit} showEnds />
      </Card>
      <Card title={`PIM eligible (${data.eligible.length})`} className="span-12">
        <RoleTable rows={data.eligible} />
      </Card>
    </div>
  );
}
