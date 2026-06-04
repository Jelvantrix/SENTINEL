import React, { useState } from "react";

interface Action {
  id: string;
  type: string;
  target: string;
  status: "pending" | "approved" | "active" | "rolled_back";
  requestedBy: string;
  time: string;
  severity: string;
}

const defaultActions: Action[] = [
  { id: "ACT-001", type: "Network Isolation", target: "SENTINEL-NODE-01", status: "approved", requestedBy: "system", time: new Date().toLocaleTimeString(), severity: "critical" },
  { id: "ACT-002", type: "Process Termination", target: "suspicious_proc (PID 4892)", status: "pending", requestedBy: "system", time: new Date().toLocaleTimeString(), severity: "high" },
  { id: "ACT-003", type: "Firewall Block", target: "45.33.32.156", status: "active", requestedBy: "system", time: new Date().toLocaleTimeString(), severity: "high" },
  { id: "ACT-004", type: "DNS Blackhole", target: "malware-c2.example.cc", status: "active", requestedBy: "system", time: new Date().toLocaleTimeString(), severity: "medium" },
];

const statusStyle: Record<string, { bg: string; color: string }> = {
  pending: { bg: "var(--s-medium-bg)", color: "var(--s-medium)" },
  approved: { bg: "var(--s-info-bg)", color: "var(--s-info)" },
  active: { bg: "var(--s-low-bg)", color: "var(--s-low)" },
  rolled_back: { bg: "var(--s-bg-badge)", color: "var(--s-text-muted)" },
};

export const ResponseView: React.FC = () => {
  const [tab, setTab] = useState("containment");
  const [actions, setActions] = useState<Action[]>(defaultActions);

  const approveAction = (id: string) => {
    setActions(prev => prev.map(a => a.id === id ? { ...a, status: "active" as const } : a));
  };

  const rollbackAction = (id: string) => {
    setActions(prev => prev.map(a => a.id === id ? { ...a, status: "rolled_back" as const } : a));
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Incident Response</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Containment, quarantine, rollback, and hardening &mdash; {actions.filter(a => a.status === "pending").length} pending approval</div>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["containment", "quarantine", "rollback", "hardening"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>{t}</button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-4) var(--s-5)" }}>
        {tab === "containment" && <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
          {actions.map(a => (
            <div key={a.id} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "var(--s-3)" }}>
                <div style={{ width: 4, height: 40, borderRadius: 2, background: a.severity === "critical" ? "var(--s-critical)" : a.severity === "high" ? "var(--s-high)" : "var(--s-medium)" }} />
                <div>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{a.type}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Target: {a.target} &mdash; By: {a.requestedBy} &mdash; {a.time}</div>
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "var(--s-2)" }}>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: statusStyle[a.status]?.bg, color: statusStyle[a.status]?.color, textTransform: "uppercase" }}>{a.status.replace("_", " ")}</span>
                {a.status === "pending" && <button onClick={() => approveAction(a.id)} style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 600, background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", cursor: "pointer", border: "none" }}>Approve</button>}
                {a.status === "active" && <button onClick={() => rollbackAction(a.id)} style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: "var(--s-text-secondary)", cursor: "pointer" }}>Rollback</button>}
              </div>
            </div>
          ))}
        </div>}
        {tab === "quarantine" && (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
            <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u229E"}</div>
            <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>Quarantine Queue Empty</div>
            <div style={{ fontSize: "var(--s-text-sm)" }}>No files, registry keys, or services are quarantined</div>
          </div>
        )}
        {tab === "rollback" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
            {actions.filter(a => a.status === "rolled_back").length === 0 ? (
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
                <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u21BB"}</div>
                <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>No rollbacks</div>
                <div style={{ fontSize: "var(--s-text-sm)" }}>Rollback active containment actions from the Containment tab</div>
              </div>
            ) : actions.filter(a => a.status === "rolled_back").map(a => (
              <div key={a.id} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div><div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{a.type}</div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Target: {a.target} &mdash; Rolled back</div></div>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "var(--s-bg-badge)", color: "var(--s-text-muted)", textTransform: "uppercase" }}>Rolled Back</span>
              </div>
            ))}
          </div>
        )}
        {tab === "hardening" && (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: "var(--s-3)" }}>
            {["Disable unnecessary services", "Apply latest security patches", "Enforce password policy", "Enable audit logging", "Restrict network access", "Update firewall rules"].map(h => (
              <div key={h} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: "var(--s-text-sm)", fontWeight: 500, color: "var(--s-text-heading)" }}>{h}</span>
                <button style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: "var(--s-text-secondary)", cursor: "pointer" }}>Apply</button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
