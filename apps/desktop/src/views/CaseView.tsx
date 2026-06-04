import React, { useState } from "react";

const mockCases = [
  { id: "CASE-001", title: "PowerShell Attack Chain - SENTINEL-NODE-01", status: "active", priority: "critical", assignee: "operator-1", created: "Today 14:25", events: 47, evidence: 6, findings: 4 },
  { id: "CASE-002", title: "Lateral Movement Investigation", status: "active", priority: "high", assignee: "operator-2", created: "Today 12:00", events: 23, evidence: 3, findings: 2 },
  { id: "CASE-003", title: "DNS Tunneling Detection", status: "investigating", priority: "high", assignee: "operator-1", created: "Yesterday", events: 89, evidence: 2, findings: 1 },
  { id: "CASE-004", title: "Brute Force Campaign", status: "resolved", priority: "medium", assignee: "operator-2", created: "3 days ago", events: 156, evidence: 1, findings: 3 },
];

const statusStyle: Record<string, { bg: string; color: string }> = {
  active: { bg: "var(--s-critical-bg)", color: "var(--s-critical)" },
  investigating: { bg: "var(--s-medium-bg)", color: "var(--s-medium)" },
  resolved: { bg: "var(--s-low-bg)", color: "var(--s-low)" },
};

export const CaseView: React.FC = () => {
  const [selectedCase, setSelectedCase] = useState<string | null>(null);
  const [tab, setTab] = useState("overview");

  const active = selectedCase ? mockCases.find(c => c.id === selectedCase) : null;

  return (
    <div style={{ height: "100%", display: "flex" }} className="animate-fade-in">
      <div style={{ width: 360, borderRight: "1px solid var(--s-border)", display: "flex", flexDirection: "column", overflow: "hidden" }}>
        <div style={{ padding: "var(--s-4)", borderBottom: "1px solid var(--s-border)", display: "flex", justifyContent: "space-between", alignItems: "center", background: "var(--s-bg-panel)" }}>
          <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 700, color: "var(--s-text-heading)" }}>Cases</div>
          <button style={{ padding: "var(--s-1_5) var(--s-3)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-xs)" }}>+ New</button>
        </div>
        <div style={{ flex: 1, overflow: "auto" }}>
          {mockCases.map(c => (
            <div key={c.id} onClick={() => setSelectedCase(c.id)} style={{ padding: "var(--s-3) var(--s-4)", borderBottom: "1px solid var(--s-border-subtle)", cursor: "pointer", background: selectedCase === c.id ? "var(--s-bg-selected)" : "transparent", borderLeft: selectedCase === c.id ? "2px solid var(--s-accent)" : "2px solid transparent", transition: "all 0.1s" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "var(--s-1)" }}>
                <span style={{ fontSize: "var(--s-text-sm)", fontWeight: 600, color: "var(--s-text-heading)" }}>{c.title}</span>
              </div>
              <div style={{ display: "flex", gap: "var(--s-2)", alignItems: "center", fontSize: "var(--s-text-xs)" }}>
                <span style={{ fontFamily: "var(--s-font-mono)", color: "var(--s-text-muted)" }}>{c.id}</span>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "1px 6px", borderRadius: "var(--s-radius-full)", background: statusStyle[c.status]?.bg, color: statusStyle[c.status]?.color, textTransform: "uppercase" }}>{c.status}</span>
                <span style={{ color: "var(--s-text-muted)" }}>{c.created}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {active ? (
          <>
            <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
              <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 700, color: "var(--s-text-heading)" }}>{active.title}</div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)", display: "flex", gap: "var(--s-3)" }}>
                <span>{active.id}</span><span>Assignee: {active.assignee}</span><span>{active.events} events</span><span>{active.evidence} evidence</span><span>{active.findings} findings</span>
              </div>
            </div>
            <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
              {["overview", "events", "evidence", "findings", "timeline", "notes"].map(t => (
                <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>{t}</button>
              ))}
            </div>
            <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "var(--s-4)", marginBottom: "var(--s-5)" }}>
                <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                  <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{active.events}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Events</div>
                </div>
                <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                  <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{active.evidence}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Evidence</div>
                </div>
                <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                  <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{active.findings}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Findings</div>
                </div>
              </div>
            </div>
          </>
        ) : (
          <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "var(--s-text-muted)" }}>
            <div style={{ fontSize: 48, opacity: 0.3, marginBottom: "var(--s-3)" }}>{"\u25A3"}</div>
            <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 500 }}>Select a case to investigate</div>
            <div style={{ fontSize: "var(--s-text-sm)", marginTop: "var(--s-1)" }}>Or create a new case to begin</div>
          </div>
        )}
      </div>
    </div>
  );
};
