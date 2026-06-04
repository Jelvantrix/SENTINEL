import React from "react";
const baselines = [
  { name: "Process Behavior", models: 847, anomalies: 12, drift: "stable", coverage: 94 },
  { name: "Network Traffic", models: 1240, anomalies: 23, drift: "increasing", coverage: 87 },
  { name: "Authentication", models: 342, anomalies: 5, drift: "stable", coverage: 96 },
  { name: "File Operations", models: 2100, anomalies: 8, drift: "decreasing", coverage: 91 },
  { name: "DNS Queries", models: 560, anomalies: 18, drift: "increasing", coverage: 82 },
];
export const BaselineView: React.FC = () => (
  <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
    <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
      <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Baseline & Analytics</div>
      <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Behavioral analysis, anomaly detection, adaptive learning, drift tracking</div>
    </div>
    <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: "var(--s-4)" }}>
        {baselines.map(b => (
          <div key={b.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-5)" }}>
            <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-3)" }}>{b.name}</div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "var(--s-3)" }}>
              <div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Models</div><div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, fontFamily: "var(--s-font-mono)" }}>{b.models.toLocaleString()}</div></div>
              <div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Anomalies</div><div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: b.anomalies > 15 ? "var(--s-critical)" : b.anomalies > 8 ? "var(--s-medium)" : "var(--s-low)" }}>{b.anomalies}</div></div>
              <div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Drift</div><div style={{ fontSize: "var(--s-text-sm)", fontWeight: 600, color: b.drift === "increasing" ? "var(--s-high)" : b.drift === "decreasing" ? "var(--s-low)" : "var(--s-text-primary)", textTransform: "capitalize" }}>{b.drift}</div></div>
              <div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Coverage</div><div style={{ fontSize: "var(--s-text-sm)", fontWeight: 600, color: b.coverage > 90 ? "var(--s-low)" : "var(--s-medium)" }}>{b.coverage}%</div></div>
            </div>
          </div>
        ))}
      </div>
    </div>
  </div>
);
