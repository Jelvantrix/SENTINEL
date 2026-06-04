import React, { useState } from "react";
import { useUiStore } from "../store/ui";

const mockAlerts = [
  { id: "ALT-001", rule: "Encoded PowerShell Execution", severity: "critical", score: 9.5, source: "SENTINEL-NODE-01", mitre: "T1059.001", time: "14:23:02", status: "new", assignee: null },
  { id: "ALT-002", rule: "Lateral Movement via PsExec", severity: "critical", score: 9.2, source: "SENTINEL-MONITOR", mitre: "T1570", time: "14:22:30", status: "new", assignee: null },
  { id: "ALT-003", rule: "DNS Tunneling Detected", severity: "high", score: 8.1, source: "SENTINEL-NODE-01", mitre: "T1071.004", time: "14:21:58", status: "investigating", assignee: "operator-1" },
  { id: "ALT-004", rule: "Credential Dumping (LSASS)", severity: "high", score: 8.5, source: "SENTINEL-SCANNER", mitre: "T1003.001", time: "14:21:15", status: "new", assignee: null },
  { id: "ALT-005", rule: "Data Exfiltration - Large Transfer", severity: "high", score: 7.8, source: "SENTINEL-NODE-01", mitre: "T1048", time: "14:20:45", status: "investigating", assignee: "operator-2" },
  { id: "ALT-006", rule: "Persistence via Registry Run Key", severity: "medium", score: 6.5, source: "SENTINEL-NODE-01", mitre: "T1547.001", time: "14:20:30", status: "new", assignee: null },
  { id: "ALT-007", rule: "Brute Force Authentication", severity: "medium", score: 5.8, source: "SENTINEL-MONITOR", mitre: "T1110.001", time: "14:22:41", status: "resolved", assignee: "operator-1" },
  { id: "ALT-008", rule: "Honeypot SSH Connection", severity: "info", score: 3.0, source: "HONEYPOT-SSH", mitre: "T1133", time: "14:21:42", status: "new", assignee: null },
];

const sevColor: Record<string, string> = { critical: "var(--s-critical)", high: "var(--s-high)", medium: "var(--s-medium)", low: "var(--s-low)", info: "var(--s-info)" };
const statusColor: Record<string, string> = { new: "var(--s-critical)", investigating: "var(--s-warning)", resolved: "var(--s-success)", dismissed: "var(--s-text-muted)" };

export const AlertsView: React.FC = () => {
  const openInspector = useUiStore((s) => s.openInspector);
  const [statusFilter, setStatusFilter] = useState<string | null>(null);

  const filtered = statusFilter ? mockAlerts.filter((a) => a.status === statusFilter) : mockAlerts;
  const counts = { new: mockAlerts.filter((a) => a.status === "new").length, investigating: mockAlerts.filter((a) => a.status === "investigating").length, resolved: mockAlerts.filter((a) => a.status === "resolved").length };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", overflow: "hidden" }} className="animate-fade-in">
      <style>{`
        .s-alert-stats { display: flex; gap: var(--s-4); padding: var(--s-4) var(--s-5); border-bottom: 1px solid var(--s-border); background: var(--s-bg-panel); }
        .s-alert-stat { display: flex; align-items: center; gap: var(--s-2); padding: var(--s-2) var(--s-4); border-radius: var(--s-radius-md); cursor: pointer; border: 1px solid transparent; transition: all var(--s-transition-fast); }
        .s-alert-stat:hover { background: var(--s-bg-hover); }
        .s-alert-stat[data-active="true"] { border-color: var(--s-accent); background: var(--s-accent-subtle); }
        .s-alert-stat-count { font-size: var(--s-text-2xl); font-weight: var(--s-weight-bold); }
        .s-alert-stat-label { font-size: var(--s-text-xs); color: var(--s-text-muted); text-transform: uppercase; letter-spacing: var(--s-tracking-wide); }
        .s-alert-list { flex: 1; overflow-y: auto; padding: var(--s-3); display: flex; flex-direction: column; gap: var(--s-2); }
        .s-alert-card { display: flex; align-items: stretch; background: var(--s-bg-card); border: 1px solid var(--s-border); border-radius: var(--s-radius-lg); overflow: hidden; cursor: pointer; transition: all var(--s-transition-fast); }
        .s-alert-card:hover { border-color: var(--s-border-strong); box-shadow: var(--s-shadow-md); transform: translateX(2px); }
        .s-alert-sev-bar { width: 4px; flex-shrink: 0; }
        .s-alert-content { flex: 1; padding: var(--s-3) var(--s-4); display: flex; gap: var(--s-4); align-items: center; }
        .s-alert-main { flex: 1; }
        .s-alert-rule { font-size: var(--s-text-base); font-weight: var(--s-weight-semibold); color: var(--s-text-heading); margin-bottom: var(--s-1); }
        .s-alert-meta { display: flex; gap: var(--s-3); font-size: var(--s-text-xs); color: var(--s-text-muted); }
        .s-alert-meta span { display: flex; align-items: center; gap: var(--s-1); }
        .s-alert-actions { display: flex; gap: var(--s-2); align-items: center; flex-shrink: 0; }
        .s-alert-action-btn { padding: var(--s-1_5) var(--s-3); font-size: var(--s-text-xs); font-weight: var(--s-weight-medium); border-radius: var(--s-radius-md); border: 1px solid var(--s-border); color: var(--s-text-secondary); transition: all var(--s-transition-fast); }
        .s-alert-action-btn:hover { background: var(--s-bg-hover); border-color: var(--s-border-strong); color: var(--s-text-primary); }
      `}</style>

      <div className="s-alert-stats">
        <div className="s-alert-stat" data-active={statusFilter === null} onClick={() => setStatusFilter(null)}>
          <span className="s-alert-stat-count" style={{ color: "var(--s-text-heading)" }}>{mockAlerts.length}</span>
          <span className="s-alert-stat-label">Total</span>
        </div>
        <div className="s-alert-stat" data-active={statusFilter === "new"} onClick={() => setStatusFilter(statusFilter === "new" ? null : "new")}>
          <span className="s-alert-stat-count" style={{ color: "var(--s-critical)" }}>{counts.new}</span>
          <span className="s-alert-stat-label">New</span>
        </div>
        <div className="s-alert-stat" data-active={statusFilter === "investigating"} onClick={() => setStatusFilter(statusFilter === "investigating" ? null : "investigating")}>
          <span className="s-alert-stat-count" style={{ color: "var(--s-warning)" }}>{counts.investigating}</span>
          <span className="s-alert-stat-label">Investigating</span>
        </div>
        <div className="s-alert-stat" data-active={statusFilter === "resolved"} onClick={() => setStatusFilter(statusFilter === "resolved" ? null : "resolved")}>
          <span className="s-alert-stat-count" style={{ color: "var(--s-success)" }}>{counts.resolved}</span>
          <span className="s-alert-stat-label">Resolved</span>
        </div>
      </div>

      <div className="s-alert-list">
        {filtered.map((alert) => (
          <div key={alert.id} className="s-alert-card" onClick={() => openInspector({ type: "alert", id: alert.id, label: alert.rule })}>
            <div className="s-alert-sev-bar" style={{ background: sevColor[alert.severity] }} />
            <div className="s-alert-content">
              <div className="s-alert-main">
                <div className="s-alert-rule">{alert.rule}</div>
                <div className="s-alert-meta">
                  <span style={{ fontFamily: "var(--s-font-mono)" }}>{alert.id}</span>
                  <span>{alert.source}</span>
                  <span style={{ color: "var(--s-text-accent)" }}>{alert.mitre}</span>
                  <span>Score: {alert.score}</span>
                  <span>{alert.time}</span>
                  <span style={{ color: statusColor[alert.status], fontWeight: 600, textTransform: "capitalize" }}>{alert.status}</span>
                </div>
              </div>
              <div className="s-alert-actions">
                <button className="s-alert-action-btn" onClick={(e) => { e.stopPropagation(); openInspector({ type: "alert", id: alert.id, label: alert.rule }); }}>Assign</button>
                <button className="s-alert-action-btn" onClick={(e) => { e.stopPropagation(); openInspector({ type: "alert", id: alert.id, label: alert.rule }); }}>Investigate</button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
