import React, { useState } from "react";
import { useUiStore } from "../store/ui";

const mockEvents = [
  { id: "EVT-001", time: "14:23:02", source: "SENTINEL-NODE-01", type: "Process", severity: "critical", description: "powershell.exe -enc SQBFAFgA...", mitre: "T1059.001" },
  { id: "EVT-002", time: "14:22:58", source: "SENTINEL-MONITOR", type: "Network", severity: "high", description: "Outbound connection to 45.33.32.156:443", mitre: "T1071.001" },
  { id: "EVT-003", time: "14:22:41", source: "SENTINEL-MONITOR", type: "Auth", severity: "medium", description: "Failed authentication: admin (5x in 30s)", mitre: "T1110.001" },
  { id: "EVT-004", time: "14:22:30", source: "SENTINEL-MONITOR", type: "Identity", severity: "critical", description: "User added to admin group", mitre: "T1098" },
  { id: "EVT-005", time: "14:22:15", source: "SENTINEL-NODE-01", type: "File", severity: "high", description: "Suspicious file created: update.exe (entropy: 7.82)", mitre: "T1105" },
  { id: "EVT-006", time: "14:21:58", source: "SENTINEL-SCANNER", type: "Network", severity: "medium", description: "Port scan from 10.0.3.17 targeting local subnet", mitre: "T1046" },
  { id: "EVT-007", time: "14:21:42", source: "SENTINEL-HONEYPOT", type: "Deception", severity: "info", description: "SSH honeypot connection from 185.220.101.42", mitre: "T1133" },
  { id: "EVT-008", time: "14:21:30", source: "SENTINEL-MONITOR", type: "DNS", severity: "high", description: "DNS query to DGA domain: xkq7f2.malware.cc", mitre: "T1568.002" },
  { id: "EVT-009", time: "14:21:15", source: "SENTINEL-SCANNER", type: "Process", severity: "high", description: "mimikatz.exe detected in memory (PID 7291)", mitre: "T1003.001" },
  { id: "EVT-010", time: "14:21:01", source: "SENTINEL-NODE-01", type: "Network", severity: "medium", description: "Unusual DNS query volume: 847 queries in 60s", mitre: "T1071.004" },
  { id: "EVT-011", time: "14:20:45", source: "SENTINEL-NODE-01", type: "Data", severity: "high", description: "Large data export: 2.3GB transferred to external IP", mitre: "T1048" },
  { id: "EVT-012", time: "14:20:30", source: "SENTINEL-NODE-01", type: "Registry", severity: "medium", description: "Registry persistence key modified", mitre: "T1547.001" },
];

const sevColor: Record<string, string> = { critical: "var(--s-critical)", high: "var(--s-high)", medium: "var(--s-medium)", low: "var(--s-low)", info: "var(--s-info)" };
const sevBg: Record<string, string> = { critical: "var(--s-critical-bg)", high: "var(--s-high-bg)", medium: "var(--s-medium-bg)", low: "var(--s-low-bg)", info: "var(--s-info-bg)" };

export const EventsView: React.FC = () => {
  const openInspector = useUiStore((s) => s.openInspector);
  const [filter, setFilter] = useState("");
  const [sevFilter, setSevFilter] = useState<string | null>(null);

  const filtered = mockEvents.filter((e) => {
    if (sevFilter && e.severity !== sevFilter) return false;
    if (filter && !e.description.toLowerCase().includes(filter.toLowerCase()) && !e.source.toLowerCase().includes(filter.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="s-events-view">
      <style>{`
        .s-events-view { height: 100%; display: flex; flex-direction: column; overflow: hidden; animation: fadeIn var(--s-duration-normal) var(--s-ease); }
        .s-events-toolbar { display: flex; align-items: center; gap: var(--s-3); padding: var(--s-3) var(--s-4); border-bottom: 1px solid var(--s-border); flex-shrink: 0; background: var(--s-bg-panel); }
        .s-events-search { flex: 1; max-width: 400px; }
        .s-filter-chips { display: flex; gap: var(--s-1); }
        .s-filter-chip { padding: var(--s-1) var(--s-2_5); font-size: var(--s-text-xs); font-weight: var(--s-weight-medium); border-radius: var(--s-radius-full); border: 1px solid var(--s-border); color: var(--s-text-muted); transition: all var(--s-transition-fast); text-transform: capitalize; }
        .s-filter-chip:hover { border-color: var(--s-border-strong); color: var(--s-text-primary); }
        .s-filter-chip[data-active="true"] { background: var(--s-accent-muted); border-color: var(--s-accent); color: var(--s-text-accent); }
        .s-events-count { font-size: var(--s-text-xs); color: var(--s-text-muted); margin-left: auto; font-family: var(--s-font-mono); }
        .s-events-table { flex: 1; overflow: auto; }
        .s-events-table table { width: 100%; border-collapse: collapse; }
        .s-events-table th { position: sticky; top: 0; background: var(--s-bg-panel); padding: var(--s-2) var(--s-3); font-size: var(--s-text-xs); font-weight: var(--s-weight-semibold); text-transform: uppercase; letter-spacing: var(--s-tracking-wider); color: var(--s-text-muted); border-bottom: 1px solid var(--s-border); text-align: left; white-space: nowrap; z-index: 1; }
        .s-events-table td { padding: var(--s-2) var(--s-3); font-size: var(--s-text-sm); border-bottom: 1px solid var(--s-border-subtle); vertical-align: middle; }
        .s-events-table tr { cursor: pointer; transition: background var(--s-transition-fast); }
        .s-events-table tr:hover { background: var(--s-bg-hover); }
        .s-evt-time { font-family: var(--s-font-mono); font-size: var(--s-text-xs); color: var(--s-text-muted); white-space: nowrap; }
        .s-evt-source { font-weight: var(--s-weight-medium); color: var(--s-text-primary); white-space: nowrap; }
        .s-evt-type { font-size: var(--s-text-xs); padding: 1px 6px; border-radius: var(--s-radius-sm); background: var(--s-bg-badge); color: var(--s-text-secondary); font-weight: var(--s-weight-medium); }
        .s-evt-desc { color: var(--s-text-secondary); max-width: 500px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .s-evt-mitre { font-family: var(--s-font-mono); font-size: var(--s-text-xs); color: var(--s-text-accent); cursor: pointer; }
        .s-evt-mitre:hover { text-decoration: underline; }
      `}</style>

      <div className="s-events-toolbar">
        <input className="s-events-search" placeholder="Filter events by source, description..." value={filter} onChange={(e) => setFilter(e.target.value)} />
        <div className="s-filter-chips">
          {["critical", "high", "medium", "low", "info"].map((s) => (
            <button key={s} className="s-filter-chip" data-active={sevFilter === s} onClick={() => setSevFilter(sevFilter === s ? null : s)}>{s}</button>
          ))}
        </div>
        <span className="s-events-count">{filtered.length} events</span>
      </div>

      <div className="s-events-table">
        <table>
          <thead>
            <tr>
              <th style={{ width: 80 }}>Time</th>
              <th style={{ width: 90 }}>Severity</th>
              <th style={{ width: 130 }}>Source</th>
              <th style={{ width: 80 }}>Type</th>
              <th>Description</th>
              <th style={{ width: 100 }}>MITRE</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((evt) => (
              <tr key={evt.id} onClick={() => openInspector({ type: evt.type.toLowerCase(), id: evt.id, label: evt.description.slice(0, 40) })}>
                <td><span className="s-evt-time">{evt.time}</span></td>
                <td>
                  <span className="s-severity-badge" style={{ background: sevBg[evt.severity], color: sevColor[evt.severity], fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", textTransform: "uppercase" }}>
                    {evt.severity}
                  </span>
                </td>
                <td><span className="s-evt-source">{evt.source}</span></td>
                <td><span className="s-evt-type">{evt.type}</span></td>
                <td><span className="s-evt-desc">{evt.description}</span></td>
                <td><span className="s-evt-mitre">{evt.mitre}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
