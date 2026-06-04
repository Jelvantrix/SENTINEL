import React from "react";
import { useUiStore } from "../store/ui";

const StatCard: React.FC<{ label: string; value: string; sub: string; color: string; trend?: string }> = ({ label, value, sub, color, trend }) => (
  <div className="s-stat-card">
    <div className="s-stat-label">{label}</div>
    <div className="s-stat-value" style={{ color }}>{value}</div>
    <div className="s-stat-sub">{sub} {trend && <span style={{ color: trend.startsWith("+") ? "var(--s-critical)" : "var(--s-low)", fontSize: "var(--s-text-xs)" }}>{trend}</span>}</div>
  </div>
);

const ActivityItem: React.FC<{ time: string; icon: string; text: string; severity: string }> = ({ time, icon, text, severity }) => (
  <div className="s-activity-item">
    <span className="s-activity-time mono">{time}</span>
    <span className="s-activity-icon" style={{ color: `var(--s-${severity})` }}>{icon}</span>
    <span className="s-activity-text">{text}</span>
  </div>
);

export const OverviewView: React.FC = () => {
  const openInspector = useUiStore((s) => s.openInspector);
  const setActiveView = useUiStore((s) => s.setActiveView);

  return (
    <div className="s-overview">
      <style>{`
        .s-overview { height: 100%; overflow-y: auto; padding: var(--s-5); display: flex; flex-direction: column; gap: var(--s-5); animation: fadeIn var(--s-duration-normal) var(--s-ease); }
        .s-overview-header { display: flex; justify-content: space-between; align-items: center; }
        .s-overview-title { font-size: var(--s-text-2xl); font-weight: var(--s-weight-bold); color: var(--s-text-heading); }
        .s-overview-subtitle { font-size: var(--s-text-sm); color: var(--s-text-muted); margin-top: var(--s-1); }
        .s-stats-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: var(--s-4); }
        .s-stat-card { background: var(--s-bg-card); border: 1px solid var(--s-border); border-radius: var(--s-radius-lg); padding: var(--s-4); transition: all var(--s-transition-fast); cursor: pointer; }
        .s-stat-card:hover { border-color: var(--s-border-strong); box-shadow: var(--s-shadow-md); transform: translateY(-1px); }
        .s-stat-label { font-size: var(--s-text-xs); font-weight: var(--s-weight-semibold); text-transform: uppercase; letter-spacing: var(--s-tracking-wider); color: var(--s-text-muted); margin-bottom: var(--s-2); }
        .s-stat-value { font-size: var(--s-text-3xl); font-weight: var(--s-weight-bold); line-height: 1; }
        .s-stat-sub { font-size: var(--s-text-xs); color: var(--s-text-muted); margin-top: var(--s-2); display: flex; align-items: center; gap: var(--s-1); }
        .s-overview-panels { display: grid; grid-template-columns: 2fr 1fr; gap: var(--s-4); }
        .s-panel { background: var(--s-bg-card); border: 1px solid var(--s-border); border-radius: var(--s-radius-lg); overflow: hidden; }
        .s-panel-header { display: flex; justify-content: space-between; align-items: center; padding: var(--s-3) var(--s-4); border-bottom: 1px solid var(--s-border); }
        .s-panel-title { font-size: var(--s-text-md); font-weight: var(--s-weight-semibold); color: var(--s-text-heading); }
        .s-panel-action { font-size: var(--s-text-xs); color: var(--s-text-accent); cursor: pointer; transition: color var(--s-transition-fast); }
        .s-panel-action:hover { color: var(--s-accent-hover); }
        .s-panel-body { padding: var(--s-3) var(--s-4); }
        .s-activity-item { display: flex; align-items: center; gap: var(--s-3); padding: var(--s-2) 0; border-bottom: 1px solid var(--s-border-subtle); font-size: var(--s-text-sm); }
        .s-activity-time { font-size: var(--s-text-xs); color: var(--s-text-muted); width: 65px; flex-shrink: 0; }
        .s-activity-icon { font-size: 14px; flex-shrink: 0; }
        .s-activity-text { color: var(--s-text-secondary); flex: 1; }
        .s-mitre-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: var(--s-1); }
        .s-mitre-cell { text-align: center; padding: var(--s-2) var(--s-1); border-radius: var(--s-radius-sm); font-size: var(--s-text-2xs); cursor: pointer; transition: all var(--s-transition-fast); }
        .s-mitre-cell:hover { transform: scale(1.05); }
        .s-mitre-label { font-size: var(--s-text-2xs); color: var(--s-text-muted); margin-bottom: var(--s-1); font-weight: var(--s-weight-semibold); text-transform: uppercase; letter-spacing: var(--s-tracking-wide); }
        .s-mitre-count { font-size: var(--s-text-lg); font-weight: var(--s-weight-bold); }
        .s-threat-item { display: flex; align-items: center; justify-content: space-between; padding: var(--s-2) 0; border-bottom: 1px solid var(--s-border-subtle); cursor: pointer; }
        .s-threat-item:hover { background: var(--s-bg-hover); margin: 0 calc(-1 * var(--s-4)); padding-left: var(--s-4); padding-right: var(--s-4); }
        .s-threat-name { font-size: var(--s-text-sm); color: var(--s-text-primary); font-weight: var(--s-weight-medium); }
        .s-threat-desc { font-size: var(--s-text-xs); color: var(--s-text-muted); }
        .s-severity-badge { font-size: var(--s-text-2xs); font-weight: var(--s-weight-bold); padding: 2px 8px; border-radius: var(--s-radius-full); text-transform: uppercase; }
        .s-overview-bottom { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: var(--s-4); }
      `}</style>

      <div className="s-overview-header">
        <div>
          <div className="s-overview-title">Defense Command Center</div>
          <div className="s-overview-subtitle">Real-time security posture overview &mdash; Last updated: 2 seconds ago</div>
        </div>
      </div>

      <div className="s-stats-grid">
        <StatCard label="Total Events" value="142,847" sub="Last 24h" color="var(--s-text-heading)" trend="+12.3%" />
        <StatCard label="Active Alerts" value="23" sub="4 critical" color="var(--s-critical)" trend="+3" />
        <StatCard label="Risk Score" value="72" sub="High risk" color="var(--s-high)" />
        <StatCard label="Active Cases" value="8" sub="3 in progress" color="var(--s-info)" />
        <StatCard label="Assets Monitored" value="1,247" sub="98.2% online" color="var(--s-low)" />
      </div>

      <div className="s-overview-panels">
        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Live Activity Feed</span>
            <span className="s-panel-action" onClick={() => setActiveView("events")}>View All {"\u2192"}</span>
          </div>
          <div className="s-panel-body">
            <ActivityItem time="14:23:02" icon={"\u26A0"} text="Encoded PowerShell execution detected on SENTINEL-NODE-01" severity="critical" />
            <ActivityItem time="14:22:58" icon={"\u25C9"} text="New network connection to suspicious IP 45.33.32.156" severity="high" />
            <ActivityItem time="14:22:41" icon={"\u229E"} text="Failed login attempt #5 for admin from 192.168.1.105" severity="medium" />
            <ActivityItem time="14:22:30" icon={"\u2302"} text="Privilege escalation: user added to admin group" severity="critical" />
            <ActivityItem time="14:22:15" icon={"\u25A2"} text="Suspicious file dropped: update.exe (entropy: 7.82)" severity="high" />
            <ActivityItem time="14:21:58" icon={"\u2338"} text="Port scan detected from 10.0.3.17 targeting subnet 10.0.4.0/24" severity="medium" />
            <ActivityItem time="14:21:42" icon={"\u2740"} text="Honeypot SSH triggered: attacker 185.220.101.42 (Tor exit)" severity="info" />
            <ActivityItem time="14:21:30" icon={"\u25C9"} text="DNS query to known DGA domain: xkq7f2.malware.cc" severity="high" />
          </div>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Top Threats</span>
            <span className="s-panel-action" onClick={() => setActiveView("alerts")}>Triage {"\u2192"}</span>
          </div>
          <div className="s-panel-body">
            <div className="s-threat-item" onClick={() => openInspector({ type: "alert", id: "1", label: "Encoded PowerShell" })}>
              <div>
                <div className="s-threat-name">Encoded PowerShell Execution</div>
                <div className="s-threat-desc">T1059.001 &mdash; SENTINEL-NODE-01</div>
              </div>
              <span className="s-severity-badge" style={{ background: "var(--s-critical-bg)", color: "var(--s-critical)" }}>CRITICAL</span>
            </div>
            <div className="s-threat-item" onClick={() => openInspector({ type: "alert", id: "2", label: "Lateral Movement" })}>
              <div>
                <div className="s-threat-name">Lateral Movement via PsExec</div>
                <div className="s-threat-desc">T1570 &mdash; SENTINEL-MONITOR</div>
              </div>
              <span className="s-severity-badge" style={{ background: "var(--s-critical-bg)", color: "var(--s-critical)" }}>CRITICAL</span>
            </div>
            <div className="s-threat-item">
              <div>
                <div className="s-threat-name">Suspicious DNS Tunneling</div>
                <div className="s-threat-desc">T1071.004 &mdash; SENTINEL-NODE-01</div>
              </div>
              <span className="s-severity-badge" style={{ background: "var(--s-high-bg)", color: "var(--s-high)" }}>HIGH</span>
            </div>
            <div className="s-threat-item">
              <div>
                <div className="s-threat-name">Credential Dumping Attempt</div>
                <div className="s-threat-desc">T1003 &mdash; SENTINEL-SCANNER</div>
              </div>
              <span className="s-severity-badge" style={{ background: "var(--s-high-bg)", color: "var(--s-high)" }}>HIGH</span>
            </div>
            <div className="s-threat-item">
              <div>
                <div className="s-threat-name">Unusual Outbound Data Volume</div>
                <div className="s-threat-desc">T1048 &mdash; SENTINEL-NODE-01</div>
              </div>
              <span className="s-severity-badge" style={{ background: "var(--s-medium-bg)", color: "var(--s-medium)" }}>MEDIUM</span>
            </div>
          </div>
        </div>
      </div>

      <div className="s-overview-bottom">
        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">MITRE ATT&CK Coverage</span>
            <span className="s-panel-action" onClick={() => setActiveView("intelligence")}>Full Matrix {"\u2192"}</span>
          </div>
          <div className="s-panel-body">
            <div className="s-mitre-grid">
              {[
                { phase: "Recon", count: 8, bg: "var(--s-info-bg)", color: "var(--s-info)" },
                { phase: "Initial", count: 4, bg: "var(--s-low-bg)", color: "var(--s-low)" },
                { phase: "Execute", count: 12, bg: "var(--s-medium-bg)", color: "var(--s-medium)" },
                { phase: "Persist", count: 6, bg: "var(--s-high-bg)", color: "var(--s-high)" },
                { phase: "Priv Esc", count: 9, bg: "var(--s-critical-bg)", color: "var(--s-critical)" },
                { phase: "Lateral", count: 5, bg: "var(--s-high-bg)", color: "var(--s-high)" },
                { phase: "Exfil", count: 3, bg: "var(--s-medium-bg)", color: "var(--s-medium)" },
              ].map((m) => (
                <div key={m.phase} className="s-mitre-cell" style={{ background: m.bg }}>
                  <div className="s-mitre-label">{m.phase}</div>
                  <div className="s-mitre-count" style={{ color: m.color }}>{m.count}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">Deception Status</span>
            <span className="s-panel-action" onClick={() => setActiveView("deception")}>Manage {"\u2192"}</span>
          </div>
          <div className="s-panel-body">
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-2)" }}>
              {[
                { name: "SSH Honeypot", status: "Active", hits: 47, color: "var(--s-online)" },
                { name: "HTTP Honeypot", status: "Active", hits: 123, color: "var(--s-online)" },
                { name: "Canary Tokens", status: "12 deployed", hits: 3, color: "var(--s-info)" },
                { name: "Decoy Creds", status: "8 planted", hits: 1, color: "var(--s-warning)" },
              ].map((d) => (
                <div key={d.name} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "var(--s-1_5) 0", borderBottom: "1px solid var(--s-border-subtle)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "var(--s-2)" }}>
                    <span style={{ width: 6, height: 6, borderRadius: "50%", background: d.color, flexShrink: 0 }} />
                    <span style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }}>{d.name}</span>
                  </div>
                  <span style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{d.hits} hits</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="s-panel">
          <div className="s-panel-header">
            <span className="s-panel-title">System Health</span>
            <span className="s-panel-action" onClick={() => setActiveView("settings")}>Details {"\u2192"}</span>
          </div>
          <div className="s-panel-body">
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-2)" }}>
              {[
                { name: "Event Ingestion", value: "1,247/s", status: "healthy" },
                { name: "Detection Engine", value: "342 rules", status: "healthy" },
                { name: "Storage", value: "47.2 GB / 500 GB", status: "healthy" },
                { name: "Baseline Models", value: "18 active", status: "healthy" },
                { name: "Intelligence Feeds", value: "12 sources", status: "healthy" },
              ].map((h) => (
                <div key={h.name} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "var(--s-1_5) 0", borderBottom: "1px solid var(--s-border-subtle)" }}>
                  <span style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }}>{h.name}</span>
                  <div style={{ display: "flex", alignItems: "center", gap: "var(--s-2)" }}>
                    <span style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", fontFamily: "var(--s-font-mono)" }}>{h.value}</span>
                    <span style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--s-online)" }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
