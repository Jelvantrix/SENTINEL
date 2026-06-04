import React, { useState } from "react";

const timelineEvents = [
  { time: "14:23:02", phase: "Execution", desc: "Encoded PowerShell launched on SENTINEL-NODE-01", severity: "critical", mitre: "T1059.001" },
  { time: "14:22:58", phase: "C2", desc: "Outbound connection to 45.33.32.156:443", severity: "high", mitre: "T1071.001" },
  { time: "14:22:41", phase: "Credential Access", desc: "Brute force against admin account", severity: "medium", mitre: "T1110.001" },
  { time: "14:22:30", phase: "Privilege Esc", desc: "User added to admin group", severity: "critical", mitre: "T1098" },
  { time: "14:22:15", phase: "Execution", desc: "Malicious file dropped: update.exe", severity: "high", mitre: "T1105" },
  { time: "14:21:58", phase: "Discovery", desc: "Port scan from 10.0.3.17", severity: "medium", mitre: "T1046" },
  { time: "14:21:42", phase: "Initial Access", desc: "SSH honeypot connection from Tor exit", severity: "info", mitre: "T1133" },
  { time: "14:21:30", phase: "C2", desc: "DGA domain query: xkq7f2.malware.cc", severity: "high", mitre: "T1568.002" },
  { time: "14:21:15", phase: "Credential Access", desc: "mimikatz.exe detected in memory", severity: "critical", mitre: "T1003.001" },
  { time: "14:20:45", phase: "Exfiltration", desc: "2.3GB transferred to external IP", severity: "high", mitre: "T1048" },
];

const phaseColor: Record<string, string> = { Execution: "#ef4444", C2: "#f97316", "Credential Access": "#eab308", "Privilege Esc": "#ef4444", Discovery: "#3b82f6", "Initial Access": "#22c55e", Exfiltration: "#f97316", "Lateral Movement": "#ef4444" };
const sevColor: Record<string, string> = { critical: "var(--s-critical)", high: "var(--s-high)", medium: "var(--s-medium)", info: "var(--s-info)" };

export const TimelineView: React.FC = () => {
  const [mode, setMode] = useState<"timeline" | "replay" | "causality">("timeline");
  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Timeline</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Temporal analysis, attack replay, and causality chain investigation</div>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {(["timeline", "replay", "causality"] as const).map(t => (
          <button key={t} onClick={() => setMode(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: mode === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: mode === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>{t}</button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
        <div style={{ position: "relative", paddingLeft: 40 }}>
          <div style={{ position: "absolute", left: 19, top: 0, bottom: 0, width: 2, background: "var(--s-border)" }} />
          {timelineEvents.map((evt, i) => (
            <div key={i} style={{ position: "relative", marginBottom: "var(--s-4)", paddingLeft: "var(--s-5)", animation: `slideInUp 0.3s ease ${i * 0.05}s both` }}>
              <div style={{ position: "absolute", left: -21, top: 4, width: 12, height: 12, borderRadius: "50%", background: sevColor[evt.severity] || "var(--s-text-muted)", border: "2px solid var(--s-bg-app)", zIndex: 1 }} />
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-3) var(--s-4)", cursor: "pointer", transition: "all 0.15s" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "var(--s-1)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "var(--s-2)" }}>
                    <span style={{ fontFamily: "var(--s-font-mono)", fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{evt.time}</span>
                    <span style={{ fontSize: "var(--s-text-2xs)", padding: "1px 6px", borderRadius: "var(--s-radius-sm)", background: (phaseColor[evt.phase] || "#666") + "22", color: phaseColor[evt.phase] || "var(--s-text-muted)", fontWeight: 600 }}>{evt.phase}</span>
                  </div>
                  <span style={{ fontFamily: "var(--s-font-mono)", fontSize: "var(--s-text-xs)", color: "var(--s-text-accent)" }}>{evt.mitre}</span>
                </div>
                <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }}>{evt.desc}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
