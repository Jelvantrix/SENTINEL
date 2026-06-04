import React, { useState } from "react";

interface SandboxEnv {
  name: string;
  desc: string;
  ram: string;
  network: string;
  status: "ready" | "running" | "stopped";
  icon: string;
}

const defaultEnvs: SandboxEnv[] = [
  { name: "Malware Analysis", desc: "Isolated sandbox for malware detonation", ram: "2 GB", network: "Simulated Internet", status: "ready", icon: "\u2610" },
  { name: "Forensic Analysis", desc: "Evidence examination workspace", ram: "4 GB", network: "Fully Isolated", status: "ready", icon: "\u229E" },
  { name: "Secure Browsing", desc: "Monitored browser environment", ram: "1 GB", network: "Monitored", status: "ready", icon: "\u25C9" },
];

const samples = [
  { name: "update.exe", type: "PE32 Executable", entropy: 7.82, verdict: "Malicious", score: 92, time: "14:26:00" },
  { name: "invoice.pdf", type: "PDF Document", entropy: 6.1, verdict: "Suspicious", score: 65, time: "14:15:00" },
  { name: "script.ps1", type: "PowerShell Script", entropy: 4.2, verdict: "Clean", score: 12, time: "13:45:00" },
];

export const SandboxView: React.FC = () => {
  const [tab, setTab] = useState("environments");
  const [environments, setEnvironments] = useState<SandboxEnv[]>(defaultEnvs);
  const [activeEnv, setActiveEnv] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<{ name: string; env: string; time: string; size: string }[]>([]);

  const toggleEnv = (name: string) => {
    setEnvironments(prev => prev.map(e => {
      if (e.name !== name) return e;
      const next = e.status === "running" ? "ready" : "running";
      if (next === "running") setActiveEnv(name);
      else if (activeEnv === name) setActiveEnv(null);
      return { ...e, status: next };
    }));
  };

  const takeSnapshot = () => {
    if (!activeEnv) return;
    setSnapshots(prev => [...prev, {
      name: `snap-${(prev.length + 1).toString().padStart(3, "0")}`,
      env: activeEnv,
      time: new Date().toLocaleTimeString(),
      size: `${(Math.random() * 500 + 100).toFixed(0)} MB`,
    }]);
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Secure Sandbox</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Isolated analysis environments with full activity monitoring and snapshot capabilities</div>
        </div>
        {activeEnv && (
          <button onClick={takeSnapshot} style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer" }}>Take Snapshot</button>
        )}
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["environments", "samples", "snapshots"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>
            {t}{t === "snapshots" && snapshots.length > 0 ? ` (${snapshots.length})` : ""}
          </button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
        {tab === "environments" && <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: "var(--s-4)" }}>
          {environments.map(e => (
            <div key={e.name} style={{ background: "var(--s-bg-card)", border: `1px solid ${e.status === "running" ? "var(--s-online)" : "var(--s-border)"}`, borderRadius: "var(--s-radius-lg)", padding: "var(--s-5)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "var(--s-2)" }}>
                <span style={{ fontSize: 24 }}>{e.icon}</span>
                {e.status === "running" && <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "rgba(16,185,129,0.12)", color: "var(--s-online)", textTransform: "uppercase" }}>Running</span>}
              </div>
              <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-1)" }}>{e.name}</div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-3)" }}>{e.desc}</div>
              <div style={{ display: "flex", gap: "var(--s-4)", fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-4)" }}>
                <span>RAM: {e.ram}</span><span>Network: {e.network}</span>
              </div>
              <button onClick={() => toggleEnv(e.name)} style={{ width: "100%", padding: "var(--s-2_5)", background: e.status === "running" ? "var(--s-critical)" : "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer", border: "none" }}>
                {e.status === "running" ? "Stop Environment" : "Launch Environment"}
              </button>
            </div>
          ))}
        </div>}
        {tab === "samples" && <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
          <div style={{ display: "flex", gap: "var(--s-2)", marginBottom: "var(--s-2)" }}>
            <button style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer" }}>+ Upload Sample</button>
          </div>
          {samples.map(s => (
            <div key={s.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{s.name}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{s.type} &mdash; Entropy: {s.entropy} &mdash; {s.time}</div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "var(--s-3)" }}>
                <span style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: s.score > 75 ? "var(--s-critical)" : s.score > 40 ? "var(--s-medium)" : "var(--s-low)" }}>{s.score}</span>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: s.verdict === "Malicious" ? "var(--s-critical-bg)" : s.verdict === "Suspicious" ? "var(--s-medium-bg)" : "var(--s-low-bg)", color: s.verdict === "Malicious" ? "var(--s-critical)" : s.verdict === "Suspicious" ? "var(--s-medium)" : "var(--s-low)", textTransform: "uppercase" }}>{s.verdict}</span>
                <button style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: "var(--s-text-secondary)", cursor: "pointer" }}>Analyze</button>
              </div>
            </div>
          ))}
        </div>}
        {tab === "snapshots" && (
          snapshots.length === 0 ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
              <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u25A3"}</div>
              <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>No snapshots yet</div>
              <div style={{ fontSize: "var(--s-text-sm)" }}>Launch an environment and click "Take Snapshot" to save state</div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
              {snapshots.map(s => (
                <div key={s.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{s.name}</div>
                    <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{s.env} &mdash; {s.time} &mdash; {s.size}</div>
                  </div>
                  <div style={{ display: "flex", gap: "var(--s-2)" }}>
                    <button style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: "var(--s-text-secondary)", cursor: "pointer" }}>Restore</button>
                    <button style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: "var(--s-text-secondary)", cursor: "pointer" }}>Compare</button>
                  </div>
                </div>
              ))}
            </div>
          )
        )}
      </div>
    </div>
  );
};
