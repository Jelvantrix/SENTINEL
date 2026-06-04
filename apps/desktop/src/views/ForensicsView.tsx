import React, { useState } from "react";

interface ForensicModule {
  name: string;
  desc: string;
  icon: string;
  status: "ready" | "running" | "complete";
  progress?: number;
}

const defaultModules: ForensicModule[] = [
  { name: "MFT Parser", desc: "NTFS Master File Table analysis", icon: "\u25A2", status: "ready" },
  { name: "Browser Artifacts", desc: "Chrome/Firefox/Edge history, cookies, downloads", icon: "\u25C9", status: "ready" },
  { name: "Email Analyzer", desc: "PST/MBOX/EML message parsing", icon: "\u2261", status: "ready" },
  { name: "Memory Reconstructor", desc: "Process memory artifact extraction", icon: "\u229E", status: "ready" },
  { name: "Shellbag Parser", desc: "Windows folder access history", icon: "\u2338", status: "ready" },
  { name: "Jumplist Parser", desc: "Recently used files and applications", icon: "\u2500", status: "ready" },
  { name: "Recycle Bin Analyzer", desc: "Deleted file recovery analysis", icon: "\u2610", status: "ready" },
  { name: "USB Device Tracker", desc: "Device connection history", icon: "\u25B7", status: "ready" },
  { name: "VSS Enumerator", desc: "Volume Shadow Copy analysis", icon: "\u223F", status: "ready" },
];

export const ForensicsView: React.FC = () => {
  const [tab, setTab] = useState("modules");
  const [modules, setModules] = useState<ForensicModule[]>(defaultModules);
  const [results, setResults] = useState<{ module: string; time: string; findings: number }[]>([]);

  const launchAnalysis = (name: string) => {
    setModules(prev => prev.map(m => m.name === name ? { ...m, status: "running" as const, progress: 0 } : m));
    let p = 0;
    const interval = setInterval(() => {
      p += Math.random() * 25 + 10;
      if (p >= 100) {
        clearInterval(interval);
        setModules(prev => prev.map(m => m.name === name ? { ...m, status: "complete" as const, progress: 100 } : m));
        setResults(prev => [...prev, { module: name, time: new Date().toLocaleTimeString(), findings: Math.floor(Math.random() * 20 + 1) }]);
      } else {
        setModules(prev => prev.map(m => m.name === name ? { ...m, progress: Math.min(p, 99) } : m));
      }
    }, 400);
  };

  const resetModule = (name: string) => {
    setModules(prev => prev.map(m => m.name === name ? { ...m, status: "ready" as const, progress: undefined } : m));
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Digital Forensics</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>9 forensic analysis modules &mdash; {modules.filter(m => m.status === "complete").length} completed, {modules.filter(m => m.status === "running").length} running</div>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["modules", "active", "results"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>
            {t}{t === "results" && results.length > 0 ? ` (${results.length})` : ""}{t === "active" ? ` (${modules.filter(m => m.status === "running").length})` : ""}
          </button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-4) var(--s-5)" }}>
        {tab === "modules" && <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: "var(--s-3)" }}>
          {modules.map(m => (
            <div key={m.name} style={{ background: "var(--s-bg-card)", border: `1px solid ${m.status === "running" ? "var(--s-accent)" : m.status === "complete" ? "var(--s-online)" : "var(--s-border)"}`, borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", transition: "all 0.15s" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "var(--s-2)" }}>
                <span style={{ fontSize: 20, color: "var(--s-text-accent)" }}>{m.icon}</span>
                <span style={{ fontSize: "var(--s-text-2xs)", color: m.status === "running" ? "var(--s-accent)" : m.status === "complete" ? "var(--s-low)" : "var(--s-low)", fontWeight: 600, textTransform: "uppercase" }}>{m.status}</span>
              </div>
              <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-1)" }}>{m.name}</div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-2)" }}>{m.desc}</div>
              {m.status === "running" && m.progress !== undefined && (
                <div style={{ marginBottom: "var(--s-2)" }}>
                  <div style={{ height: 4, background: "var(--s-bg-elevated)", borderRadius: 2, overflow: "hidden" }}>
                    <div style={{ height: "100%", width: `${m.progress}%`, background: "var(--s-accent)", borderRadius: 2, transition: "width 0.3s" }} />
                  </div>
                  <div style={{ fontSize: "var(--s-text-2xs)", color: "var(--s-text-muted)", marginTop: 2 }}>{Math.round(m.progress)}% complete</div>
                </div>
              )}
              <button
                onClick={() => m.status === "complete" ? resetModule(m.name) : m.status === "ready" ? launchAnalysis(m.name) : undefined}
                disabled={m.status === "running"}
                style={{ marginTop: "var(--s-1)", width: "100%", padding: "var(--s-2)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: m.status === "running" ? "var(--s-text-disabled)" : "var(--s-text-secondary)", cursor: m.status === "running" ? "wait" : "pointer", background: "transparent" }}
              >
                {m.status === "running" ? "Analyzing..." : m.status === "complete" ? "Reset & Re-run" : "Launch Analysis"}
              </button>
            </div>
          ))}
        </div>}
        {tab === "active" && (
          modules.filter(m => m.status === "running").length === 0 ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
              <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u2318"}</div>
              <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>No active analyses</div>
              <div style={{ fontSize: "var(--s-text-sm)" }}>Launch a module from the Modules tab to see progress here</div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
              {modules.filter(m => m.status === "running").map(m => (
                <div key={m.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-accent)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)" }}>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-2)" }}>{m.name}</div>
                  <div style={{ height: 6, background: "var(--s-bg-elevated)", borderRadius: 3, overflow: "hidden" }}>
                    <div style={{ height: "100%", width: `${m.progress ?? 0}%`, background: "var(--s-accent)", borderRadius: 3, transition: "width 0.3s" }} />
                  </div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{Math.round(m.progress ?? 0)}% &mdash; Processing artifacts...</div>
                </div>
              ))}
            </div>
          )
        )}
        {tab === "results" && (
          results.length === 0 ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
              <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u2637"}</div>
              <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>No results yet</div>
              <div style={{ fontSize: "var(--s-text-sm)" }}>Complete an analysis module to see results here</div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
              {results.map((r, i) => (
                <div key={i} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{r.module}</div>
                    <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Completed at {r.time}</div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "var(--s-3)" }}>
                    <span style={{ fontSize: "var(--s-text-lg)", fontWeight: 700, color: "var(--s-text-accent)" }}>{r.findings}</span>
                    <span style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>findings</span>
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
