import React, { useState } from "react";

const mockRules = [
  { id: "R-001", name: "Encoded PowerShell Execution", category: "Execution", severity: "critical", enabled: true, hits: 47, source: "Sigma", lastHit: "2 min ago" },
  { id: "R-002", name: "Lateral Movement via PsExec", category: "Lateral Movement", severity: "critical", enabled: true, hits: 12, source: "Custom", lastHit: "15 min ago" },
  { id: "R-003", name: "LSASS Memory Access", category: "Credential Access", severity: "high", enabled: true, hits: 23, source: "Sigma", lastHit: "5 min ago" },
  { id: "R-004", name: "DNS Tunneling Detection", category: "Command & Control", severity: "high", enabled: true, hits: 89, source: "Custom", lastHit: "1 min ago" },
  { id: "R-005", name: "Ransomware File Behavior", category: "Impact", severity: "critical", enabled: true, hits: 3, source: "Built-in", lastHit: "1 hour ago" },
  { id: "R-006", name: "Fileless Malware Indicators", category: "Defense Evasion", severity: "high", enabled: true, hits: 18, source: "Built-in", lastHit: "30 min ago" },
  { id: "R-007", name: "Container Escape Attempt", category: "Privilege Escalation", severity: "critical", enabled: false, hits: 0, source: "Built-in", lastHit: "Never" },
  { id: "R-008", name: "DLL Search Order Hijacking", category: "Persistence", severity: "high", enabled: true, hits: 7, source: "Sigma", lastHit: "2 hours ago" },
  { id: "R-009", name: "Brute Force Authentication", category: "Credential Access", severity: "medium", enabled: true, hits: 156, source: "Custom", lastHit: "30 sec ago" },
  { id: "R-010", name: "LOLBin Execution", category: "Execution", severity: "medium", enabled: true, hits: 34, source: "Built-in", lastHit: "10 min ago" },
];

const sevColor: Record<string, string> = { critical: "var(--s-critical)", high: "var(--s-high)", medium: "var(--s-medium)", low: "var(--s-low)" };

export const RulesView: React.FC = () => {
  const [tab, setTab] = useState("rules");
  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <style>{`
        .s-rules-header { padding: var(--s-4) var(--s-5); border-bottom: 1px solid var(--s-border); background: var(--s-bg-panel); display: flex; justify-content: space-between; align-items: center; }
        .s-rules-tabs { display: flex; border-bottom: 1px solid var(--s-border); padding: 0 var(--s-5); background: var(--s-bg-panel); }
        .s-rules-tab { padding: var(--s-2_5) var(--s-4); font-size: var(--s-text-sm); font-weight: var(--s-weight-medium); color: var(--s-text-muted); border-bottom: 2px solid transparent; transition: all var(--s-transition-fast); }
        .s-rules-tab:hover { color: var(--s-text-primary); }
        .s-rules-tab[data-active="true"] { color: var(--s-text-accent); border-bottom-color: var(--s-accent); }
        .s-rules-body { flex: 1; overflow-y: auto; }
        .s-rule-row { display: flex; align-items: center; padding: var(--s-3) var(--s-5); border-bottom: 1px solid var(--s-border-subtle); transition: background var(--s-transition-fast); cursor: pointer; gap: var(--s-4); }
        .s-rule-row:hover { background: var(--s-bg-hover); }
        .s-rule-toggle { width: 36px; height: 20px; border-radius: 10px; position: relative; cursor: pointer; transition: background var(--s-transition-fast); }
        .s-rule-toggle::after { content: ''; position: absolute; width: 16px; height: 16px; border-radius: 50%; background: white; top: 2px; transition: left var(--s-transition-fast); }
        .s-rule-toggle[data-on="true"] { background: var(--s-accent); }
        .s-rule-toggle[data-on="true"]::after { left: 18px; }
        .s-rule-toggle[data-on="false"] { background: var(--s-border-strong); }
        .s-rule-toggle[data-on="false"]::after { left: 2px; }
        .s-rule-info { flex: 1; }
        .s-rule-name { font-size: var(--s-text-base); font-weight: var(--s-weight-medium); color: var(--s-text-heading); }
        .s-rule-meta { font-size: var(--s-text-xs); color: var(--s-text-muted); display: flex; gap: var(--s-3); margin-top: var(--s-0_5); }
        .s-rule-hits { font-family: var(--s-font-mono); font-size: var(--s-text-sm); color: var(--s-text-secondary); min-width: 60px; text-align: right; }
      `}</style>

      <div className="s-rules-header">
        <div>
          <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Rules & Detection Engine</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{mockRules.filter(r => r.enabled).length} active rules &mdash; {mockRules.reduce((s, r) => s + r.hits, 0)} total hits</div>
        </div>
        <div style={{ display: "flex", gap: "var(--s-2)" }}>
          <button style={{ padding: "var(--s-2) var(--s-4)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: "var(--s-text-secondary)" }}>Import Sigma</button>
          <button style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)" }}>+ New Rule</button>
        </div>
      </div>

      <div className="s-rules-tabs">
        {["rules", "policies", "simulation", "detectors"].map(t => (
          <button key={t} className="s-rules-tab" data-active={tab === t} onClick={() => setTab(t)} style={{ textTransform: "capitalize" }}>{t} {t === "rules" ? `(${mockRules.length})` : ""}</button>
        ))}
      </div>

      <div className="s-rules-body">
        {mockRules.map(rule => (
          <div key={rule.id} className="s-rule-row">
            <div className="s-rule-toggle" data-on={rule.enabled} />
            <div style={{ width: 4, height: 28, borderRadius: 2, background: sevColor[rule.severity], flexShrink: 0 }} />
            <div className="s-rule-info">
              <div className="s-rule-name">{rule.name}</div>
              <div className="s-rule-meta">
                <span>{rule.category}</span>
                <span>Source: {rule.source}</span>
                <span>Last hit: {rule.lastHit}</span>
              </div>
            </div>
            <div className="s-rule-hits">{rule.hits}</div>
          </div>
        ))}
      </div>
    </div>
  );
};
