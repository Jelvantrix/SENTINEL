import React, { useState } from "react";

const mitreTactics = [
  { id: "TA0043", name: "Reconnaissance", techniques: 10, detected: 8 },
  { id: "TA0001", name: "Initial Access", techniques: 9, detected: 4 },
  { id: "TA0002", name: "Execution", techniques: 14, detected: 12 },
  { id: "TA0003", name: "Persistence", techniques: 19, detected: 6 },
  { id: "TA0004", name: "Privilege Escalation", techniques: 13, detected: 9 },
  { id: "TA0005", name: "Defense Evasion", techniques: 42, detected: 15 },
  { id: "TA0006", name: "Credential Access", techniques: 17, detected: 8 },
  { id: "TA0007", name: "Discovery", techniques: 32, detected: 20 },
  { id: "TA0008", name: "Lateral Movement", techniques: 9, detected: 5 },
  { id: "TA0009", name: "Collection", techniques: 17, detected: 7 },
  { id: "TA0011", name: "Command & Control", techniques: 16, detected: 10 },
  { id: "TA0010", name: "Exfiltration", techniques: 9, detected: 3 },
  { id: "TA0040", name: "Impact", techniques: 13, detected: 4 },
];

const threatActors = [
  { name: "APT29 (Cozy Bear)", origin: "Russia", targets: "Government, Think Tanks", active: true },
  { name: "APT41 (Winnti)", origin: "China", targets: "Technology, Healthcare", active: true },
  { name: "Lazarus Group", origin: "North Korea", targets: "Financial, Crypto", active: true },
  { name: "FIN7", origin: "Russia", targets: "Retail, Hospitality", active: false },
];

export const IntelligenceView: React.FC = () => {
  const [tab, setTab] = useState("mitre");
  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Threat Intelligence</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>IOC database, MITRE ATT&CK knowledge base, threat actor profiles, YARA rules</div>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["mitre", "ioc", "actors", "yara", "ja3", "dga"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", transition: "all 0.15s", textTransform: "capitalize", background: "none", border: "none", borderBottomStyle: "solid", cursor: "pointer" }}>{t === "mitre" ? "MITRE ATT&CK" : t === "ioc" ? "IOC Database" : t === "ja3" ? "JA3/TLS" : t === "dga" ? "DGA Detector" : t.charAt(0).toUpperCase() + t.slice(1)}</button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-4) var(--s-5)" }}>
        {tab === "mitre" && (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))", gap: "var(--s-3)" }}>
            {mitreTactics.map(t => (
              <div key={t.id} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", cursor: "pointer", transition: "all 0.15s" }}>
                <div style={{ fontSize: "var(--s-text-2xs)", color: "var(--s-text-muted)", fontFamily: "var(--s-font-mono)", marginBottom: "var(--s-1)" }}>{t.id}</div>
                <div style={{ fontSize: "var(--s-text-md)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-2)" }}>{t.name}</div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>
                  <span>{t.detected}/{t.techniques} detected</span>
                  <span style={{ color: t.detected / t.techniques > 0.7 ? "var(--s-low)" : t.detected / t.techniques > 0.4 ? "var(--s-medium)" : "var(--s-critical)" }}>{Math.round(t.detected / t.techniques * 100)}%</span>
                </div>
                <div style={{ height: 4, background: "var(--s-bg-elevated)", borderRadius: 2, marginTop: "var(--s-2)", overflow: "hidden" }}>
                  <div style={{ height: "100%", width: `${t.detected / t.techniques * 100}%`, background: t.detected / t.techniques > 0.7 ? "var(--s-low)" : t.detected / t.techniques > 0.4 ? "var(--s-medium)" : "var(--s-critical)", borderRadius: 2, transition: "width 0.5s" }} />
                </div>
              </div>
            ))}
          </div>
        )}
        {tab === "actors" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
            {threatActors.map(a => (
              <div key={a.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer", transition: "all 0.15s" }}>
                <div>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{a.name}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Origin: {a.origin} &mdash; Targets: {a.targets}</div>
                </div>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: a.active ? "var(--s-critical-bg)" : "var(--s-bg-badge)", color: a.active ? "var(--s-critical)" : "var(--s-text-muted)", textTransform: "uppercase" }}>{a.active ? "Active" : "Inactive"}</span>
              </div>
            ))}
          </div>
        )}
        {tab !== "mitre" && tab !== "actors" && (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 300, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
            <div style={{ fontSize: 48, opacity: 0.3 }}>{"\u2302"}</div>
            <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 500 }}>{tab === "ioc" ? "IOC Database" : tab === "yara" ? "YARA Rule Engine" : tab === "ja3" ? "JA3/TLS Fingerprinting" : "DGA Detector"}</div>
            <div style={{ fontSize: "var(--s-text-sm)", maxWidth: 400, textAlign: "center" }}>Intelligence module ready. Import data sources or configure feeds to populate.</div>
          </div>
        )}
      </div>
    </div>
  );
};
