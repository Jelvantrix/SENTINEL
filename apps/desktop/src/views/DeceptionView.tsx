import React, { useState } from "react";

interface Honeypot {
  name: string;
  port: number;
  status: "active" | "standby";
  hits: number;
  lastHit: string;
  attacker: string;
}

const defaultHoneypots: Honeypot[] = [
  { name: "SSH Honeypot", port: 2222, status: "active", hits: 47, lastHit: "3 min ago", attacker: "185.220.101.42" },
  { name: "HTTP Honeypot", port: 8080, status: "active", hits: 123, lastHit: "1 min ago", attacker: "45.33.32.156" },
  { name: "SMB Honeypot", port: 445, status: "active", hits: 18, lastHit: "15 min ago", attacker: "10.0.3.17" },
  { name: "RDP Honeypot", port: 3389, status: "active", hits: 34, lastHit: "8 min ago", attacker: "91.134.12.67" },
  { name: "Database Honeypot", port: 3306, status: "standby", hits: 5, lastHit: "2 hours ago", attacker: "203.0.113.42" },
];

const canaries = [
  { type: "File Canary", location: "/etc/shadow.bak", status: "deployed", triggered: false },
  { type: "DNS Canary", location: "internal-api.corp.local", status: "deployed", triggered: true },
  { type: "AWS Key Canary", location: "AKIA..config/.aws/credentials", status: "deployed", triggered: false },
  { type: "Credential Canary", location: ".env.production", status: "deployed", triggered: true },
];

const attackerProfiles = [
  { ip: "185.220.101.42", country: "Germany", isp: "Tor Exit Node", skill: "Intermediate", intent: "Credential Theft", tools: "Hydra, Nmap", sessions: 12, lastSeen: "3 min ago", risk: 72 },
  { ip: "45.33.32.156", country: "United States", isp: "Linode LLC", skill: "Advanced", intent: "Reconnaissance", tools: "Nmap, Nikto, SQLMap", sessions: 8, lastSeen: "1 min ago", risk: 85 },
  { ip: "91.134.12.67", country: "France", isp: "OVH SAS", skill: "Script Kiddie", intent: "RDP Brute Force", tools: "Crowbar", sessions: 34, lastSeen: "8 min ago", risk: 45 },
  { ip: "203.0.113.42", country: "Unknown", isp: "VPN Provider", skill: "APT", intent: "Espionage", tools: "Custom Tooling", sessions: 2, lastSeen: "2 hours ago", risk: 95 },
];

export const DeceptionView: React.FC = () => {
  const [tab, setTab] = useState("honeypots");
  const [honeypots, setHoneypots] = useState<Honeypot[]>(defaultHoneypots);

  const toggleHoneypot = (name: string) => {
    setHoneypots(prev => prev.map(h => {
      if (h.name !== name) return h;
      return { ...h, status: h.status === "active" ? "standby" as const : "active" as const };
    }));
  };

  const threatLevel = (() => {
    const total = honeypots.reduce((acc, h) => acc + h.hits, 0);
    if (total > 200) return { level: "Critical", color: "var(--s-critical)" };
    if (total > 100) return { level: "High", color: "var(--s-high)" };
    if (total > 50) return { level: "Elevated", color: "var(--s-medium)" };
    return { level: "Low", color: "var(--s-low)" };
  })();

  const skillColor: Record<string, string> = { "Script Kiddie": "var(--s-low)", "Intermediate": "var(--s-medium)", "Advanced": "var(--s-high)", "APT": "var(--s-critical)" };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Deception & Honeypots</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Deploy decoy services, canary tokens, and track attackers with full profiling</div>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["honeypots", "canaries", "attackers", "orchestrator"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>{t}</button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
        {tab === "honeypots" && <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
          {honeypots.map(h => (
            <div key={h.name} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "var(--s-3)" }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: h.status === "active" ? "var(--s-online)" : "var(--s-text-muted)" }} />
                <div>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{h.name} <span style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", fontFamily: "var(--s-font-mono)" }}>:{h.port}</span></div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Last: {h.lastHit} from {h.attacker}</div>
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "var(--s-4)" }}>
                <div style={{ textAlign: "right" }}><div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{h.hits}</div><div style={{ fontSize: "var(--s-text-2xs)", color: "var(--s-text-muted)" }}>HITS</div></div>
                <button onClick={() => toggleHoneypot(h.name)} style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: h.status === "active" ? "var(--s-critical)" : "var(--s-low)", cursor: "pointer", background: "transparent" }}>
                  {h.status === "active" ? "Deactivate" : "Activate"}
                </button>
              </div>
            </div>
          ))}
        </div>}
        {tab === "canaries" && <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: "var(--s-3)" }}>
          {canaries.map(c => (
            <div key={c.location} style={{ background: "var(--s-bg-card)", border: `1px solid ${c.triggered ? "var(--s-critical)" : "var(--s-border)"}`, borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "var(--s-2)" }}>
                <span style={{ fontSize: "var(--s-text-md)", fontWeight: 600, color: "var(--s-text-heading)" }}>{c.type}</span>
                {c.triggered && <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "var(--s-critical-bg)", color: "var(--s-critical)" }}>TRIGGERED</span>}
              </div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", fontFamily: "var(--s-font-mono)" }}>{c.location}</div>
            </div>
          ))}
        </div>}
        {tab === "attackers" && <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
          {attackerProfiles.map(a => (
            <div key={a.ip} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "var(--s-3)" }}>
                <div>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)", fontFamily: "var(--s-font-mono)" }}>{a.ip}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{a.country} &mdash; {a.isp}</div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "var(--s-2)" }}>
                  <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "var(--s-bg-badge)", color: skillColor[a.skill] || "var(--s-text-muted)", textTransform: "uppercase" }}>{a.skill}</span>
                  <span style={{ fontSize: "var(--s-text-lg)", fontWeight: 700, color: a.risk > 80 ? "var(--s-critical)" : a.risk > 50 ? "var(--s-high)" : "var(--s-medium)" }}>{a.risk}</span>
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr 1fr", gap: "var(--s-3)", fontSize: "var(--s-text-xs)" }}>
                <div><span style={{ color: "var(--s-text-muted)" }}>Intent</span><div style={{ fontWeight: 500, marginTop: 2 }}>{a.intent}</div></div>
                <div><span style={{ color: "var(--s-text-muted)" }}>Tools</span><div style={{ fontWeight: 500, marginTop: 2, fontFamily: "var(--s-font-mono)" }}>{a.tools}</div></div>
                <div><span style={{ color: "var(--s-text-muted)" }}>Sessions</span><div style={{ fontWeight: 500, marginTop: 2 }}>{a.sessions}</div></div>
                <div><span style={{ color: "var(--s-text-muted)" }}>Last Seen</span><div style={{ fontWeight: 500, marginTop: 2 }}>{a.lastSeen}</div></div>
              </div>
            </div>
          ))}
        </div>}
        {tab === "orchestrator" && (
          <div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "var(--s-4)", marginBottom: "var(--s-5)" }}>
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: threatLevel.color }}>{threatLevel.level}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Threat Level</div>
              </div>
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{honeypots.filter(h => h.status === "active").length}/{honeypots.length}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Active Honeypots</div>
              </div>
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>{honeypots.reduce((acc, h) => acc + h.hits, 0)}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Total Hits</div>
              </div>
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", textAlign: "center" }}>
                <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-critical)" }}>{canaries.filter(c => c.triggered).length}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Canaries Triggered</div>
              </div>
            </div>
            <div style={{ fontSize: "var(--s-text-md)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-3)" }}>Automated Responses</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-2)" }}>
              {["Block IPs after 5 failed SSH attempts", "Alert on canary file access", "Isolate host on honeypot credential use", "Rate-limit suspicious HTTP scanners", "DNS blackhole known C2 domains"].map(r => (
                <div key={r} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", padding: "var(--s-3)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-heading)" }}>{r}</span>
                  <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "var(--s-low-bg)", color: "var(--s-low)" }}>ACTIVE</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
