import React, { useState } from "react";
import { useUiStore } from "../store/ui";
const assets = [
  { name: "SENTINEL-NODE-01", type: "Endpoint", os: "Linux (Local)", ip: "127.0.0.1", criticality: "High", risk: 18, status: "online", lastSeen: "Active now" },
  { name: "SENTINEL-MONITOR", type: "Service", os: "Linux (Local)", ip: "127.0.0.1", criticality: "Critical", risk: 10, status: "online", lastSeen: "Active now" },
  { name: "SENTINEL-SCANNER", type: "Service", os: "Linux (Local)", ip: "127.0.0.1", criticality: "High", risk: 15, status: "online", lastSeen: "Active now" },
  { name: "SENTINEL-HONEYPOT", type: "Deception", os: "Linux (Local)", ip: "0.0.0.0", criticality: "Medium", risk: 5, status: "online", lastSeen: "Active now" },
  { name: "SENTINEL-SANDBOX", type: "Sandbox", os: "Isolated VM", ip: "10.0.0.100", criticality: "Medium", risk: 8, status: "ready", lastSeen: "Standby" },
];
const critColor: Record<string, string> = { Critical: "var(--s-critical)", High: "var(--s-high)", Medium: "var(--s-medium)", Low: "var(--s-low)" };
export const AssetsView: React.FC = () => {
  const openInspector = useUiStore(s => s.openInspector);
  const [showAdd, setShowAdd] = useState(false);
  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Asset Inventory</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{assets.length} assets monitored &mdash; {assets.filter(a => a.status === "online").length} online</div>
        </div>
        <button onClick={() => setShowAdd(!showAdd)} style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer" }}>+ Add Asset</button>
      </div>
      {showAdd && (
        <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-elevated)", display: "flex", gap: "var(--s-3)", alignItems: "flex-end" }}>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Asset Name</div>
            <input placeholder="e.g. WS-001" style={{ width: "100%", padding: "var(--s-1_5) var(--s-3)", background: "var(--s-bg-input)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }} />
          </div>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>IP Address</div>
            <input placeholder="e.g. 10.0.1.50" style={{ width: "100%", padding: "var(--s-1_5) var(--s-3)", background: "var(--s-bg-input)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }} />
          </div>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-1)" }}>Type</div>
            <select style={{ width: "100%", padding: "var(--s-1_5) var(--s-3)", background: "var(--s-bg-input)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }}>
              <option>Endpoint</option><option>Server</option><option>Network</option><option>IoT</option><option>Service</option>
            </select>
          </div>
          <button onClick={() => setShowAdd(false)} style={{ padding: "var(--s-1_5) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer", whiteSpace: "nowrap" }}>Save Asset</button>
        </div>
      )}
      <div style={{ flex: 1, overflow: "auto" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: "var(--s-4)", padding: "var(--s-5)" }}>
          {assets.map(a => (
            <div key={a.name} onClick={() => openInspector({ type: "host", id: a.name, label: a.name })} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", cursor: "pointer", transition: "all 0.15s" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "var(--s-3)" }}>
                <div>
                  <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{a.name}</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>{a.type} &mdash; {a.os}</div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "var(--s-1)" }}>
                  <span style={{ width: 6, height: 6, borderRadius: "50%", background: a.status === "online" ? "var(--s-online)" : "var(--s-medium)" }} />
                  <span style={{ fontSize: "var(--s-text-2xs)", color: "var(--s-text-muted)" }}>{a.lastSeen}</span>
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "var(--s-2)", fontSize: "var(--s-text-xs)" }}>
                <div><span style={{ color: "var(--s-text-muted)" }}>IP</span><div style={{ fontFamily: "var(--s-font-mono)", marginTop: 2 }}>{a.ip}</div></div>
                <div><span style={{ color: "var(--s-text-muted)" }}>Criticality</span><div style={{ color: critColor[a.criticality], fontWeight: 600, marginTop: 2 }}>{a.criticality}</div></div>
                <div><span style={{ color: "var(--s-text-muted)" }}>Risk</span><div style={{ color: a.risk > 60 ? "var(--s-critical)" : a.risk > 35 ? "var(--s-medium)" : "var(--s-low)", fontWeight: 700, marginTop: 2 }}>{a.risk}/100</div></div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
