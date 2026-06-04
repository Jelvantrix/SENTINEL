import React, { useState } from "react";
import { useUiStore } from "../store/ui";

const nodes = [
  { id: "SENTINEL-NODE-01", type: "host", x: 400, y: 200, risk: 72 },
  { id: "SENTINEL-MONITOR", type: "host", x: 600, y: 150, risk: 45 },
  { id: "operator-1", type: "user", x: 300, y: 100, risk: 45 },
  { id: "powershell.exe", type: "process", x: 350, y: 300, risk: 95 },
  { id: "45.33.32.156", type: "network", x: 200, y: 350, risk: 90 },
  { id: "update.exe", type: "file", x: 500, y: 350, risk: 88 },
  { id: "SENTINEL-SCANNER", type: "host", x: 700, y: 300, risk: 58 },
  { id: "admin", type: "user", x: 500, y: 80, risk: 72 },
];

const edges = [
  { from: "operator-1", to: "SENTINEL-NODE-01", label: "logged in" },
  { from: "SENTINEL-NODE-01", to: "powershell.exe", label: "spawned" },
  { from: "powershell.exe", to: "45.33.32.156", label: "connected" },
  { from: "powershell.exe", to: "update.exe", label: "dropped" },
  { from: "SENTINEL-NODE-01", to: "SENTINEL-MONITOR", label: "lateral" },
  { from: "admin", to: "SENTINEL-MONITOR", label: "auth" },
  { from: "SENTINEL-MONITOR", to: "SENTINEL-SCANNER", label: "lateral" },
];

const typeColor: Record<string, string> = { host: "#3b82f6", user: "#8b5cf6", process: "#ef4444", network: "#f97316", file: "#eab308" };

export const GraphView: React.FC = () => {
  const openInspector = useUiStore(s => s.openInspector);
  const [mode, setMode] = useState("entity");

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-3) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Graph Explorer</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)" }}>Entity relationships, process ancestry, trust propagation</div>
        </div>
        <div style={{ display: "flex", gap: "var(--s-1)" }}>
          {["entity", "process", "trust", "network"].map(m => (
            <button key={m} onClick={() => setMode(m)} style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, borderRadius: "var(--s-radius-md)", border: "1px solid var(--s-border)", color: mode === m ? "var(--s-text-accent)" : "var(--s-text-muted)", background: mode === m ? "var(--s-accent-subtle)" : "none", textTransform: "capitalize" }}>{m}</button>
          ))}
        </div>
      </div>
      <div style={{ flex: 1, position: "relative", background: "var(--s-bg-app)" }}>
        <svg width="100%" height="100%" viewBox="0 0 900 500">
          <defs>
            <marker id="arrow" markerWidth="10" markerHeight="7" refX="10" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" fill="var(--s-border-strong)" /></marker>
          </defs>
          {edges.map((e, i) => {
            const from = nodes.find(n => n.id === e.from);
            const to = nodes.find(n => n.id === e.to);
            if (!from || !to) return null;
            return <g key={i}><line x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke="var(--s-border-strong)" strokeWidth="1.5" markerEnd="url(#arrow)" opacity="0.6" /><text x={(from.x + to.x) / 2} y={(from.y + to.y) / 2 - 6} textAnchor="middle" fill="var(--s-text-muted)" fontSize="10" fontFamily="var(--s-font)">{e.label}</text></g>;
          })}
          {nodes.map(n => (
            <g key={n.id} style={{ cursor: "pointer" }} onClick={() => openInspector({ type: n.type, id: n.id, label: n.id })}>
              <circle cx={n.x} cy={n.y} r={n.risk > 70 ? 28 : 22} fill={typeColor[n.type] + "22"} stroke={typeColor[n.type]} strokeWidth="2" />
              <circle cx={n.x} cy={n.y} r={4} fill={typeColor[n.type]} />
              <text x={n.x} y={n.y + (n.risk > 70 ? 42 : 36)} textAnchor="middle" fill="var(--s-text-primary)" fontSize="11" fontFamily="var(--s-font)" fontWeight="500">{n.id}</text>
              <text x={n.x} y={n.y + (n.risk > 70 ? 54 : 48)} textAnchor="middle" fill="var(--s-text-muted)" fontSize="9" fontFamily="var(--s-font)">{n.type}</text>
            </g>
          ))}
        </svg>
        <div style={{ position: "absolute", bottom: "var(--s-4)", left: "var(--s-4)", display: "flex", gap: "var(--s-3)", background: "var(--s-bg-panel)", padding: "var(--s-2) var(--s-3)", borderRadius: "var(--s-radius-md)", border: "1px solid var(--s-border)", fontSize: "var(--s-text-2xs)" }}>
          {Object.entries(typeColor).map(([type, color]) => (
            <div key={type} style={{ display: "flex", alignItems: "center", gap: "var(--s-1)" }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: color }} />
              <span style={{ color: "var(--s-text-muted)", textTransform: "capitalize" }}>{type}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
