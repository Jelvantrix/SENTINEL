import React, { useState } from "react";

interface Integration {
  name: string;
  desc: string;
  status: "connected" | "available" | "connecting";
  icon: string;
}

const defaultIntegrations: Integration[] = [
  { name: "Zeek", desc: "Network security monitor deep parser", status: "connected", icon: "\u25C9" },
  { name: "Syslog Server", desc: "RFC 3164/5424 log receiver", status: "connected", icon: "\u2261" },
  { name: "osquery", desc: "Endpoint visibility agent", status: "connected", icon: "\u2338" },
  { name: "STIX/TAXII", desc: "Threat intelligence sharing", status: "available", icon: "\u2302" },
  { name: "Splunk/ECS", desc: "Elastic Common Schema mapping", status: "available", icon: "\u229E" },
  { name: "OTLP", desc: "OpenTelemetry protocol exporter", status: "available", icon: "\u2263" },
  { name: "Suricata", desc: "IDS/IPS alert ingestion", status: "connected", icon: "\u26A0" },
  { name: "Velociraptor", desc: "Endpoint forensic collection", status: "available", icon: "\u2315" },
];

export const IntegrationsView: React.FC = () => {
  const [integrations, setIntegrations] = useState<Integration[]>(defaultIntegrations);

  const toggleConnection = (name: string) => {
    setIntegrations(prev => prev.map(i => {
      if (i.name !== name) return i;
      if (i.status === "connected") return { ...i, status: "available" as const };
      if (i.status === "available") {
        setTimeout(() => {
          setIntegrations(p => p.map(x => x.name === name ? { ...x, status: "connected" as const } : x));
        }, 1200);
        return { ...i, status: "connecting" as const };
      }
      return i;
    }));
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Integrations</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{integrations.filter(i => i.status === "connected").length} connected &mdash; {integrations.filter(i => i.status === "available").length} available</div>
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: "var(--s-4)" }}>
          {integrations.map(i => (
            <div key={i.name} style={{ background: "var(--s-bg-card)", border: `1px solid ${i.status === "connected" ? "var(--s-online)" : "var(--s-border)"}`, borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", transition: "all 0.15s" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "var(--s-3)" }}>
                <span style={{ fontSize: 22, color: "var(--s-text-accent)" }}>{i.icon}</span>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: i.status === "connected" ? "var(--s-low-bg)" : i.status === "connecting" ? "var(--s-medium-bg)" : "var(--s-bg-badge)", color: i.status === "connected" ? "var(--s-low)" : i.status === "connecting" ? "var(--s-medium)" : "var(--s-text-muted)", textTransform: "uppercase" }}>{i.status}</span>
              </div>
              <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-1)" }}>{i.name}</div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginBottom: "var(--s-3)" }}>{i.desc}</div>
              <button
                onClick={() => toggleConnection(i.name)}
                disabled={i.status === "connecting"}
                style={{ width: "100%", padding: "var(--s-2)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: i.status === "connecting" ? "var(--s-text-disabled)" : "var(--s-text-secondary)", cursor: i.status === "connecting" ? "wait" : "pointer", background: "transparent" }}
              >
                {i.status === "connected" ? "Disconnect" : i.status === "connecting" ? "Connecting..." : "Connect"}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
