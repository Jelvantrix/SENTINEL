import React, { useState } from "react";
import { useUiStore } from "../store/ui";

export const SettingsView: React.FC = () => {
  const { theme, toggleTheme } = useUiStore();
  const [tab, setTab] = useState("general");
  const sections = ["general", "storage", "detection", "plugins", "about"];

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Settings</div>
      </div>
      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        <div style={{ width: 200, borderRight: "1px solid var(--s-border)", padding: "var(--s-3)", overflow: "auto" }}>
          {sections.map(s => (
            <button key={s} onClick={() => setTab(s)} style={{ display: "block", width: "100%", padding: "var(--s-2) var(--s-3)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", fontWeight: tab === s ? 600 : 400, color: tab === s ? "var(--s-text-accent)" : "var(--s-text-muted)", background: tab === s ? "var(--s-accent-subtle)" : "none", textAlign: "left", marginBottom: "var(--s-1)", textTransform: "capitalize", transition: "all 0.1s", border: "none", cursor: "pointer" }}>{s}</button>
          ))}
        </div>
        <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
          {tab === "general" && (
            <div style={{ maxWidth: 600 }}>
              <h3 style={{ fontSize: "var(--s-text-lg)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-4)" }}>General Settings</h3>
              <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-4)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "var(--s-3) var(--s-4)", background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)" }}>
                  <div><div style={{ fontWeight: 500 }}>Theme</div><div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Switch between dark and light mode</div></div>
                  <button onClick={toggleTheme} style={{ padding: "var(--s-1_5) var(--s-3)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: "var(--s-text-secondary)" }}>{theme === "dark" ? "Switch to Light" : "Switch to Dark"}</button>
                </div>
                <div style={{ padding: "var(--s-3) var(--s-4)", background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)" }}>
                  <div style={{ fontWeight: 500 }}>Event Schema</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>sentinel/event/v1</div>
                </div>
                <div style={{ padding: "var(--s-3) var(--s-4)", background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)" }}>
                  <div style={{ fontWeight: 500 }}>Platform Version</div>
                  <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>SENTINEL v0.1.0 &mdash; 47 crates, 487 tests</div>
                </div>
              </div>
            </div>
          )}
          {tab === "about" && (
            <div style={{ maxWidth: 600 }}>
              <h3 style={{ fontSize: "var(--s-text-lg)", fontWeight: 600, color: "var(--s-text-heading)", marginBottom: "var(--s-4)" }}>About SENTINEL</h3>
              <div style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-5)" }}>
                <div style={{ fontSize: "var(--s-text-2xl)", fontWeight: 700, color: "var(--s-text-heading)", marginBottom: "var(--s-3)" }}>SENTINEL</div>
                <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", lineHeight: 1.7 }}>
                  Local-first, offline-sovereign cyber defense platform.<br />
                  47 Rust crates &mdash; ~50,000 lines &mdash; 487 tests<br />
                  Zero cloud. Zero telemetry. Complete sovereignty.<br /><br />
                  Modules: Events, Ingestion, Graph, Timeline, Correlation, Scoring, Rules, Evidence, Response, Export, Search, Identity, Assets, Baseline, Forensics, Intel, Analysis, Hardening, Analytics, Integrations, Deception, Sandbox, AI/ML, eBPF, Attack Sim, Memory, DPI, Zero Trust, Supply Chain, Autonomous, Recon, Exploit, WebApp, Network Attack, Priv Esc, Persistence, Social, Crypto Attack, Cloud Pentest, Report Gen, Secure Browser
                </div>
              </div>
            </div>
          )}
          {tab !== "general" && tab !== "about" && (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 300, color: "var(--s-text-muted)" }}>
              <div style={{ fontSize: 40, opacity: 0.3, marginBottom: "var(--s-3)" }}>{"\u2699"}</div>
              <div style={{ fontSize: "var(--s-text-lg)", fontWeight: 500 }}>{tab.charAt(0).toUpperCase() + tab.slice(1)} Settings</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
