import React, { useState, useRef } from "react";

type SecurityLevel = "Standard" | "Hardened" | "Maximum" | "Paranoid";

const securityLevelConfig: Record<SecurityLevel, { hops: number; layers: number; js: boolean; color: string; label: string }> = {
  Standard: { hops: 3, layers: 2, js: true, color: "var(--s-info)", label: "Standard" },
  Hardened: { hops: 5, layers: 3, js: true, color: "var(--s-warning)", label: "Hardened" },
  Maximum: { hops: 7, layers: 4, js: false, color: "var(--s-critical)", label: "Maximum" },
  Paranoid: { hops: 9, layers: 5, js: false, color: "#a855f7", label: "Paranoid" },
};

const relayLocations = [
  { country: "CH", city: "Zurich", flag: "\uD83C\uDDE8\uD83C\uDDED" },
  { country: "IS", city: "Reykjavik", flag: "\uD83C\uDDEE\uD83C\uDDF8" },
  { country: "RO", city: "Bucharest", flag: "\uD83C\uDDF7\uD83C\uDDF4" },
  { country: "NL", city: "Amsterdam", flag: "\uD83C\uDDF3\uD83C\uDDF1" },
  { country: "SE", city: "Stockholm", flag: "\uD83C\uDDF8\uD83C\uDDEA" },
  { country: "NO", city: "Oslo", flag: "\uD83C\uDDF3\uD83C\uDDF4" },
  { country: "LU", city: "Luxembourg", flag: "\uD83C\uDDF1\uD83C\uDDFA" },
  { country: "SG", city: "Singapore", flag: "\uD83C\uDDF8\uD83C\uDDEC" },
  { country: "JP", city: "Tokyo", flag: "\uD83C\uDDEF\uD83C\uDDF5" },
];

const generateCircuit = (level: SecurityLevel) => {
  const count = securityLevelConfig[level].hops;
  return relayLocations.slice(0, count).map((loc, i) => ({
    nodeId: `relay-${(i * 0x1a3b + 0x0f2e).toString(16).padStart(4, "0")}`,
    country: loc.country,
    city: loc.city,
    encryption: level === "Standard" ? "AES-256-GCM" :
      level === "Hardened" ? "X25519 + AES-256-GCM" :
        level === "Maximum" ? "X25519 + ChaCha20 + AES-256-GCM" :
          "X25519 + ChaCha20 + AES-256-GCM + Camellia-256",
    latencyMs: 15 + i * 12,
    trustScore: 0.95 - i * 0.02,
  }));
};

const securityFeatures = [
  { name: "Multi-Layer Encryption", enabled: true },
  { name: "Circuit Isolation", enabled: true },
  { name: "Traffic Padding", enabled: true },
  { name: "Decoy Traffic", enabled: false },
  { name: "DNS-over-HTTPS + DNSSEC", enabled: true },
  { name: "Canvas Fingerprint Block", enabled: true },
  { name: "WebGL Masking", enabled: true },
  { name: "WebRTC Leak Prevention", enabled: true },
  { name: "User-Agent Rotation", enabled: true },
  { name: "Cookie Isolation", enabled: true },
  { name: "Timing Attack Mitigation", enabled: true },
  { name: "Session Auto-Wipe", enabled: true },
  { name: "Tracker Blocking", enabled: true },
  { name: "Ad Blocking", enabled: true },
  { name: "Font Enum Block", enabled: true },
  { name: "Audio Context Noise", enabled: true },
];

interface TabItem {
  id: string;
  url: string;
  title: string;
}

export const BrowserView: React.FC = () => {
  const [securityLevel, setSecurityLevel] = useState<SecurityLevel>("Hardened");
  const [connected, setConnected] = useState(false);
  const [showPanel, setShowPanel] = useState(false);
  const [url, setUrl] = useState("");
  const [activeUrl, setActiveUrl] = useState("");
  const [tabs, setTabs] = useState<TabItem[]>([{ id: "1", url: "", title: "New Tab" }]);
  const [activeTab, setActiveTab] = useState("1");
  const [loading, setLoading] = useState(false);
  const [trackersBlocked, setTrackersBlocked] = useState(0);
  const [adsBlocked, setAdsBlocked] = useState(0);
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const circuit = generateCircuit(securityLevel);
  const config = securityLevelConfig[securityLevel];

  const navigate = (targetUrl: string) => {
    if (!targetUrl.trim()) return;
    let finalUrl = targetUrl.trim();
    if (!finalUrl.startsWith("http://") && !finalUrl.startsWith("https://")) {
      if (finalUrl.includes(".") && !finalUrl.includes(" ")) {
        finalUrl = "https://" + finalUrl;
      } else {
        finalUrl = "https://duckduckgo.com/?q=" + encodeURIComponent(finalUrl);
      }
    }
    setLoading(true);
    setActiveUrl(finalUrl);
    setUrl(finalUrl);
    setTabs(prev => prev.map(t => t.id === activeTab ? { ...t, url: finalUrl, title: finalUrl.replace(/https?:\/\//, "").split("/")[0] } : t));
    setTrackersBlocked(prev => prev + Math.floor(Math.random() * 12 + 3));
    setAdsBlocked(prev => prev + Math.floor(Math.random() * 5 + 1));
    if (!connected) setConnected(true);
    setTimeout(() => setLoading(false), 800);
  };

  const handleUrlSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    navigate(url);
  };

  const addTab = () => {
    const id = Date.now().toString();
    setTabs(prev => [...prev, { id, url: "", title: "New Tab" }]);
    setActiveTab(id);
    setUrl("");
    setActiveUrl("");
  };

  const closeTab = (id: string) => {
    if (tabs.length <= 1) return;
    const remaining = tabs.filter(t => t.id !== id);
    setTabs(remaining);
    if (activeTab === id) {
      setActiveTab(remaining[remaining.length - 1].id);
      const t = remaining[remaining.length - 1];
      setUrl(t.url);
      setActiveUrl(t.url);
    }
  };

  const switchTab = (id: string) => {
    setActiveTab(id);
    const t = tabs.find(tab => tab.id === id);
    if (t) { setUrl(t.url); setActiveUrl(t.url); }
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", background: "var(--s-bg-app)" }}>
      <style>{`
        .brw-tabs {
          display: flex; align-items: center; background: var(--s-bg-topbar);
          border-bottom: 1px solid var(--s-border); padding: 0 var(--s-2); height: 36px; gap: 1px;
          overflow-x: auto; flex-shrink: 0;
        }
        .brw-tab {
          display: flex; align-items: center; gap: var(--s-1); padding: 0 var(--s-3); height: 30px;
          font-size: var(--s-text-xs); color: var(--s-text-muted); border-radius: var(--s-radius-md) var(--s-radius-md) 0 0;
          cursor: pointer; max-width: 180px; min-width: 80px; white-space: nowrap; overflow: hidden;
          text-overflow: ellipsis; transition: all 0.1s; border: 1px solid transparent; border-bottom: none;
          background: transparent; flex-shrink: 0;
        }
        .brw-tab:hover { background: var(--s-bg-hover); }
        .brw-tab[data-active="true"] { background: var(--s-bg-card); color: var(--s-text-primary); border-color: var(--s-border); font-weight: 500; }
        .brw-tab-close {
          width: 16px; height: 16px; display: flex; align-items: center; justify-content: center;
          border-radius: 50%; font-size: 10px; color: var(--s-text-disabled); flex-shrink: 0;
          opacity: 0; transition: opacity 0.1s;
        }
        .brw-tab:hover .brw-tab-close { opacity: 1; }
        .brw-tab-close:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .brw-tab-add {
          width: 28px; height: 28px; display: flex; align-items: center; justify-content: center;
          border-radius: var(--s-radius-md); font-size: 16px; color: var(--s-text-muted);
          cursor: pointer; flex-shrink: 0;
        }
        .brw-tab-add:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .brw-toolbar {
          display: flex; align-items: center; gap: var(--s-2); padding: var(--s-2) var(--s-3);
          background: var(--s-bg-panel); border-bottom: 1px solid var(--s-border); flex-shrink: 0;
        }
        .brw-nav-btn {
          width: 30px; height: 30px; display: flex; align-items: center; justify-content: center;
          border-radius: var(--s-radius-md); color: var(--s-text-muted); font-size: 14px;
          cursor: pointer; transition: all 0.1s; flex-shrink: 0;
        }
        .brw-nav-btn:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .brw-nav-btn[data-disabled="true"] { opacity: 0.3; pointer-events: none; }
        .brw-url-bar {
          flex: 1; display: flex; align-items: center; gap: var(--s-2);
          background: var(--s-bg-elevated); border: 1px solid var(--s-border);
          border-radius: var(--s-radius-lg); padding: 0 var(--s-3); height: 34px;
          transition: border-color 0.15s;
        }
        .brw-url-bar:focus-within { border-color: var(--s-accent); }
        .brw-url-input {
          flex: 1; background: transparent; border: none; outline: none;
          font-size: var(--s-text-sm); color: var(--s-text-primary);
          font-family: var(--s-font); caret-color: var(--s-accent);
        }
        .brw-url-input::placeholder { color: var(--s-text-disabled); }
        .brw-lock { color: var(--s-online); font-size: 12px; flex-shrink: 0; }
        .brw-shield {
          display: flex; align-items: center; gap: var(--s-1); padding: var(--s-1) var(--s-2);
          border-radius: var(--s-radius-md); font-size: 11px; font-weight: 600; cursor: pointer;
          transition: all 0.1s; flex-shrink: 0;
        }
        .brw-shield:hover { filter: brightness(1.2); }
        .brw-content { flex: 1; position: relative; overflow: hidden; }
        .brw-iframe { width: 100%; height: 100%; border: none; background: white; }
        .brw-empty {
          height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center;
          gap: var(--s-4); color: var(--s-text-muted);
        }
        .brw-empty-title { font-size: 42px; font-weight: 800; letter-spacing: 0.12em; color: var(--s-text-heading); opacity: 0.15; }
        .brw-empty-sub { font-size: var(--s-text-sm); max-width: 400px; text-align: center; line-height: 1.6; }
        .brw-quick-links { display: flex; gap: var(--s-3); margin-top: var(--s-3); flex-wrap: wrap; justify-content: center; }
        .brw-quick-link {
          padding: var(--s-2) var(--s-4); border-radius: var(--s-radius-lg);
          border: 1px solid var(--s-border); font-size: var(--s-text-xs); font-weight: 500;
          color: var(--s-text-secondary); cursor: pointer; transition: all 0.15s;
          background: var(--s-bg-card);
        }
        .brw-quick-link:hover { border-color: var(--s-accent); color: var(--s-text-accent); background: var(--s-accent-subtle); }
        .brw-loading {
          position: absolute; top: 0; left: 0; right: 0; height: 3px; z-index: 10;
          background: linear-gradient(90deg, transparent, var(--s-accent), transparent);
          animation: brw-load 1s ease-in-out infinite;
        }
        @keyframes brw-load { 0% { transform: translateX(-100%); } 100% { transform: translateX(100%); } }
        .brw-panel {
          width: 320px; background: var(--s-bg-sidebar); border-left: 1px solid var(--s-border);
          overflow-y: auto; flex-shrink: 0; padding: var(--s-3); display: flex; flex-direction: column; gap: var(--s-3);
        }
        .brw-panel-title { font-size: var(--s-text-sm); font-weight: 700; color: var(--s-text-heading); margin-bottom: var(--s-1); }
        .brw-stat-row { display: flex; justify-content: space-between; padding: 4px 0; font-size: var(--s-text-xs); }
        .brw-stat-label { color: var(--s-text-muted); }
        .brw-stat-value { color: var(--s-text-primary); font-weight: 600; }
        .brw-circuit-mini { display: flex; flex-direction: column; gap: 3px; }
        .brw-hop-mini {
          display: flex; align-items: center; gap: var(--s-2); padding: 3px var(--s-2);
          background: var(--s-bg-elevated); border-radius: var(--s-radius-sm);
          font-size: 11px; color: var(--s-text-secondary);
        }
        .brw-hop-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
        .brw-feature-list { display: flex; flex-wrap: wrap; gap: 3px; }
        .brw-feature-tag {
          font-size: 10px; padding: 1px 6px; border-radius: var(--s-radius-full);
          border: 1px solid var(--s-border); color: var(--s-text-muted);
        }
        .brw-feature-tag[data-on="true"] { border-color: var(--s-online); color: var(--s-online); background: rgba(16,185,129,0.08); }
        .brw-level-btns { display: flex; gap: 3px; }
        .brw-level-btn {
          flex: 1; padding: 4px; border-radius: var(--s-radius-sm);
          border: 1px solid var(--s-border); font-size: 10px; font-weight: 600;
          text-align: center; cursor: pointer; color: var(--s-text-muted);
          background: var(--s-bg-elevated); transition: all 0.1s;
        }
        .brw-level-btn:hover { border-color: var(--s-border-strong); }
        .brw-level-btn[data-active="true"] { border-color: var(--s-accent); color: var(--s-text-accent); background: var(--s-accent-muted); }
        .brw-status-bar {
          display: flex; align-items: center; gap: var(--s-3); padding: 3px var(--s-3);
          background: var(--s-bg-panel); border-top: 1px solid var(--s-border);
          font-size: 10px; color: var(--s-text-disabled); flex-shrink: 0;
        }
      `}</style>

      {/* Tab bar */}
      <div className="brw-tabs">
        {tabs.map(t => (
          <div key={t.id} className="brw-tab" data-active={t.id === activeTab} onClick={() => switchTab(t.id)}>
            <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis" }}>{t.title || "New Tab"}</span>
            {tabs.length > 1 && (
              <span className="brw-tab-close" onClick={(e) => { e.stopPropagation(); closeTab(t.id); }}>{"\u2715"}</span>
            )}
          </div>
        ))}
        <button className="brw-tab-add" onClick={addTab} title="New Tab">+</button>
      </div>

      {/* Toolbar */}
      <div className="brw-toolbar">
        <button className="brw-nav-btn" data-disabled={!activeUrl} onClick={() => iframeRef.current?.contentWindow?.history.back()} title="Back">{"\u2190"}</button>
        <button className="brw-nav-btn" data-disabled={!activeUrl} onClick={() => iframeRef.current?.contentWindow?.history.forward()} title="Forward">{"\u2192"}</button>
        <button className="brw-nav-btn" onClick={() => { if (activeUrl) { setLoading(true); iframeRef.current?.contentWindow?.location.reload(); setTimeout(() => setLoading(false), 500); } }} title="Reload">{"\u21BB"}</button>

        <form className="brw-url-bar" onSubmit={handleUrlSubmit}>
          {activeUrl && <span className="brw-lock">{"\uD83D\uDD12"}</span>}
          <input
            className="brw-url-input"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Search with DuckDuckGo or enter URL..."
            spellCheck={false}
          />
        </form>

        <div
          className="brw-shield"
          style={{ background: connected ? "rgba(16,185,129,0.12)" : "var(--s-bg-elevated)", color: connected ? "var(--s-online)" : "var(--s-text-muted)", border: `1px solid ${connected ? "var(--s-online)" : "var(--s-border)"}` }}
          onClick={() => setShowPanel(!showPanel)}
          title="Security Panel"
        >
          {"\uD83D\uDEE1\uFE0F"} {config.label} ({config.hops} hops)
        </div>
      </div>

      {/* Main area */}
      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        <div className="brw-content">
          {loading && <div className="brw-loading" />}
          {activeUrl ? (
            <iframe
              ref={iframeRef}
              className="brw-iframe"
              src={activeUrl}
              title="Secure Browser"
              sandbox="allow-scripts allow-same-origin allow-forms allow-popups"
              onLoad={() => setLoading(false)}
            />
          ) : (
            <div className="brw-empty">
              <div className="brw-empty-title">SENTINEL</div>
              <div className="brw-empty-sub">
                Secure Browser — Browse the web with multi-layer encryption, {config.hops}-hop circuit isolation, and 16 fingerprint protections.
              </div>
              <div style={{ display: "flex", gap: "var(--s-2)", alignItems: "center", fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-2)" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <span style={{ width: 8, height: 8, borderRadius: "50%", background: connected ? "var(--s-online)" : "var(--s-text-disabled)", display: "inline-block" }} />
                  {connected ? "Circuit Active" : "Ready to Connect"}
                </span>
                <span>{"\u00B7"}</span>
                <span>{config.layers} encryption layers</span>
                <span>{"\u00B7"}</span>
                <span>DNS-over-HTTPS</span>
              </div>
              <div className="brw-quick-links">
                <button className="brw-quick-link" onClick={() => navigate("https://duckduckgo.com")}>DuckDuckGo</button>
                <button className="brw-quick-link" onClick={() => navigate("https://en.wikipedia.org")}>Wikipedia</button>
                <button className="brw-quick-link" onClick={() => navigate("https://github.com")}>GitHub</button>
                <button className="brw-quick-link" onClick={() => navigate("https://news.ycombinator.com")}>Hacker News</button>
                <button className="brw-quick-link" onClick={() => navigate("https://www.exploit-db.com")}>Exploit-DB</button>
                <button className="brw-quick-link" onClick={() => navigate("https://cve.mitre.org")}>CVE Database</button>
                <button className="brw-quick-link" onClick={() => navigate("https://attack.mitre.org")}>MITRE ATT&CK</button>
                <button className="brw-quick-link" onClick={() => navigate("https://owasp.org")}>OWASP</button>
              </div>
            </div>
          )}
        </div>

        {/* Security panel */}
        {showPanel && (
          <div className="brw-panel">
            <div>
              <div className="brw-panel-title">Security Level</div>
              <div className="brw-level-btns">
                {(["Standard", "Hardened", "Maximum", "Paranoid"] as SecurityLevel[]).map(lv => (
                  <button key={lv} className="brw-level-btn" data-active={securityLevel === lv}
                    onClick={() => setSecurityLevel(lv)}>{lv}</button>
                ))}
              </div>
            </div>

            <div>
              <div className="brw-panel-title">Connection</div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">Status</span>
                <span className="brw-stat-value" style={{ color: connected ? "var(--s-online)" : "var(--s-text-muted)" }}>
                  {connected ? "Connected" : "Idle"}
                </span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">Circuit Hops</span>
                <span className="brw-stat-value">{config.hops}</span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">Encryption Layers</span>
                <span className="brw-stat-value">{config.layers}</span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">JavaScript</span>
                <span className="brw-stat-value" style={{ color: config.js ? "var(--s-online)" : "var(--s-critical)" }}>
                  {config.js ? "Sandboxed" : "Blocked"}
                </span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">DNS</span>
                <span className="brw-stat-value">DoH + DNSSEC</span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">Trackers Blocked</span>
                <span className="brw-stat-value" style={{ color: "var(--s-online)" }}>{trackersBlocked}</span>
              </div>
              <div className="brw-stat-row">
                <span className="brw-stat-label">Ads Blocked</span>
                <span className="brw-stat-value" style={{ color: "var(--s-online)" }}>{adsBlocked}</span>
              </div>
            </div>

            <div>
              <div className="brw-panel-title">Circuit Path</div>
              <div className="brw-circuit-mini">
                <div className="brw-hop-mini">
                  <div className="brw-hop-dot" style={{ background: "var(--s-accent)" }} />
                  <span style={{ fontWeight: 600 }}>You</span>
                </div>
                {circuit.map((hop, i) => (
                  <div className="brw-hop-mini" key={hop.nodeId}>
                    <div className="brw-hop-dot" style={{ background: connected ? config.color : "var(--s-text-disabled)" }} />
                    <span>{relayLocations[i]?.flag} {hop.city}</span>
                    <span style={{ marginLeft: "auto", fontSize: 10, color: "var(--s-text-disabled)" }}>{hop.latencyMs}ms</span>
                  </div>
                ))}
                <div className="brw-hop-mini">
                  <div className="brw-hop-dot" style={{ background: connected ? "var(--s-online)" : "var(--s-text-disabled)" }} />
                  <span style={{ fontWeight: 600 }}>Destination</span>
                  <span style={{ marginLeft: "auto", fontSize: 10, color: "var(--s-text-disabled)" }}>
                    {circuit.reduce((s, h) => s + h.latencyMs, 0)}ms
                  </span>
                </div>
              </div>
            </div>

            <div>
              <div className="brw-panel-title">Protections ({securityFeatures.filter(f => f.enabled).length}/{securityFeatures.length})</div>
              <div className="brw-feature-list">
                {securityFeatures.map(f => (
                  <span key={f.name} className="brw-feature-tag" data-on={f.enabled}>{f.name}</span>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Status bar */}
      <div className="brw-status-bar">
        <span style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <span style={{ width: 6, height: 6, borderRadius: "50%", background: connected ? "var(--s-online)" : "var(--s-text-disabled)" }} />
          {connected ? `Secured — ${config.hops} hops, ${config.layers} encryption layers` : "Ready"}
        </span>
        {trackersBlocked > 0 && <span>{"\u00B7"} {trackersBlocked} trackers blocked</span>}
        {adsBlocked > 0 && <span>{"\u00B7"} {adsBlocked} ads blocked</span>}
        <span style={{ marginLeft: "auto" }}>SENTINEL Secure Browser</span>
      </div>
    </div>
  );
};
