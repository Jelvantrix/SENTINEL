import React, { useState } from "react";

const savedSearches = [
  { name: "Encoded PowerShell", query: 'process.name:"powershell.exe" AND command_line:"*-enc*"', hits: 47 },
  { name: "LSASS Access", query: 'target.process:"lsass.exe" AND access_mask:0x1010', hits: 12 },
  { name: "Lateral Movement", query: 'event_type:network AND destination.port:(445 OR 3389 OR 5985)', hits: 89 },
  { name: "DGA Domains", query: 'dns.query.length:>20 AND dns.entropy:>3.5', hits: 23 },
  { name: "Data Exfil", query: 'network.bytes_out:>1000000 AND destination.geo.country:!"US"', hits: 5 },
];

export const SearchView: React.FC = () => {
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<"search" | "hunt">("search");

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", overflow: "hidden" }} className="animate-fade-in">
      <style>{`
        .s-search-header { padding: var(--s-5); border-bottom: 1px solid var(--s-border); background: var(--s-bg-panel); }
        .s-search-title { font-size: var(--s-text-xl); font-weight: var(--s-weight-bold); color: var(--s-text-heading); margin-bottom: var(--s-3); }
        .s-search-tabs { display: flex; gap: var(--s-1); margin-bottom: var(--s-4); }
        .s-search-tab { padding: var(--s-2) var(--s-4); font-size: var(--s-text-sm); font-weight: var(--s-weight-medium); border-radius: var(--s-radius-md); border: 1px solid var(--s-border); color: var(--s-text-muted); transition: all var(--s-transition-fast); }
        .s-search-tab:hover { color: var(--s-text-primary); border-color: var(--s-border-strong); }
        .s-search-tab[data-active="true"] { background: var(--s-accent-muted); border-color: var(--s-accent); color: var(--s-text-accent); }
        .s-search-bar { display: flex; gap: var(--s-2); }
        .s-search-input { flex: 1; font-family: var(--s-font-mono); font-size: var(--s-text-md); padding: var(--s-3) var(--s-4); background: var(--s-bg-input); border: 1px solid var(--s-border); border-radius: var(--s-radius-md); color: var(--s-text-primary); }
        .s-search-input:focus { border-color: var(--s-border-focus); box-shadow: 0 0 0 3px var(--s-accent-muted); }
        .s-search-btn { padding: var(--s-3) var(--s-6); background: var(--s-accent); color: white; font-weight: var(--s-weight-semibold); border-radius: var(--s-radius-md); font-size: var(--s-text-md); transition: background var(--s-transition-fast); }
        .s-search-btn:hover { background: var(--s-accent-hover); }
        .s-search-body { flex: 1; display: grid; grid-template-columns: 1fr 300px; overflow: hidden; }
        .s-search-results { padding: var(--s-5); overflow-y: auto; }
        .s-search-sidebar { border-left: 1px solid var(--s-border); padding: var(--s-4); overflow-y: auto; background: var(--s-bg-panel); }
        .s-saved-search { padding: var(--s-2) var(--s-3); border-radius: var(--s-radius-md); cursor: pointer; transition: all var(--s-transition-fast); margin-bottom: var(--s-1); }
        .s-saved-search:hover { background: var(--s-bg-hover); }
        .s-saved-name { font-size: var(--s-text-sm); font-weight: var(--s-weight-medium); color: var(--s-text-primary); }
        .s-saved-query { font-size: var(--s-text-xs); color: var(--s-text-muted); font-family: var(--s-font-mono); margin-top: var(--s-0_5); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .s-saved-hits { font-size: var(--s-text-2xs); color: var(--s-text-accent); margin-top: var(--s-0_5); }
        .s-empty-state { display: flex; flex-direction: column; align-items: center; justify-content: center; height: 300px; color: var(--s-text-muted); gap: var(--s-3); }
        .s-empty-icon { font-size: 48px; opacity: 0.3; }
        .s-empty-text { font-size: var(--s-text-lg); font-weight: var(--s-weight-medium); }
        .s-empty-sub { font-size: var(--s-text-sm); max-width: 400px; text-align: center; line-height: var(--s-leading-relaxed); }
      `}</style>

      <div className="s-search-header">
        <div className="s-search-title">Search & Threat Hunt</div>
        <div className="s-search-tabs">
          <button className="s-search-tab" data-active={mode === "search"} onClick={() => setMode("search")}>Global Search</button>
          <button className="s-search-tab" data-active={mode === "hunt"} onClick={() => setMode("hunt")}>Threat Hunting (THQL)</button>
        </div>
        <div className="s-search-bar">
          <input className="s-search-input" placeholder={mode === "search" ? 'Search events, entities, IOCs...' : 'Enter THQL query: FIND process WHERE command_line CONTAINS "-enc"'} value={query} onChange={(e) => setQuery(e.target.value)} />
          <button className="s-search-btn">{mode === "search" ? "Search" : "Hunt"}</button>
        </div>
      </div>

      <div className="s-search-body">
        <div className="s-search-results">
          <div className="s-empty-state">
            <div className="s-empty-icon">{"\u2315"}</div>
            <div className="s-empty-text">{mode === "search" ? "Enter a search query" : "Write a hunt query"}</div>
            <div className="s-empty-sub">
              {mode === "search"
                ? "Search across events, entities, IOCs, cases, and evidence. Use structured queries for precision."
                : "Use THQL (Threat Hunting Query Language) to find advanced patterns across your environment."}
            </div>
          </div>
        </div>

        <div className="s-search-sidebar">
          <div style={{ fontSize: "var(--s-text-xs)", fontWeight: 600, textTransform: "uppercase", letterSpacing: "var(--s-tracking-wider)", color: "var(--s-text-muted)", marginBottom: "var(--s-3)" }}>
            Saved Searches
          </div>
          {savedSearches.map((s) => (
            <div key={s.name} className="s-saved-search" onClick={() => setQuery(s.query)}>
              <div className="s-saved-name">{s.name}</div>
              <div className="s-saved-query">{s.query}</div>
              <div className="s-saved-hits">{s.hits} results</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
