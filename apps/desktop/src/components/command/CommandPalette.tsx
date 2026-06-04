import React, { useState, useEffect, useRef, useCallback } from "react";
import { useUiStore, ViewType } from "../../store/ui";

interface Command {
  id: string;
  label: string;
  section: string;
  action: () => void;
  shortcut?: string;
}

export const CommandPalette: React.FC = () => {
  const { commandPaletteOpen, toggleCommandPalette, setActiveView } = useUiStore();
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const commands: Command[] = [
    { id: "overview", label: "Go to Command Center", section: "Navigation", action: () => setActiveView("overview"), shortcut: "G C" },
    { id: "events", label: "Go to Events", section: "Navigation", action: () => setActiveView("events"), shortcut: "G E" },
    { id: "timeline", label: "Go to Timeline", section: "Navigation", action: () => setActiveView("timeline"), shortcut: "G T" },
    { id: "graph", label: "Go to Graph Explorer", section: "Navigation", action: () => setActiveView("graph"), shortcut: "G G" },
    { id: "cases", label: "Go to Cases", section: "Navigation", action: () => setActiveView("cases") },
    { id: "alerts", label: "Go to Alerts & Triage", section: "Navigation", action: () => setActiveView("alerts") },
    { id: "evidence", label: "Go to Evidence Vault", section: "Navigation", action: () => setActiveView("evidence") },
    { id: "search", label: "Go to Search & Hunt", section: "Navigation", action: () => setActiveView("search"), shortcut: "G S" },
    { id: "rules", label: "Go to Rules & Detection", section: "Navigation", action: () => setActiveView("rules") },
    { id: "intelligence", label: "Go to Intelligence", section: "Navigation", action: () => setActiveView("intelligence") },
    { id: "forensics", label: "Go to Forensics", section: "Navigation", action: () => setActiveView("forensics") },
    { id: "baseline", label: "Go to Baseline & Analytics", section: "Navigation", action: () => setActiveView("baseline") },
    { id: "identity", label: "Go to Identity", section: "Navigation", action: () => setActiveView("identity") },
    { id: "assets", label: "Go to Assets", section: "Navigation", action: () => setActiveView("assets") },
    { id: "deception", label: "Go to Deception", section: "Navigation", action: () => setActiveView("deception") },
    { id: "sandbox", label: "Go to Sandbox", section: "Navigation", action: () => setActiveView("sandbox") },
    { id: "response", label: "Go to Response", section: "Navigation", action: () => setActiveView("response") },
    { id: "pentest", label: "Go to Ethical Hacking", section: "Navigation", action: () => setActiveView("pentest") },
    { id: "browser", label: "Go to Secure Browser", section: "Navigation", action: () => setActiveView("browser"), shortcut: "G B" },
    { id: "terminal", label: "Go to Command Box", section: "Navigation", action: () => setActiveView("terminal"), shortcut: "G X" },
    { id: "reports", label: "Go to Reports", section: "Navigation", action: () => setActiveView("reports") },
    { id: "settings", label: "Go to Settings", section: "Navigation", action: () => setActiveView("settings") },
    { id: "theme", label: "Toggle Theme (Dark/Light)", section: "Actions", action: () => useUiStore.getState().toggleTheme(), shortcut: "Ctrl Shift T" },
    { id: "new-case", label: "Create New Case", section: "Actions", action: () => setActiveView("cases") },
    { id: "new-rule", label: "Create New Detection Rule", section: "Actions", action: () => setActiveView("rules") },
    { id: "import", label: "Import Events", section: "Actions", action: () => setActiveView("events") },
    { id: "export-report", label: "Generate Report", section: "Actions", action: () => setActiveView("reports") },
    { id: "run-scan", label: "Run Security Scan", section: "Pentest", action: () => setActiveView("pentest") },
    { id: "deploy-honeypot", label: "Deploy Honeypot", section: "Pentest", action: () => setActiveView("deception") },
    { id: "launch-sandbox", label: "Launch Sandbox Environment", section: "Pentest", action: () => setActiveView("sandbox") },
  ];

  const filtered = query
    ? commands.filter((c) => c.label.toLowerCase().includes(query.toLowerCase()) || c.section.toLowerCase().includes(query.toLowerCase()))
    : commands;

  const execute = useCallback((cmd: Command) => {
    cmd.action();
    toggleCommandPalette();
    setQuery("");
    setSelectedIndex(0);
  }, [toggleCommandPalette]);

  useEffect(() => {
    if (commandPaletteOpen) {
      setQuery("");
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [commandPaletteOpen]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "k") {
        e.preventDefault();
        toggleCommandPalette();
      }
      if (commandPaletteOpen && e.key === "Escape") {
        toggleCommandPalette();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [commandPaletteOpen, toggleCommandPalette]);

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setSelectedIndex((i) => Math.min(i + 1, filtered.length - 1)); }
    if (e.key === "ArrowUp") { e.preventDefault(); setSelectedIndex((i) => Math.max(i - 1, 0)); }
    if (e.key === "Enter" && filtered[selectedIndex]) { execute(filtered[selectedIndex]); }
  };

  if (!commandPaletteOpen) return null;

  const sections = [...new Set(filtered.map((c) => c.section))];

  return (
    <div className="s-cmd-overlay" onClick={toggleCommandPalette}>
      <style>{`
        .s-cmd-overlay {
          position: fixed; inset: 0;
          background: var(--s-bg-overlay);
          z-index: var(--s-z-command);
          display: flex; align-items: flex-start; justify-content: center;
          padding-top: 120px;
          animation: fadeIn var(--s-duration-fast) var(--s-ease);
        }
        .s-cmd-panel {
          width: 560px; max-height: 480px;
          background: var(--s-bg-command);
          border: 1px solid var(--s-border-strong);
          border-radius: var(--s-radius-xl);
          box-shadow: var(--s-shadow-xl);
          overflow: hidden;
          display: flex; flex-direction: column;
          animation: scaleIn var(--s-duration-fast) var(--s-ease);
        }
        .s-cmd-input-wrap {
          display: flex; align-items: center; gap: var(--s-2);
          padding: var(--s-4);
          border-bottom: 1px solid var(--s-border);
        }
        .s-cmd-input-icon { color: var(--s-text-muted); font-size: 16px; }
        .s-cmd-input {
          flex: 1; background: none; border: none; outline: none;
          font-size: var(--s-text-lg); color: var(--s-text-primary);
          font-family: var(--s-font);
        }
        .s-cmd-input::placeholder { color: var(--s-text-muted); }
        .s-cmd-body { overflow-y: auto; padding: var(--s-2); }
        .s-cmd-section-label {
          padding: var(--s-1_5) var(--s-3);
          font-size: var(--s-text-2xs);
          font-weight: var(--s-weight-semibold);
          text-transform: uppercase;
          letter-spacing: var(--s-tracking-wider);
          color: var(--s-text-muted);
        }
        .s-cmd-item {
          display: flex; align-items: center; justify-content: space-between;
          padding: var(--s-2) var(--s-3);
          border-radius: var(--s-radius-md);
          cursor: pointer;
          transition: background var(--s-transition-fast);
          font-size: var(--s-text-md);
          color: var(--s-text-secondary);
        }
        .s-cmd-item:hover, .s-cmd-item[data-selected="true"] {
          background: var(--s-bg-hover);
          color: var(--s-text-primary);
        }
        .s-cmd-shortcut {
          font-size: var(--s-text-2xs);
          color: var(--s-text-muted);
          font-family: var(--s-font-mono);
        }
        .s-cmd-empty {
          padding: var(--s-8); text-align: center;
          color: var(--s-text-muted); font-size: var(--s-text-sm);
        }
      `}</style>
      <div className="s-cmd-panel" onClick={(e) => e.stopPropagation()}>
        <div className="s-cmd-input-wrap">
          <span className="s-cmd-input-icon">{"\u2315"}</span>
          <input
            ref={inputRef}
            className="s-cmd-input"
            placeholder="Type a command or search..."
            value={query}
            onChange={(e) => { setQuery(e.target.value); setSelectedIndex(0); }}
            onKeyDown={onKeyDown}
          />
        </div>
        <div className="s-cmd-body">
          {filtered.length === 0 ? (
            <div className="s-cmd-empty">No matching commands</div>
          ) : (
            sections.map((section) => (
              <div key={section}>
                <div className="s-cmd-section-label">{section}</div>
                {filtered.filter((c) => c.section === section).map((cmd, i) => {
                  const globalIdx = filtered.indexOf(cmd);
                  return (
                    <div
                      key={cmd.id}
                      className="s-cmd-item"
                      data-selected={globalIdx === selectedIndex}
                      onClick={() => execute(cmd)}
                      onMouseEnter={() => setSelectedIndex(globalIdx)}
                    >
                      <span>{cmd.label}</span>
                      {cmd.shortcut && <span className="s-cmd-shortcut">{cmd.shortcut}</span>}
                    </div>
                  );
                })}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
