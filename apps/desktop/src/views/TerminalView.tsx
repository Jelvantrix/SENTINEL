import React, { useState, useRef, useEffect } from "react";

interface CommandEntry {
  id: string;
  input: string;
  output: string;
  timestamp: string;
  type: "success" | "error" | "info" | "warning";
  module?: string;
}

interface CommandSuggestion {
  command: string;
  description: string;
  module: string;
  category: string;
}

const allCommands: CommandSuggestion[] = [
  // Recon
  { command: "recon scan", description: "Run full reconnaissance against a target", module: "sentinel-recon", category: "Recon" },
  { command: "recon subdomains", description: "Enumerate subdomains for a domain", module: "sentinel-recon", category: "Recon" },
  { command: "recon ports", description: "Scan ports and fingerprint services", module: "sentinel-recon", category: "Recon" },
  { command: "recon whois", description: "WHOIS intelligence lookup", module: "sentinel-recon", category: "Recon" },
  { command: "recon dns", description: "DNS zone analysis and security checks", module: "sentinel-recon", category: "Recon" },
  { command: "recon osint", description: "OSINT aggregation for a target", module: "sentinel-recon", category: "Recon" },
  // Network
  { command: "net analyze", description: "Deep packet inspection on capture", module: "sentinel-dpi", category: "Network" },
  { command: "net flows", description: "Show active network flows", module: "sentinel-dpi", category: "Network" },
  { command: "net sniff", description: "Start packet capture with filters", module: "sentinel-dpi", category: "Network" },
  { command: "net covert", description: "Detect covert channels (DNS tunnel, ICMP)", module: "sentinel-dpi", category: "Network" },
  { command: "net exfil-detect", description: "Detect data exfiltration patterns", module: "sentinel-dpi", category: "Network" },
  // Exploit
  { command: "exploit scan", description: "Scan target for known vulnerabilities", module: "sentinel-exploit", category: "Exploit" },
  { command: "exploit chain", description: "Build exploit chain from vulns", module: "sentinel-exploit", category: "Exploit" },
  { command: "exploit payload", description: "Generate payload for delivery", module: "sentinel-exploit", category: "Exploit" },
  { command: "exploit cve", description: "Search CVE database", module: "sentinel-exploit", category: "Exploit" },
  // Web
  { command: "web owasp", description: "Run OWASP Top 10 scan", module: "sentinel-webapp", category: "Web" },
  { command: "web sqli", description: "SQL injection testing", module: "sentinel-webapp", category: "Web" },
  { command: "web xss", description: "Cross-site scripting testing", module: "sentinel-webapp", category: "Web" },
  { command: "web api", description: "API security assessment", module: "sentinel-webapp", category: "Web" },
  { command: "web jwt", description: "JWT vulnerability detection", module: "sentinel-webapp", category: "Web" },
  // Privilege Escalation
  { command: "privesc linux", description: "Linux privilege escalation enumeration", module: "sentinel-privesc", category: "PrivEsc" },
  { command: "privesc windows", description: "Windows privilege escalation enumeration", module: "sentinel-privesc", category: "PrivEsc" },
  { command: "privesc gtfobins", description: "Check GTFOBins for SUID/capabilities", module: "sentinel-privesc", category: "PrivEsc" },
  { command: "privesc kernel", description: "Check for kernel exploit candidates", module: "sentinel-privesc", category: "PrivEsc" },
  // Memory
  { command: "mem dump", description: "Acquire and analyze process memory", module: "sentinel-memory", category: "Memory" },
  { command: "mem inject-detect", description: "Detect code injection in processes", module: "sentinel-memory", category: "Memory" },
  { command: "mem rootkit", description: "Scan for rootkit artifacts in memory", module: "sentinel-memory", category: "Memory" },
  // Forensics
  { command: "forensics mft", description: "Parse NTFS Master File Table", module: "sentinel-forensics", category: "Forensics" },
  { command: "forensics browser", description: "Extract browser artifacts", module: "sentinel-forensics", category: "Forensics" },
  { command: "forensics usb", description: "USB device connection history", module: "sentinel-forensics", category: "Forensics" },
  { command: "forensics timeline", description: "Build forensic timeline from artifacts", module: "sentinel-forensics", category: "Forensics" },
  // AI
  { command: "ai anomaly", description: "Run anomaly detection on events", module: "sentinel-ai", category: "AI" },
  { command: "ai classify", description: "Classify malware by behavior", module: "sentinel-ai", category: "AI" },
  { command: "ai predict", description: "Predict next attacker move", module: "sentinel-ai", category: "AI" },
  { command: "ai auto-rule", description: "Auto-generate detection rules", module: "sentinel-ai", category: "AI" },
  // Crypto
  { command: "crypto hash-id", description: "Identify hash type", module: "sentinel-crypto-attack", category: "Crypto" },
  { command: "crypto cipher", description: "Cipher analysis and attack", module: "sentinel-crypto-attack", category: "Crypto" },
  { command: "crypto tls", description: "TLS/SSL assessment", module: "sentinel-crypto-attack", category: "Crypto" },
  // Cloud
  { command: "cloud aws", description: "AWS security assessment", module: "sentinel-cloud-pentest", category: "Cloud" },
  { command: "cloud k8s", description: "Kubernetes security audit", module: "sentinel-cloud-pentest", category: "Cloud" },
  { command: "cloud containers", description: "Container escape path analysis", module: "sentinel-cloud-pentest", category: "Cloud" },
  // Intel
  { command: "intel ioc", description: "Search IOC database", module: "sentinel-intel", category: "Intel" },
  { command: "intel yara", description: "Run YARA rules against files", module: "sentinel-intel", category: "Intel" },
  { command: "intel mitre", description: "MITRE ATT&CK technique lookup", module: "sentinel-intel", category: "Intel" },
  { command: "intel dga", description: "DGA domain detection", module: "sentinel-intel", category: "Intel" },
  // Deception
  { command: "deception deploy", description: "Deploy honeypot service", module: "sentinel-deception", category: "Deception" },
  { command: "deception canary", description: "Create and plant canary tokens", module: "sentinel-deception", category: "Deception" },
  { command: "deception profile", description: "View attacker profiles", module: "sentinel-deception", category: "Deception" },
  // Sandbox
  { command: "sandbox create", description: "Create isolated analysis environment", module: "sentinel-sandbox", category: "Sandbox" },
  { command: "sandbox analyze", description: "Analyze file in sandbox", module: "sentinel-sandbox", category: "Sandbox" },
  { command: "sandbox snapshot", description: "Compare before/after snapshots", module: "sentinel-sandbox", category: "Sandbox" },
  // Zero Trust
  { command: "zt evaluate", description: "Evaluate access request", module: "sentinel-zero-trust", category: "ZeroTrust" },
  { command: "zt policy", description: "Manage micro-segmentation policies", module: "sentinel-zero-trust", category: "ZeroTrust" },
  // Attack Sim
  { command: "attack-sim apt29", description: "Simulate APT29 attack chain", module: "sentinel-attack-sim", category: "AttackSim" },
  { command: "attack-sim ransomware", description: "Simulate ransomware attack", module: "sentinel-attack-sim", category: "AttackSim" },
  { command: "attack-sim path", description: "Find shortest attack path to target", module: "sentinel-attack-sim", category: "AttackSim" },
  // System
  { command: "status", description: "Show platform status and health", module: "system", category: "System" },
  { command: "modules", description: "List all SENTINEL modules", module: "system", category: "System" },
  { command: "help", description: "Show command reference", module: "system", category: "System" },
  { command: "clear", description: "Clear terminal output", module: "system", category: "System" },
  { command: "version", description: "Show SENTINEL version", module: "system", category: "System" },
  { command: "config", description: "View/edit configuration", module: "system", category: "System" },
  // Browser
  { command: "browser connect", description: "Connect secure browsing circuit", module: "sentinel-browser", category: "Browser" },
  { command: "browser circuit", description: "Show current circuit path", module: "sentinel-browser", category: "Browser" },
  { command: "browser level", description: "Set security level", module: "sentinel-browser", category: "Browser" },
  // Evidence
  { command: "evidence hash", description: "Compute evidence hash (SHA-256)", module: "sentinel-evidence", category: "Evidence" },
  { command: "evidence verify", description: "Verify evidence integrity", module: "sentinel-evidence", category: "Evidence" },
  { command: "evidence chain", description: "Show chain of custody", module: "sentinel-evidence", category: "Evidence" },
  // Response
  { command: "response contain", description: "Contain compromised system", module: "sentinel-response", category: "Response" },
  { command: "response isolate", description: "Network isolate a host", module: "sentinel-response", category: "Response" },
  { command: "response rollback", description: "Rollback changes from incident", module: "sentinel-response", category: "Response" },
  // eBPF
  { command: "ebpf trace", description: "Trace syscalls with eBPF", module: "sentinel-ebpf", category: "eBPF" },
  { command: "ebpf rootkit", description: "eBPF-based rootkit detection", module: "sentinel-ebpf", category: "eBPF" },
  // Supply Chain
  { command: "supply-chain sbom", description: "Generate SBOM from project", module: "sentinel-supply-chain", category: "SupplyChain" },
  { command: "supply-chain audit", description: "Audit dependencies for vulnerabilities", module: "sentinel-supply-chain", category: "SupplyChain" },
  // Reports
  { command: "report generate", description: "Generate pentest/incident report", module: "sentinel-report-gen", category: "Reports" },
  { command: "report compliance", description: "Compliance mapping (PCI-DSS, HIPAA, SOC2)", module: "sentinel-report-gen", category: "Reports" },
];

const executeCommand = (input: string): CommandEntry => {
  const trimmed = input.trim().toLowerCase();
  const now = new Date().toLocaleTimeString("en-US", { hour12: false });

  if (trimmed === "clear") {
    return { id: crypto.randomUUID(), input, output: "__CLEAR__", timestamp: now, type: "info" };
  }

  if (trimmed === "help") {
    const categories = [...new Set(allCommands.map(c => c.category))];
    const lines = categories.map(cat => {
      const cmds = allCommands.filter(c => c.category === cat);
      return `\n  [${cat}]\n` + cmds.map(c => `    ${c.command.padEnd(28)} ${c.description}`).join("\n");
    });
    return { id: crypto.randomUUID(), input, output: `SENTINEL Command Reference — ${allCommands.length} commands available\n${"=".repeat(60)}${lines.join("")}`, timestamp: now, type: "info" };
  }

  if (trimmed === "status") {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "success", module: "system",
      output: `SENTINEL Platform Status
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Version        : 0.1.0
  Crates         : 47 (sentinel-browser added)
  Tests          : 478 passing
  Phases         : 6/6 complete
  Event Bus      : Online (Tokio MPSC)
  Detection      : 342 rules active
  Baseline       : 18 models active
  Intelligence   : 12 feeds connected
  Deception      : 4 honeypots active
  Storage        : 47.2 GB / 500 GB
  Memory         : 2.1 GB / 16 GB
  Uptime         : 14d 6h 23m`,
    };
  }

  if (trimmed === "version") {
    return { id: crypto.randomUUID(), input, output: "SENTINEL v0.1.0 — 47 crates | 478 tests | All phases complete", timestamp: now, type: "info" };
  }

  if (trimmed === "modules") {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "info", module: "system",
      output: `SENTINEL Modules (47 crates)
━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Core           : events, core, storage, search, analytics
  Ingestion      : ingestion, normalization, adapters-linux, adapters-windows
  Analysis       : graph, timeline, correlation, scoring, baseline, analysis
  Detection      : rules, intel, hardening
  Defense        : deception, sandbox, response, autonomous, zero-trust
  Identity       : identity, assets
  Forensics      : forensics, memory, evidence, export
  Pentest        : recon, exploit, webapp, network-attack, privesc, persistence
  Advanced       : ai, ebpf, dpi, supply-chain, social, crypto-attack, cloud-pentest
  Reporting      : report-gen, plugin-sdk, integrations
  Browser        : browser (secure browsing engine)`,
    };
  }

  if (trimmed.startsWith("recon scan")) {
    const target = trimmed.replace("recon scan", "").trim() || "example.com";
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "success", module: "sentinel-recon",
      output: `[sentinel-recon] Scanning ${target}...
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  DNS Records    : 14 found (A, AAAA, MX, NS, TXT, CNAME, SOA)
  Subdomains     : 23 discovered
  Open Ports     : 80 (HTTP), 443 (HTTPS), 22 (SSH), 8080 (proxy)
  Technologies   : nginx/1.24, Node.js, React, PostgreSQL
  SSL/TLS        : TLS 1.3, Valid cert (Let's Encrypt), HSTS enabled
  SPF            : v=spf1 include:_spf.google.com ~all
  DMARC          : v=DMARC1; p=reject; rua=mailto:dmarc@${target}
  Security Hdrs  : X-Frame-Options: DENY, CSP: present, X-XSS-Protection: 1
  
  [!] Potential issues:
      - Port 8080 exposed (proxy)
      - 3 subdomains with expired certificates
      - Missing DNSSEC validation`,
    };
  }

  if (trimmed.startsWith("exploit cve")) {
    const cve = trimmed.replace("exploit cve", "").trim() || "2024-*";
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "warning", module: "sentinel-exploit",
      output: `[sentinel-exploit] CVE Search: ${cve}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  CVE-2024-3094  | CVSS 10.0 | XZ Utils backdoor (liblzma)     | CRITICAL
  CVE-2024-21762 | CVSS  9.8 | FortiOS RCE (out-of-bounds)     | CRITICAL
  CVE-2024-1709  | CVSS  9.8 | ConnectWise ScreenConnect bypass | CRITICAL
  CVE-2024-27198 | CVSS  9.8 | JetBrains TeamCity auth bypass  | CRITICAL
  CVE-2024-20353 | CVSS  8.6 | Cisco ASA DoS (ArcaneDoor)      | HIGH
  
  5 results found. Use 'exploit scan <target>' to check for these.`,
    };
  }

  if (trimmed.startsWith("ai predict")) {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "success", module: "sentinel-ai",
      output: `[sentinel-ai] Attack Prediction (Markov Chain Kill Chain)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Observed Techniques:
    T1059.001  PowerShell Execution
    T1105     Ingress Tool Transfer  
    T1046     Network Service Scanning
    
  Predicted Next Steps (confidence):
    87%  T1003 — Credential Dumping (LSASS)
    72%  T1570 — Lateral Movement (PsExec/WMI)
    65%  T1048 — Data Exfiltration (HTTPS)
    41%  T1486 — Data Encryption (Ransomware)
    
  Recommended Defensive Actions:
    [1] Enable LSASS protection (RunAsPPL)
    [2] Block SMB lateral movement between workstations
    [3] Monitor outbound HTTPS to non-categorized domains`,
    };
  }

  if (trimmed.startsWith("browser connect")) {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "success", module: "sentinel-browser",
      output: `[sentinel-browser] Connecting secure circuit...
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Security Level : Hardened (5 hops, 3 encryption layers)
  Circuit Path   : YOU → Zurich,CH → Reykjavik,IS → Bucharest,RO → Amsterdam,NL → Stockholm,SE → DEST
  Encryption     : X25519 + AES-256-GCM (per hop)
  DNS            : DoH + DNSSEC (Quad9, no-logging)
  Total Latency  : 75ms
  Status         : CONNECTED — Circuit active`,
    };
  }

  if (trimmed.startsWith("ebpf trace")) {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "info", module: "sentinel-ebpf",
      output: `[sentinel-ebpf] Syscall tracing active...
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  PID   COMM            SYSCALL       ARGS
  1247  sshd            accept4       fd=3, addr=192.168.1.105
  1248  bash            execve        /usr/bin/whoami
  1248  bash            openat        /etc/passwd (O_RDONLY)
  1249  curl            connect       45.33.32.156:443
  1250  python3         socket        AF_INET, SOCK_RAW
  
  [!] ALERT: Raw socket creation by python3 (PID 1250) — possible packet crafting`,
    };
  }

  const match = allCommands.find(c => trimmed.startsWith(c.command));
  if (match) {
    return {
      id: crypto.randomUUID(), input, timestamp: now, type: "success", module: match.module,
      output: `[${match.module}] ${match.description}\n${"━".repeat(40)}\n  Command executed successfully. Use --help for detailed options.`,
    };
  }

  return {
    id: crypto.randomUUID(), input, timestamp: now, type: "error",
    output: `Command not found: '${input.trim()}'\nType 'help' for available commands or start typing for suggestions.`,
  };
};

export const TerminalView: React.FC = () => {
  const [history, setHistory] = useState<CommandEntry[]>([
    {
      id: "welcome",
      input: "",
      output: `
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝

  SENTINEL Command Box v0.1.0 — ${allCommands.length} commands across 47 crates
  Type 'help' for command reference  |  Tab for auto-complete  |  ↑↓ for history

`,
      timestamp: "",
      type: "info",
    },
  ]);
  const [input, setInput] = useState("");
  const [suggestions, setSuggestions] = useState<CommandSuggestion[]>([]);
  const [selectedSuggestion, setSelectedSuggestion] = useState(-1);
  const [historyIndex, setHistoryIndex] = useState(-1);
  const inputRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [history]);

  useEffect(() => {
    if (input.length >= 2) {
      const filtered = allCommands.filter(c =>
        c.command.toLowerCase().includes(input.toLowerCase()) ||
        c.description.toLowerCase().includes(input.toLowerCase())
      ).slice(0, 8);
      setSuggestions(filtered);
      setSelectedSuggestion(-1);
    } else {
      setSuggestions([]);
    }
  }, [input]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim()) return;
    const result = executeCommand(input);
    if (result.output === "__CLEAR__") {
      setHistory([]);
    } else {
      setHistory((prev) => [...prev, result]);
    }
    setInput("");
    setSuggestions([]);
    setHistoryIndex(-1);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Tab" && suggestions.length > 0) {
      e.preventDefault();
      const idx = selectedSuggestion >= 0 ? selectedSuggestion : 0;
      setInput(suggestions[idx].command + " ");
      setSuggestions([]);
    } else if (e.key === "ArrowDown" && suggestions.length > 0) {
      e.preventDefault();
      setSelectedSuggestion((prev) => Math.min(prev + 1, suggestions.length - 1));
    } else if (e.key === "ArrowUp") {
      if (suggestions.length > 0) {
        e.preventDefault();
        setSelectedSuggestion((prev) => Math.max(prev - 1, 0));
      } else {
        e.preventDefault();
        const cmds = history.filter(h => h.input).reverse();
        if (cmds.length > 0) {
          const newIdx = Math.min(historyIndex + 1, cmds.length - 1);
          setHistoryIndex(newIdx);
          setInput(cmds[newIdx].input);
        }
      }
    } else if (e.key === "Enter" && selectedSuggestion >= 0 && suggestions.length > 0) {
      e.preventDefault();
      setInput(suggestions[selectedSuggestion].command + " ");
      setSuggestions([]);
      setSelectedSuggestion(-1);
    }
  };

  const typeColors: Record<string, string> = {
    success: "var(--s-online)",
    error: "var(--s-critical)",
    warning: "var(--s-warning)",
    info: "var(--s-text-secondary)",
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", background: "#0d0d0d", fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'SF Mono', monospace" }}
      onClick={() => inputRef.current?.focus()}>
      <style>{`
        .term-output { flex: 1; overflow-y: auto; padding: var(--s-4); padding-bottom: 0; }
        .term-entry { margin-bottom: var(--s-3); }
        .term-prompt { display: flex; align-items: center; gap: var(--s-2); }
        .term-prompt-symbol { color: var(--s-accent); font-weight: 700; }
        .term-prompt-path { color: var(--s-warning); font-size: var(--s-text-xs); }
        .term-prompt-input { color: var(--s-text-primary); font-size: var(--s-text-sm); }
        .term-result { padding-left: var(--s-4); margin-top: var(--s-1); white-space: pre-wrap; font-size: var(--s-text-xs); line-height: 1.6; }
        .term-input-area {
          display: flex; align-items: center; gap: var(--s-2);
          padding: var(--s-3) var(--s-4);
          border-top: 1px solid #1a1a1a;
          background: #0a0a0a;
          position: relative;
        }
        .term-input {
          flex: 1; background: transparent; border: none; outline: none;
          font-family: inherit; font-size: var(--s-text-sm); color: var(--s-text-primary);
          caret-color: var(--s-accent);
        }
        .term-suggestions {
          position: absolute; bottom: 100%; left: var(--s-4); right: var(--s-4);
          background: #1a1a1a; border: 1px solid #333; border-radius: var(--s-radius-md);
          max-height: 280px; overflow-y: auto; z-index: 10;
        }
        .term-suggestion {
          display: flex; justify-content: space-between; align-items: center;
          padding: var(--s-2) var(--s-3); cursor: pointer;
          border-bottom: 1px solid #222; font-size: var(--s-text-xs);
          transition: background var(--s-transition-fast);
        }
        .term-suggestion:hover, .term-suggestion[data-selected="true"] { background: #252525; }
        .term-suggestion:last-child { border-bottom: none; }
        .term-sug-cmd { color: var(--s-accent); font-weight: 600; font-family: inherit; }
        .term-sug-desc { color: var(--s-text-muted); }
        .term-sug-module { color: var(--s-text-disabled); font-size: 10px; }
        .term-module-badge {
          font-size: 10px; padding: 1px 5px; border-radius: var(--s-radius-full);
          background: var(--s-accent-muted); color: var(--s-text-accent);
          margin-right: var(--s-2);
        }
        .term-stats {
          display: flex; align-items: center; gap: var(--s-4);
          padding: var(--s-1_5) var(--s-4);
          background: #0a0a0a; border-top: 1px solid #1a1a1a;
          font-size: 10px; color: var(--s-text-disabled);
        }
      `}</style>

      <div className="term-output" ref={scrollRef}>
        {history.map((entry) => (
          <div className="term-entry" key={entry.id}>
            {entry.input && (
              <div className="term-prompt">
                <span className="term-prompt-symbol">{"\u276F"}</span>
                <span className="term-prompt-path">sentinel</span>
                <span className="term-prompt-symbol">{"\u276F"}</span>
                <span className="term-prompt-input">{entry.input}</span>
                {entry.module && <span className="term-module-badge">{entry.module}</span>}
              </div>
            )}
            <div className="term-result" style={{ color: typeColors[entry.type] || "var(--s-text-secondary)" }}>
              {entry.output}
            </div>
          </div>
        ))}
      </div>

      <div className="term-input-area">
        {suggestions.length > 0 && (
          <div className="term-suggestions">
            {suggestions.map((s, i) => (
              <div
                key={s.command}
                className="term-suggestion"
                data-selected={i === selectedSuggestion}
                onClick={() => { setInput(s.command + " "); setSuggestions([]); inputRef.current?.focus(); }}
              >
                <div>
                  <span className="term-sug-cmd">{s.command}</span>
                  <span className="term-sug-desc" style={{ marginLeft: 12 }}>{s.description}</span>
                </div>
                <span className="term-sug-module">{s.module}</span>
              </div>
            ))}
          </div>
        )}
        <span style={{ color: "var(--s-accent)", fontWeight: 700 }}>{"\u276F"}</span>
        <span style={{ color: "var(--s-warning)", fontSize: "var(--s-text-xs)" }}>sentinel</span>
        <span style={{ color: "var(--s-accent)", fontWeight: 700 }}>{"\u276F"}</span>
        <form onSubmit={handleSubmit} style={{ flex: 1 }}>
          <input
            ref={inputRef}
            className="term-input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Type a command... (Tab for auto-complete)"
            autoFocus
            spellCheck={false}
          />
        </form>
      </div>

      <div className="term-stats">
        <span>{allCommands.length} commands</span>
        <span>47 modules</span>
        <span>{history.filter(h => h.input).length} executed</span>
        <span style={{ marginLeft: "auto" }}>Tab: autocomplete | {"\u2191\u2193"}: history | Enter: execute</span>
      </div>
    </div>
  );
};
