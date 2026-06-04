import React, { useEffect, useRef } from "react";

export interface ProcessNode {
  process_id: string;
  pid: number;
  ppid: number;
  executable: string;
  command_line: string;
  is_elevated: boolean;
  is_suspicious: boolean;
  start_time?: string;
  children: ProcessNode[];
}

interface Props {
  roots: ProcessNode[];
  selectedProcessId: string | null;
  onSelectProcess: (id: string) => void;
}

const INDENT = 24;
const ROW_HEIGHT = 32;

export const ProcessAncestryTree: React.FC<Props> = ({
  roots,
  selectedProcessId,
  onSelectProcess,
}) => {
  return (
    <div
      style={{
        fontFamily: "var(--font-mono)",
        fontSize: "var(--font-size-xs)",
        overflow: "auto",
        height: "100%",
      }}
    >
      {roots.length === 0 ? (
        <div
          style={{
            padding: "var(--space-xl)",
            textAlign: "center",
            color: "var(--color-text-muted)",
            fontFamily: "var(--font-family)",
            fontSize: "var(--font-size-sm)",
          }}
        >
          No process ancestry data available
        </div>
      ) : (
        roots.map((root) => (
          <TreeNode
            key={root.process_id}
            node={root}
            depth={0}
            selectedId={selectedProcessId}
            onSelect={onSelectProcess}
          />
        ))
      )}
    </div>
  );
};

const TreeNode: React.FC<{
  node: ProcessNode;
  depth: number;
  selectedId: string | null;
  onSelect: (id: string) => void;
}> = ({ node, depth, selectedId, onSelect }) => {
  const isSelected = node.process_id === selectedId;
  const hasChildren = node.children.length > 0;
  const [expanded, setExpanded] = React.useState(true);

  const exeName = node.executable.split(/[/\\]/).pop() || node.executable;

  return (
    <div>
      <div
        onClick={() => onSelect(node.process_id)}
        style={{
          display: "flex",
          alignItems: "center",
          height: ROW_HEIGHT,
          paddingLeft: depth * INDENT + 8,
          cursor: "pointer",
          background: isSelected ? "var(--color-accent-muted)" : "transparent",
          borderLeft: isSelected
            ? "2px solid var(--color-accent)"
            : "2px solid transparent",
          transition: "background var(--transition-fast)",
        }}
      >
        {/* Tree connector */}
        {depth > 0 && (
          <span
            style={{
              color: "var(--color-border)",
              marginRight: 4,
              userSelect: "none",
            }}
          >
            └─
          </span>
        )}

        {/* Expand toggle */}
        {hasChildren && (
          <button
            onClick={(e) => {
              e.stopPropagation();
              setExpanded(!expanded);
            }}
            style={{
              background: "none",
              border: "none",
              color: "var(--color-text-muted)",
              padding: "0 4px",
              fontSize: 10,
              cursor: "pointer",
            }}
          >
            {expanded ? "▼" : "▶"}
          </button>
        )}

        {/* Process icon */}
        <span
          style={{
            width: 16,
            height: 16,
            borderRadius: "var(--radius-sm)",
            background: node.is_suspicious
              ? "var(--color-critical)"
              : node.is_elevated
              ? "var(--color-high)"
              : "var(--color-accent)",
            display: "inline-flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 9,
            color: "white",
            marginRight: 8,
            flexShrink: 0,
          }}
        >
          {node.is_suspicious ? "!" : node.is_elevated ? "E" : "P"}
        </span>

        {/* Process info */}
        <span style={{ fontWeight: 600, color: "var(--color-text-primary)", marginRight: 8 }}>
          {exeName}
        </span>
        <span style={{ color: "var(--color-text-muted)", marginRight: 8 }}>
          PID:{node.pid}
        </span>
        <span
          style={{
            color: "var(--color-text-secondary)",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            flex: 1,
          }}
        >
          {node.command_line}
        </span>
      </div>

      {expanded &&
        node.children.map((child) => (
          <TreeNode
            key={child.process_id}
            node={child}
            depth={depth + 1}
            selectedId={selectedId}
            onSelect={onSelect}
          />
        ))}
    </div>
  );
};
