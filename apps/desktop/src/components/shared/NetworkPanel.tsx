import React from "react";
import type { NormalizedEvent } from "../../store/events";

interface Props {
  events: NormalizedEvent[];
}

export const NetworkPanel: React.FC<Props> = ({ events }) => {
  const networkEvents = events.filter((e) => e.network != null);

  const connectionSummary = networkEvents.reduce<
    Record<string, { count: number; bytes: number; protocols: Set<string> }>
  >((acc, e) => {
    if (!e.network) return acc;
    const key = `${e.network.dst_ip}:${e.network.dst_port}`;
    if (!acc[key]) {
      acc[key] = { count: 0, bytes: 0, protocols: new Set() };
    }
    acc[key].count++;
    acc[key].bytes += (e.network.bytes_sent || 0) + (e.network.bytes_recv || 0);
    acc[key].protocols.add(e.network.protocol);
    return acc;
  }, {});

  const sortedConnections = Object.entries(connectionSummary)
    .sort(([, a], [, b]) => b.count - a.count)
    .slice(0, 50);

  return (
    <div style={{ height: "100%", overflow: "auto" }}>
      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--color-border)",
          fontWeight: 600,
          fontSize: "var(--font-size-sm)",
        }}
      >
        Network Context ({networkEvents.length} flows)
      </div>

      {/* Connection Summary */}
      <div>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 60px 80px 80px",
            padding: "var(--space-xs) var(--space-md)",
            fontSize: "var(--font-size-xs)",
            color: "var(--color-text-muted)",
            fontWeight: 600,
            textTransform: "uppercase",
            borderBottom: "1px solid var(--color-border-subtle)",
          }}
        >
          <span>Destination</span>
          <span>Count</span>
          <span>Bytes</span>
          <span>Protocol</span>
        </div>

        {sortedConnections.length === 0 ? (
          <div
            style={{
              padding: "var(--space-xl)",
              textAlign: "center",
              color: "var(--color-text-muted)",
              fontSize: "var(--font-size-sm)",
            }}
          >
            No network events
          </div>
        ) : (
          sortedConnections.map(([dest, info]) => (
            <div
              key={dest}
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 60px 80px 80px",
                padding: "var(--space-xs) var(--space-md)",
                borderBottom: "1px solid var(--color-border-subtle)",
                fontSize: "var(--font-size-sm)",
              }}
            >
              <span
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: "var(--font-size-xs)",
                }}
              >
                {dest}
              </span>
              <span>{info.count}</span>
              <span style={{ color: "var(--color-text-muted)" }}>
                {formatBytes(info.bytes)}
              </span>
              <span style={{ color: "var(--color-text-secondary)" }}>
                {Array.from(info.protocols).join(", ")}
              </span>
            </div>
          ))
        )}
      </div>

      {/* Recent flows */}
      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderTop: "1px solid var(--color-border)",
          borderBottom: "1px solid var(--color-border)",
          fontWeight: 600,
          fontSize: "var(--font-size-sm)",
          marginTop: "var(--space-md)",
        }}
      >
        Recent Flows
      </div>
      {networkEvents.slice(0, 20).map((event) => (
        <div
          key={event.event_id}
          style={{
            padding: "var(--space-xs) var(--space-md)",
            borderBottom: "1px solid var(--color-border-subtle)",
            fontSize: "var(--font-size-xs)",
            fontFamily: "var(--font-mono)",
          }}
        >
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <DirectionBadge direction={event.network!.direction} />
            <span>
              {event.network!.src_ip}:{event.network!.src_port}
            </span>
            <span style={{ color: "var(--color-text-muted)" }}>→</span>
            <span>
              {event.network!.dst_ip}:{event.network!.dst_port}
            </span>
            <span style={{ color: "var(--color-info)" }}>
              {event.network!.protocol}
            </span>
            {event.network!.dns_hostname && (
              <span style={{ color: "var(--color-text-accent)" }}>
                ({event.network!.dns_hostname})
              </span>
            )}
          </div>
        </div>
      ))}
    </div>
  );
};

const DirectionBadge: React.FC<{ direction: string }> = ({ direction }) => {
  const color =
    direction === "outbound"
      ? "var(--color-info)"
      : direction === "inbound"
      ? "var(--color-high)"
      : "var(--color-text-muted)";

  return (
    <span
      style={{
        fontSize: 9,
        color,
        width: 16,
        textAlign: "center",
      }}
    >
      {direction === "outbound" ? "↑" : direction === "inbound" ? "↓" : "↔"}
    </span>
  );
};

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
}
