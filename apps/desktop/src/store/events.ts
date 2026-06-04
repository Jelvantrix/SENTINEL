import { create } from "zustand";

export interface NormalizedEvent {
  event_id: string;
  schema_version: string;
  event_class: string;
  event_type: string;
  timestamp: string;
  ingestion_timestamp: string;
  host: { hostname: string; ip?: string; asset_id?: string; os: string };
  actor: {
    user?: string;
    uid?: number;
    identity_id?: string;
    is_elevated: boolean;
    session_id?: string;
  };
  process?: {
    pid: number;
    ppid: number;
    process_id: string;
    parent_process_id?: string;
    executable: string;
    command_line: string;
    working_directory?: string;
    start_time?: string;
    file_hash_sha256?: string;
    is_elevated: boolean;
    ancestry_depth: number;
  };
  file?: {
    path: string;
    operation: string;
    hash_sha256?: string;
    size_bytes?: number;
    is_executable: boolean;
  };
  network?: {
    src_ip: string;
    src_port: number;
    dst_ip: string;
    dst_port: number;
    protocol: string;
    direction: string;
    bytes_sent?: number;
    bytes_recv?: number;
    dns_hostname?: string;
    flow_state: string;
  };
  source: {
    source_type: string;
    name: string;
    raw_event_id?: string;
    parser_version: string;
    collection_host: string;
  };
  scoring: {
    severity?: number;
    confidence?: number;
    rule_matches: string[];
    explanation?: string;
  };
}

interface EventsState {
  events: NormalizedEvent[];
  selectedEventId: string | null;
  loading: boolean;
  totalCount: number;
  timeRange: { start: string; end: string } | null;
  hostFilter: string | null;
  classFilter: string | null;
  setEvents: (events: NormalizedEvent[]) => void;
  addEvents: (events: NormalizedEvent[]) => void;
  selectEvent: (id: string | null) => void;
  setLoading: (loading: boolean) => void;
  setTotalCount: (count: number) => void;
  setTimeRange: (range: { start: string; end: string } | null) => void;
  setHostFilter: (host: string | null) => void;
  setClassFilter: (cls: string | null) => void;
  clearEvents: () => void;
}

export const useEventsStore = create<EventsState>((set) => ({
  events: [],
  selectedEventId: null,
  loading: false,
  totalCount: 0,
  timeRange: null,
  hostFilter: null,
  classFilter: null,
  setEvents: (events) => set({ events }),
  addEvents: (events) =>
    set((state) => ({ events: [...state.events, ...events] })),
  selectEvent: (id) => set({ selectedEventId: id }),
  setLoading: (loading) => set({ loading }),
  setTotalCount: (count) => set({ totalCount: count }),
  setTimeRange: (range) => set({ timeRange: range }),
  setHostFilter: (host) => set({ hostFilter: host }),
  setClassFilter: (cls) => set({ classFilter: cls }),
  clearEvents: () => set({ events: [], selectedEventId: null, totalCount: 0 }),
}));
