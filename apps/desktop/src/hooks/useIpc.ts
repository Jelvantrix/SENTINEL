import { invoke } from "@tauri-apps/api/core";
import type { NormalizedEvent } from "../store/events";
import type { Case } from "../store/cases";
import type { GraphNode, GraphEdge } from "../store/graph";
import type { Alert } from "../store/alerts";

export async function ipcGetEvents(
  limit: number,
  hostFilter?: string,
  classFilter?: string
): Promise<NormalizedEvent[]> {
  return invoke("get_events", { limit, hostFilter, classFilter });
}

export async function ipcGetEventsByTimeRange(
  start: string,
  end: string,
  limit: number
): Promise<NormalizedEvent[]> {
  return invoke("get_events_by_time_range", { start, end, limit });
}

export async function ipcGetEventsByHost(
  hostname: string,
  limit: number
): Promise<NormalizedEvent[]> {
  return invoke("get_events_by_host", { hostname, limit });
}

export async function ipcGetEventCount(): Promise<number> {
  return invoke("get_event_count");
}

export async function ipcIngestFile(
  filePath: string,
  sourceType: string
): Promise<number> {
  return invoke("ingest_file", { filePath, sourceType });
}

export async function ipcSearchEvents(
  query: string,
  limit: number
): Promise<string[]> {
  return invoke("search_events", { query, limit });
}

export async function ipcGetGraphData(): Promise<{
  nodes: GraphNode[];
  edges: GraphEdge[];
}> {
  return invoke("get_graph_data");
}

export async function ipcGetProcessAncestry(
  processId: string
): Promise<GraphNode[]> {
  return invoke("get_process_ancestry", { processId });
}

export async function ipcGetCases(): Promise<Case[]> {
  return invoke("get_cases");
}

export async function ipcCreateCase(
  title: string,
  description: string
): Promise<Case> {
  return invoke("create_case", { title, description });
}

export async function ipcLinkEventToCase(
  caseId: string,
  eventId: string
): Promise<void> {
  return invoke("link_event_to_case", { caseId, eventId });
}

export async function ipcGetAlerts(): Promise<Alert[]> {
  return invoke("get_alerts");
}

export async function ipcLoadSampleData(): Promise<number> {
  return invoke("load_sample_data");
}

// --- Phase 1: Timeline ---

export interface TimelineEntry {
  event_id: string;
  timestamp: string;
  event_class: string;
  hostname: string;
  actor: string | null;
  summary: string;
  severity: number | null;
  phase: string | null;
  domain: string;
}

export async function ipcGetTimeline(
  start: string,
  end: string,
  limit: number
): Promise<TimelineEntry[]> {
  return invoke("get_timeline", { start, end, limit });
}

export async function ipcGetTimelinePhases(): Promise<string[]> {
  return invoke("get_timeline_phases");
}

// --- Phase 2: Evidence ---

export async function ipcComputeEvidenceHash(data: string): Promise<string> {
  return invoke("compute_evidence_hash", { data });
}

export async function ipcVerifyEvidenceIntegrity(
  data: string,
  expectedHash: string
): Promise<boolean> {
  return invoke("verify_evidence_integrity", { data, expectedHash });
}

// --- Phase 3: Scoring ---

export interface ScoreResult {
  finding_id: string;
  severity: number;
  confidence: number;
  risk_score: number;
  false_positive_probability: number;
  explanation: { step: string; evidence: string; contribution: number }[];
}

export async function ipcComputeRiskScore(
  eventSeverity: number,
  ruleConfidence: number,
  assetCriticality: number,
  baselineDeviation: number,
  evidenceCount: number
): Promise<ScoreResult> {
  return invoke("compute_risk_score", {
    eventSeverity,
    ruleConfidence,
    assetCriticality,
    baselineDeviation,
    evidenceCount,
  });
}

export async function ipcGetScoringWeights(): Promise<Record<string, number>> {
  return invoke("get_scoring_weights");
}

// --- Phase 3: Rules ---

export interface DetectionRule {
  id: string;
  name: string;
  status: string;
  severity: number;
  confidence: string;
  tactic: string | null;
  technique: string | null;
  description: string;
  tags: string[];
}

export async function ipcGetDetectionRules(): Promise<DetectionRule[]> {
  return invoke("get_detection_rules");
}

export async function ipcGetRuleCount(): Promise<number> {
  return invoke("get_rule_count");
}

// --- Phase 3: Baseline ---

export interface BaselineStatus {
  entity_id: string;
  entity_type: string;
  trust_score: number;
  anomaly_count: number;
  drift_detected: boolean;
  last_updated: string;
}

export async function ipcGetBaselineStatus(): Promise<BaselineStatus[]> {
  return invoke("get_baseline_status");
}

export async function ipcGetTrustScore(entityId: string): Promise<number> {
  return invoke("get_trust_score", { entityId });
}

// --- Phase 4: Response ---

export interface ResponseAction {
  id: string;
  action_type: string;
  target: string;
  status: string;
  requires_approval: boolean;
  created_at: string;
}

export async function ipcGetResponseActions(): Promise<ResponseAction[]> {
  return invoke("get_response_actions");
}

export async function ipcGetContainmentOptions(): Promise<string[]> {
  return invoke("get_containment_options");
}

// --- Platform Stats ---

export async function ipcGetPlatformStats(): Promise<Record<string, number>> {
  return invoke("get_platform_stats");
}
