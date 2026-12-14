import { getAccessToken } from "./auth";

export type EventSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type SecurityEvent = {
  id: string;
  timestamp: string;
  eventType: string;
  severity: EventSeverity;
  category?: string;
  sourceIp?: string;
  sourceHost?: string;
  destinationIp?: string;
  destinationPort?: number;
  userName?: string;
  message?: string;
  schemaVersion?: number;
  attributes?: Record<string, string>;
};

export type MitreTechnique = {
  tactic: string;
  techniqueId: string;
  technique: string;
};

/** Why an alert fired: the matched clauses and the events that satisfied them. */
export type AlertEvidence = {
  ruleType: "SINGLE" | "THRESHOLD" | "SEQUENCE";
  matchedConditions: string[];
  eventIds: string[];
  eventCount: number;
  groupKey?: string;
  windowSeconds?: number;
  firstSeen?: string;
  lastSeen?: string;
};

/** ATT&CK coverage of the detection rules (GET /api/detection/mitre/coverage). */
export type MitreRuleRef = { id: string; name: string; enabled: boolean; severity: EventSeverity; techniqueId: string };
export type MitreTechniqueCoverage = {
  id: string;
  name: string;
  url: string;
  subtechniques: number;
  rules: MitreRuleRef[];
  active: boolean;
};
export type MitreTacticCoverage = {
  id: string;
  name: string;
  techniques: number;
  covered: number;
  active: number;
  items: MitreTechniqueCoverage[];
};
export type MitreCoverage = {
  attackVersion: string;
  copyright: string;
  tactics: MitreTacticCoverage[];
  totals: { cells: number; covered: number; active: number; rules: number; rulesWithoutMapping: string[] };
  problems: { ruleId: string; tactic: string; techniqueId: string; problem: string }[];
};
/** Alerts per technique in a time window (GET /api/alerts/mitre?days=N). */
export type MitreAlertCount = { techniqueId: string; tactic: string; alerts: number; lastSeen: string };

export type AlertStatus = "OPEN" | "ACKNOWLEDGED" | "INVESTIGATING" | "RESOLVED";

export type SiemAlert = {
  id: string;
  createdAt: string;
  ruleId: string;
  ruleName: string;
  description: string;
  severity: EventSeverity;
  eventType: string;
  eventId: string;
  sourceIp?: string;
  userName?: string;
  status: AlertStatus;
  ruleVersion?: number;
  mitre?: MitreTechnique[];
  evidence?: AlertEvidence;
};

export type AlertHistoryEntry = {
  alertId: string;
  action: string;
  fromStatus?: AlertStatus;
  toStatus?: AlertStatus;
  actor: string;
  detail?: string;
  occurredAt: string;
};

/** `total` is exact up to 10,000; past that `totalExact` is false. Page on with `nextCursor` (F9). */
export type AlertPage = {
  items: SiemAlert[];
  total: number;
  totalExact: boolean;
  page: number;
  size: number;
  nextCursor: string | null;
};

export type AlertSummary = {
  total: number;
  byStatus: Record<string, number>;
  openBySeverity: Record<string, number>;
  topRules: { ruleId: string; ruleName: string; alerts: number }[];
};

export type AlertNote = {
  id: string;
  author: string;
  text: string;
  createdAt: string;
};

export type AlertDetail = {
  alert: SiemAlert;
  assignedTo?: string;
  notes: AlertNote[];
};

/** Forensic timeline (GET /api/alerts/timeline). `truncated` = more alerts exist than `limit`. */
export type AlertTimeline = { alerts: AlertDetail[]; history: AlertHistoryEntry[]; truncated: boolean };

export type IncidentStatus = "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED" | "CLOSED";

export type RelatedAlert = {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: EventSeverity;
  eventType: string;
  sourceIp?: string;
  description?: string;
  createdAt: string;
};

export type TimelineEntry = {
  occurredAt: string;
  actor: string;
  action: string;
  detail?: string;
};

export type IncidentNote = {
  id: string;
  author: string;
  text: string;
  createdAt: string;
};

export type Incident = {
  id: string;
  title: string;
  description?: string;
  severity: EventSeverity;
  status: IncidentStatus;
  assignedTo?: string;
  createdAt: string;
  updatedAt: string;
  relatedAlerts: RelatedAlert[];
  timeline: TimelineEntry[];
  notes: IncidentNote[];
};

export type RuleCondition = {
  eventTypes?: string[];
  category?: string;
  severityMin?: string;
  messageContainsAny?: string[];
  attributeContainsAny?: Record<string, string[]>;
  attributeEquals?: Record<string, string[]>;
  destinationPorts?: number[];
  externalDestination?: boolean;
};

export type RuleType = "SINGLE" | "THRESHOLD" | "SEQUENCE";

export type DetectionRule = {
  id: string;
  version: number;
  name: string;
  description?: string;
  severity: EventSeverity;
  enabled: boolean;
  type: RuleType;
  condition: RuleCondition;
  threshold?: {
    groupBy: string[];
    windowSeconds: number;
    count?: number;
    distinctField?: string;
    sumAttribute?: string;
    minimum?: number;
    maxJitterRatio?: number;
  };
  sequence?: {
    groupBy: string[];
    windowSeconds: number;
    steps: { name: string; condition: RuleCondition; minCount?: number }[];
  };
  suppressionSeconds?: number;
  mitre: MitreTechnique[];
  falsePositives: string[];
  examples: { match: Partial<SecurityEvent>[]; noMatch: Partial<SecurityEvent>[] };
};

/** Attack graph (GET /api/events/graph) and its alert overlay (GET /api/alerts/entities). */
export type GraphNode = { id: string; kind: "ip" | "user" | "host"; value: string; hop: number; seed: boolean; events: number };
export type GraphEdge = {
  source: string;
  target: string;
  kind: "NETWORK" | "ACTED_AS" | "ON_HOST";
  events: number;
  eventTypes: Record<string, number>;
  ports: number[];
  firstSeen: string;
  lastSeen: string;
};
export type EventGraph = { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean };
export type EntityAlerts = { kind: "ip" | "user"; value: string; alerts: number; maxSeverity: EventSeverity; lastAlert: string };

/** Geo map: GET /api/threat-intel/geo. */
export type GeoStatus = "LOCATED" | "NOT_FOUND" | "INTERNAL" | "UNAVAILABLE" | "INVALID";
export type GeoLocation = {
  ip: string;
  status: GeoStatus;
  countryCode?: string;
  country?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  accuracyRadiusKm?: number;
};
export type GeoResult = {
  database: { available: boolean; edition?: string; buildDate?: string; attribution?: string };
  results: GeoLocation[];
};

/** AI assistant: GET /api/alerts/assistant/status, POST /api/alerts/assistant/ask. */
export type AssistantStatus = { enabled: boolean; model: string; perUserPerHour: number };
export type AssistantCitation = { kind: "alert" | "event"; id: string; verified: boolean };
export type AssistantAnswer = {
  requestId: string;
  outcome: "ANSWERED" | "REFUSED" | "INCOMPLETE";
  answer: string;
  citations: AssistantCitation[];
  toolCalls: { name: string; input: Record<string, unknown>; rows: number; error: string | null }[];
  modelCalls: number;
  model: string;
  usage: { inputTokens: number; outputTokens: number; cacheReadInputTokens: number; cacheCreationInputTokens: number };
  recordsSent: number;
};

/** UEBA: GET /api/events/ueba/users and /api/events/ueba/users/{user}. */
export type UebaCheck = "NEW_SOURCE_IP" | "NEW_HOST" | "NEW_EVENT_TYPE" | "RARE_HOURS" | "VOLUME_SPIKE" | "FAILURE_SPIKE" | "NO_BASELINE";
export type UebaFinding = { check: UebaCheck; weight: number; summary: string; evidence: Record<string, unknown> };
export type UebaUserRisk = {
  user: string;
  score: number;
  windowEvents: number;
  baselineEvents: number;
  baselineActiveDays: number;
  findings: UebaFinding[];
};
export type UebaRanking = { windowStart: string; windowEnd: string; baselineStart: string; usersActive: number; usersTruncated: boolean; users: UebaUserRisk[] };
export type UebaProfile = {
  risk: UebaUserRisk;
  windowStart: string;
  windowEnd: string;
  baselineStart: string;
  baselineByHour: number[];
  windowByHour: number[];
  baselineDays: { day: string; events: number; failures: number }[];
};

/** Rule playground replay (POST /api/rules/replay). */
export type ReplayFired = { alert: SiemAlert; firedAt: string; triggerEventId: string };
export type ReplayResult = {
  ruleId: string;
  ruleVersion: number;
  ruleType: RuleType;
  eventsReplayed: number;
  from: string;
  to: string;
  eventsMatchingCondition: number;
  alertCount: number;
  alertsTruncated: boolean;
  alerts: ReplayFired[];
  topGroups: { group: string; alerts: number }[];
  comparison?: {
    liveVersion: number;
    liveEnabled: boolean;
    liveAlertCount: number;
    liveMatchedEvents: number;
    onlyDraftAlertIds: string[];
    onlyLiveAlerts: ReplayFired[];
    both: number;
  };
};

export type RuleChange = {
  ruleId: string;
  action: "ENABLE" | "DISABLE" | "SET_SEVERITY";
  severity?: EventSeverity;
  actor?: string;
  changedAt?: string;
  resultingVersion?: number;
};

export type RuleTestResult = {
  ruleId: string;
  ruleVersion: number;
  ruleType: RuleType;
  alerts: SiemAlert[];
  examplesPassed?: boolean;
  checks?: Record<string, boolean>;
};

export type DetectionSummary = {
  eventsEvaluated: number;
  alertsGenerated: number;
  rulesEnabled: number;
  rulesTotal?: number;
  alertsByRule?: Record<string, number>;
  detectionLatencyMeanMs?: number;
  detectionLatencyP95Ms?: number;
  recentAlerts: SiemAlert[];
};

export type IndicatorType = "IP" | "DOMAIN" | "MD5" | "SHA1" | "SHA256";

export type Indicator = {
  id: string;
  type: IndicatorType;
  value: string;
  severity: EventSeverity;
  description?: string;
  source: "ANALYST" | "SIMULATED_DEMO" | string;
  createdBy: string;
  createdAt: string;
  expiresAt?: string;
  active: boolean;
};

export type Sighting = {
  indicatorId: string;
  type: IndicatorType;
  value: string;
  eventId: string;
  field: string;
  eventTime: string;
  recordedAt: string;
};

export type AuditEntry = {
  id: number;
  occurredAt: string;
  actor: string;
  action: string;
  resourceType: string;
  resourceId: string;
  detail?: string;
};

/** Result of GET /api/audit/verify (ADR-009). */
export type AuditChainReport = {
  chainId: string;
  entries: number;
  headSeq: number;
  headHash?: string;
  valid: boolean;
  firstBrokenSeq?: number;
  firstBrokenEntryId?: number;
  problem?: string;
};

export type AuditVerification = {
  valid: boolean;
  verifiedAt: string;
  chainedEntries: number;
  legacyEntries: number;
  unchainedEntries: number;
  unchainedEntryIds: number[];
  chains: AuditChainReport[];
  limits: string;
};

export type SearchHit = {
  index: string;
  id: string;
  timestamp?: string;
  fields: Record<string, unknown>;
};

export type SearchSummary = {
  eventsCount: number;
  alertsCount: number;
  eventsBySeverity: Record<string, number>;
  alertsBySeverity: Record<string, number>;
};

export type ServiceStatus = {
  service: string;
  role: string;
  phase: string;
  status: string;
  timestamp: string;
};

export type IngestEventInput = {
  eventType: string;
  severity: EventSeverity;
  category?: string;
  sourceIp?: string;
  sourceHost?: string;
  destinationIp?: string;
  destinationPort?: number;
  userName?: string;
  message?: string;
  attributes?: Record<string, string>;
};

export type CreateIncidentInput = {
  title: string;
  description?: string;
  severity: EventSeverity;
};

export type UpdateIncidentInput = {
  title?: string;
  description?: string;
  severity?: EventSeverity;
  status?: IncidentStatus;
  assignedTo?: string;
};

export type LinkAlertInput = {
  alertId: string;
  ruleId?: string;
  ruleName?: string;
  eventType?: string;
  severity?: EventSeverity;
  sourceIp?: string;
  description?: string;
};

const apiBaseUrl = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:18080";

async function authenticatedHeaders(): Promise<Record<string, string>> {
  const token = await getAccessToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function sendJson<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers = {
    "Content-Type": "application/json",
    ...(await authenticatedHeaders())
  };
  const response = await fetch(`${apiBaseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal
  });
  if (!response.ok) {
    throw new ApiError(await errorMessage(response, method, path), response.status);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

/** Prefers the server's problem-detail text (e.g. "Cannot move alert from RESOLVED to ACKNOWLEDGED"). */
async function errorMessage(response: Response, method: string, path: string) {
  try {
    const body = (await response.json()) as { detail?: string; message?: string };
    if (body.detail || body.message) {
      return `${body.detail ?? body.message} (HTTP ${response.status})`;
    }
  } catch {
    // not JSON
  }
  return `${method} ${path} failed: HTTP ${response.status}`;
}

export async function apiGet<T>(path: string): Promise<T> {
  return sendJson<T>("GET", path);
}

export async function apiPost<T>(path: string, body?: unknown): Promise<T> {
  return sendJson<T>("POST", path, body);
}

export async function apiPatch<T>(path: string, body?: unknown): Promise<T> {
  return sendJson<T>("PATCH", path, body);
}

export async function apiDelete(path: string): Promise<void> {
  return sendJson<void>("DELETE", path);
}

export type ServiceHealth = "ready" | "restricted" | "offline";

const HEALTH_TIMEOUT_MS = 4_000;

/**
 * 401/403 means the service answered but the signed-in role may not see it; anything else is treated
 * as down. A timeout keeps one unreachable service (the gateway can take ~15s to give up) from
 * stalling the whole panel.
 */
export async function fetchServiceHealth(path: string): Promise<ServiceHealth> {
  try {
    const status = await sendJson<ServiceStatus>("GET", path, undefined, AbortSignal.timeout(HEALTH_TIMEOUT_MS));
    return status.status === "READY" ? "ready" : "offline";
  } catch (error) {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      return "restricted";
    }
    return "offline";
  }
}

export const serviceEndpoints = [
  { label: "Auth", path: "/api/auth/internal/status", key: "auth" },
  { label: "Ingestion", path: "/api/events/internal/status", key: "ingestion" },
  { label: "Detection", path: "/api/detection/internal/status", key: "detection" },
  { label: "Alerts", path: "/api/alerts/internal/status", key: "alerts" },
  { label: "Incidents", path: "/api/incidents/internal/status", key: "incidents" },
  { label: "Search", path: "/api/search/internal/status", key: "search" },
  { label: "Threat Intel", path: "/api/threat-intel/internal/status", key: "threat-intel" },
  { label: "Audit", path: "/api/audit/internal/status", key: "audit" }
] as const;

export const commonEventTypes = [
  "LOGIN_FAILURE",
  "LOGIN_SUCCESS",
  "MALWARE_DETECTED",
  "RANSOMWARE_ACTIVITY",
  "PRIVILEGE_ESCALATION",
  "PORT_SCAN",
  "DATA_EXFILTRATION",
  "COMMAND_SHELL",
  "WEBSHELL",
  "C2_BEACON",
  "TOR_UNKNOWN",
  "CONFIG_CHANGE",
  "PATCH_APPLIED",
  "POWERSHELL",
  "PROCESS_CREATE",
  "FIREWALL_DENY",
  "NETWORK_FLOW",
  "OUTBOUND_CONNECTION",
  "FILE_CREATED",
  "AUDIT_LOG_CLEARED",
  "GROUP_MEMBERSHIP_ADD",
  "USER_CREATED"
];

export const eventSeverities: EventSeverity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
export const incidentStatuses: IncidentStatus[] = ["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"];