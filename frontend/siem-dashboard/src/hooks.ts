import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  apiDelete,
  apiGet,
  apiPatch,
  apiPost,
  type AlertDetail,
  type AlertHistoryEntry,
  type AlertPage,
  type AlertStatus,
  type AlertSummary,
  type AlertTimeline,
  type AuditEntry,
  type AuditVerification,
  type Indicator,
  type IndicatorType,
  type IncidentNote,
  type RuleChange,
  type RuleTestResult,
  type ReplayResult,
  type EventGraph,
  type EntityAlerts,
  type GeoResult,
  type UebaProfile,
  type AssistantAnswer,
  type AssistantStatus,
  type UebaRanking,
  type Sighting,
  type CreateIncidentInput,
  type DetectionRule,
  type DetectionSummary,
  type EventSeverity,
  type Incident,
  type IngestEventInput,
  type LinkAlertInput,
  type MitreAlertCount,
  type MitreCoverage,
  type SearchHit,
  type SearchSummary,
  type SecurityEvent,
  type SiemAlert,
  type UpdateIncidentInput
} from "./api";

export function useEvents() {
  return useQuery({
    queryKey: ["events"],
    queryFn: () => apiGet<SecurityEvent[]>("/api/events"),
    refetchInterval: 10_000
  });
}

export function useAlerts() {
  return useQuery({
    queryKey: ["alerts"],
    queryFn: () => apiGet<SiemAlert[]>("/api/alerts"),
    refetchInterval: 10_000
  });
}

export function useIncidents() {
  return useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiGet<Incident[]>("/api/incidents"),
    refetchInterval: 10_000
  });
}

export function useIncident(id: string) {
  return useQuery({
    queryKey: ["incidents", id],
    queryFn: () => apiGet<Incident>(`/api/incidents/${id}`),
    enabled: id.length > 0
  });
}

export function useDetectionSummary() {
  return useQuery({
    queryKey: ["detection-summary"],
    queryFn: () => apiGet<DetectionSummary>("/api/detection/summary"),
    refetchInterval: 10_000
  });
}

export type TimelineSubject = { kind: "ip" | "user" | "host"; value: string; from: string; to: string };

const EVENT_PARAM = { ip: "ip", user: "userName", host: "sourceHost" } as const;

/** Events and alerts about one subject. Alerts carry no host, so a host timeline has events only. */
export function useTimeline(subject?: TimelineSubject) {
  const events = useQuery({
    queryKey: ["timeline-events", subject],
    enabled: Boolean(subject),
    queryFn: () => {
      const q = new URLSearchParams({ [EVENT_PARAM[subject!.kind]]: subject!.value, from: subject!.from, to: subject!.to, limit: "500" });
      return apiGet<SecurityEvent[]>(`/api/events?${q}`);
    }
  });
  const alerts = useQuery({
    queryKey: ["timeline-alerts", subject],
    enabled: Boolean(subject) && subject!.kind !== "host",
    queryFn: () => {
      const q = new URLSearchParams({ [subject!.kind]: subject!.value, from: subject!.from, to: subject!.to, limit: "500" });
      return apiGet<AlertTimeline>(`/api/alerts/timeline?${q}`);
    }
  });
  return { events, alerts };
}

export type GraphQuery = { seeds: { kind: "ip" | "user" | "host"; value: string }[]; from: string; to: string; hops: number };

/** The graph, then one overlay call for the alert counts of its busiest IP and user nodes. */
export function useAttackGraph(query?: GraphQuery) {
  const graph = useQuery({
    queryKey: ["attack-graph", query],
    enabled: Boolean(query?.seeds.length),
    queryFn: () => {
      const q = new URLSearchParams({ from: query!.from, to: query!.to, hops: String(query!.hops), maxEdges: "200" });
      query!.seeds.forEach((s) => q.append(s.kind, s.value));
      return apiGet<EventGraph>(`/api/events/graph?${q}`);
    }
  });
  const overlayNodes = (graph.data?.nodes ?? [])
    .filter((n) => n.kind !== "host")
    .sort((a, b) => Number(b.seed) - Number(a.seed) || b.events - a.events)
    .slice(0, 150);
  const alerts = useQuery({
    queryKey: ["attack-graph-alerts", query, overlayNodes.map((n) => n.id)],
    enabled: overlayNodes.length > 0,
    queryFn: () => {
      const q = new URLSearchParams({ from: query!.from, to: query!.to });
      overlayNodes.forEach((n) => q.append(n.kind, n.value));
      return apiGet<EntityAlerts[]>(`/api/alerts/entities?${q}`);
    }
  });
  return { graph, alerts };
}

/** Top alert source IPs, then their locations in one lookup. */
export function useAlertGeo(days: number) {
  const sources = useQuery({
    queryKey: ["alert-sources", days],
    queryFn: () => apiGet<EntityAlerts[]>(`/api/alerts/sources?days=${days}&limit=200`),
    refetchInterval: 60_000
  });
  const ips = (sources.data ?? []).map((s) => s.value);
  const geo = useQuery({
    queryKey: ["geo", ips],
    enabled: ips.length > 0,
    staleTime: 10 * 60_000,
    queryFn: () => {
      const q = new URLSearchParams();
      ips.forEach((ip) => q.append("ip", ip));
      return apiGet<GeoResult>(`/api/threat-intel/geo?${q}`);
    }
  });
  return { sources, geo };
}

export function useAssistantStatus() {
  return useQuery({ queryKey: ["assistant-status"], queryFn: () => apiGet<AssistantStatus>("/api/alerts/assistant/status"), staleTime: 60_000 });
}

export function useAskAssistant() {
  return useMutation({
    mutationFn: (body: { question: string; alertId?: string }) => apiPost<AssistantAnswer>("/api/alerts/assistant/ask", body)
  });
}

export function useUebaRanking(hours: number) {
  return useQuery({
    queryKey: ["ueba", hours],
    queryFn: () => apiGet<UebaRanking>(`/api/events/ueba/users?hours=${hours}&baselineDays=30`),
    refetchInterval: 5 * 60_000
  });
}

export function useUebaProfile(user: string | undefined, hours: number) {
  return useQuery({
    queryKey: ["ueba-user", user, hours],
    enabled: Boolean(user),
    queryFn: () => apiGet<UebaProfile>(`/api/events/ueba/users/${encodeURIComponent(user!)}?hours=${hours}&baselineDays=30`)
  });
}

export function useMitreCoverage() {
  return useQuery({
    queryKey: ["mitre-coverage"],
    queryFn: () => apiGet<MitreCoverage>("/api/detection/mitre/coverage"),
    refetchInterval: 60_000
  });
}

export function useMitreAlertCounts(days: number) {
  return useQuery({
    queryKey: ["mitre-alerts", days],
    queryFn: () => apiGet<MitreAlertCount[]>(`/api/alerts/mitre?days=${days}`),
    refetchInterval: 60_000
  });
}

export function useRules() {
  return useQuery({
    queryKey: ["rules"],
    queryFn: () => apiGet<DetectionRule[]>("/api/rules"),
    refetchInterval: 30_000
  });
}

export function useRuleUpdate() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      action,
      severity
    }: {
      id: string;
      action: "enable" | "disable" | "severity";
      severity?: EventSeverity;
    }) =>
      action === "severity"
        ? apiPost<DetectionRule>(`/api/rules/${id}/severity`, { severity })
        : apiPost<DetectionRule>(`/api/rules/${id}/${action}`),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ["rules"] });
      void queryClient.invalidateQueries({ queryKey: ["detection-summary"] });
    }
  });
}

export function useIngestEvent() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: IngestEventInput) => apiPost<SecurityEvent>("/api/events", input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["events"] });
      void queryClient.invalidateQueries({ queryKey: ["detection-summary"] });
    }
  });
}

export function useUpdateAlertStatus() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      action
    }: {
      id: string;
      action: "acknowledge" | "investigate" | "resolve" | "reopen";
    }) => apiPost<SiemAlert>(`/api/alerts/${id}/${action}`),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["alert-search"] });
      void queryClient.invalidateQueries({ queryKey: ["alert-summary"] });
    }
  });
}

export function useAlertWorkflow(id: string) {
  return useQuery({
    queryKey: ["alerts", id, "workflow"],
    queryFn: () => apiGet<AlertDetail>(`/api/alerts/${id}/workflow`),
    enabled: id.length > 0
  });
}

export function useAlertAssign() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, assignedTo }: { id: string; assignedTo: string }) =>
      apiPost<AlertDetail>(`/api/alerts/${id}/assign`, { assignedTo }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    }
  });
}

export function useCreateIncident() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: CreateIncidentInput) => apiPost<Incident>("/api/incidents", input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    }
  });
}

export function useUpdateIncident() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: UpdateIncidentInput }) =>
      apiPatch<Incident>(`/api/incidents/${id}`, input),
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      void queryClient.invalidateQueries({ queryKey: ["incidents", variables.id] });
    }
  });
}

export function useAddIncidentNote(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    // The API returns the created note, not the incident.
    mutationFn: (text: string) => apiPost<IncidentNote>(`/api/incidents/${id}/notes`, { text }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["incidents", id] });
    }
  });
}

export function useLinkAlertToIncident(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: LinkAlertInput) => apiPost<Incident>(`/api/incidents/${id}/alerts`, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["incidents", id] });
    }
  });
}

export function useSearchSummary() {
  return useQuery({
    queryKey: ["search-summary"],
    queryFn: () => apiGet<SearchSummary>("/api/search/summary"),
    refetchInterval: 15_000
  });
}

export function useSearchEvents(query: string) {
  return useQuery({
    queryKey: ["search", "events", query],
    queryFn: () => apiGet<SearchHit[]>(`/api/search/events?q=${encodeURIComponent(query)}`),
    enabled: query.trim().length > 0
  });
}

export function useSearchAlerts(query: string) {
  return useQuery({
    queryKey: ["search", "alerts", query],
    queryFn: () => apiGet<SearchHit[]>(`/api/search/alerts?q=${encodeURIComponent(query)}`),
    enabled: query.trim().length > 0
  });
}

export type AlertFilters = {
  status: AlertStatus[];
  severity: EventSeverity[];
  ruleId?: string;
  sourceIp?: string;
  assignedTo?: string;
  sort: "created" | "severity";
  page: number;
  /** Keyset cursor of this page (from the previous page's `nextCursor`); absent on the first page. */
  cursor?: string;
  size: number;
};

export function alertSearchPath(f: AlertFilters) {
  const params = new URLSearchParams();
  f.status.forEach((s) => params.append("status", s));
  f.severity.forEach((s) => params.append("severity", s));
  if (f.ruleId) params.set("ruleId", f.ruleId);
  if (f.sourceIp) params.set("sourceIp", f.sourceIp);
  if (f.assignedTo) params.set("assignedTo", f.assignedTo);
  params.set("sort", f.sort);
  if (f.cursor) params.set("cursor", f.cursor);
  params.set("size", String(f.size));
  return `/api/alerts/search?${params.toString()}`;
}

export function useAlertSearch(filters: AlertFilters) {
  return useQuery({
    queryKey: ["alert-search", filters],
    queryFn: () => apiGet<AlertPage>(alertSearchPath(filters)),
    refetchInterval: 10_000,
    placeholderData: (previous) => previous
  });
}

export function useAlertSummary() {
  return useQuery({
    queryKey: ["alert-summary"],
    queryFn: () => apiGet<AlertSummary>("/api/alerts/summary"),
    refetchInterval: 10_000
  });
}

export function useAlertHistory(id: string) {
  return useQuery({
    queryKey: ["alerts", id, "history"],
    queryFn: () => apiGet<AlertHistoryEntry[]>(`/api/alerts/${id}/history`),
    enabled: id.length > 0
  });
}

export function useEvent(id: string | undefined) {
  return useQuery({
    queryKey: ["events", id],
    queryFn: () => apiGet<SecurityEvent>(`/api/events/${id}`),
    enabled: Boolean(id),
    staleTime: Infinity // events are immutable
  });
}

export function useAddAlertNote(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (text: string) => apiPost(`/api/alerts/${id}/notes`, { text }),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: ["alerts", id] });
    }
  });
}

export function useRuleHistory(id: string | undefined) {
  return useQuery({
    queryKey: ["rules", id, "history"],
    queryFn: () => apiGet<RuleChange[]>(`/api/rules/${id}/history`),
    enabled: Boolean(id)
  });
}

export function useRuleReplay() {
  return useMutation({
    mutationFn: (body: { ruleId?: string; rule?: DetectionRule; events: SecurityEvent[]; compareWithLive: boolean }) =>
      apiPost<ReplayResult>("/api/rules/replay", body)
  });
}

export function useRuleTest() {
  return useMutation({
    mutationFn: (body: { ruleId: string; events?: Partial<SecurityEvent>[] }) =>
      apiPost<RuleTestResult>("/api/rules/test", body)
  });
}

export function useIndicators() {
  return useQuery({
    queryKey: ["indicators"],
    queryFn: () => apiGet<Indicator[]>("/api/threat-intel/indicators"),
    refetchInterval: 30_000
  });
}

export function useSightings() {
  return useQuery({
    queryKey: ["sightings"],
    queryFn: () => apiGet<Sighting[]>("/api/threat-intel/sightings?limit=100"),
    refetchInterval: 15_000
  });
}

export function useCreateIndicator() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { type: IndicatorType; value: string; severity: EventSeverity; description?: string }) =>
      apiPost<Indicator>("/api/threat-intel/indicators", input),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ["indicators"] })
  });
}

export function useDeactivateIndicator() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => apiDelete(`/api/threat-intel/indicators/${id}`),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ["indicators"] })
  });
}

/** On demand: recomputes every audit hash chain, so it reads the whole log. */
export function useVerifyAuditChain() {
  return useMutation({
    mutationFn: () => apiGet<AuditVerification>("/api/audit/verify")
  });
}

export function useAuditLog(enabled: boolean) {
  return useQuery({
    queryKey: ["audit"],
    queryFn: () => apiGet<AuditEntry[]>("/api/audit/events?limit=50"),
    enabled,
    refetchInterval: 30_000
  });
}
