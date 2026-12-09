/**
 * Canonical scan pipeline phases used by the checkpoint/resume UI.
 * Keep in sync with backend/app/core/pipeline_phases.py (same ids and order).
 */

export interface PipelinePhaseDef {
  id: string;
  label: string;
}

export const PIPELINE_PHASES: PipelinePhaseDef[] = [
  { id: "passive_discovery", label: "Passive Discovery" },
  { id: "dns_bruteforce", label: "DNS Brute Force & Permutations" },
  { id: "dns_resolution", label: "DNS Resolution (DNSx)" },
  { id: "takeover_crosscheck", label: "Subdomain Takeover Cross-Check" },
  { id: "http_probing", label: "HTTP Probing (HTTPX)" },
  { id: "host_clustering", label: "Host Clustering & WAF" },
  { id: "content_discovery", label: "Content & API Discovery" },
  { id: "crawlers", label: "Crawling (Katana, GAU, Waymore, SubJS)" },
  { id: "js_analysis", label: "JavaScript Analysis" },
  { id: "url_merge", label: "URL Merge, Uro & Classification" },
  { id: "screenshots", label: "Screenshots (GoWitness)" },
  { id: "secret_scan", label: "Secret Scanning" },
  { id: "param_discovery", label: "Parameter Discovery (Arjun/x8)" },
  { id: "gf", label: "URL Classification (GF)" },
  { id: "vulnerability_scan", label: "Vulnerability Scans" },
  { id: "tech_routing", label: "Tech-Aware Routing" },
];

export type PhaseTreeState = "completed" | "skipped" | "current" | "pending";

export interface PhaseTreeItem extends PipelinePhaseDef {
  state: PhaseTreeState;
  status?: string;
}

type PhaseStateInput =
  | Record<string, string>
  | { phase: string; status: string }[]
  | null
  | undefined;

function normalizePhaseStates(input: PhaseStateInput): Record<string, string> {
  const states: Record<string, string> = {};
  if (!input) return states;
  if (Array.isArray(input)) {
    input.forEach((entry) => {
      if (entry && typeof entry.phase === "string" && entry.status) {
        states[entry.phase] = String(entry.status).toLowerCase();
      }
    });
    return states;
  }
  Object.entries(input).forEach(([phase, status]) => {
    if (status) states[phase] = String(status).toLowerCase();
  });
  return states;
}

export function derivePhaseTree(
  phaseStates: PhaseStateInput,
  resumePhase?: string | null
): PhaseTreeItem[] {
  const states = normalizePhaseStates(phaseStates);
  return PIPELINE_PHASES.map((phase) => {
    const status = states[phase.id];
    let state: PhaseTreeState = "pending";
    if (status === "completed") state = "completed";
    else if (status === "skipped") state = "skipped";
    else if (phase.id === resumePhase) state = "current";
    return { ...phase, state, status };
  });
}

export function phaseLabel(phaseId?: string | null): string {
  if (!phaseId) return "start";
  return PIPELINE_PHASES.find((phase) => phase.id === phaseId)?.label || phaseId;
}

export function resumePhaseFromCheckpoint(checkpoint?: {
  resume_phase?: string | null;
  phase_states?: { phase: string; status: string }[] | null;
} | null): string | null {
  if (!checkpoint) return null;
  if (checkpoint.resume_phase) return checkpoint.resume_phase;
  const states = normalizePhaseStates(checkpoint.phase_states);
  for (const phase of PIPELINE_PHASES) {
    const status = states[phase.id];
    if (status !== "completed" && status !== "skipped") return phase.id;
  }
  return null;
}
