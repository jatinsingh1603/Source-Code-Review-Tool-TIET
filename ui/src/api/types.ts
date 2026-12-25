/**
 * Types of the CodeKavach REST API (`/api/v1`).
 *
 * These mirror the shared server contract. Fields the server may add later are
 * tolerated (extra JSON keys are ignored); optional fields are marked so the
 * views degrade gracefully when a server build does not provide them.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type FindingStatus = "open" | "confirmed" | "false_positive" | "accepted_risk" | "fixed" | "suppressed";
/** Those a reviewer can give; "suppressed" comes from the suppressions file, a marker or the baseline. */
export const FINDING_STATUSES: FindingStatus[] = [
  "open",
  "confirmed",
  "false_positive",
  "accepted_risk",
  "fixed",
];

export type PrivacyLevel = "L0" | "L1" | "L2" | "L3" | "L4";
export const PRIVACY_LEVELS: PrivacyLevel[] = ["L0", "L1", "L2", "L3", "L4"];

export type Role = "admin" | "auditor" | "developer" | "viewer";
export const ROLES: Role[] = ["admin", "auditor", "developer", "viewer"];

export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export type SeverityCounts = Record<Severity, number>;

export interface User {
  id: string;
  username: string;
  display_name?: string | null;
  full_name?: string | null;
  email?: string | null;
  role: Role;
  active?: boolean;
  created_at?: string;
  last_login?: string | null;
  /** Server permission names, e.g. `privacy:read_original`. */
  permissions?: string[];
  /** Somebody else chose the password; on one's own account: nothing else works before a change. */
  must_change_password?: boolean;
  /** The organisation the role is held in. */
  tenant_id?: string;
  /** Whether the user administers the server itself, not only an organisation. */
  operator?: boolean;
  /** Every organisation the account belongs to (the name only for one's own account). */
  organisations?: { id: string; role: Role; name?: string; slug?: string }[];
}

export interface LoginResponse {
  user: User;
}

export interface Health {
  status: string;
  database?: string;
  active_scans?: number;
  /** Network posture for the top-bar pill (API gap; optional). */
  network?: "offline" | "online" | string;
  /** Invariant suite results (API gap; optional). */
  invariants?: { id: string; title?: string; passed: boolean; run_at?: string; tests?: number }[];
  /** System health checks (API gap; optional). */
  checks?: { name: string; ok: boolean; detail?: string; level?: string }[];
  [k: string]: unknown;
}

export interface AuditEvent {
  id: number | string;
  at: string;
  actor: string;
  action: string;
  resource?: string;
  outcome?: string;
  client?: string;
  detail?: Record<string, unknown>;
}

export interface AuditLog {
  chain_intact?: boolean;
  checked?: number;
  total?: number;
  events: AuditEvent[];
}

export interface VersionInfo {
  version: string;
  [k: string]: unknown;
}

export interface TrendPoint {
  scan_id: string;
  date: string;
  /** When the scan started; the dashboard labels scans by it. */
  started?: string | null;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info?: number;
  project_id?: string;
}

export interface Stats {
  projects: number;
  scans: number;
  findings_by_severity: SeverityCounts;
  open_findings: number;
  last_scan: Scan | null;
  trend: TrendPoint[];
  findings_total?: number;
  /** API gaps (optional). */
  mttr_days?: number | null;
  mttr_delta_days?: number | null;
  mttr_samples?: number | null;
  findings_by_status?: Record<string, number>;
  risk_matrix?: { likelihood: number; impact: number; count: number }[];
  owasp_by_engine?: { owasp: string; title?: string; engine: string; count: number }[];
  top_cwes?: { cwe: string; name?: string | null; count: number }[];
  scope?: { scan_ids?: string[] };
}

export type SourceType = "path" | "git" | "github" | "upload" | "sample";

/** `GET /intake`: the sources this user's projects may have, and the server's limits. */
export interface IntakeSource {
  available: boolean;
  reason: "disabled" | "operator_only" | "not_configured" | null;
}
export interface Intake {
  path: IntakeSource;
  git: IntakeSource & { hosts: string[] };
  github: IntakeSource;
  upload: IntakeSource & { max_bytes: number; suffixes: string[] };
  sample: IntakeSource;
}

export interface ProjectSource {
  type: SourceType;
  path?: string | null;
  url?: string | null;
  ref?: string | null;
}

export interface Project {
  id: string;
  name: string;
  description?: string | null;
  /** Shown to its members, administrators and auditors only. */
  restricted?: boolean;
  source: ProjectSource;
  created_at: string;
  updated_at?: string | null;
  last_scan?: Scan | null;
  scan_count?: number;
  languages?: string[];
  files?: number;
  scans?: number;
}

export interface ProjectCreate {
  name: string;
  description?: string;
  source: ProjectSource;
  restricted?: boolean;
}

/** Who sees a project: everybody in the organisation, or its members (`GET /projects/{id}/members`). */
export interface ProjectAccess {
  restricted: boolean;
  members: Member[];
}

/** A SARIF log of the client's own scanner, read by every scan of its project until it is removed. */
export interface SarifImport {
  tool: string;
  results: number;
  bytes: number;
  uploaded_at: string;
  uploaded_by: string;
}

/** What is registered as protected in a project: labels and counts, never content. */
export interface ProtectedEntry {
  id: string;
  label: string;
  kind: "code" | "values";
  action: "block" | "l4";
  files: number;
  functions: number;
  values: number;
  created: string;
}

export interface ProtectedContentList {
  entries: ProtectedEntry[];
  /** Whether a completed scan is kept, from which code can be registered and compared. */
  source_available: boolean;
}

export interface ProtectedMatch {
  path: string;
  action: "block" | "l4";
  label: string;
  reason: "registered" | "copy" | "not_compared";
  function: string;
  line: number;
  same_pct: number;
}

export interface ScanCreate {
  privacy_level: PrivacyLevel;
  provider: string;
  model?: string;
  send: boolean;
  rules?: string[];
  /** Quick review: the model reviews only the N most severe candidates (0 = every candidate). */
  review_limit?: number;
  /** Discovery: the model also looks at up to N functions where no rule fired (0 = off). */
  discovery_limit?: number;
  /** `diff` scans the files that differ from `diff_ref`, else from the latest full scan. */
  mode?: "full" | "diff";
  diff_ref?: string;
}

export type ChangeState = "introduced" | "exposed" | "existing" | "unknown";

/** `GET /scans/{id}/suppressions`: who suppressed what, why and until when, and what a change did. */
export interface Suppressions {
  change: { base: string; summary: string } | null;
  note: string;
  summary: string[];
  problems: string[];
  items: {
    finding_id: string;
    severity: Severity;
    title: string;
    location: string;
    label: string;
    in_effect: boolean;
    source: string;
    rule: string;
    why: string;
    who: string;
    until: string;
    place: string;
    reason: string | null;
  }[];
}

/** `GET /scans/{id}/access-map`: every web route, what guards it and whether its record is checked. */
export interface AccessMap {
  /** False when the analysis was off for the scan, or the scan is older than the analysis. */
  analysed: boolean;
  note: string;
  /** Routes beyond the cap of the analysis. */
  omitted: number;
  totals: { label: string; count: number }[];
  routes: {
    method: string;
    route: string;
    handler: string;
    path: string;
    line: number;
    protection: "guarded" | "unverified" | "public" | "open" | "unguarded";
    protection_label: string;
    guards: string[];
    ownership: "checked" | "missing" | "role" | "not_applicable";
    ownership_label: string;
    changes_state: boolean;
    attention: boolean;
  }[];
}

/** `GET /scans/{id}/discoveries`: what the model suggested that no rule reported (unconfirmed). */
export interface Discoveries {
  /** Functions chosen and answered about; null when discovery was off. */
  planned: number | null;
  reviewed: number | null;
  note: string;
  /** Suggestions left out: their line, route or a name was not in what the model saw. */
  dropped: number;
  items: {
    /** The finding whose review named the issue; null for a function no rule flagged. */
    finding_id: string | null;
    title: string;
    reason: string;
    cwe: number;
    path: string;
    line: number;
    source: string;
    status: string;
    verification: "confirmed" | "not_confirmed" | "not_checked";
  }[];
}

export interface Scan {
  id: string;
  project_id: string;
  project_name?: string;
  status: ScanStatus;
  stage?: string | null;
  progress: number;
  started_at?: string | null;
  finished_at?: string | null;
  created_at?: string | null;
  privacy_level: PrivacyLevel;
  provider: string;
  model?: string | null;
  send?: boolean;
  counts: SeverityCounts;
  files?: number;
  languages?: string[];
  error?: string | null;
  findings_total?: number;
  lines?: number;
  rules?: string[];
  /** API gaps (optional until the server provides them). */
  mode?: "full" | "branch" | "diff" | string | null;
  /** The base of a diff scan: an earlier scan, or a branch, tag or commit. */
  diff?: { scan_id: string | null; ref: string | null } | null;
  /** How many findings a diff scan found by what the change did. */
  change?: Partial<Record<ChangeState, number>> | null;
  ref?: string | null;
  payloads?: number | null;
  engines?: { id: string; status: string }[] | string[] | null;
  eta_seconds?: number | null;
  commit?: string | null;
  duration_seconds?: number | null;
  /** What the reader must know about the model review, in the server's words. */
  notices?: { code: string; message: string }[];
  privacy_summary?: {
    payloads: number;
    blocked: number;
    chain_ok: boolean | null;
    chain_status?: ChainStatus | null;
    zero_leak?: { checked: number; occurrences: number; passed: boolean };
    tokens_sent?: number;
    bytes_sent?: number | null;
    lines_sent?: number | null;
    privacy_score?: number | null;
  } | null;
}

export interface Location {
  path: string;
  start_line: number;
  end_line?: number;
  start_col?: number;
  end_col?: number;
}

export interface CodeLine {
  number: number;
  text: string;
}

export interface CodeSnippet {
  path: string;
  start_line: number;
  lines: CodeLine[];
  highlight: { start: number; end: number }[];
  language?: string;
}

export interface TaintStep {
  index?: number;
  kind: "source" | "propagation" | "sanitiser" | "sink" | string;
  label: string;
  path: string;
  line: number;
  code?: string;
}

export interface Evidence {
  snippet?: string | null;
  code?: CodeSnippet | null;
  taint_path?: TaintStep[];
}

/** What a model that could not decide still needed to see. */
export interface ContextNeed {
  kind: string;
  symbol: string;
  reason: string;
}

export interface LlmVerdict {
  /** null: the model could not decide. */
  is_vulnerable: boolean | null;
  confidence: number | string;
  reasoning: string;
  impact?: string | null;
  remediation?: string | null;
  model?: string;
  provider?: string;
  /** What an undecided model asked for, in real names. */
  needs?: ContextNeed[] | null;
  /** Further context the model asked for and got before it answered. */
  context_rounds?: number | null;
  /** The code that was sent addresses the model, or holds hidden characters. */
  injection_suspected?: boolean;
  /** The model said "not vulnerable" and that was set aside because of it. */
  steered_dismissal?: boolean;
  /** The answer came from the response cache; this scan sent nothing for it. */
  from_cache?: boolean | null;
  /** API gaps (optional). */
  exploit_scenario?: string | null;
  temperature?: number | null;
  runs?: {
    source?: string;
    task?: string;
    provider?: string;
    model?: string;
    level?: string;
    verdict?: string;
    is_vulnerable?: boolean | null;
    confidence?: number | string | null;
    ledger_seq?: number | null;
    outcome?: string;
    from_cache?: boolean | null;
    /** `second_look` is the adversarial request that checks an earlier answer. */
    role?: "sample" | "second_look" | string;
  }[] | null;
  consensus?: {
    samples: number;
    votes_vulnerable: number;
    votes_safe: number;
    abstained?: number;
    agreement?: number | null;
    tie?: boolean;
    second_look?: "agreed" | "disagreed" | "undecided" | "unsupported" | "unanswered" | null;
    /** One model calls it vulnerable and another one does not. */
    disagreement?: boolean;
    /** Each model with what it decided, when several were asked. */
    models?: ModelOpinion[];
  } | null;
  remediation_example?: { language?: string; code: string } | null;
  /** What this machine could confirm of the answer; null when the check did not run. */
  check?: EvidenceCheck | null;
}

export interface ModelOpinion {
  provider: string;
  model: string;
  is_vulnerable: boolean | null;
  confidence?: number | string | null;
  samples?: number;
  second_look?: string | null;
  /** Why there is no answer (blocked, not_released, failed and so on); null when it answered. */
  failure?: string | null;
  reasoning?: string;
  ledger_seq?: number | null;
}

export interface EvidenceCheck {
  rationale: "supported" | "unsupported" | "not_checked";
  problem?: string | null;
  /** The model said "not vulnerable" and that was set aside: a person decides. */
  dismissal_set_aside?: boolean;
  sanitiser?: string;
  sanitiser_location?: { path: string; start_line: number } | null;
  /** What the reporting rule says about the corrected code; the text is in the remediation. */
  example?: "no_longer_fires" | "still_present" | "not_checked" | null;
  example_reason?: string | null;
}

export interface ComplianceRef {
  framework: string;
  /** Null for a draft mapping: its clause has not been reviewed, so only the title is shown. */
  clause: string | null;
  title?: string | null;
  draft?: boolean;
}

export interface Reference {
  title: string;
  url?: string;
}

export interface Finding {
  id: string;
  scan_id: string;
  title: string;
  description?: string | null;
  severity: Severity;
  confidence: number | string;
  cwe?: string | null;
  cwe_name?: string | null;
  owasp?: string | null;
  asvs?: string | null;
  capec?: string | null;
  cvss4_vector?: string | null;
  cvss4_score?: number | null;
  cvss31_vector?: string | null;
  cvss31_score?: number | null;
  /** How the vectors were chosen (``metric_rationale``) and what changed them (``adjustments``). */
  risk?: {
    cvss4_nomenclature?: string;
    metric_rationale?: [string, string][];
    adjustments?: unknown[];
    family?: string;
  } | null;
  likelihood?: string | null;
  impact?: string | null;
  compliance?: ComplianceRef[];
  /** Compliance frameworks the finding maps to (list view; the detail carries `compliance`). */
  frameworks?: string[];
  /** The last model review's confidence (list view; the detail carries `llm`). */
  llm_confidence?: number | string | null;
  locations: Location[];
  evidence?: Evidence | null;
  llm?: LlmVerdict | null;
  remediation?: string | null;
  references?: (Reference | string)[];
  status: FindingStatus;
  engine?: string | null;
  rule_id?: string | null;
  fingerprint?: string | null;
  assignee?: string | null;
  comment?: string | null;
  /** The day an accepted risk ends and the finding opens again. */
  risk_expires_on?: string | null;
  created_at?: string;
  updated_at?: string;
  path?: string;
  line?: number;
  language?: string;
  llm_reviewed?: boolean;
  cwes?: string[];
  asvs_refs?: string[];
  capec_refs?: string[];
  impact_detail?: { level?: number; narrative?: string } | null;
  likelihood_detail?: { level?: number; rationale?: string } | null;
  provenance?: {
    origin?: string;
    engines?: { engine: string; rule_id?: string }[];
    llm_reviews?: {
      provider: string;
      model: string;
      level?: PrivacyLevel;
      ledger_seq?: number | null;
      is_vulnerable?: boolean | null;
      from_cache?: boolean;
      confidence?: number | string;
      reasoning?: string;
      task?: string;
    }[];
  } | null;
  scan?: { id: string; project_id?: string; project_name?: string; privacy_level?: PrivacyLevel; provider?: string; model?: string } | null;
  history?: FindingHistoryEntry[];
  /** API gaps (optional). */
  baseline_state?: "new" | "unchanged" | "fixed" | string | null;
  baseline_scan_id?: string | null;
  /** Against the base of a diff scan, and in the server's words. */
  change?: ChangeState | null;
  change_label?: string | null;
  /** What a suppression or the baseline says; "proposed" and "refused" have no effect. */
  decision?: "suppressed" | "known" | "proposed" | "refused" | null;
  suppression?: { label: string; in_effect: boolean; source_label: string; rule: string; why: string; who: string; until: string; place: string; reason: string | null } | null;
  /** Set by a gate rule or a team decision: what the finding does to the gate. */
  gate_mode?: GateMode | null;
  gate?: { mode: GateMode; source: string; before: GateMode | null; sentence: string; decision_id: string | null; decision_effect: string | null } | null;
  engines?: { engine: string; rule_id?: string | null; merged?: boolean }[] | string[] | null;
  merged_from?: number | null;
  verdict?: "vulnerable" | "not_vulnerable" | "uncertain" | "unreviewed" | string | null;
  privacy_level?: PrivacyLevel | null;
  sla_days?: number | null;
  sla_state?: "on_track" | "due_soon" | "overdue" | string | null;
  due_at?: string | null;
  remediation_diff?: string | null;
  exploit_scenario?: string | null;
  remediation_example?: { language?: string; code: string } | null;
}

export type DismissalReason = "test_code" | "framework_protects" | "trusted_input" | "accepted_risk" | "wrong_rule";
export const DISMISSAL_REASONS: DismissalReason[] = ["test_code", "framework_protects", "trusted_input", "wrong_rule", "accepted_risk"];

export type GateMode = "monitor" | "comment" | "block";
export type DecisionKind = "finding" | "rule" | "sanitiser" | "guard";

/** What a person proposed about findings, and what another one answered (`/decisions`). */
export interface TeamDecision {
  id: string;
  project_id: string;
  finding_id: string;
  finding_rule: string;
  kind: DecisionKind;
  reason: DismissalReason;
  reason_label: string;
  note: string;
  cwe: number;
  /** What it covers, in the words of the reports. */
  scope: string;
  state: "proposed" | "approved" | "rejected" | "withdrawn" | "expired";
  author: string;
  created_at: string;
  decided_by: string | null;
  decided_at: string | null;
  answer: string | null;
  expires_on: string;
  /** Findings it made one step milder, over all scans. */
  hits: number;
  last_hit_at: string | null;
}

export interface DecisionProposal {
  kind: DecisionKind;
  reason: DismissalReason;
  note: string;
  expires_on: string;
  cwe?: number;
  path?: string;
  function?: string;
  function_file?: string;
}

/** One line of `GET /projects/{id}/rules`: findings of the latest full scan, and decisions. */
export interface RuleRow {
  rule_id: string;
  findings: number;
  open: number;
  confirmed: number;
  false_positive: number;
  accepted_risk: number;
  suppressed: number;
  fixed: number;
  proposed: number;
  active: number;
  expired: number;
  made_milder: number;
}

export interface FindingPatch {
  /** Why it is dismissed, from the closed list. */
  reason?: DismissalReason;
  status?: FindingStatus;
  comment?: string;
  assignee?: string;
  /** With `accepted_risk`: the day the acceptance ends and the finding opens again (YYYY-MM-DD). */
  risk_expires_on?: string | null;
}

/** Somebody a finding may be assigned to (`GET /users/assignable`). */
export interface AssignableUser {
  username: string;
  display_name: string;
}

/** `POST /findings/bulk`: one status (with a reason) or one assignee for up to 200 findings, all or nothing. */
export interface BulkTriageBody {
  ids: string[];
  status?: FindingStatus;
  reason?: DismissalReason;
  /** A user name; empty takes the assignment away. */
  assignee?: string;
  comment?: string;
  risk_expires_on?: string | null;
}

export interface BulkTriageResult {
  requested: number;
  changed: number;
  status: FindingStatus | null;
  assignee?: string | null;
}

export interface FindingHistoryEntry {
  id?: string;
  at: string;
  actor: string;
  action: string;
  from_status?: FindingStatus | null;
  to_status?: FindingStatus | null;
  comment?: string | null;
}

export interface FindingFilters {
  severity?: string;
  status?: string;
  cwe?: string;
  q?: string;
}

export type ChainStatus = "verified" | "broken" | "not_checked";

export interface PrivacySummary {
  level: PrivacyLevel;
  payloads: number;
  blocked: number;
  placeholders_by_type: Record<string, number>;
  pseudonyms: number;
  tokens_sent: number;
  /** null: the ledger holds no entry, so there was no chain to verify. */
  chain_ok: boolean | null;
  chain_status?: ChainStatus | null;
  /** Why the chain is broken, in words. */
  chain_reason?: string | null;
  /** What a verified chain was checked against, in words; absent from an older server. */
  chain_guarantee?: string | null;
  zero_leak: { checked: number; occurrences: number; passed: boolean };
  privacy_score?: number | null;
  provider: string;
  model?: string | null;
  attestation_text: string;
  sent?: number;
  withheld?: number;
  chain_entries?: number;
  ledger_head?: string | null;
  ledger_head_hash?: string | null;
  ledger_entries?: number;
  attestation_digest?: string | null;
  /** Payloads that "Review with model" on this scan's findings sent after the scan finished. */
  later_reviews?: { payloads: number; bytes_sent: number | null; tokens_sent: number; blocked: number };
  send?: boolean;
  provider_tier?: string;
  /** Who receives payloads and what they keep, in the server's words. */
  provider_terms?: string | null;
  levels_by_candidate?: Record<string, number>;
  policy_rules?: Record<string, number>;
  score_components?: { name: string; value: number | null; raw?: string; unit?: string; kind?: string; basis?: string }[];
  score_formula?: string;
  disclosure?: Record<string, string | number>;
  /** API gap (optional): bytes of payload sent. */
  bytes_sent?: number | null;
  lines_sent?: number | null;
  bytes_recorded?: number | null;
  lines_recorded?: number | null;
  repo_bytes?: number | null;
  lines_total?: number | null;
  score_parts?: { label: string; value: number | null; kind?: string }[];
}

export interface LedgerEntry {
  seq: number;
  timestamp: string;
  provider: string;
  model: string;
  level: PrivacyLevel;
  payload_hash: string;
  entry_hash: string;
  prev_hash: string;
  tokens: number;
  candidate_id: string;
  finding_id?: string | null;
  outcome?: string;
  task?: string;
  block_code?: string | null;
  ref_seq?: number | null;
  tokens_prompt?: number | null;
  tokens_completion?: number | null;
  /** API gap (optional). */
  bytes?: number | null;
  lines_sent?: number | null;
  policy_rule_key?: string | null;
  /** What is known about retention by the recipient; null for entries written before version 3. */
  retention_basis?: "local" | "own_server" | "declared" | "vendor_terms" | "unverified" | null;
}

export type MarkupKind = "secret" | "pii" | "identifier" | "literal";

export interface Markup {
  kind: MarkupKind;
  start: number;
  end: number;
  side: "original" | "payload";
  label?: string;
}

export interface LedgerDetail {
  entry: LedgerEntry;
  payload_text: string;
  original_text: string;
  markup: Markup[];
  original_start_line?: number | null;
  /** API gaps (optional). */
  path?: string | null;
  start_line?: number | null;
  slice_lines?: number[] | null;
  source_line?: number | null;
  sink_line?: number | null;
  bytes?: number | null;
  lines_sent?: number | null;
  lines_original?: number | null;
  lines_total?: number | null;
  replacements?: Record<string, number> | null;
  /** Slice segments taken from files other than the one shown. */
  other_file_segments?: number | null;
  /** Preview only: the scan at the other level whose payload this is, and its ledger seq. */
  source_scan_id?: string | null;
  source_seq?: number | null;
}

export interface LedgerVerifyResult {
  /** null: the ledger holds no entry, so nothing was verified. */
  ok: boolean | null;
  chain_ok?: boolean | null;
  chain_status?: ChainStatus;
  chain_reason?: string | null;
  chain_guarantee?: string | null;
  /** The last entry the server's database recorded when the scan finished. */
  recorded_head?: string | null;
  /** The entry hash the reader asked for, when one was given. */
  expected_head?: string | null;
  /** Stored payloads that no ledger entry names. */
  payloads_orphaned?: number;
  entries: number;
  first_bad_seq?: number | null;
  message?: string;
  verified_at?: string;
  hashes_ok?: number;
  hashes_mismatched?: number;
  payloads_missing?: number;
  /** Payloads that could not be opened because the ledger's key is not available. */
  payloads_unreadable?: number;
  steps?: { name: string; ok: boolean; summary: string; warnings: string[] }[];
  blocked?: number;
  terms_checked?: number;
  terms_found?: number;
  head_hash?: string;
}

export interface ReportSigningKey {
  algorithm: string;
  /** SHA-256 of the public key, as `codekavach verify` prints it. */
  key_id: string;
  /** PEM. */
  public_key: string;
}

export interface ReportFormat {
  format: string;
  label?: string;
  available: boolean;
  reason?: string | null;
  media_type?: string;
  /** Already rendered on the server (a download is immediate). */
  rendered?: boolean;
  size?: number | null;
  /** The integrity manifest's own SHA-256, once it has been written. */
  sha256?: string | null;
}

export interface ProviderInfo {
  id: string;
  name: string;
  kind: string;
  models: string[];
  local: boolean;
  configured: boolean;
  default_model: string | null;
  capabilities?: string[] | Record<string, unknown>;
  /** Strictest-of floor for this provider's trust tier (L1 < L2 < L3 < L4 < L0). */
  min_level?: PrivacyLevel | null;
  trust_tier?: string | null;
  host?: string | null;
  key_refs?: string[];
  wire?: string | null;
  endpoint?: string | null;
  preset?: string | null;
  /** What to set before this provider can be used: its variables, or an egress setting. */
  hint?: string | null;
  /** The most code findings one scan sends to it, as the operator configured it; null for all. */
  review_limit?: number | null;
  /** Who receives the payloads and what they keep, in the server's words. */
  retention_note?: string;
  terms?: { operator: string | null; aggregator: boolean; verified: boolean | null; docs_url: string | null; checked: string | null };
  key_ref_status?: { ref: string; state: string; present: boolean }[];
  /** False when an operator switched it off. */
  enabled?: boolean;
  zero_retention?: boolean;
  /** The operator's rate card in US dollars per million tokens. */
  prices?: { input_per_mtok: number; output_per_mtok: number } | null;
  /** The organisation saved a key of its own for this provider; `error` when it does not open. */
  sealed_key?: "set" | "error" | null;
}

export interface ProviderTestResult {
  ok: boolean;
  latency_ms: number;
  model: string;
  /** A reason code such as `model_not_found`. */
  message: string;
  /** What to change, when the check failed for a reason the server knows. */
  hint?: string | null;
  /** The stored check, which leads to its egress ledger entries. */
  check_id?: string;
  at?: string;
}

export interface ConformanceCheck {
  id: string;
  status: "passed" | "failed" | "skipped";
  reason: string | null;
}

/** A stored health check or conformance run of the organisation. */
export interface ProviderCheck {
  id: string;
  provider: string;
  kind: "health" | "conformance";
  ok: boolean;
  at: string;
  by: string;
  model: string | null;
  latency_ms: number | null;
  message?: string;
  hint?: string | null;
  passed?: number;
  failed?: number;
  skipped?: number;
  checks?: ConformanceCheck[];
}

/** One egress ledger entry of a check; the payload is the constant synthetic text. */
export interface CheckLedgerEntry {
  seq: number;
  at: string;
  provider: string;
  model: string;
  outcome: string;
  block_code: string | null;
  level: string;
  tokens_prompt: number;
  tokens_completion: number | null;
  payload_hash: string;
  entry_hash: string;
  prev_hash: string;
  payload: string | null;
}

/** Which provider a scan uses, as the server would choose it now. */
export interface ProviderSelection {
  default: { provider: string; name: string; reason: string | null };
  auto: {
    provider: string;
    name: string;
    fallback: string | null;
    tried: { provider: string; name: string; state: "chosen" | "usable" | "skipped"; reason: string | null }[];
  };
  /** The model on the client's own network that reviews what may not leave (llm.local_provider). */
  local: LocalReview | null;
  /** The further models that judge each finding too, and so receive the same payloads (llm.consensus_models). */
  judges?: Judge[];
  allow_remote: boolean;
  require_zero_retention: boolean;
}

export type LocalRouting = "by_level" | "local_first";

export interface Judge {
  provider: string;
  name: string;
  model?: string | null;
  local: boolean;
}

export interface LocalReview {
  provider: string;
  name: string;
  model?: string | null;
  routing: LocalRouting;
}

export interface ProviderTerms {
  operator: string;
  hosting: "self" | "vendor" | "aggregator";
  retention_days?: number | null;
  training: "no" | "depends" | "unknown";
  note?: string | null;
  docs_url?: string | null;
  checked?: string | null;
}

/** What an operator writes about a provider: a hosted service, or a protocol and an address. */
export interface ProviderDefinitionBody {
  preset?: string | null;
  wire?: string | null;
  endpoint?: string | null;
  allow_insecure_http?: boolean;
  azure_deployment?: string | null;
  api_version?: string | null;
  model: string;
  enabled: boolean;
  key?: string | null;
  trust_tier: "local" | "private" | "public";
  zero_retention: boolean;
  terms?: ProviderTerms | null;
  price_input_per_mtok?: number | null;
  price_output_per_mtok?: number | null;
  max_output_tokens?: number | null;
}

export interface ProviderDefinition extends ProviderDefinitionBody {
  id: string;
  in_use: boolean;
  key_variable: string;
  updated_at: string | null;
  updated_by: string | null;
}

export interface ProviderFormOptions {
  presets: { id: string; name: string; endpoint: string; model: string | null; key_refs: string[] }[];
  wires: { id: string; keyless: boolean }[];
  allowed_hosts: string[];
  allowlist_key: string;
  key_refs: string[];
}

/** What the reports of one organisation print. */
export interface ReportText {
  org_name: string;
  report_title: string;
  classification: string;
}

export interface Settings {
  default_provider: string;
  default_model?: string | null;
  default_privacy_level: PrivacyLevel;
  local_provider?: string | null;
  local_routing?: LocalRouting;
  org_name: string;
  /** Printed on every report. */
  report_title?: string;
  classification?: string;
  [k: string]: unknown;
}

export interface Policy {
  toml: string;
  parsed?: unknown;
}

export interface UserCreate {
  username: string;
  password: string;
  role: Role;
  display_name?: string;
  email?: string;
}

export interface GithubSyncRequest {
  repo: string;
  token_ref: string;
  dry_run: boolean;
  /** Only these findings of the scan (all of them when omitted). */
  finding_ids?: string[];
}

export interface GithubSyncItem {
  finding_id: string;
  action: "create" | "update" | "close" | "skip" | string;
  title: string;
  issue_number?: number | null;
  url?: string | null;
}

export interface GithubSyncResult {
  created: number;
  updated: number;
  closed: number;
  items: GithubSyncItem[];
  /** What the plan could not check, e.g. an unset token reference in a dry run. */
  notes?: string[];
}

/** Server-sent event payloads of `GET /scans/{id}/events`. */
export type ScanEvent = (
  | { type: "stage"; name: string; status: "started" | "completed" | "skipped" | "failed" | string; count?: number | null; total?: number | null }
  | { type: "progress"; percent: number; message?: string }
  | { type: "log"; level: string; message: string }
  | {
      type: "finding";
      id: string;
      severity: Severity;
      title: string;
      /** "verdict": a live model verdict on a candidate (id is the candidate id), not a finding. */
      phase?: "verdict";
    }
  | { type: "done"; status: ScanStatus }
  | {
      type: "egress";
      payloads?: number;
      total?: number;
      sent?: number;
      recorded?: number;
      blocked?: number;
      bytes?: number;
      bytes_sent?: number;
      secrets_checked?: number;
      terms_checked?: number;
      terms_found?: number;
      chain_ok?: boolean | null;
      chain_status?: ChainStatus;
      final?: boolean;
    }
) & { /** Server timestamp of the event (ISO 8601), when sent. */ at?: string };


// ---- Routes added for the dashboard design (docs/reference/api.md) ----------

export interface NotificationItem {
  id: string;
  event: string;
  at: string;
  title: string;
  link?: string | null;
  read: boolean;
}
export interface NotificationFeed {
  items: NotificationItem[];
  unread: number;
}

export interface InvariantResult {
  id: string;
  title: string;
  status: "passed" | "failed" | "not_recorded" | string;
  passed: boolean | null;
  tests?: { passed: number; failed: number; skipped: number; modules?: string[] };
  guard?: Record<string, unknown> | null;
}
export interface InvariantReport {
  recorded: boolean;
  run_at?: string | null;
  source?: string | null;
  how_to_record?: string | null;
  invariants: InvariantResult[];
}

export interface Budget {
  id: string;
  label: string;
  unit: string;
  limit: number | null;
  used: number | null;
  usage_pct: number | null;
  source?: string;
  note?: string;
}
export interface Budgets {
  scan_id: string;
  bytes_sent?: number | null;
  budgets: Budget[];
}

export interface PolicyTemplate {
  id: string;
  name: string;
  kind: "project" | "organisation" | string;
  editor: boolean;
  toml: string;
  source?: string;
}
export interface PolicyValidation {
  valid: boolean;
  schema?: string;
  hash?: string;
  errors: { code: string; message: string; line?: number | null }[];
  notes?: string[];
  rules?: unknown;
  matches?: Record<string, number>;
  files_resolved?: number;
  levels?: Record<string, number>;
  provider_tier?: string;
  preview?: { path: string; level: string; decided_by?: string }[];
}
export interface PolicyExplain {
  path: string;
  level: PrivacyLevel | null;
  never_send: boolean;
  classifications?: string[];
  rule_key?: string | null;
  decided_by?: string | null;
  contributions: { axis: string; key: string; level: string | null; source?: string; winner?: boolean }[];
  explanation?: string;
  provider?: string | null;
  provider_tier?: string | null;
  in_inventory?: boolean;
}

export interface EngineStatus {
  id: string;
  name: string;
  kind: "builtin" | "external";
  installed: boolean;
  status: string;
  summary?: string;
  version?: string | null;
  languages?: string[];
  default_enabled?: boolean;
}

export interface Inventory {
  project_id: string;
  scan_id?: string | null;
  scanned_at?: string | null;
  languages: { language: string; files: number; lines: number; bytes?: number; support: string; features?: string[] }[];
  totals?: { files?: number; lines?: number; bytes?: number };
}

export interface ProviderUsage {
  month: string;
  source?: string;
  usage: { provider: string; month: string; models?: string[]; requests: number; input_tokens: number; output_tokens: number; blocked?: number; recorded?: number; scans?: number; /** At the rate card configured now; null without one. */ cost_usd?: number | null }[];
}

export interface SystemHealth {
  status: string;
  checks: { name: string; status: string; summary?: string; details?: unknown }[];
  invariants?: unknown;
  uptime_seconds?: number;
}

export interface VaultInfo {
  vaults: { scan_id: string; project_id?: string; records: number; created_at?: string; last_write_at?: string; rotated_at?: string | null; rotations?: number; size_bytes?: number; key_source?: string }[];
  count: number;
  records: number;
  retention_days?: number | null;
  key_source?: string | null;
  note?: string;
}

export interface PostureTrendPoint {
  scan_id: string;
  project_id: string;
  finished_at?: string | null;
  open: Record<"critical" | "high" | "medium" | "low" | "info", number>;
  open_total: number;
  new: number | null;
  fixed: number | null;
  posture: number;
}

export interface Trends {
  scans: PostureTrendPoint[];
  top_cwes: { cwe: string; open: number }[];
  posture_scale: string;
  mttr_days: number | null;
  mttr_delta_days: number | null;
  mttr_samples: number;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  vault_key_custody: "operator" | "tenant_passphrase" | "external_kms";
  vault_key_ref?: string | null;
  vault_key_id?: string | null;
  created_at?: string | null;
  role?: string | null;
}

/** One member of an organisation (`GET /orgs/{id}/members`). */
export interface Member {
  id: string;
  username: string;
  display_name: string;
  active: boolean;
  role: Role;
}

/** Who holds the key of an organisation's vaults; the server refuses what it cannot honour. */
export interface VaultKeyChoice {
  vault_key_custody?: Tenant["vault_key_custody"];
  vault_key_ref?: string;
  vault_key_id?: string;
}

/** A provider key sealed by the server: never the key, only whether it is stored. */
export interface SealedKey {
  provider_id: string;
  key_stored: boolean;
  key_fingerprint?: string | null;
  /** The model a scan with this provider asks for unless it names one. */
  model?: string | null;
  updated_at?: string | null;
}

/** A provider that a key can be saved for. */
export interface KeyTarget {
  id: string;
  name: string;
  host?: string | null;
  default_model?: string | null;
}

export interface RetentionSweep {
  retention_days: number;
  removed: { audit_events: number; report_artefacts: number };
}

export interface Retention {
  scans: number;
  audit_retention_days?: number;
  oldest_scan_at?: string | null;
  newest_scan_at?: string | null;
  scans_bytes?: number;
  uploads_bytes?: number;
  /** The whole server's database: null unless the user administers the server. */
  database_bytes?: number | null;
  vault_retention_days?: number | null;
  ledger_payloads?: number;
  automatic_purge?: boolean | string;
  how_to_purge?: string;
}

export interface PersonalToken {
  id: string;
  name: string;
  prefix?: string;
  user_id?: string;
  username?: string;
  created_at?: string;
  expires_at?: string | null;
  last_used_at?: string | null;
  revoked?: boolean;
  scopes?: string[];
}

export interface MyNotifications {
  events: Record<string, { in_app: boolean }>;
}

export interface SavedView {
  id: string;
  name: string;
  filters: Record<string, string>;
  builtin: boolean;
  created_at?: string;
  count?: number;
}
