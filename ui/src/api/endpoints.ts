/** One typed function per REST endpoint of the shared server contract. */
import { api, ApiError, asSentence, parseErrorEnvelope } from "./client";
import type {
  AccessMap,
  Member,
  Role,
  AssignableUser,
  Discoveries,
  Finding,
  FindingFilters,
  FindingHistoryEntry,
  FindingPatch,
  BulkTriageBody,
  BulkTriageResult,
  GithubSyncRequest,
  GithubSyncResult,
  Health,
  Intake,
  LedgerDetail,
  LedgerEntry,
  LedgerVerifyResult,
  LoginResponse,
  Policy,
  PrivacySummary,
  Project,
  ProjectCreate,
  CheckLedgerEntry,
  ProviderCheck,
  ProviderDefinition,
  ProviderDefinitionBody,
  ProviderFormOptions,
  ProviderInfo,
  ProviderSelection,
  ProviderTestResult,
  ReportFormat,
  ReportSigningKey,
  ProtectedContentList,
  ProtectedEntry,
  ProtectedMatch,
  SarifImport,
  Scan,
  ScanCreate,
  ProjectAccess,
  ReportText,
  Settings,
  Stats,
  User,
  UserCreate,
  VersionInfo,
  AuditLog,
  Budgets,
  EngineStatus,
  Inventory,
  InvariantReport,
  MyNotifications,
  NotificationFeed,
  PersonalToken,
  PolicyExplain,
  PolicyTemplate,
  PolicyValidation,
  ProviderUsage,
  Retention,
  RetentionSweep,
  KeyTarget,
  SealedKey,
  Tenant,
  VaultKeyChoice,
  Trends,
  SavedView,
  SystemHealth,
  VaultInfo,
  Suppressions,
  TeamDecision,
  DecisionProposal,
  RuleRow,
} from "./types";

/** Lists may come back bare or wrapped (`{items: [...]}`); accept both. */
export function unwrapList<T>(data: unknown, ...keys: string[]): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === "object") {
    const d = data as Record<string, unknown>;
    for (const k of [...keys, "items", "results", "data"]) {
      if (Array.isArray(d[k])) return d[k] as T[];
    }
  }
  return [];
}

const enc = encodeURIComponent;

/**
 * Endpoints the design needs that a server build may not have yet (SCREENS.md,
 * "API gaps"). A 404 or 405 resolves to `null` so the page can show an empty
 * state instead of an error; other failures still throw.
 */
export async function optional<T>(p: Promise<T>): Promise<T | null> {
  try {
    return await p;
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 405 || e.status === 501)) return null;
    throw e;
  }
}

export const endpoints = {
  audit: (limit = 50, offset = 0) => api.get<AuditLog>("/audit", { limit, offset }),
  notifications: () => optional(api.get<NotificationFeed>("/notifications", { limit: 20 })),
  markNotificationsRead: () => api.post<unknown>("/notifications/read"),
  evaluation: () => optional(api.get<unknown>("/evaluation")),
  evaluationRun: () => api.post<{ id: string; status: string }>("/evaluation/run", {}),
  integrationsGithub: () => optional(api.get<unknown>("/integrations/github")),
  policyTemplates: () => optional(api.get<PolicyTemplate[]>("/policy/templates")),
  policyValidate: (toml: string, projectId?: string) =>
    optional(api.post<PolicyValidation>("/policy/validate", { toml, project_id: projectId })),
  policyExplain: (path: string, projectId?: string, provider?: string) =>
    optional(api.get<PolicyExplain>("/policy/explain", { path, project_id: projectId, provider })),
  ledgerPreview: (scanId: string, seq: number, level: string) =>
    optional(api.get<LedgerDetail>(`/scans/${enc(scanId)}/ledger/${seq}/preview`, { level })),
  tokens: () => optional(api.get<unknown>("/tokens")),
  revokeToken: (id: string) => api.delete<void>(`/tokens/${enc(id)}`),
  engines: () => optional(api.get<EngineStatus[]>("/engines")),
  inventory: (projectId: string) => optional(api.get<Inventory>(`/projects/${enc(projectId)}/inventory`)),
  invariants: () => optional(api.get<InvariantReport>("/privacy/invariants")),
  budgets: (scanId: string) => optional(api.get<Budgets>("/privacy/budgets", { scan_id: scanId })),
  providerUsage: (month: string) => optional(api.get<ProviderUsage>("/providers/usage", { month })),
  systemHealth: () => optional(api.get<SystemHealth>("/system/health")),
  vault: () => optional(api.get<VaultInfo>("/vault")),
  retention: () => optional(api.get<Retention>("/retention")),
  trends: (projectId?: string) => optional(api.get<Trends>("/trends", { project_id: projectId })),
  sweepRetention: () => api.post<RetentionSweep>("/retention/sweep"),
  orgs: () => optional(api.get<Tenant[]>("/orgs")),
  createOrg: (body: { name: string; slug: string } & VaultKeyChoice) => api.post<Tenant>("/orgs", body),
  orgMembers: (id: string) => api.get<Member[]>(`/orgs/${enc(id)}/members`),
  setMember: (id: string, user: string, role: Role) => api.put<unknown>(`/orgs/${enc(id)}/members/${enc(user)}`, { role }),
  protectedContent: (projectId: string) => api.get<ProtectedContentList>(`/projects/${enc(projectId)}/protected`),
  protectedMatches: (projectId: string) =>
    api.get<{ registered: number; values: number; matches: ProtectedMatch[] }>(`/projects/${enc(projectId)}/protected/check`),
  protectCode: (projectId: string, body: { path: string; label?: string; action: "block" | "l4" }) =>
    api.post<ProtectedEntry>(`/projects/${enc(projectId)}/protected/code`, body),
  protectValues: (projectId: string, body: { values: string; label?: string }) =>
    api.post<ProtectedEntry>(`/projects/${enc(projectId)}/protected/values`, body),
  unprotect: (projectId: string, entryId: string) =>
    api.delete<unknown>(`/projects/${enc(projectId)}/protected/${enc(entryId)}`),
  decisions: (filter: { finding_id?: string; project_id?: string }) => api.get<TeamDecision[]>("/decisions", filter),
  proposeDecision: (findingId: string, body: DecisionProposal) =>
    api.post<TeamDecision>(`/findings/${enc(findingId)}/decisions`, body),
  answerDecision: (id: string, answer: "approve" | "reject" | "withdraw", comment: string) =>
    api.post<TeamDecision>(`/decisions/${enc(id)}/${answer}`, { comment }),
  exportDecisions: (projectId: string) => api.get<unknown>(`/projects/${enc(projectId)}/decisions/export`),
  projectRules: (projectId: string) =>
    api.get<{ scan_id: string | null; rules: RuleRow[] }>(`/projects/${enc(projectId)}/rules`),
  sarifImports: (projectId: string) => api.get<SarifImport[]>(`/projects/${enc(projectId)}/sarif`),
  removeSarif: (projectId: string, tool: string) => api.delete<unknown>(`/projects/${enc(projectId)}/sarif/${enc(tool)}`),
  removeMember: (id: string, user: string) => api.delete<unknown>(`/orgs/${enc(id)}/members/${enc(user)}`),
  setVaultKey: (id: string, body: VaultKeyChoice) => api.put<Tenant>(`/orgs/${enc(id)}/vault-key`, body),
  sealedKeys: () => optional(api.get<SealedKey[]>("/providers/keys")),
  sealedKeyTargets: () => optional(api.get<KeyTarget[]>("/providers/keys/targets")),
  putSealedKey: (providerId: string, apiKey: string, model?: string) =>
    api.put<SealedKey>(`/providers/${enc(providerId)}/key`, { api_key: apiKey, ...(model ? { model } : {}) }),
  deleteSealedKey: (providerId: string) => api.delete<void>(`/providers/${enc(providerId)}/key`),
  setRole: (id: string, role: string) => api.put<User>(`/users/${enc(id)}/role`, { role }),
  revokeUser: (id: string) => api.post<unknown>(`/users/${enc(id)}/revoke?disable=true`),
  myProfile: () => optional(api.get<User & { preferences?: Record<string, unknown> }>("/me")),
  patchMe: (body: { display_name?: string; email?: string }) => api.patch<User>("/me", body),
  changeMyPassword: (body: { current_password: string; new_password: string }) =>
    api.post<{ ok: boolean; revoked: number }>("/me/password", body),
  myPreferences: () => optional(api.get<Record<string, unknown>>("/me/preferences")),
  patchPreferences: (body: Record<string, unknown>) => api.patch<Record<string, unknown>>("/me/preferences", body),
  myNotifications: () => optional(api.get<MyNotifications>("/me/notifications")),
  patchMyNotifications: (body: MyNotifications) => api.patch<MyNotifications>("/me/notifications", body),
  myTokens: () => optional(api.get<unknown>("/me/tokens")),
  createMyToken: (name: string, expiresInDays = 90) =>
    api.post<{ token: string } & PersonalToken>("/me/tokens", { name, expires_in_days: expiresInDays }),
  deleteMyToken: (id: string) => api.delete<void>(`/me/tokens/${enc(id)}`),
  views: (scanId?: string) => optional(api.get<unknown>("/views", { scan_id: scanId })),
  createView: (name: string, filters: Record<string, string>) => api.post<SavedView>("/views", { name, filters }),
  deleteView: (id: string) => api.delete<void>(`/views/${enc(id)}`),

  // auth
  /** `session: "cookie"`: the answer names the user, and only the cookie carries the token. */
  login: (username: string, password: string, remember = false) =>
    api.post<LoginResponse>("/auth/login", { username, password, remember, session: "cookie" }),
  me: () => api.get<User>("/auth/me"),
  /** Extra sign-in providers the server has switched on (null on a server without the route). */
  authProviders: () =>
    optional(api.get<{ google?: { enabled?: boolean }; oidc?: { enabled?: boolean; name?: string | null } }>("/auth/providers")),
  /** Mock mode only: enter the sample data as the person a Google preview sign-in named. */
  googlePreviewLogin: (profile: { name: string; email: string }) =>
    api.post<LoginResponse>("/auth/google-preview", profile),
  logout: () => api.post<void>("/auth/logout"),

  // meta
  health: () => api.get<Health>("/health"),
  version: () => api.get<VersionInfo>("/version"),
  stats: (projectId?: string) => api.get<Stats>("/stats", projectId ? { project_id: projectId } : undefined),

  // projects
  intake: () => api.get<Intake>("/intake"),
  projects: async () => unwrapList<Project>(await api.get("/projects"), "projects"),
  project: (id: string) => api.get<Project>(`/projects/${enc(id)}`),
  createProject: (body: ProjectCreate) => api.post<Project>("/projects", body),
  updateProject: (id: string, body: Partial<ProjectCreate>) =>
    api.patch<Project>(`/projects/${enc(id)}`, body),
  projectAccess: (id: string) => api.get<ProjectAccess>(`/projects/${enc(id)}/members`),
  setProjectAccess: (id: string, restricted: boolean) => api.put<ProjectAccess>(`/projects/${enc(id)}/access`, { restricted }),
  addProjectMember: (id: string, user: string) => api.put<ProjectAccess>(`/projects/${enc(id)}/members/${enc(user)}`),
  removeProjectMember: (id: string, user: string) => api.delete<ProjectAccess>(`/projects/${enc(id)}/members/${enc(user)}`),
  deleteProject: (id: string) => api.delete<void>(`/projects/${enc(id)}`),

  // scans
  startScan: (projectId: string, body: ScanCreate) =>
    api.post<Scan>(`/projects/${enc(projectId)}/scans`, body),
  scans: async (projectId?: string) =>
    unwrapList<Scan>(await api.get("/scans", { project_id: projectId }), "scans"),
  scan: (id: string) => api.get<Scan>(`/scans/${enc(id)}`),
  cancelScan: (id: string) => api.post<Scan>(`/scans/${enc(id)}/cancel`),

  // findings
  findings: async (scanId: string, filters: FindingFilters = {}) =>
    unwrapList<Finding>(
      await api.get(`/scans/${enc(scanId)}/findings`, { ...filters }),
      "findings",
    ),
  finding: (id: string) => api.get<Finding>(`/findings/${enc(id)}`),
  patchFinding: (id: string, body: FindingPatch) =>
    api.patch<Finding>(`/findings/${enc(id)}`, body),
  assignableUsers: () => api.get<AssignableUser[]>("/users/assignable"),
  /** One status or assignee for up to 200 findings; the server changes all or none. */
  bulkTriage: (body: BulkTriageBody) => api.post<BulkTriageResult>("/findings/bulk", body),
  /** Ask the model about one finding now (its sanitised slice goes through the egress guard). */
  reviewFinding: (id: string, body: { provider?: string; model?: string } = {}) =>
    api.post<Finding>(`/findings/${enc(id)}/review`, body),
  findingHistory: async (id: string) =>
    unwrapList<FindingHistoryEntry>(await api.get(`/findings/${enc(id)}/history`), "history"),

  suppressions: (scanId: string) => api.get<Suppressions>(`/scans/${enc(scanId)}/suppressions`),
  accessMap: (scanId: string) => api.get<AccessMap>(`/scans/${enc(scanId)}/access-map`),
  discoveries: (scanId: string) => api.get<Discoveries>(`/scans/${enc(scanId)}/discoveries`),

  // privacy
  privacy: (scanId: string) => api.get<PrivacySummary>(`/scans/${enc(scanId)}/privacy`),
  ledger: async (scanId: string) =>
    unwrapList<LedgerEntry>(await api.get(`/scans/${enc(scanId)}/ledger`), "entries"),
  ledgerEntry: (scanId: string, seq: number) =>
    api.get<LedgerDetail>(`/scans/${enc(scanId)}/ledger/${seq}`),
  /** `expectHead` is an entry hash kept elsewhere, for example the one a report prints. */
  verifyLedger: (scanId: string, expectHead?: string) =>
    api.post<LedgerVerifyResult>(
      `/scans/${enc(scanId)}/ledger/verify`,
      undefined,
      expectHead ? { expect_head: expectHead } : undefined,
    ),

  // reports
  reports: async (scanId: string, audience: Audience = "technical"): Promise<ReportListing> => {
    const listing = await api.get<unknown>(`/scans/${enc(scanId)}/reports`, forAudience(audience));
    return { formats: normaliseFormats(listing), sections: (listing as { sections?: string[] }).sections ?? [] };
  },

  /** The public key of the signatures on integrity manifests and attestations. */
  reportSigningKey: () => api.get<ReportSigningKey>("/report-signing-key"),

  // providers & settings
  providers: async () => unwrapList<ProviderInfo>(await api.get("/providers"), "providers"),
  testProvider: (id: string, model?: string) =>
    api.post<ProviderTestResult>(`/providers/${enc(id)}/test`, model ? { model } : {}),
  runConformance: (id: string) => api.post<ProviderCheck>(`/providers/${enc(id)}/conformance`, {}),
  providerChecks: () => optional(api.get<ProviderCheck[]>("/providers/checks")),
  checkLedger: (checkId: string) => api.get<CheckLedgerEntry[]>(`/providers/checks/${enc(checkId)}/ledger`),
  providerSelection: () => api.get<ProviderSelection>("/providers/selection"),
  providerDefinitions: () => optional(api.get<ProviderDefinition[]>("/providers/definitions")),
  providerFormOptions: () => api.get<ProviderFormOptions>("/providers/definitions/options"),
  createProvider: (id: string, body: ProviderDefinitionBody) =>
    api.post<ProviderDefinition & { keys_deleted: number }>("/providers/definitions", { id, ...body }),
  updateProvider: (id: string, body: ProviderDefinitionBody) =>
    api.put<ProviderDefinition & { keys_deleted: number }>(`/providers/definitions/${enc(id)}`, body),
  deleteProvider: (id: string) => api.delete<{ ok: boolean; keys_deleted: number }>(`/providers/definitions/${enc(id)}`),
  settings: () => api.get<Settings>("/settings"),
  saveSettings: (body: Partial<Settings>) => api.put<Settings>("/settings", body),
  saveReportText: (body: Partial<ReportText>) => api.put<ReportText>("/settings/report", body),
  policy: () => api.get<Policy>("/policy"),
  savePolicy: (toml: string) => api.put<Policy>("/policy", { toml }),

  // users
  users: async () => unwrapList<User>(await api.get("/users"), "users"),
  createUser: (body: UserCreate) => api.post<User>("/users", body),
  updateUser: (id: string, body: Partial<UserCreate> & { active?: boolean }) =>
    api.patch<User>(`/users/${enc(id)}`, body),
  deleteUser: (id: string) => api.delete<void>(`/users/${enc(id)}`),

  // github
  githubSync: (scanId: string, body: GithubSyncRequest) =>
    api.post<GithubSyncResult>(`/scans/${enc(scanId)}/sync/github`, body),
};

const FORMAT_LABELS: Record<string, string> = {
  html: "HTML report",
  pdf: "PDF report",
  sarif: "SARIF 2.1.0",
  json: "JSON",
  csv: "CSV",
  xlsx: "Excel workbook",
  md: "Markdown report",
  markdown: "Markdown report",
  docx: "Word document",
  compliance: "Compliance annex",
  manifest: "Integrity manifest",
};

const FORMAT_ORDER = ["html", "pdf", "docx", "xlsx", "compliance", "sarif", "json", "csv", "md", "markdown", "manifest"];

export const ALL_REPORT_FORMATS = ["html", "pdf", "docx", "xlsx", "sarif", "json", "csv", "md"];

/** Who a report is written for. The server chooses the sections; every audience gets every finding. */
export type Audience = "technical" | "executive" | "compliance";
export interface ReportListing {
  formats: ReportFormat[];
  sections: string[];
}
const forAudience = (audience: Audience) => (audience === "technical" ? {} : { audience });

/** The reports listing may be a list of strings, of objects, or `{formats: [...]}`. */
export function normaliseFormats(data: unknown): ReportFormat[] {
  const list = unwrapList<unknown>(data, "formats", "available");
  const out = list.map((f) => {
    if (typeof f === "string") return { format: f, label: FORMAT_LABELS[f] ?? f, available: true };
    const o = f as Partial<ReportFormat> & { fmt?: string; name?: string };
    const format = o.format ?? o.fmt ?? o.name ?? "unknown";
    const serverLabel = o.label && o.label !== format.toUpperCase() ? o.label : undefined;
    return {
      format,
      label: FORMAT_LABELS[format] ?? serverLabel ?? format,
      available: o.available ?? true,
      reason: o.reason ?? null,
      media_type: o.media_type,
      rendered: o.rendered,
      size: o.size,
      sha256: o.sha256,
    };
  });
  // `markdown` and `md` are the same renderer; show one card.
  const deduped = out.some((f) => f.format === "md") ? out.filter((f) => f.format !== "markdown") : out;
  const rank = (f: string) => {
    const i = FORMAT_ORDER.indexOf(f);
    return i < 0 ? FORMAT_ORDER.length : i;
  };
  return [...deduped].sort((a, b) => rank(a.format) - rank(b.format));
}

export function formatLabel(fmt: string): string {
  return FORMAT_LABELS[fmt] ?? fmt.toUpperCase();
}

/** What the server says of a report it is still rendering (status 202). */
export type ReportProgress = {
  format: string;
  state: "queued" | "rendering";
  /** The format being rendered now; the integrity manifest goes through all of them. */
  rendering: string | null;
  rendered: number;
  total: number;
  elapsed_seconds: number;
};

/** Seconds one request waits for a report before the server answers with the progress. */
const REPORT_WAIT_SECONDS = 2;

/**
 * Fetch a report with authentication and return it as a Blob plus file name. The server renders a
 * report that is not ready away from the request; until it is, `onProgress` gets how far it is.
 */
export async function fetchReport(
  scanId: string,
  fmt: string,
  onProgress?: (progress: ReportProgress) => void,
  audience: Audience = "technical",
): Promise<{ blob: Blob; filename: string }> {
  const ask = () =>
    api.request<Response>("GET", `/scans/${enc(scanId)}/reports/${enc(fmt)}`, {
      query: forAudience(audience),
      raw: true,
      wait: REPORT_WAIT_SECONDS,
    });
  let res = await ask();
  while (res.status === 202) {
    onProgress?.((await res.json()) as ReportProgress);
    await new Promise((resolve) => setTimeout(resolve, 1000));
    res = await ask();
  }
  if (res instanceof Blob) {
    return { blob: res, filename: `codekavach-${scanId}.${fmt}` };
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  const filename = m?.[1] ? decodeURIComponent(m[1]) : `codekavach-${scanId}.${fmt === "md" ? "md" : fmt}`;
  return { blob, filename };
}

/**
 * The address of a report for a sandboxed frame of the dashboard. A frame cannot name the
 * organisation in a header, so it opens a signed link, which works once and shows the report with a
 * content policy of its own.
 */
export async function reportPreviewUrl(scanId: string, fmt: string, audience: Audience = "technical"): Promise<string> {
  for (;;) {
    const answer = await api.request<{ url: string } | ReportProgress>("POST", `/scans/${enc(scanId)}/reports/${enc(fmt)}/link`, {
      query: { ...forAudience(audience), inline: true },
      wait: REPORT_WAIT_SECONDS,
    });
    if ("url" in answer) return answer.url;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

/** Download any authenticated API file (ledger JSONL, verification report, attestation). */
export async function downloadApiFile(path: string, query: Record<string, string>, fallbackName: string): Promise<void> {
  const qs = new URLSearchParams(query).toString();
  const res = await api.request<Response>("GET", `${path}${qs ? `?${qs}` : ""}`, { raw: true });
  if (res instanceof Blob) return saveBlob(res, fallbackName);
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  saveBlob(blob, m?.[1] ? decodeURIComponent(m[1]) : fallbackName);
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/** Keep the SARIF log of one tool for the next scans of a project. */
export function uploadSarif(projectId: string, file: File, tool: string): Promise<SarifImport> {
  const form = new FormData();
  form.append("file", file);
  if (tool) form.append("tool", tool);
  return api.request<SarifImport>("POST", `/projects/${enc(projectId)}/sarif`, { body: form });
}

/**
 * Upload an archive to a project with progress reporting. Uses XHR because
 * `fetch` cannot report upload progress.
 */
export function uploadArchive(
  projectId: string,
  file: File,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
): Promise<Project> {
  if (api.isMock) {
    return new Promise((resolve, reject) => {
      let p = 0;
      const t = setInterval(() => {
        p += 0.2;
        onProgress(Math.min(p, 1));
        if (p >= 1) {
          clearInterval(t);
          api.request<Project>("POST", `/projects/${enc(projectId)}/upload`, {}).then(resolve, reject);
        }
      }, 120);
      signal?.addEventListener("abort", () => {
        clearInterval(t);
        reject(new DOMException("Aborted", "AbortError"));
      });
    });
  }
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", api.url(`/projects/${enc(projectId)}/upload`));
    for (const [name, value] of Object.entries(api.changeHeaders())) xhr.setRequestHeader(name, value);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        body = xhr.responseText;
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body as Project);
      else {
        const env = parseErrorEnvelope(xhr.status, body);
        reject(new ApiError(xhr.status, env.code, asSentence(env.message), env.detail));
      }
    };
    xhr.onerror = () => reject(new ApiError(0, "network_error", "Upload failed."));
    xhr.onabort = () => reject(new DOMException("Aborted", "AbortError"));
    signal?.addEventListener("abort", () => xhr.abort());
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}
