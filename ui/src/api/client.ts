/**
 * Thin typed wrapper over `fetch` for the CodeKavach REST API.
 *
 * - Bearer token authentication (held in memory and in sessionStorage so a
 *   reload keeps the session, while closing the tab ends it).
 * - Error envelopes (`{detail}`, `{error:{code,message}}`, `{message}`) are
 *   mapped to a typed `ApiError`.
 * - 401 triggers the registered unauthorised handler (route to login);
 *   429 surfaces the `Retry-After` hint.
 * - An organisation may keep the passphrase of its vaults to itself. A request the
 *   server refuses for want of it asks the user once and is sent again; the
 *   passphrase stays in this object, so a reload or signing out forgets it.
 * - A person who belongs to several organisations acts in one at a time. The one chosen in
 *   this tab goes with every request; without a choice the server takes their own.
 * - In mock mode every call is answered by the in-browser mock backend.
 */
import { isMockMode } from "@/lib/env";
import { forbiddenText } from "@/lib/permissions";

export const API_PREFIX = "/api/v1";
const TOKEN_KEY = "ck-token";
const ORGANISATION_KEY = "ck-organisation";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: unknown;
  readonly retryAfter: number | null;

  constructor(
    status: number,
    code: string,
    message: string,
    detail?: unknown,
    retryAfter: number | null = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.retryAfter = retryAfter;
  }

  /** What the server says to change, when it knows (`error.hint` of its envelope). */
  get hint(): string | null {
    const error = (this.detail as { error?: { hint?: unknown } } | null | undefined)?.error;
    return typeof error?.hint === "string" ? error.hint : null;
  }
}

/** Turn any server error body into `{code, message}`. */
export function parseErrorEnvelope(
  status: number,
  body: unknown,
): { code: string; message: string; detail: unknown } {
  const fallback = { code: `http_${status}`, message: defaultMessage(status), detail: body };
  if (body === null || body === undefined) return fallback;
  if (typeof body === "string") return { ...fallback, message: body || fallback.message };
  if (typeof body !== "object") return fallback;
  const b = body as Record<string, unknown>;
  if (b.error && typeof b.error === "object") {
    const e = b.error as Record<string, unknown>;
    const code = typeof e.code === "string" ? e.code : fallback.code;
    const message = typeof e.message === "string" ? e.message : fallback.message;
    return {
      code,
      message: code === "validation_error" ? humanizeValidation(message) : message,
      detail: e.detail ?? body,
    };
  }
  if (typeof b.detail === "string") {
    return { code: typeof b.code === "string" ? b.code : fallback.code, message: b.detail, detail: body };
  }
  if (Array.isArray(b.detail)) {
    // FastAPI validation errors: [{loc, msg, type}]
    const msgs = b.detail
      .map((d) => {
        if (d && typeof d === "object") {
          const dd = d as Record<string, unknown>;
          const loc = Array.isArray(dd.loc) ? dd.loc.filter((x) => x !== "body").join(".") : "";
          return humanizeValidation(loc ? `${loc}: ${String(dd.msg)}` : String(dd.msg));
        }
        return String(d);
      })
      .join(" ");
    return { code: "validation_error", message: msgs || fallback.message, detail: body };
  }
  if (b.detail && typeof b.detail === "object") {
    const d = b.detail as Record<string, unknown>;
    return {
      code: typeof d.code === "string" ? d.code : fallback.code,
      message: typeof d.message === "string" ? d.message : fallback.message,
      detail: body,
    };
  }
  if (typeof b.message === "string") {
    return { code: typeof b.code === "string" ? b.code : fallback.code, message: b.message, detail: body };
  }
  return fallback;
}

const FIELD_NAMES: Record<string, string> = {
  seq: "Payload number",
  repo_url: "Repository URL",
  git_url: "Repository URL",
  url: "URL",
};

function fieldLabel(loc: string): string {
  const parts = loc.split(".").filter((p) => p && !/^(body|path|query|header)$/.test(p) && !/^\d+$/.test(p));
  const last = parts[parts.length - 1] ?? "";
  if (!last) return "";
  if (FIELD_NAMES[last]) return FIELD_NAMES[last];
  const words = last.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function humanizeRule(msg: string): string {
  let m: RegExpMatchArray | null;
  if ((m = msg.match(/should have at most (\d+) (characters?|items?)/))) return `is too long (${m[1]} ${m[2]} at most)`;
  if ((m = msg.match(/should have at least (\d+) (characters?|items?)/))) return `is too short (at least ${m[1]} ${m[2]})`;
  if (/^Field required/.test(msg)) return "is required";
  if (/valid integer/.test(msg)) return "must be a whole number";
  if ((m = msg.match(/less than or equal to (\S+)/))) return `must be ${m[1]} or less`;
  if ((m = msg.match(/greater than or equal to (\S+)/))) return `must be ${m[1]} or more`;
  if (/should match pattern/.test(msg)) return "has characters that are not allowed";
  if ((m = msg.match(/^Value error, (.+)$/))) return `: ${m[1]}`;
  if ((m = msg.match(/^Input should be (.+)$/))) return `should be ${m[1]}`;
  return `: ${msg}`;
}

/**
 * Word the server's `body.username: String should have at most 64 characters` as
 * `Username is too long (64 characters at most).`, which a person can act on.
 */
export function humanizeValidation(message: string): string {
  return message
    .split("; ")
    .map((part) => {
      const i = part.indexOf(": ");
      if (i < 0) return part;
      const label = fieldLabel(part.slice(0, i));
      const rule = humanizeRule(part.slice(i + 2).trim());
      if (!label) return rule.replace(/^: /, "");
      const text = rule.startsWith(": ") ? `${label}${rule}` : `${label} ${rule}`;
      return /[.!?]$/.test(text) ? text : `${text}.`;
    })
    .join(" ");
}

/**
 * Server messages are written in lower case without a full stop ("the current password is not
 * correct"), for logs and the CLI; on screen they read as a sentence. Validation lists
 * are worded by humanizeValidation first.
 */
export function asSentence(message: string): string {
  const m = message.trim();
  if (!m) return m;
  const first = m.charAt(0);
  const capital = first.toLowerCase() === first && first.toUpperCase() !== first ? first.toUpperCase() + m.slice(1) : m;
  return /[.!?)]$/.test(capital) ? capital : `${capital}.`;
}

function defaultMessage(status: number): string {
  if (status === 0) return "The CodeKavach server could not be reached.";
  if (status === 400) return "The request was not valid.";
  if (status === 401) return "Your session has ended. Please sign in again.";
  if (status === 403) return "You do not have permission to do this.";
  if (status === 404) return "Not found.";
  if (status === 409) return "This conflicts with the current state.";
  if (status === 422) return "Some fields are not valid.";
  if (status === 429) return "Too many requests.";
  if (status >= 500) return "The server hit an error.";
  return `Request failed (${status}).`;
}

export type RequestOptions = {
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  signal?: AbortSignal;
  /** Return the raw Response instead of parsing JSON (downloads). */
  raw?: boolean;
  /** Seconds the server may take before it answers with the progress of the work (`Prefer: wait`). */
  wait?: number;
};

/** Why the vault passphrase is asked for: to start a scan (chosen now), or to open one. */
export type PassphraseAsk = { starting: boolean; wrong: boolean };
export type PassphraseHandler = (ask: PassphraseAsk) => Promise<string | null>;

export type MockHandler = (method: string, path: string, opts: RequestOptions) => Promise<unknown>;

type FetchLike = typeof fetch;

function remembered(key: string): string | null {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export class ApiClient {
  private token: string | null = null;
  private organisation: string | null = null;
  private organisationLostHandler: (() => void) | null = null;
  private unauthorisedHandler: (() => void) | null = null;
  private passwordChangeHandler: (() => void) | null = null;
  private mock: MockHandler | null = null;
  private vaultPassphrase: string | null = null;
  private passphraseHandler: PassphraseHandler | null = null;
  private asking: Promise<string | null> | null = null;

  constructor(
    private readonly fetchImpl: FetchLike = (...a) => fetch(...a),
    private readonly storage: Storage | null = safeSessionStorage(),
  ) {
    try {
      this.token = this.storage?.getItem(TOKEN_KEY) ?? remembered(TOKEN_KEY);
      this.organisation = this.storage?.getItem(ORGANISATION_KEY) ?? remembered(ORGANISATION_KEY);
    } catch {
      this.token = null;
    }
  }

  setMockHandler(handler: MockHandler | null): void {
    this.mock = handler;
  }

  get isMock(): boolean {
    return this.mock !== null;
  }

  getToken(): string | null {
    return this.token;
  }

  /** Store the session token; `remember` also keeps it across browser restarts ("Remember this device"). */
  setToken(token: string | null, remember = false): void {
    this.token = token;
    if (!token) this.setOrganisation(null);
    try {
      if (token) this.storage?.setItem(TOKEN_KEY, token);
      else this.storage?.removeItem(TOKEN_KEY);
      if (token && remember) globalThis.localStorage?.setItem(TOKEN_KEY, token);
      if (!token) globalThis.localStorage?.removeItem(TOKEN_KEY);
    } catch {
      /* storage unavailable: keep the token in memory only */
    }
  }

  /** The organisation every request names, or null for the account's own. */
  getOrganisation(): string | null {
    return this.organisation;
  }

  /** Act in another organisation from now on; it has a vault passphrase of its own. */
  setOrganisation(id: string | null): void {
    this.organisation = id;
    this.vaultPassphrase = null;
    try {
      if (id) this.storage?.setItem(ORGANISATION_KEY, id);
      else this.storage?.removeItem(ORGANISATION_KEY);
      // Beside a remembered sign-in, so that the next browser start opens the same organisation.
      if (id && remembered(TOKEN_KEY)) globalThis.localStorage?.setItem(ORGANISATION_KEY, id);
      if (!id) globalThis.localStorage?.removeItem(ORGANISATION_KEY);
    } catch {
      /* storage unavailable: keep the choice in memory only */
    }
  }

  /** Called when the chosen organisation no longer admits the user; the choice is then dropped. */
  onOrganisationLost(handler: (() => void) | null): void {
    this.organisationLostHandler = handler;
  }

  onUnauthorised(handler: (() => void) | null): void {
    this.unauthorisedHandler = handler;
  }

  /** Called when the server refuses a request until the user has chosen a new password. */
  onPasswordChangeRequired(handler: (() => void) | null): void {
    this.passwordChangeHandler = handler;
  }

  /** Called when a request needs the organisation's vault passphrase; null means the user declined. */
  onVaultPassphraseNeeded(handler: PassphraseHandler | null): void {
    this.passphraseHandler = handler;
  }

  /** One question at a time: requests refused together share the answer. */
  private askPassphrase(ask: PassphraseAsk): Promise<string | null> {
    this.asking ??= (this.passphraseHandler?.(ask) ?? Promise.resolve(null)).finally(() => {
      this.asking = null;
    });
    return this.asking;
  }

  url(path: string, query?: RequestOptions["query"]): string {
    const qs = new URLSearchParams();
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
      }
    }
    const s = qs.toString();
    return `${API_PREFIX}${path}${s ? `?${s}` : ""}`;
  }

  authHeaders(): Record<string, string> {
    return {
      ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      ...(this.organisation ? { "X-CodeKavach-Tenant": this.organisation } : {}),
    };
  }

  /** Headers of a request that changes something and is not sent through `request` (uploads). */
  changeHeaders(): Record<string, string> {
    const csrf = csrfToken();
    return { ...this.authHeaders(), ...(csrf ? { "X-CSRF-Token": csrf } : {}) };
  }

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    for (;;) {
      const used = this.vaultPassphrase;
      try {
        return await this.send<T>(method, path, opts);
      } catch (e) {
        if (!(e instanceof ApiError) || !PASSPHRASE_CODES.has(e.code) || !this.passphraseHandler) throw e;
        if (this.vaultPassphrase === used) {
          this.vaultPassphrase = null;
          const starting = method.toUpperCase() === "POST" && path.endsWith("/scans");
          const given = await this.askPassphrase({ starting, wrong: e.code === "vault_passphrase_wrong" });
          if (given === null) throw e;
          this.vaultPassphrase = given;
        }
      }
    }
  }

  private async send<T>(method: string, path: string, opts: RequestOptions): Promise<T> {
    if (this.mock) {
      try {
        return (await this.mock(method, path, opts)) as T;
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) this.handleUnauthorised(path);
        if (e instanceof ApiError && e.code === "password_change_required") this.passwordChangeHandler?.();
        throw e;
      }
    }
    const headers: Record<string, string> = { Accept: "application/json", ...this.authHeaders() };
    // The server's browser session (an httponly cookie) needs the double-submit CSRF token on
    // every request that changes state; a bearer token does not, but sending it does no harm.
    const csrf = UNSAFE_METHODS.has(method.toUpperCase()) ? csrfToken() : null;
    if (csrf) headers["X-CSRF-Token"] = csrf;
    if (this.vaultPassphrase !== null) headers["X-CodeKavach-Vault-Passphrase"] = base64Utf8(this.vaultPassphrase);
    if (opts.wait !== undefined) headers.Prefer = `wait=${opts.wait}`;
    let body: BodyInit | undefined;
    if (opts.body instanceof FormData) {
      body = opts.body;
    } else if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }
    let res: Response;
    try {
      res = await this.fetchImpl(this.url(path, opts.query), {
        method,
        headers,
        body,
        credentials: "same-origin",
        signal: opts.signal,
      });
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") throw e;
      throw new ApiError(0, "network_error", defaultMessage(0), e);
    }
    if (!res.ok) {
      const parsed = await readBody(res);
      const env = parseErrorEnvelope(res.status, parsed);
      const ra = res.headers.get("Retry-After");
      const retryAfter = ra !== null && ra !== "" && !Number.isNaN(Number(ra)) ? Number(ra) : null;
      let message = asSentence(env.message);
      if (res.status === 429 && retryAfter !== null) {
        message = `${message} Try again in ${retryAfter} s.`;
      }
      // Every refusal reads as the role it needs, in toasts as well as on pages.
      if (env.code === "tenant_forbidden" && this.organisation && headers["X-CodeKavach-Tenant"] === this.organisation) {
        this.setOrganisation(null);
        this.organisationLostHandler?.();
      }
      if (env.code === "password_change_required") this.passwordChangeHandler?.();
      else if (res.status === 403) message = forbiddenText(message, env.code);
      if (res.status === 401) this.handleUnauthorised(path);
      throw new ApiError(res.status, env.code, message, env.detail, retryAfter);
    }
    if (opts.raw) return res as unknown as T;
    if (res.status === 204) return undefined as T;
    return (await readBody(res)) as T;
  }

  private handleUnauthorised(path: string): void {
    if (path.startsWith("/auth/login")) return;
    this.setToken(null);
    this.unauthorisedHandler?.();
  }

  get<T>(path: string, query?: RequestOptions["query"], signal?: AbortSignal): Promise<T> {
    return this.request<T>("GET", path, { query, signal });
  }
  post<T>(path: string, body?: unknown, query?: RequestOptions["query"]): Promise<T> {
    return this.request<T>("POST", path, query ? { body, query } : { body });
  }
  put<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PUT", path, { body });
  }
  patch<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PATCH", path, { body });
  }
  delete<T>(path: string): Promise<T> {
    return this.request<T>("DELETE", path);
  }
}

async function readBody(res: Response): Promise<unknown> {
  const ct = res.headers.get("Content-Type") ?? "";
  try {
    if (ct.includes("json")) return await res.json();
    const text = await res.text();
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  } catch {
    return null;
  }
}

function safeSessionStorage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

/** Shared client instance used by the hooks. */
export const api = new ApiClient();

export function installMockIfRequested(install: () => MockHandler): void {
  if (isMockMode()) api.setMockHandler(install());
}

const PASSPHRASE_CODES = new Set(["vault_passphrase_required", "vault_passphrase_wrong"]);

/** Base64 of the UTF-8 bytes, because a header cannot carry every character a passphrase may have. */
export function base64Utf8(text: string): string {
  return btoa(Array.from(new TextEncoder().encode(text), (b) => String.fromCharCode(b)).join(""));
}

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** The `ck_csrf` cookie the server sets at sign-in, or null (no browser session, or no document). */
export function csrfToken(cookies: string = typeof document === "undefined" ? "" : document.cookie): string | null {
  for (const part of cookies.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "ck_csrf" && rest.length) return decodeURIComponent(rest.join("="));
  }
  return null;
}
