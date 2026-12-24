/**
 * Google sign-in helpers.
 *
 * Real server: `GET /api/v1/auth/google/login` runs the OpenID Connect flow and
 * returns the browser to the dashboard with the session cookie set, or to
 * `/login?sso_error=<code>` when the sign-in failed.
 *
 * Hosted preview: with `VITE_GOOGLE_CLIENT_ID` set at build time the login
 * page shows a Google Identity Services button; the ID token is decoded in the
 * browser only to greet the visitor by name. Nothing is verified or stored.
 */

/** The public OAuth client ID for the hosted preview's Google button ("" = off). */
export const GOOGLE_CLIENT_ID: string = String(import.meta.env.VITE_GOOGLE_CLIENT_ID ?? "").trim();

/** Where the server starts the Google sign-in (same origin as the API). */
export const GOOGLE_LOGIN_PATH = "/api/v1/auth/google/login";

export const GSI_SCRIPT_URL = "https://accounts.google.com/gsi/client";

const SSO_ERRORS: Record<string, string> = {
  state: "The Google sign-in expired or was started in another window. Try again.",
  denied: "Google sign-in was cancelled.",
  exchange: "Google could not be reached to finish the sign-in. Try again.",
  token: "Google's answer could not be verified. Try again.",
  unverified: "That Google account's email address is not verified.",
  not_allowed: "That Google account is not allowed on this server. Ask an administrator.",
  rate_limited: "Too many Google sign-in attempts. Wait a minute and try again.",
  disabled: "Your account on this server is disabled. Ask an administrator.",
};

/** Reasons of the OpenID Connect flow (`?sso=oidc`), one per failed check. */
const OIDC_ERRORS: Record<string, string> = {
  state: "The sign-in expired or was started in another window. Try again.",
  denied: "Sign-in was cancelled.",
  discovery: "The sign-in provider could not be reached. Try again or use a local account.",
  exchange: "The sign-in provider could not be reached to finish the sign-in. Try again.",
  signature: "The sign-in provider's answer did not carry a valid signature.",
  issuer: "The answer came from another issuer than the one this server trusts.",
  audience: "The answer was meant for another application.",
  expired: "The sign-in answer has expired. Try again.",
  nonce_missing: "The sign-in answer could not be tied to this sign-in. Try again.",
  nonce_mismatch: "The sign-in answer belongs to another sign-in. Try again.",
  token: "The sign-in answer could not be verified. Try again.",
  unverified: "That account's email address is not verified.",
  not_allowed: "That account is not allowed on this server. Ask an administrator.",
  rate_limited: "Too many sign-in attempts. Wait a minute and try again.",
  disabled: "Your account on this server is disabled. Ask an administrator.",
};

/** A sentence for `?sso_error=<code>`, or null when the URL carries none. */
export function ssoErrorMessage(search: string): string | null {
  const params = new URLSearchParams(search);
  const code = params.get("sso_error");
  if (code === null) return null;
  if (params.get("sso") === "oidc") {
    return OIDC_ERRORS[code] ?? "Single sign-on failed. Try again or use a local account.";
  }
  return SSO_ERRORS[code] ?? "Google sign-in failed. Try again or use a local account.";
}

export const OIDC_LOGIN_PATH = "/api/v1/auth/oidc/login";

export interface GoogleProfile {
  name: string;
  email: string;
}

/** Name and email from a Google ID token (JWT), read without verifying it; null if unreadable. */
export function decodeGoogleCredential(credential: string): GoogleProfile | null {
  const part = credential.split(".")[1];
  if (!part) return null;
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
    const claims = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
    const email = typeof claims.email === "string" ? claims.email.trim().toLowerCase() : "";
    if (!email.includes("@")) return null;
    const name = typeof claims.name === "string" && claims.name.trim() ? claims.name.trim() : email;
    return { name: name.slice(0, 128), email: email.slice(0, 256) };
  } catch {
    return null;
  }
}
