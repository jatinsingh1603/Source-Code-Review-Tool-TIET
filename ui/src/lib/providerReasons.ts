import type { ConformanceCheck } from "@/api/types";
import { t } from "@/i18n";

/** What each conformance check measures, in the order the server runs them. */
const CHECKS: Record<string, () => string> = {
  consent: () => t("providerChecks.consent"),
  answers: () => t("providerChecks.answers"),
  schema: () => t("providerChecks.schema"),
  fail_closed: () => t("providerChecks.fail_closed"),
  stand_ins: () => t("providerChecks.stand_ins"),
  usage: () => t("providerChecks.usage"),
};

const REASONS: Record<string, () => string> = {
  no_key_available: () => t("providerReasons.no_key_available"),
  remote_not_allowed: () => t("providerReasons.remote_not_allowed"),
  zero_retention_required: () => t("providerReasons.zero_retention_required"),
  command_providers_not_allowed: () => t("providerReasons.command_providers_not_allowed"),
  no_provider_configured: () => t("providerReasons.no_provider_configured"),
  provider_not_configured: () => t("providerReasons.provider_not_configured"),
  disabled: () => t("providerReasons.disabled"),
  local_provider: () => t("providerReasons.local_provider"),
  no_answer: () => t("providerReasons.no_answer"),
  not_reported: () => t("providerReasons.not_reported"),
  nothing_named: () => t("providerReasons.nothing_named"),
  unknown_name: () => t("providerReasons.unknown_name"),
  unknown_line: () => t("providerReasons.unknown_line"),
  damaged_answer_read: () => t("providerReasons.damaged_answer_read"),
  sent_without_consent: () => t("providerReasons.sent_without_consent"),
  bad_response: () => t("providerReasons.bad_response"),
  unauthorised: () => t("providerReasons.unauthorised"),
  model_not_found: () => t("providerReasons.model_not_found"),
  unreachable: () => t("providerReasons.unreachable"),
  timeout: () => t("providerReasons.timeout"),
  rate_limited: () => t("providerReasons.rate_limited"),
  quota_exhausted: () => t("providerReasons.quota_exhausted"),
  provider_unavailable: () => t("providerReasons.provider_unavailable"),
};

/** A reason code of the server in words; a code this page does not know is shown as it is. */
export function reasonText(code: string | null | undefined): string {
  if (!code) return "";
  return REASONS[code]?.() ?? code.replace(/_/g, " ");
}

export function checkText(id: string): string {
  return CHECKS[id]?.() ?? id;
}

/** The checks that did not pass, each with its reason. */
export function openChecks(checks: ConformanceCheck[] | undefined): ConformanceCheck[] {
  return (checks ?? []).filter((c) => c.status !== "passed");
}
