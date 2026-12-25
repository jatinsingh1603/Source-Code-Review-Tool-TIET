import type { EvidenceCheck } from "@/api/types";
import { t } from "@/i18n";

/** Why the reason a model gave did not hold; the API sends the code of the problem. */
const PROBLEMS: Record<string, () => string> = {
  line_not_shown: () => t("evidenceNote.line_not_shown"),
  sanitiser_not_found: () => t("evidenceNote.sanitiser_not_found"),
  sanitiser_off_path: () => t("evidenceNote.sanitiser_off_path"),
  sanitiser_wrong_kind: () => t("evidenceNote.sanitiser_wrong_kind"),
  sanitiser_unproven: () => t("evidenceNote.sanitiser_unproven"),
  sanitiser_partial: () => t("evidenceNote.sanitiser_partial"),
  operation_not_shown: () => t("evidenceNote.operation_not_shown"),
  check_failed: () => t("evidenceNote.check_failed"),
};

/**
 * What this machine could confirm of the model's answer: the lines it cites and the sanitiser or
 * guard a dismissal names. Renders nothing when there was nothing to check.
 */
export function EvidenceNote({ check }: { check: EvidenceCheck | null | undefined }) {
  if (!check || check.rationale === "not_checked") return null;
  const place = check.sanitiser_location;
  const named = check.sanitiser || place ? (
    <>
      {check.sanitiser ? (
        <>
          {" "}
          <code>{check.sanitiser}</code>
        </>
      ) : null}
      {place ? (
        <span className="mono xs faint">
          {" "}
          {place.path}:{place.start_line}
        </span>
      ) : null}
    </>
  ) : null;
  if (check.rationale === "unsupported") {
    const why = PROBLEMS[check.problem ?? ""]?.() ?? "";
    return (
      <div className="note" role="note">
        <b>
          {check.dismissal_set_aside
            ? t("evidenceNote.set_aside")
            : t("evidenceNote.not_supported")}
        </b>{" "}
        {why}
        {named}
      </div>
    );
  }
  return (
    <p className="sm muted">
      {check.sanitiser ? t("evidenceNote.sanitiser_holds") : t("evidenceNote.lines_hold")}
      {named}
    </p>
  );
}
