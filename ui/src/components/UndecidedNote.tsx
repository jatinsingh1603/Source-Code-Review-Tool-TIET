import type { LlmVerdict } from "@/api/types";
import { t } from "@/i18n";

/** What a request for further context is called on the page; the API sends the kind's code. */
const KIND_NAMES: Record<string, string> = {
  callee_body: "the body of",
  caller: "the callers of",
  type_definition: "the definition of",
  config_value: "the configured value of",
};

/**
 * The model could not decide. Says so in plain words, with what it still needed to see, so a
 * reviewer knows where to look. Renders nothing for a verdict that was reached.
 */
export function UndecidedNote({ verdict }: { verdict: LlmVerdict | null | undefined }) {
  if (!verdict || typeof verdict.is_vulnerable === "boolean") return null;
  if (verdict.check?.dismissal_set_aside) return null; // it did decide: EvidenceNote says what
  if (verdict.steered_dismissal) return null; // so does InjectionNote
  const needs = verdict.needs ?? [];
  const votes = verdict.consensus;
  const split = !!votes && votes.votes_vulnerable + votes.votes_safe > 0;
  return (
    <div className="note" role="note">
      <b>{t("undecidedNote.title")}</b> {votes?.disagreement ? t("undecidedNote.models_disagree") : split ? t("undecidedNote.disagreed") : t("undecidedNote.body")}
      {needs.length > 0 && (
        <>
          <div style={{ marginTop: 6 }}>{t("undecidedNote.needed")}</div>
          <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
            {needs.map((need, i) => (
              <li key={i}>
                {KIND_NAMES[need.kind] ?? "more code for"} <code>{need.symbol}</code>
                {need.reason ? `: ${need.reason}` : ""}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
