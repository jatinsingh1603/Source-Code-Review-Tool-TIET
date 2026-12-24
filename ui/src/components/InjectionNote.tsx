import type { LlmVerdict } from "@/api/types";
import { t } from "@/i18n";

/**
 * The code sent to the model held text addressed to a model, or hidden characters, so the answer
 * may have been steered. Renders nothing when nothing of the kind was found.
 */
export function InjectionNote({ verdict }: { verdict: LlmVerdict | null | undefined }) {
  if (!verdict?.injection_suspected) return null;
  return (
    <div className="note" role="note">
      <b>{t("injectionNote.title")}</b> {t("injectionNote.body")}
      {verdict.steered_dismissal && <> {t("injectionNote.set_aside")}</>}
    </div>
  );
}
