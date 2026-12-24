import type { ModelOpinion } from "@/api/types";
import { t } from "@/i18n";

/** Why a model gave no answer; the API sends the code. */
const FAILURES: Record<string, () => string> = {
  blocked: () => t("modelOpinions.blocked"),
  not_released: () => t("modelOpinions.not_released"),
  not_asked: () => t("modelOpinions.not_asked"),
  over_budget: () => t("modelOpinions.over_budget"),
  refused: () => t("modelOpinions.refused"),
  dry_run: () => t("modelOpinions.dry_run"),
};

function decided(opinion: ModelOpinion): string {
  if (opinion.failure) return FAILURES[opinion.failure]?.() ?? t("modelOpinions.no_answer");
  if (opinion.is_vulnerable === null) return t("findingDetailPage.undecided");
  const words = opinion.is_vulnerable ? t("modelOpinions.vulnerable") : t("modelOpinions.not_vulnerable");
  return opinion.confidence ? t("modelOpinions.with_confidence", { verdict: words, confidence: String(opinion.confidence) }) : words;
}

/** Each of several models with what it decided, side by side. Renders nothing for one model. */
export function ModelOpinions({ opinions }: { opinions: ModelOpinion[] }) {
  if (opinions.length === 0) return null;
  return (
    <div>
      <h3 style={{ fontSize: 13, marginBottom: 4 }}>{t("modelOpinions.title")}</h3>
      <ul className="sm" style={{ margin: 0, paddingLeft: 18 }}>
        {opinions.map((each) => (
          <li key={each.provider}>
            <span className="mono">{each.provider} / {each.model || "—"}</span>: <b>{decided(each)}</b>
            {each.reasoning && <div className="muted" style={{ whiteSpace: "pre-line" }}>{each.reasoning}</div>}
          </li>
        ))}
      </ul>
    </div>
  );
}
