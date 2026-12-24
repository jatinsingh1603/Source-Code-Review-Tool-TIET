import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import { qk } from "@/api/queries";
import { DISMISSAL_REASONS, type DecisionKind, type DismissalReason, type Finding, type TeamDecision } from "@/api/types";
import { useSession } from "@/app/session";
import { t } from "@/i18n";
import { personName, type Person } from "@/lib/people";
import { Button, Dialog, ErrorBanner, Field, Input, Textarea } from "@/components/ui";

const KINDS: DecisionKind[] = ["finding", "rule", "sanitiser", "guard"];
/** The server's limit (MAX_DECISION_DAYS). */
const MAX_DAYS = 180;

const KIND_TEXT: Record<DecisionKind, { name: string; help: string }> = {
  finding: { name: t("decisions.kind_finding"), help: t("decisions.kind_finding_help") },
  rule: { name: t("decisions.kind_rule"), help: t("decisions.kind_rule_help") },
  sanitiser: { name: t("decisions.kind_sanitiser"), help: t("decisions.kind_sanitiser_help") },
  guard: { name: t("decisions.kind_guard"), help: t("decisions.kind_guard_help") },
};
const REASON_TEXT: Record<DismissalReason, string> = {
  test_code: t("decisions.reason_test_code"),
  framework_protects: t("decisions.reason_framework_protects"),
  trusted_input: t("decisions.reason_trusted_input"),
  accepted_risk: t("decisions.reason_accepted_risk"),
  wrong_rule: t("decisions.reason_wrong_rule"),
};
const STATE_TEXT: Record<TeamDecision["state"], string> = {
  proposed: t("decisions.state_proposed"),
  approved: t("decisions.state_approved"),
  rejected: t("decisions.state_rejected"),
  withdrawn: t("decisions.state_withdrawn"),
  expired: t("decisions.state_expired"),
};

function dayFromNow(days: number): string {
  const d = new Date();
  d.setDate(d.getDate() + days);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Ask a second person to agree that this finding, or more like it, matters less. */
export function ProposeDecisionDialog({ finding, onClose, onDone }: { finding: Finding; onClose: () => void; onDone: () => void }) {
  const cwes = [finding.cwe, ...(finding.cwes ?? [])]
    .map((c) => Number(String(c ?? "").replace(/^CWE-/, "")))
    .filter((c, i, all) => c > 0 && all.indexOf(c) === i);
  const [kind, setKind] = useState<DecisionKind>("finding");
  const [reason, setReason] = useState<DismissalReason | "">("");
  const [cwe, setCwe] = useState(cwes[0] ?? 0);
  const [path, setPath] = useState(finding.locations[0]?.path ?? finding.path ?? "");
  const [fn, setFn] = useState("");
  const [fnFile, setFnFile] = useState(finding.locations[0]?.path ?? finding.path ?? "");
  const [until, setUntil] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const names = kind === "sanitiser" || kind === "guard";
  const reasons = DISMISSAL_REASONS.filter((r) => !names || r !== "accepted_risk");
  const [first, last] = [dayFromNow(1), dayFromNow(MAX_DAYS)];
  const ready =
    reason !== "" && until >= first && until <= last && cwe > 0 && (kind !== "rule" || path.trim() !== "") && (!names || (fn.trim() !== "" && fnFile.trim() !== ""));

  const send = async () => {
    if (!reason) return;
    setBusy(true);
    setError(null);
    try {
      await endpoints.proposeDecision(finding.id, {
        kind,
        reason,
        cwe,
        expires_on: until,
        note: note.trim(),
        ...(kind === "rule" ? { path: path.trim() } : {}),
        ...(names ? { function: fn.trim(), function_file: fnFile.trim() } : {}),
      });
      onDone();
    } catch (e) {
      setError(e);
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={t("decisions.propose_title")}
      description={t("decisions.propose_description")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("decisions.cancel")}
          </Button>
          <Button variant="primary" disabled={!ready} loading={busy} onClick={() => void send()}>
            {t("decisions.propose")}
          </Button>
        </>
      }
    >
      {error !== null && <ErrorBanner what={t("decisions.not_proposed")} error={error} />}
      <Field label={t("decisions.scope")} help={KIND_TEXT[kind].help}>
        {(id, d) => (
          <select
            id={id}
            aria-describedby={d}
            className="inp"
            value={kind}
            onChange={(e) => {
              const next = e.target.value as DecisionKind;
              setKind(next);
              if (next !== "finding" && next !== "rule" && reason === "accepted_risk") setReason("");
            }}
          >
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_TEXT[k].name}
              </option>
            ))}
          </select>
        )}
      </Field>
      {kind === "rule" && (
        <Field label={t("decisions.path")} help={t("decisions.path_help")}>
          {(id, d) => <Input id={id} aria-describedby={d} className="mono" maxLength={512} value={path} onChange={(e) => setPath(e.target.value)} />}
        </Field>
      )}
      {names && (
        <>
          <Field label={t("decisions.function")} help={t("decisions.function_help")}>
            {(id, d) => <Input id={id} aria-describedby={d} className="mono" maxLength={256} value={fn} onChange={(e) => setFn(e.target.value)} />}
          </Field>
          <Field label={t("decisions.function_file")}>
            {(id) => <Input id={id} className="mono" maxLength={1024} value={fnFile} onChange={(e) => setFnFile(e.target.value)} />}
          </Field>
        </>
      )}
      {cwes.length > 1 && (
        <Field label={t("decisions.flaw")}>
          {(id) => (
            <select id={id} className="inp" value={cwe} onChange={(e) => setCwe(Number(e.target.value))}>
              {cwes.map((c) => (
                <option key={c} value={c}>
                  CWE-{c}
                </option>
              ))}
            </select>
          )}
        </Field>
      )}
      <ReasonField value={reason} reasons={reasons} onChange={setReason} />
      <Field label={t("decisions.until")} help={t("decisions.until_help", { days: MAX_DAYS })}>
        {(id, d) => <Input id={id} aria-describedby={d} type="date" min={first} max={last} value={until} onChange={(e) => setUntil(e.target.value)} />}
      </Field>
      <Field label={t("decisions.note")} help={t("decisions.note_help")}>
        {(id, d) => <Textarea id={id} aria-describedby={d} rows={3} maxLength={4000} value={note} onChange={(e) => setNote(e.target.value)} />}
      </Field>
    </Dialog>
  );
}

/** The closed list of reasons for a dismissal. */
export function ReasonField({
  value,
  reasons,
  onChange,
}: {
  value: DismissalReason | "";
  reasons: DismissalReason[];
  onChange: (reason: DismissalReason | "") => void;
}) {
  return (
    <Field label={t("decisions.category")}>
      {(id) => (
        <select id={id} className="inp" value={value} onChange={(e) => onChange(e.target.value as DismissalReason | "")}>
          <option value="">{t("decisions.choose")}</option>
          {reasons.map((r) => (
            <option key={r} value={r}>
              {REASON_TEXT[r]}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

/** What the gate makes of a finding, and the decisions people proposed about it. */
export function TeamDecisions({ finding, people, onPropose }: { finding: Finding; people?: Person[] | null; onPropose: () => void }) {
  const { can, user } = useSession();
  const qc = useQueryClient();
  const key = ["decisions", finding.id];
  const list = useQuery({ queryKey: key, queryFn: () => endpoints.decisions({ finding_id: finding.id }), retry: false });
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const answer = async (d: TeamDecision, what: "approve" | "reject" | "withdraw") => {
    setBusy(d.id + what);
    setError(null);
    try {
      await endpoints.answerDecision(d.id, what, comment.trim());
      setComment("");
      await Promise.all([key, qk.finding(finding.id), qk.findingsAll].map((queryKey) => qc.invalidateQueries({ queryKey })));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };
  const answered = (d: TeamDecision) => {
    const who = personName(d.decided_by, people);
    return d.state === "rejected" ? t("decisions.rejected_by", { who }) : t("decisions.approved_by", { who });
  };
  const mine = (d: TeamDecision) => d.author === user?.username;
  const open = (d: TeamDecision) => d.state === "proposed" || d.state === "approved";
  const answerable = (d: TeamDecision) => d.state === "proposed" && can("findings:approve") && !mine(d);

  return (
    <section className="card stack" aria-label={t("decisions.title")}>
      <div className="card-h">
        <h2>{t("decisions.title")}</h2>
        {can("findings:triage") && (
          <Button size="sm" onClick={onPropose}>
            {t("decisions.propose")}
          </Button>
        )}
      </div>
      {finding.gate && <p className="sm">{finding.gate.sentence}</p>}
      {error !== null && <ErrorBanner what={t("decisions.not_answered")} error={error} />}
      {list.isError && <ErrorBanner what={t("decisions.not_loaded")} error={list.error} onRetry={() => void list.refetch()} />}
      {list.data?.length === 0 && <p className="sm muted">{t("decisions.none")}</p>}
      {(list.data ?? []).map((d) => (
        <div key={d.id} className="stack s8">
          <div>
            <b className="sm">
              {STATE_TEXT[d.state]}: {d.scope}
            </b>
            <div className="sm">{d.reason_label}</div>
            {d.note && <p className="sm">{d.note}</p>}
            <div className="xs faint">
              {t("decisions.who", { author: personName(d.author, people), until: d.expires_on })}
              {d.decided_by && ` · ${answered(d)}`}
              {d.hits > 0 && ` · ${t("decisions.hits", { n: d.hits })}`}
            </div>
            {d.answer && <p className="sm">{d.answer}</p>}
          </div>
          {d.state === "proposed" && mine(d) && can("findings:approve") && <p className="xs faint">{t("decisions.second_person")}</p>}
          <div className="row">
            {answerable(d) && (
              <>
                <Button size="sm" variant="primary" disabled={busy !== null} loading={busy === `${d.id}approve`} onClick={() => void answer(d, "approve")}>
                  {t("decisions.approve")}
                </Button>
                <Button size="sm" disabled={busy !== null || !comment.trim()} loading={busy === `${d.id}reject`} onClick={() => void answer(d, "reject")}>
                  {t("decisions.reject")}
                </Button>
              </>
            )}
            {open(d) && can("findings:triage") && (mine(d) || can("findings:approve")) && (
              <Button size="sm" variant="ghost" disabled={busy !== null} loading={busy === `${d.id}withdraw`} onClick={() => void answer(d, "withdraw")}>
                {t("decisions.withdraw")}
              </Button>
            )}
          </div>
        </div>
      ))}
      {list.data?.some(answerable) && (
        <Field label={t("decisions.answer")} help={t("decisions.answer_help")}>
          {(id, d) => <Textarea id={id} aria-describedby={d} rows={2} maxLength={4000} value={comment} onChange={(e) => setComment(e.target.value)} />}
        </Field>
      )}
    </section>
  );
}
