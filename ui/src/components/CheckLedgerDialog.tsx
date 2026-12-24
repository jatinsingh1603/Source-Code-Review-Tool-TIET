import { useQuery } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import type { ProviderCheck } from "@/api/types";
import { fmtInt, fmtLong } from "@/lib/display";
import { t } from "@/i18n";
import { Button, CodeBlock, Dialog, Empty, ErrorBanner, Hash, Skeleton } from "@/components/ui";

/** What one check of a provider wrote to the egress ledger, with the synthetic text it sent. */
export function CheckLedgerDialog({ check, name, onClose }: { check: ProviderCheck; name: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["check-ledger", check.id], queryFn: () => endpoints.checkLedger(check.id), retry: false });
  const texts = new Map((q.data ?? []).filter((e) => e.payload).map((e) => [e.payload_hash, e.payload!]));
  return (
    <Dialog
      open
      size="lg"
      onClose={onClose}
      title={t("checkLedger.title", { name })}
      description={t("checkLedger.description")}
      footer={
        <Button variant="ghost" onClick={onClose}>
          {t("checkLedger.close")}
        </Button>
      }
    >
      {q.isLoading && <Skeleton rows={3} />}
      {q.isError && <ErrorBanner what={t("checkLedger.not_loaded")} error={q.error} onRetry={() => void q.refetch()} />}
      {q.data?.length === 0 && <Empty title={t("checkLedger.none")}>{t("checkLedger.none_help")}</Empty>}
      {!!q.data?.length && (
        <div className="stack">
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th className="num">{t("checkLedger.entry")}</th>
                  <th>{t("checkLedger.time")}</th>
                  <th>{t("checkLedger.outcome")}</th>
                  <th>{t("checkLedger.model")}</th>
                  <th className="num">{t("checkLedger.tokens")}</th>
                  <th>{t("checkLedger.entry_hash")}</th>
                </tr>
              </thead>
              <tbody>
                {q.data.map((e) => (
                  <tr key={e.seq}>
                    <td className="num mono">{e.seq}</td>
                    <td className="sm">{fmtLong(e.at)}</td>
                    <td className="sm">
                      {e.outcome}
                      {e.block_code && <span className="xs faint"> · {e.block_code}</span>}
                    </td>
                    <td className="mono xs">{e.model}</td>
                    <td className="num mono xs">{fmtInt(e.outcome === "completed" ? (e.tokens_completion ?? 0) : e.tokens_prompt)}</td>
                    <td>
                      <Hash value={e.entry_hash} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {[...texts].map(([hash, text]) => (
            <CodeBlock key={hash} code={text} title={t("checkLedger.text_sent")} titleRight={<Hash value={hash} />} />
          ))}
        </div>
      )}
    </Dialog>
  );
}
