import type { Scan } from "@/api/types";
import { scanLabel } from "@/lib/display";
import { t } from "@/i18n";

/** What a diff scan was compared with, for a sentence or a table cell. */
export function diffBase(scan: Pick<Scan, "diff">): string {
  return scan.diff?.ref ?? scanLabel(scan.diff?.scan_id);
}

/** Said wherever the result of a diff scan is shown, so that nobody reads it as the whole project. */
export function DiffNote({ scan }: { scan?: Scan | null }) {
  if (scan?.mode !== "diff") return null;
  return (
    <div className="banner warn sm" role="note">
      {t("diffNote.covers_only_changes", { base: diffBase(scan) })}
    </div>
  );
}
