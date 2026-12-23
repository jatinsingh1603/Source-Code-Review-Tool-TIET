import type { ChainStatus } from "@/api/types";

/**
 * The ledger chain result in three states. An empty ledger has no broken link, so it is
 * "not checked", never "verified".
 */
export function chainStatus(p: { chain_ok?: boolean | null; chain_status?: ChainStatus | null }): ChainStatus {
  if (p.chain_status) return p.chain_status;
  if (p.chain_ok === null || p.chain_ok === undefined) return "not_checked";
  return p.chain_ok ? "verified" : "broken";
}

export const CHAIN_WORDS: Record<ChainStatus, string> = {
  verified: "verified",
  broken: "broken",
  not_checked: "not checked (no ledger entries)",
};
