import type { Judge, LocalReview, PrivacyLevel, ProviderInfo } from "@/api/types";

/** What a person must read before code leaves at L1. The command line says the same sentence
 *  (L1_SENDS_TERMS in src/codekavach/core/notices.py; a repository test compares them). */
export const L1_SENDS_TERMS =
  "At L1 your code is sent with its own names, comments and text, and a business term is hidden only when it is listed or was recognised: expect every other business term to reach the provider.";

function listed(names: string[]): string {
  return names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** Plain-language summary of what leaves at a level, for a provider. */
export function egressSummary(level: PrivacyLevel, provider: ProviderInfo | undefined, send: boolean, own?: LocalReview | null, judges: Judge[] = []): {
  tone: "success" | "info" | "warning";
  title: string;
  body: string;
  remains?: string;
} {
  if (level === "L0" && own) {
    return {
      tone: "success",
      title: "Nothing leaves your network",
      body: `At level L0 no hosted provider is asked. ${own.name}, the model on your own network, reviews the findings from sanitised payloads, and each request is recorded in the ledger.`,
    };
  }
  if (level === "L0") {
    return {
      tone: "success",
      title: "Nothing leaves this machine",
      body: "At level L0 CodeKavach runs deterministic rules, taint analysis and engines locally and calls no model. Findings carry deterministic evidence only.",
    };
  }
  const base: Record<Exclude<PrivacyLevel, "L0">, string> = {
    L4: "At level L4 CodeKavach sends no code. Each candidate goes out as numbered abstract facts from a closed vocabulary (the kinds of source, sink, sanitiser and guard, public API names, the length of the flow) and one question from a fixed set; a candidate whose facts cannot be proven closed is withheld.",
    L3: "At level L3 CodeKavach sends a minimal slice of the code around each candidate finding. Before sending, detected secrets and personal data are replaced by typed placeholders, internal names are replaced by neutral pseudonyms, the text of comments and docstrings is removed (a docstring leaves a placeholder of the same length), and string literals keep their shape but lose domain words. Public library and framework names are kept so that the model can recognise sources and sinks.",
    L2: "At level L2 CodeKavach sends the relevant files in full, with secrets and personal data replaced by typed placeholders and identifiers, literals and comments pseudonymised. This discloses more of the repository than L3 in exchange for more context.",
    L1: `At level L1 CodeKavach sends whole files, with secrets and personal data replaced by typed placeholders. ${L1_SENDS_TERMS} Use this level only with a model you trust with your code.`,
  };
  const what = base[level];
  // Every judge gets the payloads too. The selected provider may be one of them, and is asked once.
  const others = judges.filter((each) => each.provider !== provider?.id);
  const remote = [...(provider && !provider.local ? [provider.name] : []), ...others.filter((each) => !each.local).map((each) => each.name)];
  const also = others.length ? ` Each finding is judged by ${others.length + 1} models: ${listed([provider?.name ?? "the selected provider", ...others.map((each) => each.name)])}. Every one of them receives the same payload.` : "";
  if (!send) {
    return {
      tone: "success",
      title: "Payloads are prepared but not sent",
      body: `${what} With no-send, these payloads are built and recorded in the ledger so you can inspect them, but no request is made to ${others.length ? "any of the models" : (provider?.name ?? "the provider")}. Use this to review exactly what would be disclosed before allowing egress.`,
    };
  }
  if (provider?.local && remote.length === 0) {
    return {
      tone: "success",
      title: others.length ? "Sent only to models on your network" : `Sent only to a local model (${provider.name})`,
      body: `${what}${also} ${provider.kind === "mock" || provider.id === "mock" ? "The Mock provider answers on this machine, so nothing is transmitted: the ledger records what would have been sent." : "These payloads go to a model running on this machine or network; nothing is sent to a third party. The ledger still records every local call so the review remains auditable."}`,
    };
  }
  const tone: "info" | "warning" = level === "L1" || level === "L2" ? "warning" : "info";
  return {
    tone,
    title: `Sanitised payloads are sent to ${remote.length ? listed(remote) : "the selected provider"}`,
    body: `${what}${also} What is sent is recorded in the hash-chained ledger and can be read afterwards in the Privacy Centre.`,
    remains:
      level === "L1"
        ? "Still visible to the provider: your source code apart from the redacted values, including internal names, comments and unlisted business terms."
        : level === "L4"
          ? "Still visible to the provider: the public API names on each path, the framework, the kind of weakness asked about, and how many candidates were sent and when."
          : "Still visible to the provider: the structure of the code sent, the technology stack through public library names, and the kind of weakness suspected.",
  };
}

/** What a scan is started with: at L0 only the model on the client's own network may be asked. */
export function reviewRequest(level: PrivacyLevel, own: LocalReview | null | undefined, chosen: { provider: string; model?: string; dryRun: boolean }): { provider: string; model?: string; send: boolean } {
  if (level !== "L0") return { provider: chosen.provider, model: chosen.model, send: !chosen.dryRun };
  return own ? { provider: own.provider, model: undefined, send: !chosen.dryRun } : { provider: "none", model: undefined, send: false };
}
