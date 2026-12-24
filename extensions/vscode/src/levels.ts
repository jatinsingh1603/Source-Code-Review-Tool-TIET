/**
 * The privacy levels as the extension shows them, strictest first.
 *
 * The descriptions are those of LEVEL_PLANS in src/codekavach/privacy/levels.py; a test of the
 * repository (tests/unit/repo/test_vscode_levels.py) fails when this file, the setting in
 * package.json or the order differs from it.
 */
export const LEVELS = [
  { label: "L0", description: "Nothing leaves the machine; no payload is built." },
  { label: "L4", description: "Abstract facts from a closed vocabulary and one question; no code line." },
  { label: "L3", description: "Placeholders plus pseudonyms on the minimal slice around the candidate." },
  { label: "L2", description: "Placeholders plus pseudonymised identifiers, on every file of the candidate, whole." },
  { label: "L1", description: "Typed placeholders for secrets, personal data and the business terms that are listed or recognised; whole files with every other name, term and comment as written." },
] as const;

export const DEFAULT_LEVEL = "L3";

export const PLACEHOLDER = "What may be sent to the LLM provider, strictest first";
