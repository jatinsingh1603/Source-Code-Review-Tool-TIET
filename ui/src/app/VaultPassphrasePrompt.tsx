import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, type PassphraseAsk } from "@/api/client";
import { Button, Dialog, Field, Input } from "@/components/ui";
import { t } from "@/i18n";

/** The server's own limit (`MIN_PASSPHRASE` in `server/vault_access.py`). */
const MIN_LENGTH = 12;

/**
 * Asks for the passphrase of the organisation's vaults when the server refuses a request for want
 * of it. The API client sends the refused request again with the answer and remembers it until the
 * tab is reloaded or the user signs out. A passphrase that will seal a new scan is asked for twice,
 * because nobody can recover the scan's payloads after a slip.
 */
export function VaultPassphrasePrompt() {
  const [ask, setAsk] = useState<PassphraseAsk | null>(null);
  const [form, setForm] = useState({ passphrase: "", again: "" });
  const [error, setError] = useState<string | null>(null);
  const answer = useRef<((passphrase: string | null) => void) | null>(null);

  const finish = (passphrase: string | null) => {
    answer.current?.(passphrase);
    answer.current = null;
    setAsk(null);
    setForm({ passphrase: "", again: "" });
    setError(null);
  };

  useEffect(() => {
    api.onVaultPassphraseNeeded(
      (next) =>
        new Promise((resolve) => {
          answer.current = resolve;
          setAsk(next);
        }),
    );
    return () => {
      api.onVaultPassphraseNeeded(null);
      answer.current?.(null);
      answer.current = null;
    };
  }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (ask?.starting && Array.from(form.passphrase).length < MIN_LENGTH) setError(t("vaultPassphrase.too_short"));
    else if (ask?.starting && form.passphrase !== form.again) setError(t("vaultPassphrase.differ"));
    else if (form.passphrase) finish(form.passphrase);
  };

  const field = (name: keyof typeof form, label: string, help?: string) => (
    <Field label={label} help={help}>
      {(id, d) => (
        <Input
          id={id}
          aria-describedby={d}
          type="password"
          autoComplete="off"
          value={form[name]}
          onChange={(e) => setForm({ ...form, [name]: e.target.value })}
        />
      )}
    </Field>
  );

  return (
    <Dialog
      open={ask !== null}
      onClose={() => finish(null)}
      title={t("vaultPassphrase.title")}
      description={ask?.starting ? t("vaultPassphrase.why_start") : t("vaultPassphrase.why_open")}
      footer={
        <>
          <Button variant="ghost" onClick={() => finish(null)}>
            {t("vaultPassphrase.cancel")}
          </Button>
          <Button variant="primary" type="submit" form="vault-passphrase" disabled={!form.passphrase}>
            {t("vaultPassphrase.continue")}
          </Button>
        </>
      }
    >
      <form id="vault-passphrase" className="stack s12" onSubmit={submit} noValidate>
        {ask?.wrong && !error && (
          <div className="banner bad sm" role="alert">
            {t("vaultPassphrase.wrong")}
          </div>
        )}
        {error && (
          <div className="banner bad sm" role="alert">
            {error}
          </div>
        )}
        {field("passphrase", t("vaultPassphrase.passphrase"), ask?.starting ? t("vaultPassphrase.rule") : undefined)}
        {ask?.starting && field("again", t("vaultPassphrase.again"))}
        <p className="xs faint">{t("vaultPassphrase.kept")}</p>
      </form>
    </Dialog>
  );
}
