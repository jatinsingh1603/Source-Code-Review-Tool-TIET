import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import type { ProviderDefinition, ProviderDefinitionBody, ProviderFormOptions, ProviderTerms } from "@/api/types";
import { t } from "@/i18n";
import { Button, Dialog, ErrorBanner, Field, Input, Select, Skeleton, Toggle, useToast } from "@/components/ui";

const WIRE_LABEL: Record<string, () => string> = {
  "openai-chat": () => t("providerForm.wire_openai_chat"),
  "openai-responses": () => t("providerForm.wire_openai_responses"),
  "anthropic-messages": () => t("providerForm.wire_anthropic"),
  "gemini-generate-content": () => t("providerForm.wire_gemini"),
  "ollama-chat": () => t("providerForm.wire_ollama"),
  "azure-openai": () => t("providerForm.wire_azure"),
};

/** Two fields side by side in the width of a dialog, one below the other on a phone. */
const PAIR = { gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 240px), 1fr))", gap: 12 };

type KeyChoice = "own" | "none" | "reference";

interface Form {
  id: string;
  /** `preset:<id>` for a hosted service, `wire:<id>` for a protocol and an address. */
  service: string;
  endpoint: string;
  insecure: boolean;
  deployment: string;
  apiVersion: string;
  model: string;
  enabled: boolean;
  key: KeyChoice;
  reference: string;
  tier: "local" | "private" | "public";
  zeroRetention: boolean;
  priceIn: string;
  priceOut: string;
  maxOutput: string;
  operator: string;
  hosting: ProviderTerms["hosting"];
  retention: string;
  training: ProviderTerms["training"];
  page: string;
  checked: string;
  note: string;
}

const text = (v: string | number | null | undefined) => (v === null || v === undefined ? "" : String(v));

function formOf(d: ProviderDefinition | null): Form {
  return {
    id: d?.id ?? "",
    service: d?.preset ? `preset:${d.preset}` : `wire:${d?.wire ?? "openai-chat"}`,
    endpoint: text(d?.endpoint),
    insecure: d?.allow_insecure_http ?? false,
    deployment: text(d?.azure_deployment),
    apiVersion: text(d?.api_version),
    model: text(d?.model),
    enabled: d?.enabled ?? true,
    key: d?.key === "none" ? "none" : d?.key ? "reference" : "own",
    reference: d?.key && d.key !== "none" ? d.key : "",
    tier: d?.trust_tier ?? "public",
    zeroRetention: d?.zero_retention ?? false,
    priceIn: text(d?.price_input_per_mtok),
    priceOut: text(d?.price_output_per_mtok),
    maxOutput: text(d?.max_output_tokens),
    operator: text(d?.terms?.operator),
    hosting: d?.terms?.hosting ?? "vendor",
    retention: text(d?.terms?.retention_days),
    training: d?.terms?.training ?? "unknown",
    page: text(d?.terms?.docs_url),
    checked: text(d?.terms?.checked),
    note: text(d?.terms?.note),
  };
}

const number = (v: string) => (v.trim() === "" ? undefined : Number(v));

function bodyOf(f: Form): ProviderDefinitionBody {
  const [how, name] = [f.service.slice(0, f.service.indexOf(":")), f.service.slice(f.service.indexOf(":") + 1)];
  const preset = how === "preset";
  const body: ProviderDefinitionBody = {
    model: f.model.trim(),
    enabled: f.enabled,
    trust_tier: preset ? "public" : f.tier,
    zero_retention: f.zeroRetention,
    price_input_per_mtok: number(f.priceIn),
    price_output_per_mtok: number(f.priceOut),
    max_output_tokens: number(f.maxOutput),
    key: f.key === "none" ? "none" : f.key === "reference" ? f.reference.trim() : undefined,
  };
  if (preset) body.preset = name;
  else {
    body.wire = name;
    body.endpoint = f.endpoint.trim();
    body.allow_insecure_http = f.tier !== "public" && f.insecure; // offered for a server of your own only
    if (name === "azure-openai") {
      body.azure_deployment = f.deployment.trim() || undefined;
      body.api_version = f.apiVersion.trim() || undefined;
    }
  }
  if (f.operator.trim()) {
    body.terms = {
      operator: f.operator.trim(),
      hosting: f.hosting,
      training: f.training,
      retention_days: number(f.retention),
      docs_url: f.page.trim() || undefined,
      checked: f.checked || undefined,
      note: f.note.trim() || undefined,
    };
  }
  return body;
}

/** Add, change or delete a provider of the server; for a server operator (ADR-0031). */
export function ProviderDialog({ definition, onClose }: { definition: ProviderDefinition | null; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const options = useQuery({ queryKey: ["provider-form-options"], queryFn: endpoints.providerFormOptions, retry: false });
  const [form, setForm] = useState<Form>(() => formOf(definition));
  const [busy, setBusy] = useState<"save" | "delete" | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = <K extends keyof Form>(name: K, value: Form[K]) => setForm((f) => ({ ...f, [name]: value }));

  const change = async (what: "save" | "delete", work: () => Promise<{ keys_deleted: number }>, done: string) => {
    setBusy(what);
    setError(null);
    try {
      const { keys_deleted: gone } = await work();
      toast.success(done, gone > 0 ? t("providerForm.keys_deleted", { count: gone }) : undefined);
      onClose();
      for (const queryKey of [["providers"], ["provider-definitions"], ["provider-selection"], ["provider-checks"]]) {
        void qc.invalidateQueries({ queryKey });
      }
    } catch (e) {
      setError(e);
      setBusy(null);
    }
  };

  const id = definition?.id ?? form.id.trim();
  const save = () =>
    change(
      "save",
      () => (definition ? endpoints.updateProvider(definition.id, bodyOf(form)) : endpoints.createProvider(id, bodyOf(form))),
      definition ? t("providerForm.saved") : t("providerForm.added"),
    );
  const preset = form.service.startsWith("preset:");
  const complete =
    id !== "" &&
    form.model.trim() !== "" &&
    (preset || form.endpoint.trim() !== "") &&
    (form.key !== "reference" || form.reference.trim() !== "");

  return (
    <Dialog
      open
      size="lg"
      onClose={onClose}
      title={definition ? t("providerForm.edit_title", { name: definition.id }) : t("providerForm.add_title")}
      description={t("providerForm.description")}
      footer={
        <>
          {definition && (
            <Button
              variant={deleting ? "danger" : "ghost"}
              style={{ marginRight: "auto" }}
              loading={busy === "delete"}
              disabled={busy !== null}
              onClick={() =>
                deleting
                  ? void change("delete", () => endpoints.deleteProvider(definition.id), t("providerForm.deleted"))
                  : setDeleting(true)
              }
            >
              {deleting ? t("providerForm.delete_confirm") : t("providerForm.delete")}
            </Button>
          )}
          <Button variant="ghost" onClick={onClose}>
            {t("providerForm.cancel")}
          </Button>
          <Button variant="primary" loading={busy === "save"} disabled={!complete || busy !== null} onClick={() => void save()}>
            {definition ? t("providerForm.save") : t("providerForm.add")}
          </Button>
        </>
      }
    >
      {options.isLoading && <Skeleton rows={4} />}
      {options.isError && <ErrorBanner what={t("providerForm.not_loaded")} error={options.error} onRetry={() => void options.refetch()} />}
      {options.data && (
        <div className="stack">
          {deleting && <div className="banner warn sm">{t("providerForm.delete_warning")}</div>}
          <Service form={form} set={set} options={options.data} fixedId={definition?.id} />
          <Key form={form} set={set} options={options.data} id={id} />
          <Trust form={form} set={set} preset={preset} />
          {error !== null && <ErrorBanner what={t("providerForm.not_saved")} error={error} />}
          {error instanceof ApiError && error.hint && <p className="sub">{t("providerForm.to_change", { hint: error.hint })}</p>}
        </div>
      )}
    </Dialog>
  );
}

type Part = { form: Form; set: <K extends keyof Form>(name: K, value: Form[K]) => void };

function Service({ form, set, options, fixedId }: Part & { options: ProviderFormOptions; fixedId?: string }) {
  const chosen = options.presets.find((p) => form.service === `preset:${p.id}`);
  const hosts = options.allowed_hosts;
  return (
    <>
      <div className="g" style={PAIR}>
        <Field label={t("providerForm.id")} help={t("providerForm.id_help")} required>
          {(i, d) => (
            <Input id={i} aria-describedby={d} mono maxLength={32} disabled={fixedId !== undefined} value={form.id} onChange={(e) => set("id", e.target.value)} />
          )}
        </Field>
        <Field label={t("providerForm.service")}>
          {(i) => (
            <Select id={i} value={form.service} onChange={(e) => set("service", e.target.value)}>
              <optgroup label={t("providerForm.own_address")}>
                {options.wires.map((w) => (
                  <option key={w.id} value={`wire:${w.id}`}>
                    {WIRE_LABEL[w.id]?.() ?? w.id}
                  </option>
                ))}
              </optgroup>
              <optgroup label={t("providerForm.hosted_services")}>
                {options.presets.map((p) => (
                  <option key={p.id} value={`preset:${p.id}`}>
                    {p.name}
                  </option>
                ))}
              </optgroup>
            </Select>
          )}
        </Field>
      </div>
      {chosen ? (
        <p className="sub">{t("providerForm.sent_to", { endpoint: chosen.endpoint })}</p>
      ) : (
        <Field
          label={t("providerForm.endpoint")}
          required
          help={
            hosts.length
              ? t("providerForm.allowed_hosts", { hosts: hosts.join(", "), setting: options.allowlist_key })
              : t("providerForm.no_allowed_hosts", { setting: options.allowlist_key })
          }
        >
          {(i, d) => (
            <Input id={i} aria-describedby={d} mono type="url" placeholder="https://" value={form.endpoint} onChange={(e) => set("endpoint", e.target.value)} />
          )}
        </Field>
      )}
      {form.service === "wire:azure-openai" && (
        <div className="g" style={PAIR}>
          <Field label={t("providerForm.azure_deployment")}>
            {(i) => <Input id={i} mono value={form.deployment} onChange={(e) => set("deployment", e.target.value)} />}
          </Field>
          <Field label={t("providerForm.api_version")}>
            {(i) => <Input id={i} mono value={form.apiVersion} onChange={(e) => set("apiVersion", e.target.value)} />}
          </Field>
        </div>
      )}
      <div className="g" style={PAIR}>
        <Field label={t("providerForm.model")} help={t("providerForm.model_help")} required>
          {(i, d) => <Input id={i} aria-describedby={d} mono maxLength={128} value={form.model} onChange={(e) => set("model", e.target.value)} />}
        </Field>
        <Field label={t("providerForm.max_output")} help={t("providerForm.max_output_help")}>
          {(i, d) => (
            <Input id={i} aria-describedby={d} type="number" min={64} max={65536} value={form.maxOutput} onChange={(e) => set("maxOutput", e.target.value)} />
          )}
        </Field>
      </div>
    </>
  );
}

function Key({ form, set, options, id }: Part & { options: ProviderFormOptions; id: string }) {
  const preset = options.presets.find((p) => form.service === `preset:${p.id}`);
  const keyless = options.wires.find((w) => form.service === `wire:${w.id}`)?.keyless ?? false;
  const variable = preset
    ? preset.key_refs.map((r) => r.replace(/^env:/, "")).join(", ")
    : `CODEKAVACH_PROVIDER_${(id || "ID").toUpperCase()}_API_KEY`;
  return (
    <div className="g" style={PAIR}>
      <Field label={t("providerForm.key")} help={form.key === "own" ? t("providerForm.key_own_help", { variable }) : undefined}>
        {(i, d) => (
          <Select id={i} aria-describedby={d} value={form.key} onChange={(e) => set("key", e.target.value as KeyChoice)}>
            <option value="own">{t("providerForm.key_own")}</option>
            <option value="reference">{t("providerForm.key_reference")}</option>
            {(keyless || form.key === "none") && <option value="none">{t("providerForm.key_none")}</option>}
          </Select>
        )}
      </Field>
      {form.key === "reference" && (
        <Field label={t("providerForm.reference")} help={t("providerForm.reference_help")} required>
          {(i, d) => (
            <>
              <Input id={i} aria-describedby={d} mono list={`${i}-refs`} value={form.reference} onChange={(e) => set("reference", e.target.value)} />
              <datalist id={`${i}-refs`}>
                {[...(preset?.key_refs ?? []), ...options.key_refs].map((r) => (
                  <option key={r} value={r} />
                ))}
              </datalist>
            </>
          )}
        </Field>
      )}
    </div>
  );
}

function Trust({ form, set, preset }: Part & { preset: boolean }) {
  return (
    <>
      {!preset && (
        <div className="g" style={PAIR}>
          <Field label={t("providerForm.trust_tier")} help={t("providerForm.trust_tier_help")}>
            {(i, d) => (
              <Select id={i} aria-describedby={d} value={form.tier} onChange={(e) => set("tier", e.target.value as Form["tier"])}>
                <option value="public">{t("providerForm.tier_public")}</option>
                <option value="private">{t("providerForm.tier_private")}</option>
                <option value="local">{t("providerForm.tier_local")}</option>
              </Select>
            )}
          </Field>
          {form.tier !== "public" && (
            <Toggle checked={form.insecure} onChange={(v) => set("insecure", v)} label={t("providerForm.insecure")} description={t("providerForm.insecure_help")} />
          )}
        </div>
      )}
      <Toggle checked={form.zeroRetention} onChange={(v) => set("zeroRetention", v)} label={t("providerForm.zero_retention")} description={t("providerForm.zero_retention_help")} />
      <div className="g" style={PAIR}>
        <Field label={t("providerForm.price_in")}>
          {(i) => <Input id={i} type="number" min={0} step="any" value={form.priceIn} onChange={(e) => set("priceIn", e.target.value)} />}
        </Field>
        <Field label={t("providerForm.price_out")}>
          {(i) => <Input id={i} type="number" min={0} step="any" value={form.priceOut} onChange={(e) => set("priceOut", e.target.value)} />}
        </Field>
      </div>
      <Field label={t("providerForm.operator")} help={t("providerForm.operator_help")}>
        {(i, d) => <Input id={i} aria-describedby={d} maxLength={120} value={form.operator} onChange={(e) => set("operator", e.target.value)} />}
      </Field>
      {form.operator.trim() !== "" && (
        <div className="g" style={PAIR}>
          <Field label={t("providerForm.hosting")}>
            {(i) => (
              <Select id={i} value={form.hosting} onChange={(e) => set("hosting", e.target.value as Form["hosting"])}>
                <option value="vendor">{t("providerForm.hosting_vendor")}</option>
                <option value="aggregator">{t("providerForm.hosting_aggregator")}</option>
                <option value="self">{t("providerForm.hosting_self")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("providerForm.retention")} help={t("providerForm.retention_help")}>
            {(i, d) => <Input id={i} aria-describedby={d} type="number" min={0} value={form.retention} onChange={(e) => set("retention", e.target.value)} />}
          </Field>
          <Field label={t("providerForm.training")}>
            {(i) => (
              <Select id={i} value={form.training} onChange={(e) => set("training", e.target.value as Form["training"])}>
                <option value="unknown">{t("providerForm.training_unknown")}</option>
                <option value="no">{t("providerForm.training_no")}</option>
                <option value="depends">{t("providerForm.training_depends")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("providerForm.checked")} help={t("providerForm.checked_help")}>
            {(i, d) => <Input id={i} aria-describedby={d} type="date" value={form.checked} onChange={(e) => set("checked", e.target.value)} />}
          </Field>
          <Field label={t("providerForm.page")}>
            {(i) => <Input id={i} type="url" mono placeholder="https://" value={form.page} onChange={(e) => set("page", e.target.value)} />}
          </Field>
          <Field label={t("providerForm.note")}>
            {(i) => <Input id={i} maxLength={600} value={form.note} onChange={(e) => set("note", e.target.value)} />}
          </Field>
        </div>
      )}
      <Toggle checked={form.enabled} onChange={(v) => set("enabled", v)} label={t("providerForm.enabled")} description={t("providerForm.enabled_help")} />
    </>
  );
}
