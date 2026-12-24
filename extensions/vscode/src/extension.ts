import * as path from "path";
import * as vscode from "vscode";
import { Cancelled, checkChanges, load, scan } from "./findings.ts";
import type { Check, Finding, ScanData, Settings, Where } from "./findings.ts";
import { DEFAULT_LEVEL, LEVELS, PLACEHOLDER } from "./levels.ts";
import { AfterSave, folderOf, newlyFound } from "./onsave.ts";
import { problemsByFile, totals } from "./problems.ts";
import type { Problem } from "./problems.ts";
import { incompleteMessage } from "./result.ts";
import { FindingsTree } from "./tree.ts";
import { showFinding } from "./webview.ts";

const LEVEL: Record<Problem["level"], vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
};

function settings(): Settings {
  const c = vscode.workspace.getConfiguration("codekavach");
  return {
    executable: c.get<string>("executable", "codekavach"),
    privacyLevel: c.get<string>("privacyLevel", DEFAULT_LEVEL),
    provider: c.get<string>("provider", ""),
  };
}

/** The folders of the workspace on this machine; the command cannot read any other. */
function folders(): string[] {
  return (vscode.workspace.workspaceFolders ?? []).filter((f) => f.uri.scheme === "file").map((f) => f.uri.fsPath);
}

function checksOnSave(): boolean {
  return vscode.workspace.getConfiguration("codekavach").get<boolean>("checkOnSave", false);
}

function diagnostic(problem: Problem, source = "CodeKavach"): vscode.Diagnostic {
  const range = new vscode.Range(...problem.start, ...problem.end);
  const d = new vscode.Diagnostic(range, problem.message, LEVEL[problem.level]);
  d.source = source;
  d.code = problem.code;
  return d;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("codekavach");
  const changed = vscode.languages.createDiagnosticCollection("codekavach-changed");
  const output = vscode.window.createOutputChannel("CodeKavach");
  const tree = new FindingsTree();
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 10);
  status.command = "codekavach.scan";
  status.text = "$(shield) CodeKavach";
  status.show();
  const scans = new Map<string, ScanData>();
  const checks = new Map<string, Check>();
  let unchecked: string | undefined;
  let running: AbortController | undefined;

  const publish = (): void => {
    diagnostics.clear();
    for (const [file, problems] of problemsByFile(scans)) {
      diagnostics.set(vscode.Uri.file(file), problems.map((p) => diagnostic(p)));
    }
    tree.set(new Map(scans));
    changed.clear();
    const found = newlyFound(checks, scans);
    for (const [file, problems] of problemsByFile(found)) {
      changed.set(vscode.Uri.file(file), problems.map((p) => diagnostic(p, "CodeKavach (since last commit)")));
    }
    const sum = totals(scans);
    const count = [...found.values()].reduce((all, data) => all + data.findings.length, 0);
    const counted = scans.size ? `$(shield) CodeKavach: ${sum.all} (${sum.critical}C ${sum.high}H)` : "$(shield) CodeKavach";
    status.text = counted + (unchecked ? " $(question) change not checked" : count ? ` +${count} new` : "");
    status.tooltip = unchecked;
  };

  /** Check the change of one folder; what is shown is always that of the files on disk. */
  const afterSave = new AfterSave(
    async (folder, signal) => {
      const check = await checkChanges(settings(), { folder, workspace: folders(), signal });
      checks.set(folder, check);
      unchecked = incompleteMessage(check);
      if (unchecked) output.appendLine(unchecked);
      publish();
    },
    (folder, error) => {
      // An older result would say something about files that have changed since.
      checks.delete(folder);
      unchecked = `${path.basename(folder)}: ${error.message}`;
      output.appendLine(unchecked);
      publish();
    },
  );

  /** Run `each` for every folder and publish; the failure of one folder does not stop the others. */
  const forEveryFolder = async (each: (where: Where, index: number) => Promise<ScanData>, signal?: AbortSignal): Promise<string[]> => {
    const workspace = folders();
    const problems: string[] = [];
    for (const [index, folder] of workspace.entries()) {
      try {
        scans.set(folder, await each({ folder, workspace, signal }, index));
        checks.delete(folder);
        unchecked = undefined;
      } catch (e) {
        if (e instanceof Cancelled) throw e;
        const name = workspace.length > 1 ? `${path.basename(folder)}: ` : "";
        problems.push(name + (e as Error).message);
      } finally {
        publish();
      }
    }
    return problems;
  };

  const scanAll = async (progress: vscode.Progress<{ message?: string }>, token: vscode.CancellationToken): Promise<void> => {
    const controller = new AbortController();
    running = controller;
    for (const folder of folders()) afterSave.cancel(folder);
    token.onCancellationRequested(() => controller.abort());
    const names = folders().map((folder) => path.basename(folder));
    try {
      const failed = await forEveryFolder((where, index) => {
        if (names.length > 1) progress.report({ message: `${names[index]} (${index + 1} of ${names.length})` });
        return scan(settings(), where);
      }, controller.signal);
      void report(failed);
    } catch (e) {
      void vscode.window.showInformationMessage(`CodeKavach: ${(e as Error).message}`);
    } finally {
      running = undefined;
    }
  };

  const report = async (failed: string[]): Promise<void> => {
    const notes = [...scans.values()].flatMap((data) => [incompleteMessage(data), ...(data.warnings ?? [])]).filter((n) => n !== undefined);
    for (const line of [...failed, ...notes]) output.appendLine(line);
    const details = notes.length + failed.length > 0 ? ["Details"] : [];
    const incomplete = [...scans.values()].map(incompleteMessage).find((m) => m !== undefined);
    const picked = failed.length
      ? await vscode.window.showErrorMessage(`CodeKavach: ${failed.join(" ")}`, ...details)
      : incomplete
        ? await vscode.window.showWarningMessage(incomplete, ...details)
        : await vscode.window.showInformationMessage(
            `CodeKavach: ${totals(scans).all} open findings.${notes.length ? " The scan has notes." : ""}`,
            ...details,
          );
    if (picked === "Details") output.show(true);
  };

  const hasFolder = (): boolean => {
    if (folders().length > 0) return true;
    void vscode.window.showWarningMessage("Open a folder on this machine to use CodeKavach.");
    return false;
  };

  context.subscriptions.push(
    diagnostics,
    changed,
    afterSave,
    output,
    status,
    vscode.window.registerTreeDataProvider("codekavach.findings", tree),
    { dispose: () => running?.abort() },
    vscode.commands.registerCommand("codekavach.scan", async () => {
      if (!hasFolder()) return;
      if (running) {
        void vscode.window.showInformationMessage("CodeKavach is scanning already. Cancel that scan in its notification to start again.");
        return;
      }
      await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title: "CodeKavach: scanning workspace", cancellable: true },
        scanAll,
      );
    }),
    vscode.commands.registerCommand("codekavach.refresh", async () => {
      if (!hasFolder()) return;
      const failed = await forEveryFolder((where) => load(settings(), where));
      if (failed.length) void vscode.window.showErrorMessage(`CodeKavach: ${failed.join(" ")}`);
    }),
    vscode.commands.registerCommand("codekavach.showFinding", (f?: Finding) => {
      if (f) showFinding(f);
    }),
    vscode.commands.registerCommand("codekavach.setPrivacyLevel", async () => {
      const current = settings().privacyLevel;
      const levels = LEVELS.map(({ label, description }) => ({
        label,
        description: [label === current ? "current" : "", label === DEFAULT_LEVEL ? "default" : ""].filter(Boolean).join(", "),
        detail: description,
      }));
      const pick = await vscode.window.showQuickPick(levels, { placeHolder: PLACEHOLDER });
      if (pick) {
        await vscode.workspace.getConfiguration("codekavach").update("privacyLevel", pick.label, vscode.ConfigurationTarget.Global);
      }
    }),
    vscode.commands.registerCommand("codekavach.openDashboard", () => {
      const url = vscode.workspace.getConfiguration("codekavach").get<string>("dashboardUrl", "http://127.0.0.1:8080");
      return vscode.env.openExternal(vscode.Uri.parse(url));
    }),
  );

  // Show the stored scans without scanning; silent where there is none.
  const showStored = (): void => void forEveryFolder((where) => load(settings(), where));
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((document) => {
      if (!checksOnSave() || running || document.uri.scheme !== "file") return;
      const folder = folderOf(document.uri.fsPath, folders());
      if (folder) afterSave.request(folder);
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (!event.affectsConfiguration("codekavach.checkOnSave") || checksOnSave()) return;
      afterSave.dispose();
      checks.clear();
      unchecked = undefined;
      publish();
    }),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      for (const folder of scans.keys()) if (!folders().includes(folder)) scans.delete(folder);
      for (const folder of checks.keys()) {
        if (folders().includes(folder)) continue;
        afterSave.cancel(folder);
        checks.delete(folder);
      }
      showStored();
    }),
  );
  showStored();
}

export function deactivate(): void {}
