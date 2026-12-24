import * as vscode from "vscode";
import type { Finding } from "./findings.ts";
import { findingHtml } from "./html.ts";

let panel: vscode.WebviewPanel | undefined;

export function showFinding(f: Finding): void {
  if (!panel) {
    panel = vscode.window.createWebviewPanel("codekavachFinding", "CodeKavach finding", vscode.ViewColumn.Beside, {
      enableScripts: false,
    });
    panel.onDidDispose(() => (panel = undefined));
  }
  panel.title = `${f.severity.toUpperCase()}: ${f.title.slice(0, 40)}`;
  panel.webview.html = findingHtml(f);
  panel.reveal(vscode.ViewColumn.Beside, true);
}
