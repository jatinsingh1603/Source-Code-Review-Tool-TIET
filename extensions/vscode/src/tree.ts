import * as path from "path";
import * as vscode from "vscode";
import type { Finding, ScanData, Severity } from "./findings.ts";
import { levelOf } from "./problems.ts";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

type Node =
  | { kind: "folder"; folder: string; data: ScanData }
  | { kind: "severity"; severity: Severity; items: Finding[] }
  | { kind: "finding"; finding: Finding };

/** The findings by severity; with several scanned folders, by folder first. */
export class FindingsTree implements vscode.TreeDataProvider<Node> {
  private emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private scans: ReadonlyMap<string, ScanData> = new Map();

  set(scans: ReadonlyMap<string, ScanData>): void {
    this.scans = scans;
    this.emitter.fire();
  }

  getChildren(node?: Node): Node[] {
    if (!node) {
      const folders = [...this.scans].map(([folder, data]) => ({ kind: "folder" as const, folder, data }));
      return folders.length === 1 ? severities(folders[0].data) : folders;
    }
    if (node.kind === "folder") return severities(node.data);
    return node.kind === "severity" ? node.items.map((finding) => ({ kind: "finding" as const, finding })) : [];
  }

  getTreeItem(node: Node): vscode.TreeItem {
    if (node.kind === "folder") {
      const item = new vscode.TreeItem(path.basename(node.folder), vscode.TreeItemCollapsibleState.Expanded);
      item.description = String(node.data.summary.findings_total);
      item.tooltip = node.folder;
      item.iconPath = vscode.ThemeIcon.Folder;
      return item;
    }
    if (node.kind === "severity") {
      const item = new vscode.TreeItem(`${node.severity} (${node.items.length})`, vscode.TreeItemCollapsibleState.Expanded);
      const level = levelOf(node.severity);
      item.iconPath = new vscode.ThemeIcon(level === "information" ? "info" : level);
      return item;
    }
    const f = node.finding;
    const loc = f.locations[0];
    const item = new vscode.TreeItem(f.title, vscode.TreeItemCollapsibleState.None);
    item.description = loc ? `${path.basename(loc.path)}:${loc.start_line}` : "";
    item.tooltip = `${f.severity}: ${f.title}${loc ? `\n${loc.path}:${loc.start_line}` : ""}`;
    item.command = { command: "codekavach.showFinding", title: "Show", arguments: [f] };
    return item;
  }
}

function severities(data: ScanData): Node[] {
  return ORDER.map((severity) => ({
    kind: "severity" as const,
    severity,
    items: data.findings.filter((f) => f.severity === severity),
  })).filter((n) => n.items.length > 0);
}
