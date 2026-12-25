'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

let defaultVscode = null;
try {
  defaultVscode = require('vscode');
} catch {
  // Loaded outside VS Code host (e.g. Node unit tests).
}

const CORE_DIR = path.resolve(__dirname, '..', 'src', 'core');
const MCP_SERVER_PATH = path.resolve(__dirname, '..', 'bin', 'mcp-server.mjs');
let coreModulesPromise = null;

async function loadCore() {
  if (!coreModulesPromise) {
    coreModulesPromise = Promise.all([
      import(pathToFileURL(path.join(CORE_DIR, 'engine.mjs')).href),
      import(pathToFileURL(path.join(CORE_DIR, 'reporters.mjs')).href),
    ]).then(([engine, reporters]) => ({ engine, reporters }));
  }
  return coreModulesPromise;
}

function buildMcpClientConfig(workspaceRoot = '') {
  const args = [MCP_SERVER_PATH];
  if (workspaceRoot) {
    args.push('--root', workspaceRoot);
  }
  return {
    mcpServers: {
      'datadock-ai-safety-rail': {
        command: 'node',
        args,
      },
    },
  };
}

function createExtension(vscode) {
  let diagnostics = null;
  let statusBar = null;
  let outputChannel = null;

  function getSettings() {
    const cfg = vscode.workspace.getConfiguration('datadockSafetyRail');
    return {
      scanOnSave: cfg.get('scanOnSave', true),
      failOn: cfg.get('failOn', 'error'),
      configPath: cfg.get('configPath', '.datadock-policy.json'),
    };
  }

  function getWorkspaceRoot(preferredUri) {
    if (preferredUri && vscode.workspace.getWorkspaceFolder) {
      const folder = vscode.workspace.getWorkspaceFolder(preferredUri);
      if (folder?.uri?.fsPath) return folder.uri.fsPath;
    }
    const first = vscode.workspace.workspaceFolders?.[0];
    return first?.uri?.fsPath || '';
  }

  function resolveOptionalConfigPath(workspaceRoot, configPath) {
    if (!configPath) return '';
    const candidate = path.isAbsolute(configPath)
      ? configPath
      : workspaceRoot
        ? path.join(workspaceRoot, configPath)
        : configPath;
    return fs.existsSync(candidate) ? candidate : '';
  }

  function toVsCodeSeverity(severity) {
    const sev = vscode.DiagnosticSeverity;
    if (severity === 'error') return sev.Error;
    if (severity === 'warning') return sev.Warning;
    return sev.Information;
  }

  function toDiagnostic(finding) {
    const line = Math.max(0, (Number(finding.line) || 1) - 1);
    const col = Math.max(0, (Number(finding.column) || 1) - 1);
    const range = new vscode.Range(line, col, line, col + 1);
    const diag = new vscode.Diagnostic(range, finding.message, toVsCodeSeverity(finding.severity));
    diag.source = 'datadock-ai-safety-rail';
    diag.code = finding.ruleId;
    return diag;
  }

  function updateStatusBar(errorCount, warningCount) {
    if (!statusBar) return;
    const total = errorCount + warningCount;
    if (total === 0) {
      statusBar.text = '$(shield) Safety Rail: OK';
      statusBar.tooltip = 'DataDock AI-Agent Safety Rail: 0 issues detected (zero egress).';
    } else {
      statusBar.text = `$(shield) Safety Rail: ${total} ${total === 1 ? 'issue' : 'issues'}`;
      statusBar.tooltip = `${errorCount} error(s), ${warningCount} warning(s) detected by DataDock Safety Rail.`;
    }
    statusBar.show();
  }

  function logLine(message) {
    if (outputChannel) {
      outputChannel.appendLine(`[Safety Rail] ${message}`);
    }
  }

  async function scanDocument(document) {
    if (!document || document.uri?.scheme !== 'file') return null;
    const { engine } = await loadCore();
    const settings = getSettings();
    const workspaceRoot = getWorkspaceRoot(document.uri);
    const filePath = document.uri.fsPath;
    const relPath = workspaceRoot
      ? path.relative(workspaceRoot, filePath).replace(/\\/g, '/')
      : path.basename(filePath);
    const configPath = resolveOptionalConfigPath(workspaceRoot, settings.configPath);

    const result = engine.checkAgentWrite(relPath, document.getText(), {
      rootDir: workspaceRoot || path.dirname(filePath),
      configPath,
      overrides: { failOn: settings.failOn },
    });

    const list = result.findings.map(toDiagnostic);
    diagnostics.set(document.uri, list);
    updateStatusBar(result.summary.errors, result.summary.warnings);
    logLine(`Scanned ${relPath}: ${result.summary.status} (${result.summary.totalFindings} finding(s))`);
    return result;
  }

  async function scanWorkspaceCommand() {
    const workspaceRoot = getWorkspaceRoot();
    if (!workspaceRoot) {
      vscode.window.showWarningMessage('Open a workspace folder before running Safety Rail scan.');
      return null;
    }

    const { engine } = await loadCore();
    const settings = getSettings();
    const configPath = resolveOptionalConfigPath(workspaceRoot, settings.configPath);

    const result = engine.scanWorkspace(workspaceRoot, {
      configPath,
      overrides: { failOn: settings.failOn },
    });

    diagnostics.clear();
    const grouped = new Map();
    for (const finding of result.findings) {
      if (!finding.file || finding.file.startsWith('<')) continue;
      const absPath = path.resolve(workspaceRoot, finding.file);
      const uri = vscode.Uri.file(absPath);
      const key = uri.toString();
      if (!grouped.has(key)) grouped.set(key, { uri, items: [] });
      grouped.get(key).items.push(toDiagnostic(finding));
    }
    for (const entry of grouped.values()) {
      diagnostics.set(entry.uri, entry.items);
    }

    updateStatusBar(result.summary.errors, result.summary.warnings);
    const msg = `Safety Rail: ${result.summary.status} — ${result.summary.errors} error(s), ${result.summary.warnings} warning(s) across ${result.summary.filesScanned} file(s).`;
    logLine(msg);
    if (result.summary.failed) {
      vscode.window.showWarningMessage(msg);
    } else {
      vscode.window.showInformationMessage(msg);
    }
    return result;
  }

  async function scanActiveFileCommand() {
    const editor = vscode.window.activeTextEditor;
    if (!editor?.document) {
      vscode.window.showInformationMessage('Open a file to scan with Safety Rail.');
      return null;
    }
    const result = await scanDocument(editor.document);
    if (result) {
      vscode.window.showInformationMessage(
        `Safety Rail (${path.basename(editor.document.uri.fsPath)}): ${result.decision} (${result.summary.totalFindings} finding(s)).`,
      );
    }
    return result;
  }

  async function checkShellCommand() {
    const input = await vscode.window.showInputBox({
      prompt: 'Enter a shell command to evaluate against the AI-Agent Safety Rail',
      placeHolder: 'e.g. git push --force origin main',
      ignoreFocusOut: true,
    });
    if (!input) return null;

    const { engine } = await loadCore();
    const settings = getSettings();
    const workspaceRoot = getWorkspaceRoot();
    const configPath = resolveOptionalConfigPath(workspaceRoot, settings.configPath);
    const result = engine.checkAgentCommand(input, {
      rootDir: workspaceRoot || process.cwd(),
      configPath,
    });

    const summary = `Safety Rail decision: ${result.decision} (${result.findings.length} rule match(es)).`;
    logLine(`${summary} Command: ${input}`);
    if (result.blocked) {
      vscode.window.showErrorMessage(
        `${summary} ${result.safeAlternatives[0] || ''}`.trim(),
      );
    } else if (result.decision === 'WARN') {
      vscode.window.showWarningMessage(summary);
    } else {
      vscode.window.showInformationMessage(summary);
    }
    return result;
  }

  async function exportSarifCommand() {
    const workspaceRoot = getWorkspaceRoot();
    if (!workspaceRoot) {
      vscode.window.showWarningMessage('Open a workspace folder before exporting SARIF.');
      return null;
    }

    const { engine, reporters } = await loadCore();
    const settings = getSettings();
    const configPath = resolveOptionalConfigPath(workspaceRoot, settings.configPath);
    const result = engine.scanWorkspace(workspaceRoot, {
      configPath,
      overrides: { failOn: settings.failOn },
    });

    const sarif = reporters.formatSarif(result);
    const outPath = path.join(workspaceRoot, 'datadock-safety-rail.sarif');
    fs.writeFileSync(outPath, sarif, 'utf8');
    logLine(`Exported SARIF 2.1.0 report to ${outPath}`);
    vscode.window.showInformationMessage(`Safety Rail: Exported SARIF 2.1.0 to ${outPath}`);
    return outPath;
  }

  async function copyMcpConfigCommand() {
    const workspaceRoot = getWorkspaceRoot();
    const snippet = JSON.stringify(buildMcpClientConfig(workspaceRoot), null, 2) + '\n';
    await vscode.env.clipboard.writeText(snippet);
    logLine('Copied MCP server configuration JSON to clipboard.');
    vscode.window.showInformationMessage(
      'Safety Rail: Copied MCP server JSON config (stdio, zero egress) to clipboard.',
    );
    return snippet;
  }

  function activate(context) {
    diagnostics = vscode.languages.createDiagnosticCollection('datadock-safety-rail');
    outputChannel = vscode.window.createOutputChannel('DataDock Safety Rail');
    statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBar.command = 'datadockSafetyRail.scanWorkspace';
    updateStatusBar(0, 0);

    context.subscriptions.push(
      diagnostics,
      outputChannel,
      statusBar,
      vscode.commands.registerCommand('datadockSafetyRail.scanWorkspace', scanWorkspaceCommand),
      vscode.commands.registerCommand('datadockSafetyRail.scanActiveFile', scanActiveFileCommand),
      vscode.commands.registerCommand('datadockSafetyRail.checkShellCommand', checkShellCommand),
      vscode.commands.registerCommand('datadockSafetyRail.exportSarif', exportSarifCommand),
      vscode.commands.registerCommand('datadockSafetyRail.copyMcpConfig', copyMcpConfigCommand),
      vscode.workspace.onDidSaveTextDocument(async (doc) => {
        if (getSettings().scanOnSave) {
          await scanDocument(doc);
        }
      }),
    );

    logLine('Activated local AI-Agent Safety Rail (externalEgress=false, piiCollected=false).');
  }

  function deactivate() {
    if (diagnostics) diagnostics.dispose();
    if (statusBar) statusBar.dispose();
    if (outputChannel) outputChannel.dispose();
  }

  return {
    activate,
    deactivate,
    scanDocument,
    scanWorkspaceCommand,
    scanActiveFileCommand,
    checkShellCommand,
    exportSarifCommand,
    copyMcpConfigCommand,
  };
}

const defaultInstance = defaultVscode ? createExtension(defaultVscode) : null;

module.exports = {
  activate: (context) => {
    if (!defaultInstance) {
      throw new Error('VS Code API is unavailable.');
    }
    return defaultInstance.activate(context);
  },
  deactivate: () => {
    if (defaultInstance) {
      return defaultInstance.deactivate();
    }
  },
  createExtension,
  buildMcpClientConfig,
};
