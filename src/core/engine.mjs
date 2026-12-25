import fs from 'node:fs';
import path from 'node:path';
import { getEffectiveSeverity, resolveConfig, shouldFailGate } from './config.mjs';
import { evaluateFileWrite, evaluateShellCommand } from './rules/agentRail.mjs';
import { scanIac } from './rules/iac.mjs';
import { listRulesWithConfig } from './rules/index.mjs';
import { scanSbom } from './rules/sbom.mjs';
import { scanSecrets } from './rules/secrets.mjs';
import { scanSql } from './rules/sql.mjs';
import {
  canonicalStringify,
  isBinaryBuffer,
  isPathIgnored,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.mjs';

export const TOOL_NAME = 'datadock-ai-safety-rail';
export const TOOL_VERSION = '1.0.0';
const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB deterministic limit per file

function applyPolicyFilters(rawFindings, config) {
  const active = [];
  for (const finding of rawFindings) {
    const effective = getEffectiveSeverity(finding.ruleId, finding.severity, config);
    if (effective === 'off') continue;
    active.push({
      ...finding,
      severity: effective,
    });
  }
  return sortFindings(active);
}

function buildDigest(findings, scopeLabel, filesScanned) {
  const canonicalPayload = canonicalStringify({
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    scope: scopeLabel,
    filesScanned,
    findings: findings.map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      file: f.file,
      line: f.line,
      column: f.column,
      message: f.message,
    })),
  });
  return sha256Hex(canonicalPayload);
}

function buildSummary(findings, filesScanned, config, extras = {}) {
  let errors = 0;
  let warnings = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
  }
  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: config.failOn,
    strict: config.strict,
  });

  return {
    status: failed ? 'FAIL' : warnings > 0 ? 'WARN' : 'PASS',
    failed,
    errors,
    warnings,
    totalFindings: findings.length,
    filesScanned,
    failOn: config.failOn,
    strict: config.strict,
    externalEgress: false,
    piiCollected: false,
    ...extras,
  };
}

export function scanText(filePath, content, opts = {}) {
  const config = opts.config || resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || {},
  });

  const normalizedPath = toPosixPath(filePath || 'untitled.txt');
  const normalizedContent = normalizeLineEndings(content ?? '');

  if (isPathIgnored(normalizedPath, config.ignorePaths)) {
    const digest = buildDigest([], normalizedPath, 0);
    return {
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      scope: normalizedPath,
      findings: [],
      digest,
      summary: buildSummary([], 0, config, { ignored: true }),
    };
  }

  const rawFindings = [
    ...scanSecrets(normalizedPath, normalizedContent),
    ...scanSql(normalizedPath, normalizedContent),
    ...scanIac(normalizedPath, normalizedContent),
    ...scanSbom(normalizedPath, normalizedContent, config),
  ];

  const findings = applyPolicyFilters(rawFindings, config);
  const digest = buildDigest(findings, normalizedPath, 1);

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    scope: normalizedPath,
    findings,
    digest,
    summary: buildSummary(findings, 1, config),
  };
}

function collectWorkspaceFiles(rootDir, config) {
  const files = [];

  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPath = toPosixPath(path.relative(rootDir, fullPath));
      if (!relPath || isPathIgnored(relPath, config.ignorePaths)) {
        continue;
      }
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        files.push({ fullPath, relPath });
      }
    }
  };

  walk(rootDir);
  return files;
}

export function scanWorkspace(dir, opts = {}) {
  const rootDir = path.resolve(dir || process.cwd());
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Workspace directory not found: ${rootDir}`);
  }

  const config = opts.config || resolveConfig({
    rootDir,
    configPath: opts.configPath || '',
    overrides: opts.overrides || {},
  });

  const fileEntries = collectWorkspaceFiles(rootDir, config);
  const rawFindings = [];
  let filesScanned = 0;

  for (const { fullPath, relPath } of fileEntries) {
    let stat;
    try {
      stat = fs.statSync(fullPath);
    } catch {
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) continue;

    let buf;
    try {
      buf = fs.readFileSync(fullPath);
    } catch {
      continue;
    }
    if (isBinaryBuffer(buf)) continue;

    filesScanned += 1;
    const text = normalizeLineEndings(buf.toString('utf8').replace(/^\uFEFF/, ''));

    rawFindings.push(
      ...scanSecrets(relPath, text),
      ...scanSql(relPath, text),
      ...scanIac(relPath, text),
      ...scanSbom(relPath, text, config),
    );
  }

  // Optional blast-radius policy checks when change metrics are supplied
  if (Number.isFinite(opts.changedFiles) && opts.changedFiles > config.maxFilesPerChange) {
    rawFindings.push({
      ruleId: 'POLICY_MAX_FILES_EXCEEDED',
      family: 'policy',
      severity: 'warning',
      title: 'Change exceeds maxFilesPerChange limit',
      message: `Changed file count (${opts.changedFiles}) exceeds policy maxFilesPerChange (${config.maxFilesPerChange}).`,
      file: '<workspace>',
      line: 1,
      column: 1,
      evidence: `${opts.changedFiles} > ${config.maxFilesPerChange}`,
      recommendation: 'Split large changes into smaller, focused pull requests.',
    });
  }

  if (Number.isFinite(opts.addedLines) && opts.addedLines > config.maxAddedLines) {
    rawFindings.push({
      ruleId: 'POLICY_MAX_LINES_EXCEEDED',
      family: 'policy',
      severity: 'warning',
      title: 'Change exceeds maxAddedLines limit',
      message: `Added lines (${opts.addedLines}) exceed policy maxAddedLines (${config.maxAddedLines}).`,
      file: '<workspace>',
      line: 1,
      column: 1,
      evidence: `${opts.addedLines} > ${config.maxAddedLines}`,
      recommendation: 'Reduce change blast radius by splitting edits into reviewable increments.',
    });
  }

  const findings = applyPolicyFilters(rawFindings, config);
  const digest = buildDigest(findings, toPosixPath(path.basename(rootDir) || '.'), filesScanned);

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    rootDir,
    configSource: config.configSource || null,
    findings,
    digest,
    summary: buildSummary(findings, filesScanned, config),
  };
}

export function checkAgentCommand(command, opts = {}) {
  const config = opts.config || resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || {},
  });

  const result = evaluateShellCommand(command, config);
  const findings = sortFindings(result.findings);
  const digest = buildDigest(findings, '<shell-command>', 0);

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    command: result.command,
    decision: result.decision,
    blocked: result.blocked,
    findings,
    safeAlternatives: result.safeAlternatives,
    digest,
    summary: buildSummary(findings, 0, config, { decision: result.decision }),
  };
}

export function checkAgentWrite(filePath, content = '', opts = {}) {
  const config = opts.config || resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || {},
  });

  const normalizedPath = toPosixPath(filePath || 'untitled.txt');
  const writeEval = evaluateFileWrite(normalizedPath, content, config);
  const textScan = scanText(normalizedPath, content, { config });

  const combined = sortFindings([...writeEval.findings, ...textScan.findings]);
  const hasError = combined.some((f) => f.severity === 'error');
  const hasWarning = combined.some((f) => f.severity === 'warning');
  const decision = hasError
    ? 'BLOCK'
    : hasWarning
      ? config.strict || config.failOn === 'warning'
        ? 'BLOCK'
        : 'WARN'
      : 'ALLOW';

  const digest = buildDigest(combined, normalizedPath, 1);

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    file: normalizedPath,
    decision,
    blocked: decision === 'BLOCK',
    findings: combined,
    digest,
    summary: buildSummary(combined, 1, config, { decision }),
  };
}

export function getPolicyOverview(opts = {}) {
  const config = opts.config || resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || {},
  });

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    piiCollected: false,
    config: {
      failOn: config.failOn,
      strict: config.strict,
      ignorePaths: config.ignorePaths,
      disableRules: config.disableRules,
      denyLicenses: config.denyLicenses,
      maxFilesPerChange: config.maxFilesPerChange,
      maxAddedLines: config.maxAddedLines,
      ruleSeverities: config.ruleSeverities,
      configSource: config.configSource || null,
    },
    rules: listRulesWithConfig(config),
  };
}
