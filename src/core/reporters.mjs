import { TOOL_NAME, TOOL_VERSION } from './engine.mjs';
import { RULE_MAP } from './rules/index.mjs';
import { escapeCsvCell } from './utils.mjs';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const INFORMATION_URI = 'https://github.com/datadock-labs/ai-agent-safety-rail';

function toSarifLevel(severity) {
  if (severity === 'error') return 'error';
  if (severity === 'warning') return 'warning';
  return 'note';
}

export function formatJson(result) {
  const payload = {
    tool: result.tool || TOOL_NAME,
    version: result.version || TOOL_VERSION,
    digest: result.digest,
    summary: result.summary,
    ...(result.decision ? { decision: result.decision } : {}),
    ...(result.safeAlternatives ? { safeAlternatives: result.safeAlternatives } : {}),
    findings: (result.findings || []).map((f) => ({
      column: f.column || 1,
      evidence: f.evidence || '',
      family: f.family || '',
      file: f.file || '',
      line: f.line || 1,
      message: f.message || '',
      recommendation: f.recommendation || '',
      ruleId: f.ruleId,
      severity: f.severity,
      title: f.title || f.ruleId,
    })),
  };
  return JSON.stringify(payload, null, 2) + '\n';
}

export function formatSarif(result) {
  const findings = result.findings || [];
  const usedRuleIds = Array.from(new Set(findings.map((f) => f.ruleId))).sort();

  const rules = usedRuleIds.map((ruleId) => {
    const meta = RULE_MAP.get(ruleId);
    return {
      id: ruleId,
      name: ruleId,
      shortDescription: {
        text: meta?.title || ruleId,
      },
      fullDescription: {
        text: meta?.description || meta?.title || ruleId,
      },
      help: {
        text: meta?.recommendation || 'Review and remediate the finding.',
      },
      defaultConfiguration: {
        level: toSarifLevel(meta?.defaultSeverity || 'warning'),
      },
    };
  });

  const sarifResults = findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: {
      text: f.message,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: String(f.file || 'unknown').replace(/\\/g, '/'),
          },
          region: {
            startLine: Math.max(1, Number(f.line) || 1),
            startColumn: Math.max(1, Number(f.column) || 1),
          },
        },
      },
    ],
    properties: {
      family: f.family || '',
      evidence: f.evidence || '',
      recommendation: f.recommendation || '',
    },
  }));

  const doc = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: result.tool || TOOL_NAME,
            version: result.version || TOOL_VERSION,
            informationUri: INFORMATION_URI,
            rules,
          },
        },
        results: sarifResults,
        properties: {
          digest: result.digest,
          externalEgress: false,
          piiCollected: false,
          summary: result.summary,
        },
      },
    ],
  };

  return JSON.stringify(doc, null, 2) + '\n';
}

export function formatMarkdown(result) {
  const s = result.summary || {};
  const findings = result.findings || [];
  const lines = [
    `# DataDock AI-Agent Safety Rail Report`,
    '',
    `- **Status:** ${s.status || 'PASS'}`,
    `- **Errors:** ${s.errors ?? 0}`,
    `- **Warnings:** ${s.warnings ?? 0}`,
    `- **Files Scanned:** ${s.filesScanned ?? 0}`,
    `- **External Egress:** \`false\``,
    `- **PII Collected:** \`false\``,
    `- **SHA-256 Digest:** \`${result.digest || ''}\``,
  ];

  if (result.decision) {
    lines.push(`- **Decision:** \`${result.decision}\``);
  }

  lines.push('');

  if (findings.length === 0) {
    lines.push('No policy violations detected.');
  } else {
    lines.push('| Severity | Rule | Location | Message |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of findings) {
      const loc = `${String(f.file || '').replace(/\|/g, '\\|')}:${f.line || 1}`;
      const msg = String(f.message || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${loc}\` | ${msg} |`);
    }
  }

  if (Array.isArray(result.safeAlternatives) && result.safeAlternatives.length > 0) {
    lines.push('', '## Safe Alternatives', '');
    for (const alt of result.safeAlternatives) {
      lines.push(`- ${alt}`);
    }
  }

  return lines.join('\n') + '\n';
}

export function formatCsv(result) {
  const headers = [
    'severity',
    'ruleId',
    'family',
    'file',
    'line',
    'column',
    'message',
    'evidence',
    'recommendation',
  ];
  const rows = [headers.join(',')];
  for (const f of result.findings || []) {
    rows.push(
      [
        f.severity,
        f.ruleId,
        f.family || '',
        f.file || '',
        f.line || 1,
        f.column || 1,
        f.message || '',
        f.evidence || '',
        f.recommendation || '',
      ]
        .map(escapeCsvCell)
        .join(','),
    );
  }
  return rows.join('\n') + '\n';
}

export function formatReport(result, format = 'json') {
  const normalized = String(format || 'json').trim().toLowerCase();
  switch (normalized) {
    case 'json':
      return formatJson(result);
    case 'sarif':
      return formatSarif(result);
    case 'markdown':
    case 'md':
      return formatMarkdown(result);
    case 'csv':
      return formatCsv(result);
    default:
      throw new Error(
        `Unsupported report format '${format}'. Expected one of: json, sarif, markdown, csv.`,
      );
  }
}
