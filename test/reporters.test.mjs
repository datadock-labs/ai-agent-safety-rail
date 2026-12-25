import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { formatCsv, formatJson, formatMarkdown, formatReport, formatSarif } from '../src/core/reporters.mjs';

const SAMPLE_RESULT = {
  tool: 'datadock-ai-safety-rail',
  version: '1.0.0',
  digest: 'a'.repeat(64),
  decision: 'BLOCK',
  safeAlternatives: ['Use a feature branch instead.'],
  summary: {
    status: 'FAIL',
    failed: true,
    errors: 1,
    warnings: 1,
    totalFindings: 2,
    filesScanned: 3,
    externalEgress: false,
    piiCollected: false,
  },
  findings: [
    {
      ruleId: 'SQL_DROP_OBJECT',
      family: 'sql',
      severity: 'error',
      title: 'Destructive DROP',
      message: '=cmd|"/C calc"!A0 dropped table',
      file: 'db/001.sql',
      line: 5,
      column: 1,
      evidence: 'DROP TABLE users',
      recommendation: '+review before running',
    },
    {
      ruleId: 'IAC_DOCKER_LATEST_TAG',
      family: 'iac',
      severity: 'warning',
      title: 'Latest tag',
      message: '@base image unpinned, needs "tag"',
      file: 'Dockerfile',
      line: 1,
      column: 1,
      evidence: '-FROM node:latest',
      recommendation: 'Pin image digest',
    },
  ],
};

describe('reporters', () => {
  it('formats canonical JSON with zero egress flags and digest', () => {
    const out = formatJson(SAMPLE_RESULT);
    const parsed = JSON.parse(out);
    assert.equal(parsed.tool, 'datadock-ai-safety-rail');
    assert.equal(parsed.digest, 'a'.repeat(64));
    assert.equal(parsed.summary.externalEgress, false);
    assert.equal(parsed.findings.length, 2);
  });

  it('formats valid SARIF 2.1.0 with rules and physical locations', () => {
    const out = formatSarif(SAMPLE_RESULT);
    const sarif = JSON.parse(out);
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.$schema.includes('sarif-2.1.0'));
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(
      sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
      'db/001.sql',
    );
    assert.equal(
      sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine,
      5,
    );
    assert.equal(sarif.runs[0].properties.externalEgress, false);
  });

  it('formats Markdown summary with table and safe alternatives', () => {
    const md = formatMarkdown(SAMPLE_RESULT);
    assert.ok(md.includes('**Status:** FAIL'));
    assert.ok(md.includes('SQL_DROP_OBJECT'));
    assert.ok(md.includes('## Safe Alternatives'));
    assert.ok(md.includes('`false`'));
  });

  it('formats formula-safe RFC 4180 CSV neutralizing = + - @ prefixes', () => {
    const csv = formatCsv(SAMPLE_RESULT);
    const lines = csv.trim().split('\n');
    assert.equal(lines.length, 3);
    assert.ok(lines[0].startsWith('severity,ruleId,family'));
    assert.ok(lines[1].includes("'=cmd|"));
    assert.ok(lines[1].includes("'+review before running"));
    assert.ok(lines[2].includes("'@base image unpinned"));
    assert.ok(lines[2].includes("'-FROM node:latest"));
  });

  it('dispatches via formatReport and rejects unknown format', () => {
    assert.ok(formatReport(SAMPLE_RESULT, 'md').includes('# DataDock'));
    assert.throws(() => formatReport(SAMPLE_RESULT, 'xml'), /Unsupported report format/);
  });
});
