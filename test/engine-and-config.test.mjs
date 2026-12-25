import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ConfigError, resolveConfig } from '../src/core/config.mjs';
import {
  checkAgentCommand,
  checkAgentWrite,
  getPolicyOverview,
  scanText,
  scanWorkspace,
} from '../src/core/engine.mjs';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dd-safety-rail-'));
}

describe('config and engine', () => {
  it('loads default config when .datadock-policy.json is absent', () => {
    const dir = makeTempDir();
    try {
      const cfg = resolveConfig({ rootDir: dir });
      assert.equal(cfg.failOn, 'error');
      assert.equal(cfg.strict, false);
      assert.equal(cfg.maxFilesPerChange, 30);
      assert.equal(cfg.maxAddedLines, 1200);
      assert.ok(cfg.denyLicenses.includes('GPL'));
      assert.equal(cfg.configSource, null);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('loads and validates .datadock-policy.json with overrides', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(dir, '.datadock-policy.json'),
        JSON.stringify({
          failOn: 'warning',
          strict: true,
          ignorePaths: ['generated'],
          disableRules: ['sql_grant_all'],
          denyLicenses: ['AGPL-3.0'],
          maxFilesPerChange: 10,
          maxAddedLines: 250,
          ruleSeverities: { IAC_DOCKER_LATEST_TAG: 'error' },
        }),
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: dir });
      assert.equal(cfg.failOn, 'warning');
      assert.equal(cfg.strict, true);
      assert.ok(cfg.ignorePaths.includes('generated'));
      assert.ok(cfg.disableRules.includes('SQL_GRANT_ALL'));
      assert.deepEqual(cfg.denyLicenses, ['AGPL-3.0']);
      assert.equal(cfg.maxFilesPerChange, 10);
      assert.equal(cfg.maxAddedLines, 250);
      assert.equal(cfg.ruleSeverities.IAC_DOCKER_LATEST_TAG, 'error');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, negative thresholds, or bad JSON', () => {
    const dir = makeTempDir();
    try {
      assert.throws(
        () => resolveConfig({ rootDir: dir, overrides: { failOn: 'critical' } }),
        ConfigError,
      );
      assert.throws(
        () => resolveConfig({ rootDir: dir, overrides: { maxFilesPerChange: -1 } }),
        ConfigError,
      );
      const badPath = path.join(dir, 'bad.json');
      fs.writeFileSync(badPath, '{not json', 'utf8');
      assert.throws(() => resolveConfig({ rootDir: dir, configPath: badPath }), ConfigError);
      assert.throws(
        () => resolveConfig({ rootDir: dir, configPath: path.join(dir, 'missing.json') }),
        ConfigError,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('scans workspace deterministically with identical SHA-256 digest across runs', () => {
    const dir = makeTempDir();
    try {
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'node_modules', 'ignored'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'src', 'bad.sql'),
        'DROP TABLE legacy;\nDELETE FROM sessions;\n',
        'utf8',
      );
      fs.writeFileSync(
        path.join(dir, 'node_modules', 'ignored', 'bad.sql'),
        'DROP TABLE ignored_table;\n',
        'utf8',
      );
      fs.writeFileSync(path.join(dir, 'src', 'ok.js'), 'export const x = 1;\n', 'utf8');

      const r1 = scanWorkspace(dir);
      const r2 = scanWorkspace(dir);

      assert.equal(r1.summary.status, 'FAIL');
      assert.equal(r1.summary.errors, 2);
      assert.equal(r1.summary.filesScanned, 2);
      assert.equal(r1.summary.externalEgress, false);
      assert.equal(r1.summary.piiCollected, false);
      assert.equal(r1.digest, r2.digest);
      assert.deepEqual(r1.findings, r2.findings);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces maxFilesPerChange and maxAddedLines warnings when metrics supplied', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'index.js'), 'export const ok = true;\n', 'utf8');
      const res = scanWorkspace(dir, {
        changedFiles: 50,
        addedLines: 2500,
        overrides: { maxFilesPerChange: 10, maxAddedLines: 500, failOn: 'warning' },
      });
      assert.equal(res.summary.status, 'FAIL');
      assert.ok(res.findings.some((f) => f.ruleId === 'POLICY_MAX_FILES_EXCEEDED'));
      assert.ok(res.findings.some((f) => f.ruleId === 'POLICY_MAX_LINES_EXCEEDED'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('respects disableRules and ignorePaths during scanText', () => {
    const res = scanText('vendor/legacy.sql', 'DROP TABLE old;', {
      overrides: { ignorePaths: ['vendor'] },
    });
    assert.equal(res.summary.status, 'PASS');
    assert.equal(res.summary.ignored, true);

    const resDisabled = scanText('m.sql', 'DROP TABLE old;', {
      overrides: { disableRules: ['SQL_DROP_OBJECT'] },
    });
    assert.equal(resDisabled.findings.length, 0);
  });

  it('checkAgentWrite combines sensitive path and content scanning', () => {
    const synthKey = 'AKIA' + 'ABCDEFGH12345678';
    const res = checkAgentWrite('.env', `AWS_ACCESS_KEY_ID=${synthKey}`);
    assert.equal(res.decision, 'BLOCK');
    assert.ok(res.findings.some((f) => f.ruleId === 'AGENT_SENSITIVE_FILE_WRITE'));
    assert.ok(res.findings.some((f) => f.ruleId === 'SEC_AWS_ACCESS_KEY'));
    assert.ok(!JSON.stringify(res).includes(synthKey));
  });

  it('checkAgentCommand honors rule disablement and returns safe alternatives', () => {
    const blocked = checkAgentCommand('git reset --hard');
    assert.equal(blocked.decision, 'BLOCK');
    assert.ok(blocked.safeAlternatives.length >= 1);

    const disabled = checkAgentCommand('git reset --hard', {
      overrides: { disableRules: ['AGENT_FORCE_PUSH_OR_RESET'] },
    });
    assert.equal(disabled.decision, 'ALLOW');
  });

  it('getPolicyOverview lists all active rule families with effective severities', () => {
    const overview = getPolicyOverview();
    assert.equal(overview.externalEgress, false);
    assert.equal(overview.piiCollected, false);
    const families = new Set(overview.rules.map((r) => r.family));
    for (const fam of ['secrets', 'sql', 'iac', 'sbom', 'agentRail', 'policy']) {
      assert.ok(families.has(fam), `Missing rule family: ${fam}`);
    }
  });
});
