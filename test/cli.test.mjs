import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(__dirname, '..', 'bin', 'safety-rail.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [CLI_BIN, ...args], {
    encoding: 'utf8',
  });
}

describe('standalone CLI', () => {
  it('supports --help and --version with exit code 0', () => {
    const help = runCli(['--help']);
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('safety-rail scan'));

    const ver = runCli(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');
  });

  it('returns exit code 0 for clean workspace and supports json/sarif/markdown/csv', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dd-cli-clean-'));
    try {
      fs.writeFileSync(path.join(dir, 'ok.js'), 'export const a = 1;\n', 'utf8');
      for (const fmt of ['json', 'sarif', 'markdown', 'csv']) {
        const res = runCli(['scan', dir, '--format', fmt]);
        assert.equal(res.status, 0, `Expected exit 0 for ${fmt}: ${res.stderr}`);
        assert.ok(res.stdout.length > 0);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('returns exit code 1 when policy violation detected', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dd-cli-fail-'));
    try {
      fs.writeFileSync(path.join(dir, 'bad.sql'), 'DROP TABLE accounts;\n', 'utf8');
      const res = runCli(['scan', dir, '--format', 'sarif', '--fail-on', 'error']);
      assert.equal(res.status, 1);
      const sarif = JSON.parse(res.stdout);
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results[0].ruleId, 'SQL_DROP_OBJECT');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('check-cmd returns 0 for safe command and 1 for blocked command', () => {
    const safe = runCli(['check-cmd', 'npm test', '--json']);
    assert.equal(safe.status, 0);
    assert.equal(JSON.parse(safe.stdout).decision, 'ALLOW');

    const bad = runCli(['check-cmd', 'git push --force origin main', '--json']);
    assert.equal(bad.status, 1);
    assert.equal(JSON.parse(bad.stdout).decision, 'BLOCK');
  });

  it('rules command outputs active rules in JSON and Markdown', () => {
    const j = runCli(['rules', '--json']);
    assert.equal(j.status, 0);
    assert.ok(JSON.parse(j.stdout).rules.length >= 25);

    const m = runCli(['rules']);
    assert.equal(m.status, 0);
    assert.ok(m.stdout.includes('AGENT_DESTRUCTIVE_RM'));
  });

  it('returns exit code 2 on unknown command, missing config, or invalid format', () => {
    assert.equal(runCli(['unknown']).status, 2);
    assert.equal(runCli(['check-cmd']).status, 2);
    assert.equal(runCli(['scan', '.', '--config', 'does-not-exist.json']).status, 2);
  });
});
