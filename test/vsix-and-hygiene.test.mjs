import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildVsix } from '../scripts/package-vsix.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['dist', 'node_modules', '.git'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

describe('vsix packaging and repository hygiene', () => {
  it('has zero runtime and dev dependencies in package.json', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
    assert.equal(pkg.publisher, 'datadock-labs');
    assert.equal(pkg.name, 'ai-agent-safety-rail');
    assert.equal(pkg.main, './extension/extension.cjs');
    assert.equal(pkg.icon, 'assets/icon-128.png');
  });

  it('has valid 128x128 PNG header on assets/icon-128.png', () => {
    const iconPath = path.join(ROOT_DIR, 'assets', 'icon-128.png');
    assert.ok(fs.existsSync(iconPath), 'icon-128.png must exist');
    const buf = fs.readFileSync(iconPath);
    const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
    assert.deepEqual(buf.subarray(0, 8), sig);
    assert.equal(buf.readUInt32BE(16), 128);
    assert.equal(buf.readUInt32BE(20), 128);
  });

  it('enforces UTF-8 without BOM and LF line endings on all text files', () => {
    const textExts = new Set(['.mjs', '.cjs', '.js', '.json', '.md', '.txt']);
    for (const file of walkFiles(ROOT_DIR)) {
      const base = path.basename(file);
      const ext = path.extname(file);
      if (!textExts.has(ext) && base !== 'LICENSE' && base !== '.gitignore') continue;
      const buf = fs.readFileSync(file);
      const hasBom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
      assert.equal(hasBom, false, `BOM found in ${file}`);
      assert.equal(buf.includes(13), false, `CRLF/CR found in ${file}`);
    }
  });

  it('contains zero network imports, zero eval, and zero console.log in runtime files', () => {
    const runtimeDirs = ['src', 'bin', 'extension'];
    const forbiddenImport =
      /(?:from|require\()\s*['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram|child_process)['"]/;
    const forbiddenEval = /\b(?:eval|new\s+Function)\s*\(/;

    for (const d of runtimeDirs) {
      for (const file of walkFiles(path.join(ROOT_DIR, d))) {
        const text = fs.readFileSync(file, 'utf8');
        assert.equal(forbiddenImport.test(text), false, `Forbidden import in ${file}`);
        assert.equal(forbiddenEval.test(text), false, `Forbidden eval in ${file}`);
        if (file.endsWith('mcp-server.mjs') || file.includes(`${path.sep}core${path.sep}`)) {
          assert.equal(/\bconsole\.log\s*\(/.test(text), false, `console.log forbidden in ${file}`);
        }
      }
    }
  });

  it('packages a valid .vsix archive verified by Python zipfile.testzip()', () => {
    const info = buildVsix();
    assert.ok(fs.existsSync(info.outPath));
    assert.ok(info.bytes > 1000);

    const pyCode = [
      'import json, sys, zipfile',
      'p = sys.argv[1]',
      'with zipfile.ZipFile(p, "r") as z:',
      '    bad = z.testzip()',
      '    names = z.namelist()',
      'print(json.dumps({"bad": bad, "names": names}))',
    ].join('\n');

    const pyCmd = process.platform === 'win32' ? 'py' : 'python3';
    const pyArgs = process.platform === 'win32' ? ['-3', '-c', pyCode, info.outPath] : ['-c', pyCode, info.outPath];
    const py = spawnSync(pyCmd, pyArgs, { encoding: 'utf8' });
    assert.equal(py.status, 0, py.stderr);
    const parsed = JSON.parse(py.stdout);
    assert.equal(parsed.bad, null);

    const names = new Set(parsed.names);
    for (const required of [
      '[Content_Types].xml',
      'extension.vsixmanifest',
      'extension/package.json',
      'extension/LICENSE.txt',
      'extension/assets/icon-128.png',
      'extension/extension/extension.cjs',
      'extension/bin/mcp-server.mjs',
      'extension/bin/safety-rail.mjs',
      'extension/src/core/engine.mjs',
    ]) {
      assert.ok(names.has(required), `Missing required VSIX entry: ${required}`);
    }
    assert.equal(names.has('extension/LICENSE'), false, 'Extensionless extension/LICENSE breaks OPC');

    for (const name of names) {
      assert.ok(!name.startsWith('extension/test/'), `test/ leaked into VSIX: ${name}`);
      assert.ok(!name.startsWith('extension/dist/'), `dist/ leaked into VSIX: ${name}`);
      assert.ok(!name.startsWith('extension/.git/'), `.git/ leaked into VSIX: ${name}`);
    }
  });
});
