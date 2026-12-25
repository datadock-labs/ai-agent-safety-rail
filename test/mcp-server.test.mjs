import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_BIN = path.resolve(__dirname, '..', 'bin', 'mcp-server.mjs');

function runMcpSession(workspaceRoot, rawLines) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_BIN, '--root', workspaceRoot], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stdout, stderr });
    });

    for (const line of rawLines) {
      const payload = typeof line === 'string' ? line : JSON.stringify(line);
      child.stdin.write(payload + '\n');
    }
    child.stdin.end();
  });
}

describe('stdio MCP server E2E', () => {
  it('handles full JSON-RPC 2.0 lifecycle with zero non-JSON noise on stdout', async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'dd-mcp-ws-'));
    try {
      const synthAws = 'AKIA' + '1122334455667788';
      fs.writeFileSync(path.join(ws, 'clean.js'), 'export const value = 42;\n', 'utf8');
      fs.writeFileSync(path.join(ws, 'bad.sql'), 'DROP TABLE customers;\n', 'utf8');

      const { code, stdout, stderr } = await runMcpSession(ws, [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-06-18',
            capabilities: {},
            clientInfo: { name: 'test-client', version: '0.1.0' },
          },
        },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'ping' },
        { jsonrpc: '2.0', id: 3, method: 'tools/list' },
        {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'check_shell_command', arguments: { command: 'rm -rf /' } },
        },
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'check_shell_command', arguments: { command: 'git status' } },
        },
        {
          jsonrpc: '2.0',
          id: 6,
          method: 'tools/call',
          params: {
            name: 'scan_file_content',
            arguments: { filePath: 'src/secrets.js', content: `const k = "${synthAws}";` },
          },
        },
        {
          jsonrpc: '2.0',
          id: 7,
          method: 'tools/call',
          params: { name: 'scan_workspace', arguments: { path: '.' } },
        },
        {
          jsonrpc: '2.0',
          id: 8,
          method: 'tools/call',
          params: { name: 'get_policy_rules', arguments: {} },
        },
        '{malformed json',
        { jsonrpc: '2.0', id: 9, method: 'nonexistent/method' },
        {
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: { name: 'unknown_tool', arguments: {} },
        },
        {
          jsonrpc: '2.0',
          id: 11,
          method: 'tools/call',
          params: { name: 'scan_workspace', arguments: { path: '../../outside' } },
        },
        {
          jsonrpc: '2.0',
          id: 12,
          method: 'tools/call',
          params: {
            name: 'scan_file_content',
            arguments: { filePath: '../escape.env', content: 'A=1' },
          },
        },
      ]);

      assert.equal(code, 0);
      assert.ok(stderr.includes('ready'), 'Expected startup log strictly on stderr');

      const lines = stdout.trim().split('\n');
      // 12 requests + 1 parse error = 13 responses (notification produces no response)
      assert.equal(lines.length, 13);

      // Every single stdout line MUST parse as valid JSON-RPC 2.0
      const responses = lines.map((line) => {
        const parsed = JSON.parse(line);
        assert.equal(parsed.jsonrpc, '2.0');
        return parsed;
      });

      const byId = new Map(responses.filter((r) => r.id !== null).map((r) => [r.id, r]));

      // initialize
      const init = byId.get(1);
      assert.equal(init.result.protocolVersion, '2025-06-18');
      assert.equal(init.result.serverInfo.name, 'datadock-ai-safety-rail');
      assert.deepEqual(init.result.capabilities, { tools: {} });

      // ping
      assert.deepEqual(byId.get(2).result, {});

      // tools/list
      const toolNames = byId.get(3).result.tools.map((t) => t.name);
      assert.deepEqual(toolNames, [
        'scan_workspace',
        'scan_file_content',
        'check_shell_command',
        'get_policy_rules',
      ]);

      // check_shell_command BLOCK
      const blockRes = JSON.parse(byId.get(4).result.content[0].text);
      assert.equal(byId.get(4).result.isError, false);
      assert.equal(blockRes.decision, 'BLOCK');
      assert.ok(blockRes.safeAlternatives.length >= 1);

      // check_shell_command ALLOW
      const allowRes = JSON.parse(byId.get(5).result.content[0].text);
      assert.equal(allowRes.decision, 'ALLOW');

      // scan_file_content (redacted!)
      const fileText = byId.get(6).result.content[0].text;
      assert.ok(!fileText.includes(synthAws));
      const fileRes = JSON.parse(fileText);
      assert.equal(fileRes.decision, 'BLOCK');
      assert.equal(fileRes.findings[0].ruleId, 'SEC_AWS_ACCESS_KEY');

      // scan_workspace
      const wsRes = JSON.parse(byId.get(7).result.content[0].text);
      assert.equal(wsRes.summary.status, 'FAIL');
      assert.equal(wsRes.summary.externalEgress, false);
      assert.ok(wsRes.findings.some((f) => f.ruleId === 'SQL_DROP_OBJECT'));

      // get_policy_rules
      const rulesRes = JSON.parse(byId.get(8).result.content[0].text);
      assert.ok(rulesRes.rules.length >= 25);
      assert.equal(rulesRes.externalEgress, false);

      // malformed JSON -> -32700
      const parseErr = responses.find((r) => r.id === null);
      assert.equal(parseErr.error.code, -32700);

      // unknown method -> -32601
      assert.equal(byId.get(9).error.code, -32601);

      // unknown tool -> -32602
      assert.equal(byId.get(10).error.code, -32602);

      // path traversal rejected on scan_workspace and scan_file_content
      assert.equal(byId.get(11).result.isError, true);
      assert.ok(byId.get(11).result.content[0].text.includes('Path traversal rejected'));
      assert.equal(byId.get(12).result.isError, true);
      assert.ok(byId.get(12).result.content[0].text.includes('Path traversal rejected'));
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});
