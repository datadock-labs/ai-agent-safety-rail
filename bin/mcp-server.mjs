#!/usr/bin/env node
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import {
  TOOL_NAME,
  TOOL_VERSION,
  checkAgentCommand,
  checkAgentWrite,
  getPolicyOverview,
  scanWorkspace,
} from '../src/core/engine.mjs';
import { resolveContainedPath } from '../src/core/utils.mjs';

const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);

export const MCP_TOOLS = Object.freeze([
  {
    name: 'scan_workspace',
    description:
      'Scans a local directory inside the workspace root using .datadock-policy.json (secrets, SQL, IaC, EU CRA/SBOM). Zero network egress.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        path: {
          type: 'string',
          description: 'Relative or contained directory path inside the workspace root. Defaults to ".".',
        },
        failOn: {
          type: 'string',
          enum: ['error', 'warning', 'none'],
          description: 'Optional override for failure threshold.',
        },
        configPath: {
          type: 'string',
          description: 'Optional path to a .datadock-policy.json config file inside the workspace root.',
        },
      },
    },
  },
  {
    name: 'scan_file_content',
    description:
      'Scans proposed file content before an AI agent writes it to disk, checking sensitive paths, secrets, SQL, IaC, and dependency hygiene.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['filePath', 'content'],
      properties: {
        filePath: {
          type: 'string',
          description: 'Target file path relative to the workspace root.',
        },
        content: {
          type: 'string',
          description: 'Proposed UTF-8 file content to inspect prior to writing.',
        },
        configPath: {
          type: 'string',
          description: 'Optional path to a .datadock-policy.json config file inside the workspace root.',
        },
      },
    },
  },
  {
    name: 'check_shell_command',
    description:
      'Evaluates a proposed terminal command against the deterministic AI-Agent Safety Rail (ALLOW / WARN / BLOCK) and returns rule IDs and safe alternatives.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['command'],
      properties: {
        command: {
          type: 'string',
          description: 'Shell command string proposed by the AI agent.',
        },
        configPath: {
          type: 'string',
          description: 'Optional path to a .datadock-policy.json config file inside the workspace root.',
        },
      },
    },
  },
  {
    name: 'get_policy_rules',
    description:
      'Lists all active deterministic rules, effective severities, and the resolved .datadock-policy.json configuration.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        configPath: {
          type: 'string',
          description: 'Optional path to a .datadock-policy.json config file inside the workspace root.',
        },
      },
    },
  },
]);

function makeResponse(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function makeError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return {
    jsonrpc: '2.0',
    id,
    error: err,
  };
}

function formatToolResult(payload, isError = false) {
  return {
    content: [
      {
        type: 'text',
        text: typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2),
      },
    ],
    isError,
  };
}

export function createMcpHandler({ workspaceRoot = process.cwd() } = {}) {
  const rootDir = path.resolve(workspaceRoot);

  const resolveSafeConfigPath = (rawConfigPath) => {
    if (!rawConfigPath) return '';
    return resolveContainedPath(rootDir, String(rawConfigPath));
  };

  const handleToolCall = (name, args = {}) => {
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      return { rpcError: { code: -32602, message: 'Tool arguments must be an object.' } };
    }

    switch (name) {
      case 'scan_workspace': {
        const target = args.path ? String(args.path) : '.';
        const safeDir = resolveContainedPath(rootDir, target);
        const safeConfig = resolveSafeConfigPath(args.configPath);
        const overrides = {};
        if (args.failOn !== undefined) overrides.failOn = String(args.failOn);
        const result = scanWorkspace(safeDir, {
          configPath: safeConfig,
          overrides,
        });
        return { result: formatToolResult(result, false) };
      }

      case 'scan_file_content': {
        if (typeof args.filePath !== 'string' || !args.filePath.trim()) {
          return {
            rpcError: { code: -32602, message: "Missing required string parameter 'filePath'." },
          };
        }
        if (typeof args.content !== 'string') {
          return {
            rpcError: { code: -32602, message: "Missing required string parameter 'content'." },
          };
        }
        const safeTarget = resolveContainedPath(rootDir, args.filePath);
        const relPath = path.relative(rootDir, safeTarget).replace(/\\/g, '/');
        const safeConfig = resolveSafeConfigPath(args.configPath);
        const result = checkAgentWrite(relPath, args.content, {
          rootDir,
          configPath: safeConfig,
        });
        return { result: formatToolResult(result, false) };
      }

      case 'check_shell_command': {
        if (typeof args.command !== 'string') {
          return {
            rpcError: { code: -32602, message: "Missing required string parameter 'command'." },
          };
        }
        const safeConfig = resolveSafeConfigPath(args.configPath);
        const result = checkAgentCommand(args.command, {
          rootDir,
          configPath: safeConfig,
        });
        return { result: formatToolResult(result, false) };
      }

      case 'get_policy_rules': {
        const safeConfig = resolveSafeConfigPath(args.configPath);
        const overview = getPolicyOverview({
          rootDir,
          configPath: safeConfig,
        });
        return { result: formatToolResult(overview, false) };
      }

      default:
        return {
          rpcError: { code: -32602, message: `Unknown tool: '${name}'.` },
        };
    }
  };

  return function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return makeError(null, -32600, 'Invalid Request: expected JSON object.');
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const id = hasId ? msg.id : null;
    const method = msg.method;

    if (msg.jsonrpc !== '2.0' || typeof method !== 'string') {
      return makeError(id, -32600, 'Invalid Request: missing jsonrpc "2.0" or method.');
    }

    // Notifications (no id) never return a response
    if (!hasId) {
      return null;
    }

    switch (method) {
      case 'initialize': {
        const requested = String(msg.params?.protocolVersion || '');
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requested)
          ? requested
          : DEFAULT_PROTOCOL_VERSION;
        return makeResponse(id, {
          protocolVersion,
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
          },
        });
      }

      case 'ping':
        return makeResponse(id, {});

      case 'tools/list':
        return makeResponse(id, { tools: MCP_TOOLS });

      case 'tools/call': {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments ?? {};
        if (typeof toolName !== 'string' || !toolName.trim()) {
          return makeError(id, -32602, "Invalid params: 'name' must be a non-empty string.");
        }
        try {
          const outcome = handleToolCall(toolName, toolArgs);
          if (outcome.rpcError) {
            return makeError(id, outcome.rpcError.code, outcome.rpcError.message);
          }
          return makeResponse(id, outcome.result);
        } catch (err) {
          return makeResponse(
            id,
            formatToolResult({ error: err.message, externalEgress: false }, true),
          );
        }
      }

      default:
        return makeError(id, -32601, `Method not found: '${method}'.`);
    }
  };
}

export function startStdioServer({ workspaceRoot = process.cwd() } = {}) {
  const handleMessage = createMcpHandler({ workspaceRoot });

  const send = (payload) => {
    process.stdout.write(JSON.stringify(payload) + '\n');
  };

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
    terminal: false,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      send(makeError(null, -32700, `Parse error: ${err.message}`));
      return;
    }

    const response = handleMessage(parsed);
    if (response !== null && response !== undefined) {
      send(response);
    }
  });

  rl.on('close', () => {
    process.exit(0);
  });

  process.stdin.on('error', (err) => {
    process.stderr.write(`[${TOOL_NAME}] stdin error: ${err.message}\n`);
  });

  process.stderr.write(
    `[${TOOL_NAME}] MCP stdio server v${TOOL_VERSION} ready (root=${path.resolve(workspaceRoot)}, egress=false)\n`,
  );
}

function parseRootArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--root' && argv[i + 1]) {
      return argv[i + 1];
    }
    if (argv[i].startsWith('--root=')) {
      return argv[i].slice('--root='.length);
    }
  }
  return process.cwd();
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  startStdioServer({ workspaceRoot: parseRootArg(process.argv.slice(2)) });
}
