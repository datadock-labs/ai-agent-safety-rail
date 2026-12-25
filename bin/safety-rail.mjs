#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ConfigError } from '../src/core/config.mjs';
import {
  TOOL_NAME,
  TOOL_VERSION,
  checkAgentCommand,
  getPolicyOverview,
  scanWorkspace,
} from '../src/core/engine.mjs';
import { formatMarkdown, formatReport } from '../src/core/reporters.mjs';
import { startStdioServer } from './mcp-server.mjs';

const HELP_TEXT = `DataDock AI-Agent Safety Rail v${TOOL_VERSION}
Zero-dependency local policy & AI-agent safety gate (zero egress, zero PII).

Usage:
  safety-rail scan [path] [--format json|sarif|markdown|csv] [--fail-on error|warning|none] [--config .datadock-policy.json] [--strict]
  safety-rail check-cmd "<command>" [--json] [--config .datadock-policy.json] [--strict]
  safety-rail mcp [--root <workspace>]
  safety-rail rules [--json] [--config .datadock-policy.json]
  safety-rail --help
  safety-rail --version

Exit codes:
  0  Pass / allowed
  1  Policy failure or blocked command
  2  CLI usage or configuration error
`;

function parseFlags(args) {
  const positionals = [];
  const flags = {};

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (
          next !== undefined &&
          !next.startsWith('--') &&
          ['format', 'fail-on', 'config', 'root'].includes(key)
        ) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags };
}

function runCli(argv) {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return 0;
  }

  const [subcommand, ...rest] = argv;
  const { positionals, flags } = parseFlags(rest);

  try {
    switch (subcommand) {
      case 'scan': {
        const targetDir = positionals[0] || '.';
        const format = flags.format ? String(flags.format) : 'markdown';
        const overrides = {};
        if (flags['fail-on'] !== undefined) overrides.failOn = String(flags['fail-on']);
        if (flags.strict) overrides.strict = true;

        const result = scanWorkspace(targetDir, {
          configPath: flags.config ? String(flags.config) : '',
          overrides,
        });

        const output = formatReport(result, format);
        process.stdout.write(output);
        return result.summary.failed ? 1 : 0;
      }

      case 'check-cmd': {
        const cmd = positionals.join(' ');
        if (!cmd) {
          process.stderr.write(`Error: missing command string for 'check-cmd'.\n`);
          return 2;
        }
        const overrides = {};
        if (flags.strict) overrides.strict = true;
        const result = checkAgentCommand(cmd, {
          configPath: flags.config ? String(flags.config) : '',
          overrides,
        });

        if (flags.json) {
          process.stdout.write(JSON.stringify(result, null, 2) + '\n');
        } else {
          process.stdout.write(formatMarkdown(result));
        }
        return result.blocked ? 1 : 0;
      }

      case 'rules': {
        const overview = getPolicyOverview({
          configPath: flags.config ? String(flags.config) : '',
        });
        if (flags.json) {
          process.stdout.write(JSON.stringify(overview, null, 2) + '\n');
        } else {
          const lines = [
            `# ${TOOL_NAME} Active Rules (${overview.rules.length})`,
            '',
            '| Rule ID | Family | Effective | Default | Title |',
            '| --- | --- | --- | --- | --- |',
          ];
          for (const r of overview.rules) {
            lines.push(
              `| \`${r.id}\` | ${r.family} | ${r.effectiveSeverity} | ${r.defaultSeverity} | ${r.title} |`,
            );
          }
          process.stdout.write(lines.join('\n') + '\n');
        }
        return 0;
      }

      case 'mcp': {
        const root = flags.root ? String(flags.root) : process.cwd();
        startStdioServer({ workspaceRoot: root });
        return null; // server owns lifecycle
      }

      default:
        process.stderr.write(`Unknown command '${subcommand}'. Run with --help for usage.\n`);
        return 2;
    }
  } catch (err) {
    if (err instanceof ConfigError) {
      process.stderr.write(`Configuration error: ${err.message}\n`);
      return 2;
    }
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  const code = runCli(process.argv.slice(2));
  if (typeof code === 'number') {
    process.exit(code);
  }
}

export { runCli };
