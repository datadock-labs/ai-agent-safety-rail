# Operations Runbook (`OPS.md`)

## Build & Package

1. Regenerate icon (if visual assets change):
   ```bash
   node scripts/generate-icon.mjs
   ```
2. Run tests:
   ```bash
   node --test test/*.test.mjs
   ```
3. Build `.vsix`:
   ```bash
   node scripts/package-vsix.mjs
   ```
   Output: `dist/datadock-labs.ai-agent-safety-rail-1.0.0.vsix` (ignored by `.gitignore`).

## Runtime Requirements

- Node.js `>= 18.0.0` (standard library only; zero `npm install` needed).
- VS Code `^1.85.0`, Cursor, Windsurf, or compatible Open VSX host for the IDE extension.

## Troubleshooting

- **MCP client reports parse errors:** Ensure no wrapper script writes logs to `stdout`. `bin/mcp-server.mjs` writes startup/diagnostic logs strictly to `stderr` and single-line JSON-RPC 2.0 frames strictly to `stdout`.
- **Path traversal rejection in MCP:** Confirm the MCP server was launched with `--root <workspace-dir>` pointing to the root directory containing the files being scanned.
- **Unexpected config failure (exit code 2):** Validate `.datadock-policy.json` is valid UTF-8 JSON object with supported `failOn` (`error`, `warning`, `none`) and non-negative integer thresholds.

## Publishing Targets (Manual / Release Flow)

- VS Code Marketplace (publisher: `datadock-labs`)
- Open VSX Registry (namespace: `datadock-labs`)
- GitHub Releases (`datadock-labs/ai-agent-safety-rail`) with attached `.vsix` and SHA-256 checksum
