# AI-Agent Safety Rail & Policy Workbench

**DataDock Labs (`datadock-labs.ai-agent-safety-rail`)** — a local, zero-dependency **VS Code & Open VSX Extension + standalone CLI + real `stdio` MCP Server** that guards both human edits and AI coding agents *before* commits or destructive shell commands run.

- **Zero runtime dependencies** (`dependencies: {}`, `devDependencies: {}`, Node `>= 18` stdlib only)
- **Zero external network calls** (`externalEgress: false`)
- **Zero LLM API keys / zero telemetry / zero PII collection** (`piiCollected: false`)
- **Deterministic outputs** with canonical sorting and `SHA-256` integrity digests
- **Shared `.datadock-policy.json` schema** aligned across the DataDock shift-left suite (`M9`, `M16`, `M17`, `M18`, `M19`, `M20`)

## What It Protects

| Rule Family | Examples | Key Rule IDs |
| --- | --- | --- |
| **Secrets** | AWS `AKIA`/`ASIA`, GitHub `ghp_`/`github_pat_`, Stripe live keys, OpenAI/Anthropic/Google keys, PEM private keys, JWTs, DB URIs with passwords (safe placeholder exemption + mandatory `[REDACTED]` masking) | `SEC_AWS_ACCESS_KEY`, `SEC_GITHUB_TOKEN`, `SEC_STRIPE_LIVE_KEY`, `SEC_LLM_API_KEY`, `SEC_PRIVATE_KEY`, `SEC_JWT_TOKEN`, `SEC_CONNECTION_STRING` |
| **SQL** | `DROP TABLE/DATABASE`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `GRANT ALL`, `NOT NULL` without `DEFAULT` | `SQL_DROP_OBJECT`, `SQL_TRUNCATE_TABLE`, `SQL_DELETE_NO_WHERE`, `SQL_UPDATE_NO_WHERE`, `SQL_GRANT_ALL`, `SQL_NOT_NULL_NO_DEFAULT` |
| **IaC & Containers** | Terraform `0.0.0.0/0` ingress, wildcard IAM `*:*`, unencrypted S3/EBS, Kubernetes `privileged: true` / `hostNetwork: true` / `runAsUser: 0`, Dockerfile `USER root` / `:latest` / remote `ADD` | `IAC_TF_OPEN_INGRESS`, `IAC_IAM_WILDCARD`, `IAC_STORAGE_UNENCRYPTED`, `IAC_K8S_PRIVILEGED`, `IAC_K8S_HOST_NETWORK`, `IAC_K8S_RUN_AS_ROOT`, `IAC_DOCKER_USER_ROOT`, `IAC_DOCKER_LATEST_TAG`, `IAC_DOCKER_REMOTE_ADD` |
| **EU CRA / SBOM** | Copyleft licenses (`GPL`, `AGPL`, `SSPL`, `BSL`), unpinned versions (`*`, `latest`), suspicious lifecycle scripts (`curl|bash`), non-HTTPS / `git+http://` dependency URLs across `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock` | `SBOM_COPYLEFT_LICENSE`, `SBOM_UNPINNED_VERSION`, `SBOM_SUSPICIOUS_LIFECYCLE_SCRIPT`, `SBOM_INSECURE_DEP_URL` |
| **AI-Agent Safety Rail** | Destructive `rm -rf /` / `Remove-Item -Recurse -Force C:\`, `git push --force` to `main`/`master`, `git reset --hard`, `git clean -fdx`, `curl|sh`, `iwr|iex`, sensitive file writes (`.env`, `.ssh/*`, `id_rsa`, `.aws/credentials`, `.git/hooks/*`, `.github/workflows/*`), secret exfiltration (`curl -d @.env`, `nc -e`) | `AGENT_DESTRUCTIVE_RM`, `AGENT_FORCE_PUSH_OR_RESET`, `AGENT_PIPE_TO_SHELL`, `AGENT_SENSITIVE_FILE_WRITE`, `AGENT_EXFILTRATION_CMD` |
| **Change Policy** | Workspace blast-radius thresholds (`maxFilesPerChange`, `maxAddedLines`) | `POLICY_MAX_FILES_EXCEEDED`, `POLICY_MAX_LINES_EXCEEDED` |

## Shared Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "ignorePaths": ["node_modules", ".git", "dist"],
  "disableRules": [],
  "denyLicenses": ["GPL", "GPL-*", "AGPL", "AGPL-*", "SSPL", "SSPL-*", "BSL", "BSL-*"],
  "maxFilesPerChange": 30,
  "maxAddedLines": 1200,
  "ruleSeverities": {}
}
```

## Standalone CLI Usage

```bash
# Scan a directory (formats: json, sarif, markdown, csv)
node bin/safety-rail.mjs scan . --format sarif --fail-on error

# Check a proposed shell command before running it
node bin/safety-rail.mjs check-cmd "git push --force origin main" --json

# List active rules and resolved policy
node bin/safety-rail.mjs rules --json

# Launch the stdio MCP server scoped to a workspace
node bin/safety-rail.mjs mcp --root /path/to/workspace
```

Exit codes: `0` pass/allow · `1` policy failure or blocked command · `2` usage/configuration error.

## MCP Server (`stdio`, JSON-RPC 2.0)

`bin/mcp-server.mjs` implements MCP over newline-delimited JSON-RPC 2.0 (`stdout` contains strictly valid JSON-RPC frames; diagnostics go to `stderr` only).

Exposed tools:
1. `scan_workspace` — scans a local directory contained inside the workspace root.
2. `scan_file_content` — scans proposed file content before an AI agent writes it (checks sensitive paths + secrets + SQL + IaC + SBOM).
3. `check_shell_command` — returns `ALLOW`, `WARN`, or `BLOCK` plus rule IDs and safe alternatives.
4. `get_policy_rules` — returns active rules and the resolved `.datadock-policy.json` policy.

### MCP Client Configuration (Cursor / Windsurf / VS Code / Antigravity / Claude Desktop)

```json
{
  "mcpServers": {
    "datadock-ai-safety-rail": {
      "command": "node",
      "args": [
        "/absolute/path/to/ai-agent-safety-rail/bin/mcp-server.mjs",
        "--root",
        "/absolute/path/to/your-workspace"
      ]
    }
  }
}
```

Use the VS Code command **Safety Rail: Copy MCP Server Config JSON** (`datadockSafetyRail.copyMcpConfig`) to copy this snippet with resolved paths directly to your clipboard.

## VS Code / Open VSX Extension Commands

- `datadockSafetyRail.scanWorkspace` — Scan the entire workspace and populate Diagnostics + Status Bar.
- `datadockSafetyRail.scanActiveFile` — Scan the currently open editor file.
- `datadockSafetyRail.checkShellCommand` — Prompt for a shell command and return `ALLOW` / `WARN` / `BLOCK`.
- `datadockSafetyRail.exportSarif` — Export `datadock-safety-rail.sarif` (`SARIF 2.1.0`) to workspace root.
- `datadockSafetyRail.copyMcpConfig` — Copy ready-to-use `mcpServers` JSON config to clipboard.

Settings:
- `datadockSafetyRail.scanOnSave` (boolean, default `true`)
- `datadockSafetyRail.failOn` (`"error"` | `"warning"`, default `"error"`)
- `datadockSafetyRail.configPath` (default `".datadock-policy.json"`)

## Packaging & Testing

```bash
npm test                 # Run deterministic test suite (node --test)
npm run icon             # Regenerate assets/icon-128.png via pure Node zlib
npm run package:vsix     # Build dist/datadock-labs.ai-agent-safety-rail-1.0.0.vsix
```

## License

MIT — Copyright (c) 2026 DataDock Labs.

## Companion JetBrains & CI/CD Tools (DataDock Labs)

- **Install Now (Free, Verified Publisher):** [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=datadock-labs.ai-agent-safety-rail) · [Open VSX Registry](https://open-vsx.org/extension/datadock-labs/ai-agent-safety-rail) (Cursor, Windsurf, Antigravity, VSCodium)
- **JetBrains Marketplace (Free, Offline):** [Cert & Config Inspector](https://plugins.jetbrains.com/plugin/37715-cert--config-inspector) · [SQL & Migration Safety Guard](https://plugins.jetbrains.com/plugin/37716-sql--migration-safety-guard) · [EU CRA SBOM & License Auditor](https://plugins.jetbrains.com/plugin/37727-eu-cra-sbom--license-auditor) · [API Contract & OWASP Guard](https://plugins.jetbrains.com/plugin/37728-api-contract--owasp-guard)
- **GitHub Marketplace (`node24`, Free):** [AI-PR & Shift-Left Policy Gate](https://github.com/marketplace/actions/ai-pr-shift-left-policy-gate) · [EU CRA SBOM Gate](https://github.com/marketplace/actions/eu-cra-sbom-supply-chain-policy-gate) · [API Contract & IaC Blast Gate](https://github.com/marketplace/actions/api-contract-diff-iac-blast-radius-gate)
