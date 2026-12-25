# Changelog

## 1.0.0 — 2026-12-25

- Initial release of **AI-Agent Safety Rail & Policy Workbench** (`datadock-labs.ai-agent-safety-rail`).
- Unified deterministic zero-dependency core (`src/core/`) covering 5 rule families: secrets (with `[REDACTED]` masking), SQL, IaC/K8s/Dockerfile, EU CRA/SBOM, and AI-Agent shell/file write rails.
- Shared `.datadock-policy.json` configuration loader and validation (`failOn`, `ignorePaths`, `disableRules`, `denyLicenses`, `maxFilesPerChange`, `maxAddedLines`, `strict`, `ruleSeverities`).
- Deterministic reporters: `SARIF 2.1.0`, canonical `JSON`, `Markdown`, and formula-safe RFC 4180 `CSV`.
- Strict JSON-RPC 2.0 `stdio` MCP Server (`bin/mcp-server.mjs`) with 4 tools (`scan_workspace`, `scan_file_content`, `check_shell_command`, `get_policy_rules`) and workspace path-traversal containment.
- Standalone CLI (`bin/safety-rail.mjs`) supporting `scan`, `check-cmd`, `mcp`, `rules`, `--help`, and `--version`.
- Thin CommonJS VS Code & Open VSX extension adapter (`extension/extension.cjs`) with live diagnostics, status bar indicator, on-save scanning, SARIF export, and one-click MCP config copy.
- Pure-Node zero-dependency 128×128 RGBA PNG icon generator (`scripts/generate-icon.mjs`) and `.vsix` packager (`scripts/package-vsix.mjs`).
