# Test Strategy (`TESTS.md`)

All tests run with Node's built-in test runner (`node --test test/*.test.mjs`) with zero external packages.

## Test Suites

1. **`test/rules.test.mjs`** — Positive detections and false-positive guards across all 5 rule families:
   - Secrets (`AWS`, `GitHub`, `Stripe`, `LLM`, `PEM`, `JWT`, DB connection string) + placeholder exemptions + `[REDACTED]` masking.
   - SQL (`DROP`, `TRUNCATE`, `DELETE` without `WHERE`, `UPDATE` without `WHERE`, `GRANT ALL`, `NOT NULL` without `DEFAULT`) + comments/strings false-positive guards.
   - IaC & containers (Terraform `0.0.0.0/0`, wildcard IAM, unencrypted S3/EBS, K8s `privileged`/`hostNetwork`/`runAsUser: 0`, Dockerfile `USER root`/`:latest`/remote `ADD`).
   - EU CRA / SBOM (`package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock`).
   - AI-Agent Safety Rail (`rm -rf /`, `Remove-Item -Recurse -Force C:\`, `del /f /s /q`, `git push --force main`, `git reset --hard`, `git clean -fdx`, `curl|sh`, `iwr|iex`, sensitive file writes, exfiltration commands, safe command allowlist checks).
2. **`test/engine-and-config.test.mjs`** — `.datadock-policy.json` loading, validation errors, overrides, `disableRules`, `ignorePaths`, `strict` mode, `maxFilesPerChange`/`maxAddedLines`, deterministic sorting, and `SHA-256` integrity digest stability.
3. **`test/reporters.test.mjs`** — `SARIF 2.1.0` schema compliance, canonical `JSON`, `Markdown` table formatting, and RFC 4180 formula-safe `CSV` (`= + - @ \t \r` neutralization).
4. **`test/mcp-server.test.mjs`** — Real end-to-end `stdio` subprocess spawning `node bin/mcp-server.mjs`: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call` for all 4 tools, malformed JSON `-32700`, unknown method `-32601`, unknown tool `-32602`, path-traversal rejection, and strict check for zero non-JSON noise on `stdout`.
5. **`test/cli.test.mjs`** — End-to-end CLI execution (`scan`, `check-cmd`, `rules`, `--help`, `--version`) verifying exit codes `0`, `1`, and `2`.
6. **`test/extension.test.mjs`** — VS Code extension adapter verification with a mocked `vscode` API (`DiagnosticCollection`, `StatusBarItem`, `scanOnSave`, `checkShellCommand`, `exportSarif`, `copyMcpConfig`).
7. **`test/vsix-and-hygiene.test.mjs`** — Pure-Node `.vsix` package integrity check via Python `zipfile.ZipFile.testzip()`, required manifest entries, excluded `test/`/`dist/`, UTF-8 no BOM + LF line endings, PNG header check, zero external network imports, and zero `console.log` in MCP server.
