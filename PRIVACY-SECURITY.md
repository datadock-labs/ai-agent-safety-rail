# Privacy & Security (`PRIVACY-SECURITY.md`)

## Zero-Egress Guarantee

- **`externalEgress: false`** — The core engine, CLI, MCP server, and VS Code extension make zero outbound HTTP, HTTPS, TCP, UDP, DNS, or WebSocket connections.
- **`piiCollected: false`** — No telemetry, analytics, crash reporting, user identifiers, or file contents leave the local machine.
- **Zero third-party runtime dependencies** — `dependencies` and `devDependencies` are empty (`{}`), eliminating transitive npm supply-chain risk.

## Secret Handling

- Secret detectors immediately mask matched credential strings with `[REDACTED]` across all findings, console output, Markdown, JSON, CSV, SARIF, and MCP responses.
- Placeholders such as `EXAMPLE`, `YOUR_API_KEY`, `${ENV_VAR}`, and `<token>` are exempted to minimize noise without weakening real secret checks.

## Execution & Path Safety

- Zero `eval`, zero `new Function`, zero shell string interpolation.
- The `stdio` MCP server strictly enforces workspace root containment (`resolveContainedPath`) using lexical resolution and `fs.realpathSync`, rejecting `..`, absolute escapes, and symlink escapes.
- CSV reports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
