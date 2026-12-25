# Go-To-Market Notes (`GTM.md`)

## Positioning

**AI-Agent Safety Rail & Policy Workbench** is the local IDE + MCP companion for teams adopting AI coding agents (Cursor, Windsurf, VS Code Copilot, Antigravity, Claude Desktop) who need deterministic pre-execution guardrails without shipping source code or prompts to a third-party cloud.

## Differentiation

- **Zero egress, zero API keys, zero telemetry:** Passes strict enterprise, regulated EU CRA, and air-gapped reviews out of the box.
- **One policy core, three entry points:** Shared `.datadock-policy.json` across the VS Code/Open VSX extension, standalone CLI, and `stdio` MCP server — unified with DataDock's GitHub Actions and JetBrains shift-left tools.
- **Real pre-action blocking:** Inspects shell commands and file writes *before* the AI agent damages a repository, leaks credentials, or breaks production SQL/IaC.

## Distribution Channels (Draft Targets)

- Open VSX Registry & VS Code Marketplace (`datadock-labs.ai-agent-safety-rail`)
- GitHub repository & Discussions (`datadock-labs/ai-agent-safety-rail`)
- Technical developer announcements (Show HN, relevant Reddit/community threads) once live and verified
