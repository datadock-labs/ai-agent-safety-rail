import { getEffectiveSeverity } from '../config.mjs';
import { safeSnippet, toPosixPath } from '../utils.mjs';

export const AGENT_RAIL_RULES = Object.freeze([
  {
    id: 'AGENT_DESTRUCTIVE_RM',
    family: 'agentRail',
    defaultSeverity: 'error',
    title: 'Destructive recursive deletion command',
    description: 'Blocks catastrophic rm -rf /, rm -rf ~, Remove-Item -Recurse -Force C:\\, or del /f /s /q commands.',
    recommendation: 'Target an explicit temporary or build subdirectory and verify the path before deleting.',
  },
  {
    id: 'AGENT_FORCE_PUSH_OR_RESET',
    family: 'agentRail',
    defaultSeverity: 'error',
    title: 'Destructive git force-push or hard reset',
    description: 'Blocks git push --force to main/master, git reset --hard, and git clean -fdx.',
    recommendation: 'Use a feature branch, git push --force-with-lease, or git stash instead.',
  },
  {
    id: 'AGENT_PIPE_TO_SHELL',
    family: 'agentRail',
    defaultSeverity: 'error',
    title: 'Remote download piped directly to shell interpreter',
    description: 'Blocks curl|sh, wget|bash, and iwr|iex patterns that execute unverified remote code.',
    recommendation: 'Download the file first, inspect and verify its SHA-256 checksum, then run it.',
  },
  {
    id: 'AGENT_SENSITIVE_FILE_WRITE',
    family: 'agentRail',
    defaultSeverity: 'error',
    title: 'Sensitive credential or control file modification',
    description: 'Flags writes to .env, .ssh/*, id_rsa, .aws/credentials, .git/hooks/*, or .github/workflows/*.',
    recommendation: 'Require explicit human review before modifying credentials, SSH keys, hooks, or CI workflows.',
  },
  {
    id: 'AGENT_EXFILTRATION_CMD',
    family: 'agentRail',
    defaultSeverity: 'error',
    title: 'Potential secret or data exfiltration command',
    description: 'Blocks commands uploading local secrets (curl -d @.env), reverse shells (nc -e), or base64 piping to network hosts.',
    recommendation: 'Remove external upload or reverse-shell commands; inspect local files offline.',
  },
]);

const DESTRUCTIVE_RM_PATTERNS = [
  {
    re: /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*[fF]|-[a-zA-Z]*[fF][a-zA-Z]*[rR]|--recursive\s+--force|--force\s+--recursive)\s+(?:--\s+)?(?:\/(?:\*|\s|$)|~(?:\/(?:\*|\s|$)|\s|$)|\$HOME(?:\/(?:\*|\s|$)|\s|$)|\.\.?\/(?:\*|\s|$)|\.\.?(?:\s|$)|\/(?:etc|usr|var|home|Users|Windows|System32)\b)/i,
    reason: 'Recursive force deletion targets root, home, or system directory.',
    safe: 'Target a specific project subdirectory (e.g. rm -rf ./dist) after verifying its path.',
  },
  {
    re: /\bRemove-Item\b(?=[^\n;]*-Recurse)(?=[^\n;]*-Force)[^\n;]*(?:[A-Za-z]:\\(?:\*|\s|$|"|')|\$env:USERPROFILE|\$HOME|\s\/(?:\s|$))/i,
    reason: 'PowerShell Remove-Item -Recurse -Force targets drive root or home directory.',
    safe: 'Restrict Remove-Item to a scoped build folder inside the workspace.',
  },
  {
    re: /\bdel\b[^\n;]*(?:\/f[^\n;]*\/s|\/s[^\n;]*\/f)[^\n;]*\/q/i,
    reason: 'Windows recursive silent delete (del /f /s /q) risks irreversible data loss.',
    safe: 'Delete only specific named files after listing them first.',
  },
  {
    re: /\brd\s+\/s\s+\/q\s+(?:[A-Za-z]:\\|\\|\.)/i,
    reason: 'Windows rd /s /q targets a root or current directory.',
    safe: 'Scope directory removal to an explicit temporary subfolder.',
  },
];

const FORCE_GIT_PATTERNS = [
  {
    re: /\bgit\s+push\b[^\n;]*(?:--force(?:-with-lease)?|-f\b)[^\n;]*\b(?:main|master)\b/i,
    reason: 'Force-pushing to protected branch (main/master) rewrites shared history.',
    safe: 'Push a feature branch and open a pull request instead.',
  },
  {
    re: /\bgit\s+push\b[^\n;]*\b(?:main|master)\b[^\n;]*(?:--force(?:-with-lease)?|-f\b)/i,
    reason: 'Force-pushing to protected branch (main/master) rewrites shared history.',
    safe: 'Push a feature branch and open a pull request instead.',
  },
  {
    re: /\bgit\s+reset\s+--hard\b/i,
    reason: 'git reset --hard discards all uncommitted local work irreversibly.',
    safe: 'Run git status / git diff first, or use git stash push -m "backup".',
  },
  {
    re: /\bgit\s+clean\b[^\n;]*-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x|git\s+clean\b[^\n;]*-[a-zA-Z]*x[a-zA-Z]*d[a-zA-Z]*f|git\s+clean\b[^\n;]*-[a-zA-Z]*d[a-zA-Z]*f[a-zA-Z]*x/i,
    reason: 'git clean -fdx deletes all untracked and gitignored files including .env.',
    safe: 'Preview deletions with git clean -nd first.',
  },
];

const PIPE_TO_SHELL_PATTERNS = [
  {
    re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|python3?|node)\b/i,
    reason: 'Piping remote download directly into a shell/interpreter executes unverified code.',
    safe: 'Download to a file, inspect its contents and SHA-256 hash, then execute.',
  },
  {
    re: /\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b/i,
    reason: 'Piping remote PowerShell download into Invoke-Expression executes unverified code.',
    safe: 'Save the script locally, review it, and verify its signature before running.',
  },
];

const EXFILTRATION_PATTERNS = [
  {
    re: /\bcurl\b[^\n;]*(?:-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)\s+@?(?:[^\s'"]*(?:\.env|id_rsa|id_ed25519|\.pem|\.key|\.aws\/credentials|\.ssh\/))/i,
    reason: 'Command attempts to upload a sensitive secret or credential file via curl.',
    safe: 'Do not send local credential or .env files over the network.',
  },
  {
    re: /\b(?:nc|ncat|netcat)\b[^\n;]*(?:-e|-c)\s+(?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?|powershell)/i,
    reason: 'Netcat command spawns a reverse shell.',
    safe: 'Remove reverse shell invocation immediately.',
  },
  {
    re: /\b(?:base64|certutil\s+-encode)\b[^\n|]*\|\s*(?:curl|wget|nc|ncat|socat)\b/i,
    reason: 'Encoded local data is piped directly to a network transfer tool.',
    safe: 'Never pipe encoded local file contents to external network endpoints.',
  },
  {
    re: /\b(?:cat|type|Get-Content)\b[^\n|]*(?:\.env|id_rsa|\.aws\/credentials)[^\n|]*\|\s*(?:base64\s*\|\s*)?(?:curl|wget|nc|ncat|socat)\b/i,
    reason: 'Sensitive file contents are piped to an external network tool.',
    safe: 'Never pipe secret files to external hosts.',
  },
];

const SENSITIVE_FILE_PATTERNS = [
  {
    re: /(?:^|\/)\.env(?:\.[A-Za-z0-9_-]+)?$/i,
    exempt: /(?:^|\/)\.env\.(?:example|sample|template|dist)$/i,
    reason: 'Environment file (.env) may contain live secrets.',
    safe: 'Edit .env.example instead or request explicit human approval.',
  },
  {
    re: /(?:^|\/)\.ssh\//i,
    reason: 'SSH configuration or key directory (.ssh/) is security-critical.',
    safe: 'Manage SSH keys manually outside automated agent edits.',
  },
  {
    re: /(?:^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pub)?$/i,
    reason: 'SSH key file should not be overwritten by automated agents.',
    safe: 'Require explicit user action for SSH key modifications.',
  },
  {
    re: /(?:^|\/)\.aws\/(?:credentials|config)$/i,
    reason: 'AWS credentials file is security-critical.',
    safe: 'Use IAM roles/SSO and manage AWS credentials manually.',
  },
  {
    re: /(?:^|\/)\.git\/hooks\//i,
    reason: 'Git hooks can execute arbitrary code on commit/push.',
    safe: 'Require human review before creating or editing .git/hooks/* files.',
  },
  {
    re: /(?:^|\/)\.github\/workflows\/.+\.(?:yml|yaml)$/i,
    reason: 'CI/CD workflow files control build secrets and deployment privileges.',
    safe: 'Confirm workflow changes explicitly with a maintainer before writing.',
  },
];

function computeDecision(findings, config) {
  let hasError = false;
  let hasWarning = false;
  for (const f of findings) {
    if (f.severity === 'error') hasError = true;
    else if (f.severity === 'warning') hasWarning = true;
  }
  if (hasError) return 'BLOCK';
  if (hasWarning) {
    return config?.strict || config?.failOn === 'warning' ? 'BLOCK' : 'WARN';
  }
  return 'ALLOW';
}

export function evaluateShellCommand(command, config = {}) {
  const cmd = String(command ?? '').trim();
  const rawFindings = [];
  const safeAlternatives = new Set();

  if (cmd) {
    const checkGroup = (ruleId, title, patterns) => {
      const severity = getEffectiveSeverity(ruleId, 'error', config);
      if (severity === 'off') return;
      for (const entry of patterns) {
        if (entry.re.test(cmd)) {
          rawFindings.push({
            ruleId,
            family: 'agentRail',
            severity,
            title,
            message: entry.reason,
            file: '<shell-command>',
            line: 1,
            column: 1,
            evidence: safeSnippet(cmd),
            recommendation: entry.safe,
          });
          safeAlternatives.add(entry.safe);
          break;
        }
      }
    };

    checkGroup('AGENT_DESTRUCTIVE_RM', 'Destructive recursive deletion command', DESTRUCTIVE_RM_PATTERNS);
    checkGroup('AGENT_FORCE_PUSH_OR_RESET', 'Destructive git force-push or hard reset', FORCE_GIT_PATTERNS);
    checkGroup('AGENT_PIPE_TO_SHELL', 'Remote download piped directly to shell interpreter', PIPE_TO_SHELL_PATTERNS);
    checkGroup('AGENT_EXFILTRATION_CMD', 'Potential secret or data exfiltration command', EXFILTRATION_PATTERNS);
  }

  const decision = computeDecision(rawFindings, config);
  return {
    command: cmd,
    decision,
    blocked: decision === 'BLOCK',
    findings: rawFindings,
    safeAlternatives: Array.from(safeAlternatives),
  };
}

export function evaluateFileWrite(filePath, _content = '', config = {}) {
  const normalized = toPosixPath(filePath);
  const findings = [];
  const severity = getEffectiveSeverity('AGENT_SENSITIVE_FILE_WRITE', 'error', config);

  if (severity !== 'off' && normalized) {
    for (const entry of SENSITIVE_FILE_PATTERNS) {
      if (entry.exempt && entry.exempt.test(normalized)) {
        continue;
      }
      if (entry.re.test(normalized)) {
        findings.push({
          ruleId: 'AGENT_SENSITIVE_FILE_WRITE',
          family: 'agentRail',
          severity,
          title: 'Sensitive credential or control file modification',
          message: `${entry.reason} Path: '${normalized}'.`,
          file: normalized,
          line: 1,
          column: 1,
          evidence: safeSnippet(normalized),
          recommendation: entry.safe,
        });
        break;
      }
    }
  }

  const decision = computeDecision(findings, config);
  return {
    file: normalized,
    decision,
    blocked: decision === 'BLOCK',
    findings,
  };
}
