import { REDACTED, columnNumberAt, lineNumberAt } from '../utils.mjs';

export const SECRET_RULES = Object.freeze([
  {
    id: 'SEC_AWS_ACCESS_KEY',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Hardcoded AWS access key',
    description: 'Detects AWS IAM access key IDs (AKIA/ASIA) embedded in source code or configs.',
    recommendation: 'Move AWS credentials to IAM roles, SSO, or environment variables and rotate the key.',
    pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  },
  {
    id: 'SEC_GITHUB_TOKEN',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Hardcoded GitHub token',
    description: 'Detects GitHub personal access or fine-grained tokens (ghp_/github_pat_/gho_/ghs_).',
    recommendation: 'Revoke the token and inject it through CI secrets or a local credential helper.',
    pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: 'SEC_STRIPE_LIVE_KEY',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Hardcoded Stripe live API key',
    description: 'Detects Stripe live secret or restricted keys (sk_live_/rk_live_).',
    recommendation: 'Revoke the key in Stripe Dashboard and load credentials from a secret manager.',
    pattern: /\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b/g,
  },
  {
    id: 'SEC_LLM_API_KEY',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Hardcoded AI provider API key',
    description: 'Detects OpenAI (sk-), Anthropic (sk-ant-), or Google (AIza) API keys.',
    recommendation: 'Store LLM API keys in environment variables or OS keychain and rotate exposed keys.',
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{32,})\b/g,
  },
  {
    id: 'SEC_PRIVATE_KEY',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Embedded PEM private key',
    description: 'Detects PEM-encoded private keys committed inside repository files.',
    recommendation: 'Remove private keys from source control immediately and rotate the corresponding certificate.',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    id: 'SEC_JWT_TOKEN',
    family: 'secrets',
    defaultSeverity: 'warning',
    title: 'Hardcoded JSON Web Token (JWT)',
    description: 'Detects hardcoded three-part Base64URL JWT tokens in source or config files.',
    recommendation: 'Avoid committing real JWTs; generate ephemeral tokens in tests or load from runtime.',
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  },
  {
    id: 'SEC_CONNECTION_STRING',
    family: 'secrets',
    defaultSeverity: 'error',
    title: 'Database connection string with embedded password',
    description: 'Detects connection URIs containing plaintext credentials (postgres/mysql/mongodb/redis/amqp).',
    recommendation: 'Use environment variables or IAM database authentication instead of embedded passwords.',
    pattern: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s'"`/@]+:([^@\s'"`/]+)@[^\s'"`]+)/gi,
    groupIndex: 2,
  },
]);

const PLACEHOLDER_RE =
  /^(?:x+|example|placeholder|changeme|change[_-]?me|your[_-][a-z0-9_-]+|dummy|fake|test|sample|redacted|none|null|undefined|password|secret|pass|pwd|admin|root|\$\{[^}]+\}|<[a-z0-9_-]+>|%\{[^}]+\}|\.\.\.|\*+)$/i;

const PLACEHOLDER_LINE_RE =
  /(?:example|placeholder|your[_-](?:api[_-]?key|token|secret|password)|replace[_-]?with|do[_-]?not[_-]?use|\[REDACTED\])/i;

function isSafePlaceholder(token, lineText, ruleId) {
  const trimmed = String(token || '').trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_RE.test(trimmed)) return true;
  if (ruleId === 'SEC_AWS_ACCESS_KEY' && /IOSFODNN7EXAMPLE|EXAMPLE$/i.test(trimmed)) {
    return true;
  }
  if (ruleId === 'SEC_PRIVATE_KEY') return false;
  if (ruleId === 'SEC_CONNECTION_STRING') {
    if (trimmed.startsWith('${') || trimmed.startsWith('$') || trimmed.startsWith('<')) return true;
    if (PLACEHOLDER_RE.test(trimmed)) return true;
  }
  if (ruleId === 'SEC_STRIPE_LIVE_KEY' && /0{8,}|x{6,}|example/i.test(trimmed)) {
    return true;
  }
  if (ruleId === 'SEC_GITHUB_TOKEN' && /0{10,}|x{10,}|example/i.test(trimmed)) {
    return true;
  }
  if (ruleId === 'SEC_LLM_API_KEY' && /example|test|fake|dummy|0{10,}|x{10,}/i.test(trimmed)) {
    return true;
  }
  if (PLACEHOLDER_LINE_RE.test(lineText) && /example|placeholder|dummy|fake/i.test(trimmed)) {
    return true;
  }
  return false;
}

export function scanSecrets(filePath, content) {
  const findings = [];
  const text = String(content ?? '');
  if (!text) return findings;

  const lines = text.split('\n');
  for (const rule of SECRET_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;
    while ((match = regex.exec(text)) !== null) {
      const line = lineNumberAt(text, match.index);
      const column = columnNumberAt(text, match.index);
      const lineText = lines[line - 1] || '';
      const candidate = rule.groupIndex ? match[rule.groupIndex] : match[1] || match[0];

      if (isSafePlaceholder(candidate, lineText, rule.id)) {
        continue;
      }

      findings.push({
        ruleId: rule.id,
        family: rule.family,
        severity: rule.defaultSeverity,
        title: rule.title,
        message: `${rule.title} detected (${REDACTED}).`,
        file: filePath,
        line,
        column,
        evidence: REDACTED,
        recommendation: rule.recommendation,
      });
    }
  }

  return findings;
}
