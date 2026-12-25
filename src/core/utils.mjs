import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const REDACTED = '[REDACTED]';

export const SEVERITY_RANK = Object.freeze({
  error: 0,
  warning: 1,
  note: 2,
});

export function toPosixPath(filePath) {
  return String(filePath || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

export function normalizeLineEndings(text) {
  return String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',') +
    '}'
  );
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.line || 0) - (b.line || 0);
    if (lineDiff !== 0) return lineDiff;
    const ruleDiff = String(a.ruleId || '').localeCompare(String(b.ruleId || ''));
    if (ruleDiff !== 0) return ruleDiff;
    return String(a.message || '').localeCompare(String(b.message || ''));
  });
}

export function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function columnNumberAt(text, index) {
  let col = 1;
  for (let i = index - 1; i >= 0; i -= 1) {
    if (text.charCodeAt(i) === 10) break;
    col += 1;
  }
  return col;
}

export function isPathIgnored(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath).replace(/^\/+/, '');
  if (!normalized) return false;
  const segments = normalized.split('/');
  for (const rawPattern of ignorePaths) {
    const pattern = toPosixPath(rawPattern).replace(/^\/+/, '').replace(/\/+$/, '');
    if (!pattern) continue;
    if (normalized === pattern || normalized.startsWith(pattern + '/')) {
      return true;
    }
    if (!pattern.includes('/') && !pattern.includes('*') && segments.includes(pattern)) {
      return true;
    }
    if (pattern.includes('*')) {
      const regex = wildcardToRegExp(pattern);
      if (regex.test(normalized) || (!pattern.includes('/') && segments.some((s) => regex.test(s)))) {
        return true;
      }
    }
  }
  return false;
}

export function wildcardToRegExp(pattern) {
  const escaped = String(pattern)
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

export function maskSecret(value) {
  if (!value) return REDACTED;
  return REDACTED;
}

export function safeSnippet(line, maxLength = 120) {
  const cleaned = String(line ?? '').replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) return cleaned;
  return cleaned.slice(0, maxLength - 3) + '...';
}

export function resolveContainedPath(rootDir, targetPath) {
  const resolvedRoot = path.resolve(rootDir);
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(resolvedRoot, targetPath);

  const rel = path.relative(resolvedRoot, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path traversal rejected: '${targetPath}' escapes workspace root.`);
  }

  let realRoot = resolvedRoot;
  try {
    realRoot = fs.realpathSync(resolvedRoot);
  } catch {
    // Keep lexical root when workspace root doesn't exist yet.
  }

  if (fs.existsSync(candidate)) {
    const realCandidate = fs.realpathSync(candidate);
    const realRel = path.relative(realRoot, realCandidate);
    if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
      throw new Error(`Path traversal rejected: symlink '${targetPath}' escapes workspace root.`);
    }
    return realCandidate;
  }

  return candidate;
}

export function isBinaryBuffer(buffer) {
  const checkLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < checkLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function escapeCsvCell(value) {
  let str = String(value ?? '');
  str = str.replace(/\r\n/g, ' ').replace(/[\r\n]/g, ' ');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = "'" + str;
  }
  if (/[",\n\r]/.test(str)) {
    return '"' + str.replace(/"/g, '""') + '"';
  }
  return str;
}

export function matchesLicensePattern(licenseId, patterns = []) {
  const normalized = String(licenseId || '').trim().toUpperCase();
  if (!normalized) return false;
  for (const raw of patterns) {
    const pat = String(raw || '').trim().toUpperCase();
    if (!pat) continue;
    if (pat === normalized) return true;
    if (pat.endsWith('*')) {
      const prefix = pat.slice(0, -1);
      if (prefix.endsWith('-')) {
        if (normalized === prefix.slice(0, -1) || normalized.startsWith(prefix)) return true;
      } else if (normalized.startsWith(prefix)) {
        return true;
      }
    } else if (normalized === pat || normalized.startsWith(pat + '-')) {
      return true;
    }
  }
  return false;
}

export function getExtension(filePath) {
  const base = path.basename(String(filePath || ''));
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}
