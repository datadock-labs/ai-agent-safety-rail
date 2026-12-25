import { columnNumberAt, getExtension, lineNumberAt, safeSnippet } from '../utils.mjs';

export const SQL_RULES = Object.freeze([
  {
    id: 'SQL_DROP_OBJECT',
    family: 'sql',
    defaultSeverity: 'error',
    title: 'Destructive DROP TABLE/DATABASE statement',
    description: 'Detects DROP TABLE, DROP DATABASE, or DROP SCHEMA statements that cause irreversible data loss.',
    recommendation: 'Require explicit migration review, backup verification, or soft-deprecation before dropping objects.',
  },
  {
    id: 'SQL_TRUNCATE_TABLE',
    family: 'sql',
    defaultSeverity: 'error',
    title: 'Destructive TRUNCATE statement',
    description: 'Detects TRUNCATE TABLE statements that wipe table data without row-level filtering.',
    recommendation: 'Confirm whether truncation is intentional and restricted to non-production scripts.',
  },
  {
    id: 'SQL_DELETE_NO_WHERE',
    family: 'sql',
    defaultSeverity: 'error',
    title: 'DELETE statement without WHERE clause',
    description: 'Detects DELETE FROM statements lacking a WHERE predicate.',
    recommendation: 'Add a selective WHERE clause or explicitly document a full-table purge migration.',
  },
  {
    id: 'SQL_UPDATE_NO_WHERE',
    family: 'sql',
    defaultSeverity: 'error',
    title: 'UPDATE statement without WHERE clause',
    description: 'Detects UPDATE statements lacking a WHERE predicate.',
    recommendation: 'Add a WHERE clause to constrain the rows modified by the UPDATE.',
  },
  {
    id: 'SQL_GRANT_ALL',
    family: 'sql',
    defaultSeverity: 'warning',
    title: 'Overly permissive GRANT ALL privileges',
    description: 'Detects GRANT ALL PRIVILEGES statements violating least-privilege database access.',
    recommendation: 'Grant only the minimal privileges required (e.g. SELECT, INSERT, UPDATE on specific tables).',
  },
  {
    id: 'SQL_NOT_NULL_NO_DEFAULT',
    family: 'sql',
    defaultSeverity: 'warning',
    title: 'ALTER TABLE ADD COLUMN NOT NULL without DEFAULT',
    description: 'Adding a NOT NULL column without a DEFAULT fails on non-empty tables and can lock migrations.',
    recommendation: 'Add a DEFAULT value, or add the column nullable first, backfill, then enforce NOT NULL.',
  },
]);

const SQL_EXTS = new Set(['.sql', '.ddl', '.dml', '.psql']);

export function isSqlFile(filePath) {
  const ext = getExtension(filePath);
  if (SQL_EXTS.has(ext)) return true;
  return /migration/i.test(filePath) && ext === '.sql';
}

function stripCommentsAndStringsPreservingLines(sql) {
  let out = '';
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Single-line comment --
    if (ch === '-' && next === '-') {
      while (i < len && sql[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < len && !(sql[i] === '*' && sql[i + 1] === '/')) {
        out += sql[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      if (i < len) {
        out += '  ';
        i += 2;
      }
      continue;
    }

    // Single-quoted string literal '...'
    if (ch === "'") {
      out += ' ';
      i += 1;
      while (i < len) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out += '  ';
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          out += ' ';
          i += 1;
          break;
        }
        out += sql[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function splitStatementsWithOffsets(sanitized) {
  const statements = [];
  let start = 0;
  for (let i = 0; i < sanitized.length; i += 1) {
    if (sanitized[i] === ';') {
      const raw = sanitized.slice(start, i);
      if (raw.trim()) {
        const leadingWs = raw.search(/\S/);
        statements.push({
          text: raw.trim(),
          offset: start + (leadingWs >= 0 ? leadingWs : 0),
        });
      }
      start = i + 1;
    }
  }
  const tail = sanitized.slice(start);
  if (tail.trim()) {
    const leadingWs = tail.search(/\S/);
    statements.push({
      text: tail.trim(),
      offset: start + (leadingWs >= 0 ? leadingWs : 0),
    });
  }
  return statements;
}

export function scanSql(filePath, content) {
  if (!isSqlFile(filePath)) return [];
  const text = String(content ?? '');
  if (!text.trim()) return [];

  const sanitized = stripCommentsAndStringsPreservingLines(text);
  const statements = splitStatementsWithOffsets(sanitized);
  const findings = [];

  for (const stmt of statements) {
    const s = stmt.text;
    const line = lineNumberAt(text, stmt.offset);
    const column = columnNumberAt(text, stmt.offset);
    const snippet = safeSnippet(s);

    if (/\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b/i.test(s)) {
      findings.push({
        ruleId: 'SQL_DROP_OBJECT',
        family: 'sql',
        severity: 'error',
        title: 'Destructive DROP TABLE/DATABASE statement',
        message: 'Destructive DROP statement detected; irreversible data loss risk.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Back up data and prefer soft-deprecation before executing DROP statements.',
      });
    }

    if (/\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_."`[\]]+/i.test(s)) {
      findings.push({
        ruleId: 'SQL_TRUNCATE_TABLE',
        family: 'sql',
        severity: 'error',
        title: 'Destructive TRUNCATE statement',
        message: 'TRUNCATE wipes all rows without WHERE filtering.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Verify environment scope and prefer scoped DELETE where appropriate.',
      });
    }

    if (/^\s*DELETE\s+FROM\s+/i.test(s) && !/\bWHERE\b/i.test(s)) {
      findings.push({
        ruleId: 'SQL_DELETE_NO_WHERE',
        family: 'sql',
        severity: 'error',
        title: 'DELETE statement without WHERE clause',
        message: 'DELETE FROM statement lacks a WHERE clause and would delete every row.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Add a selective WHERE clause to scope the deletion.',
      });
    }

    if (/^\s*UPDATE\s+[A-Za-z0-9_."`[\]]+\s+SET\b/i.test(s) && !/\bWHERE\b/i.test(s)) {
      findings.push({
        ruleId: 'SQL_UPDATE_NO_WHERE',
        family: 'sql',
        severity: 'error',
        title: 'UPDATE statement without WHERE clause',
        message: 'UPDATE statement lacks a WHERE clause and would modify every row.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Add a WHERE clause to restrict affected rows.',
      });
    }

    if (/\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\b/i.test(s)) {
      findings.push({
        ruleId: 'SQL_GRANT_ALL',
        family: 'sql',
        severity: 'warning',
        title: 'Overly permissive GRANT ALL privileges',
        message: 'GRANT ALL grants unrestricted database privileges.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Follow least-privilege by granting only required permissions.',
      });
    }

    if (
      /\bALTER\s+TABLE\b[\s\S]*?\bADD\s+(?:COLUMN\s+)?[A-Za-z0-9_"`[\]]+\s+[\s\S]*?\bNOT\s+NULL\b/i.test(
        s,
      ) &&
      !/\bDEFAULT\b/i.test(s)
    ) {
      findings.push({
        ruleId: 'SQL_NOT_NULL_NO_DEFAULT',
        family: 'sql',
        severity: 'warning',
        title: 'ALTER TABLE ADD COLUMN NOT NULL without DEFAULT',
        message: 'Adding a NOT NULL column without DEFAULT fails on non-empty tables.',
        file: filePath,
        line,
        column,
        evidence: snippet,
        recommendation: 'Provide a DEFAULT value or backfill before setting NOT NULL.',
      });
    }
  }

  return findings;
}
