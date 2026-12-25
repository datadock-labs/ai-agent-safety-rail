import path from 'node:path';
import { lineNumberAt, matchesLicensePattern, safeSnippet } from '../utils.mjs';

export const SBOM_RULES = Object.freeze([
  {
    id: 'SBOM_COPYLEFT_LICENSE',
    family: 'sbom',
    defaultSeverity: 'error',
    title: 'Denied copyleft or restricted license detected',
    description: 'Flags packages declaring licenses listed in denyLicenses (e.g. GPL, AGPL, SSPL, BSL).',
    recommendation: 'Replace the dependency with a permissively licensed alternative or obtain legal review.',
  },
  {
    id: 'SBOM_UNPINNED_VERSION',
    family: 'sbom',
    defaultSeverity: 'warning',
    title: 'Unpinned dependency version',
    description: 'Flags wildcard (*), latest, or unpinned dependency specifiers violating EU CRA reproducibility.',
    recommendation: 'Pin dependencies to an explicit version or commit hash.',
  },
  {
    id: 'SBOM_SUSPICIOUS_LIFECYCLE_SCRIPT',
    family: 'sbom',
    defaultSeverity: 'error',
    title: 'Suspicious lifecycle install script',
    description: 'Detects preinstall/install/postinstall scripts executing curl|bash, wget|sh, or eval payloads.',
    recommendation: 'Remove remote script execution from install hooks and review the package provenance.',
  },
  {
    id: 'SBOM_INSECURE_DEP_URL',
    family: 'sbom',
    defaultSeverity: 'error',
    title: 'Insecure non-HTTPS dependency URL',
    description: 'Detects http:// or git+http:// dependency sources susceptible to MITM tampering.',
    recommendation: 'Use HTTPS registry URLs or verified git+https:// references with integrity hashes.',
  },
]);

const SUSPICIOUS_SCRIPT_RE =
  /(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)|\b(?:iwr|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)|\beval\s*\()/i;

const INSECURE_URL_RE = /^(?:git\+)?http:\/\//i;

function scanPackageJson(filePath, text, config) {
  const findings = [];
  let pkg;
  try {
    pkg = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return findings;
  }
  if (!pkg || typeof pkg !== 'object') return findings;

  // Check top-level license
  if (typeof pkg.license === 'string' && matchesLicensePattern(pkg.license, config.denyLicenses)) {
    findings.push({
      ruleId: 'SBOM_COPYLEFT_LICENSE',
      family: 'sbom',
      severity: 'error',
      title: 'Denied copyleft or restricted license detected',
      message: `Package declares denied license '${pkg.license}'.`,
      file: filePath,
      line: 1,
      column: 1,
      evidence: safeSnippet(`"license": "${pkg.license}"`),
      recommendation: 'Verify license compatibility or switch to an approved license.',
    });
  }

  // Lifecycle scripts
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    const cmd = scripts[hook];
    if (typeof cmd === 'string' && SUSPICIOUS_SCRIPT_RE.test(cmd)) {
      const idx = text.indexOf(cmd);
      findings.push({
        ruleId: 'SBOM_SUSPICIOUS_LIFECYCLE_SCRIPT',
        family: 'sbom',
        severity: 'error',
        title: 'Suspicious lifecycle install script',
        message: `Lifecycle script '${hook}' downloads or evaluates remote code.`,
        file: filePath,
        line: idx >= 0 ? lineNumberAt(text, idx) : 1,
        column: 1,
        evidence: safeSnippet(`${hook}: ${cmd}`),
        recommendation: 'Remove curl|bash or remote execution from lifecycle scripts.',
      });
    }
  }

  // Dependencies
  for (const section of [
    'dependencies',
    'devDependencies',
    'optionalDependencies',
    'peerDependencies',
  ]) {
    const deps = pkg[section];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, rawSpec] of Object.entries(deps)) {
      const spec = String(rawSpec || '').trim();
      const lineIdx = text.indexOf(`"${name}"`);
      const line = lineIdx >= 0 ? lineNumberAt(text, lineIdx) : 1;

      if (spec === '*' || spec.toLowerCase() === 'latest' || spec === '') {
        findings.push({
          ruleId: 'SBOM_UNPINNED_VERSION',
          family: 'sbom',
          severity: 'warning',
          title: 'Unpinned dependency version',
          message: `Dependency '${name}' in ${section} uses unpinned version '${spec || 'empty'}'.`,
          file: filePath,
          line,
          column: 1,
          evidence: safeSnippet(`"${name}": "${spec}"`),
          recommendation: 'Pin the dependency to an explicit SemVer range or exact version.',
        });
      }

      if (INSECURE_URL_RE.test(spec)) {
        findings.push({
          ruleId: 'SBOM_INSECURE_DEP_URL',
          family: 'sbom',
          severity: 'error',
          title: 'Insecure non-HTTPS dependency URL',
          message: `Dependency '${name}' uses insecure URL '${spec}'.`,
          file: filePath,
          line,
          column: 1,
          evidence: safeSnippet(`"${name}": "${spec}"`),
          recommendation: 'Switch to HTTPS or registry-pinned dependencies.',
        });
      }
    }
  }

  return findings;
}

function scanPackageLockJson(filePath, text, config) {
  const findings = [];
  let lock;
  try {
    lock = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return findings;
  }
  if (!lock || typeof lock !== 'object') return findings;

  const packages = lock.packages && typeof lock.packages === 'object' ? lock.packages : {};
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath || !meta || typeof meta !== 'object') continue;
    const name = meta.name || pkgPath.replace(/^node_modules\//, '');
    if (typeof meta.license === 'string' && matchesLicensePattern(meta.license, config.denyLicenses)) {
      const idx = text.indexOf(`"${pkgPath}"`);
      findings.push({
        ruleId: 'SBOM_COPYLEFT_LICENSE',
        family: 'sbom',
        severity: 'error',
        title: 'Denied copyleft or restricted license detected',
        message: `Locked package '${name}' declares denied license '${meta.license}'.`,
        file: filePath,
        line: idx >= 0 ? lineNumberAt(text, idx) : 1,
        column: 1,
        evidence: safeSnippet(`${name}@${meta.version || '?'} (${meta.license})`),
        recommendation: 'Replace or isolate the copyleft package before shipping.',
      });
    }
    if (typeof meta.resolved === 'string' && INSECURE_URL_RE.test(meta.resolved)) {
      const idx = text.indexOf(meta.resolved);
      findings.push({
        ruleId: 'SBOM_INSECURE_DEP_URL',
        family: 'sbom',
        severity: 'error',
        title: 'Insecure non-HTTPS dependency URL',
        message: `Locked package '${name}' resolves over insecure URL '${meta.resolved}'.`,
        file: filePath,
        line: idx >= 0 ? lineNumberAt(text, idx) : 1,
        column: 1,
        evidence: safeSnippet(meta.resolved),
        recommendation: 'Use HTTPS registry URLs with integrity hashes.',
      });
    }
  }

  return findings;
}

function scanRequirementsTxt(filePath, text) {
  const findings = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) continue;
    if (INSECURE_URL_RE.test(trimmed) || /@\s*(?:git\+)?http:\/\//i.test(trimmed)) {
      findings.push({
        ruleId: 'SBOM_INSECURE_DEP_URL',
        family: 'sbom',
        severity: 'error',
        title: 'Insecure non-HTTPS dependency URL',
        message: `Python dependency uses insecure non-HTTPS source: '${trimmed}'.`,
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Use HTTPS index URLs or pinned wheels with hashes.',
      });
      continue;
    }
    const clean = trimmed.split(';')[0].trim();
    if (/^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?$/.test(clean)) {
      findings.push({
        ruleId: 'SBOM_UNPINNED_VERSION',
        family: 'sbom',
        severity: 'warning',
        title: 'Unpinned dependency version',
        message: `Python requirement '${clean}' is not pinned to a version.`,
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Pin with ==x.y.z for reproducible builds.',
      });
    }
  }
  return findings;
}

function scanPyprojectToml(filePath, text) {
  const findings = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/(?:git\+)?http:\/\//i.test(trimmed) && !/localhost|127\.0\.0\.1/i.test(trimmed)) {
      findings.push({
        ruleId: 'SBOM_INSECURE_DEP_URL',
        family: 'sbom',
        severity: 'error',
        title: 'Insecure non-HTTPS dependency URL',
        message: 'pyproject.toml references an insecure non-HTTPS dependency URL.',
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Use https:// or git+https:// dependency URLs.',
      });
    }
    if (/["']\*["']|["']latest["']/i.test(trimmed) && /[=:]/.test(trimmed)) {
      findings.push({
        ruleId: 'SBOM_UNPINNED_VERSION',
        family: 'sbom',
        severity: 'warning',
        title: 'Unpinned dependency version',
        message: 'pyproject.toml declares an unpinned wildcard or latest version.',
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Pin dependency versions explicitly.',
      });
    }
  }
  return findings;
}

function scanGoMod(filePath, text) {
  const findings = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('//')) continue;
    if (/\blatest\b/.test(trimmed) && /^require\s|\s+latest$/.test(trimmed)) {
      findings.push({
        ruleId: 'SBOM_UNPINNED_VERSION',
        family: 'sbom',
        severity: 'warning',
        title: 'Unpinned dependency version',
        message: 'go.mod references floating version latest.',
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Pin to an explicit semantic version tag.',
      });
    }
    if (/(?:git\+)?http:\/\//i.test(trimmed)) {
      findings.push({
        ruleId: 'SBOM_INSECURE_DEP_URL',
        family: 'sbom',
        severity: 'error',
        title: 'Insecure non-HTTPS dependency URL',
        message: 'go.mod references an insecure http:// dependency.',
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Use HTTPS module paths or verified vendored code.',
      });
    }
  }
  return findings;
}

function scanCargoLock(filePath, text, config) {
  const findings = [];
  const lines = text.split('\n');
  let currentName = '';
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    const nameMatch = trimmed.match(/^name\s*=\s*"([^"]+)"/);
    if (nameMatch) {
      currentName = nameMatch[1];
      continue;
    }
    const sourceMatch = trimmed.match(/^source\s*=\s*"([^"]+)"/);
    if (sourceMatch && INSECURE_URL_RE.test(sourceMatch[1].replace(/^registry\+/, ''))) {
      findings.push({
        ruleId: 'SBOM_INSECURE_DEP_URL',
        family: 'sbom',
        severity: 'error',
        title: 'Insecure non-HTTPS dependency URL',
        message: `Cargo crate '${currentName || 'unknown'}' uses insecure source URL.`,
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Use HTTPS crate registries or git+https:// sources.',
      });
      continue;
    }
    const licenseMatch = trimmed.match(/^license\s*=\s*"([^"]+)"/);
    if (licenseMatch && matchesLicensePattern(licenseMatch[1], config.denyLicenses)) {
      findings.push({
        ruleId: 'SBOM_COPYLEFT_LICENSE',
        family: 'sbom',
        severity: 'error',
        title: 'Denied copyleft or restricted license detected',
        message: `Cargo crate '${currentName || 'unknown'}' declares denied license '${licenseMatch[1]}'.`,
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Review license compatibility or substitute the crate.',
      });
    }
  }
  return findings;
}

export function scanSbom(filePath, content, config = {}) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  const text = String(content ?? '');
  if (!text.trim()) return [];
  const cfg = { denyLicenses: config.denyLicenses || [] };

  if (base === 'package.json') return scanPackageJson(filePath, text, cfg);
  if (base === 'package-lock.json') return scanPackageLockJson(filePath, text, cfg);
  if (base === 'requirements.txt' || base.endsWith('-requirements.txt')) {
    return scanRequirementsTxt(filePath, text);
  }
  if (base === 'pyproject.toml') return scanPyprojectToml(filePath, text);
  if (base === 'go.mod') return scanGoMod(filePath, text);
  if (base === 'cargo.lock') return scanCargoLock(filePath, text, cfg);
  return [];
}
