import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = Object.freeze([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.cache',
  'target',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
]);

export const DEFAULT_DENY_LICENSES = Object.freeze([
  'GPL',
  'GPL-*',
  'AGPL',
  'AGPL-*',
  'SSPL',
  'SSPL-*',
  'BSL',
  'BSL-*',
  'BUSL',
  'BUSL-*',
]);

export const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
export const VALID_SEVERITIES = new Set(['error', 'warning', 'off']);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    failOn: 'error',
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    disableRules: [],
    denyLicenses: [...DEFAULT_DENY_LICENSES],
    maxFilesPerChange: 30,
    maxAddedLines: 1200,
    strict: false,
    ruleSeverities: {},
  };
}

function normalizeStringArray(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(
    `Invalid '${fieldName}': expected an array of strings or comma-separated string.`,
  );
}

function normalizeNonNegativeInt(value, fieldName) {
  const num = Number(value);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0) {
    throw new ConfigError(
      `Invalid '${fieldName}': expected a non-negative integer, got '${value}'.`,
    );
  }
  return num;
}

export function loadConfigFile(rootDir = process.cwd(), configPath = '') {
  const explicit = Boolean(configPath);
  const resolvedPath = explicit
    ? path.isAbsolute(configPath)
      ? configPath
      : path.resolve(rootDir, configPath)
    : path.join(rootDir, DEFAULT_CONFIG_FILENAME);

  if (!fs.existsSync(resolvedPath)) {
    if (explicit) {
      throw new ConfigError(`Config file not found: ${resolvedPath}`);
    }
    return { data: {}, sourcePath: null };
  }

  let raw;
  try {
    raw = fs.readFileSync(resolvedPath, 'utf8').replace(/^\uFEFF/, '');
  } catch (err) {
    throw new ConfigError(`Unable to read config file ${resolvedPath}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`Invalid JSON in config file ${resolvedPath}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigError(`Config file ${resolvedPath} must contain a JSON object.`);
  }

  return { data: parsed, sourcePath: resolvedPath };
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();
  const { data: fileConfig, sourcePath } = loadConfigFile(rootDir, configPath);

  const applyLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    if (layer.failOn !== undefined && layer.failOn !== null && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value '${layer.failOn}'. Expected one of: error, warning, none.`,
        );
      }
      config.failOn = failOn;
    }

    if (layer.strict !== undefined && layer.strict !== null) {
      if (typeof layer.strict === 'boolean') {
        config.strict = layer.strict;
      } else if (layer.strict === 'true' || layer.strict === 'false') {
        config.strict = layer.strict === 'true';
      } else {
        throw new ConfigError(`Invalid 'strict' value '${layer.strict}': expected boolean.`);
      }
    }

    const ignorePaths = normalizeStringArray(layer.ignorePaths, 'ignorePaths');
    if (ignorePaths !== undefined) {
      config.ignorePaths = Array.from(new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths]));
    }

    const disableRules = normalizeStringArray(layer.disableRules, 'disableRules');
    if (disableRules !== undefined) {
      config.disableRules = Array.from(
        new Set([...config.disableRules, ...disableRules.map((r) => r.toUpperCase())]),
      );
    }

    const denyLicenses = normalizeStringArray(layer.denyLicenses, 'denyLicenses');
    if (denyLicenses !== undefined) {
      config.denyLicenses = Array.from(new Set(denyLicenses.map((l) => l.toUpperCase())));
    }

    const maxFilesRaw =
      layer.maxFilesPerChange !== undefined ? layer.maxFilesPerChange : layer.maxFiles;
    if (maxFilesRaw !== undefined && maxFilesRaw !== null && maxFilesRaw !== '') {
      config.maxFilesPerChange = normalizeNonNegativeInt(maxFilesRaw, 'maxFilesPerChange');
    }

    const maxLinesRaw =
      layer.maxAddedLines !== undefined ? layer.maxAddedLines : layer.maxLines;
    if (maxLinesRaw !== undefined && maxLinesRaw !== null && maxLinesRaw !== '') {
      config.maxAddedLines = normalizeNonNegativeInt(maxLinesRaw, 'maxAddedLines');
    }

    if (layer.ruleSeverities !== undefined && layer.ruleSeverities !== null) {
      if (typeof layer.ruleSeverities !== 'object' || Array.isArray(layer.ruleSeverities)) {
        throw new ConfigError("Invalid 'ruleSeverities': expected an object mapping ruleId to severity.");
      }
      for (const [ruleId, sev] of Object.entries(layer.ruleSeverities)) {
        const normalizedSev = String(sev).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(normalizedSev)) {
          throw new ConfigError(
            `Invalid severity '${sev}' for rule '${ruleId}'. Expected one of: error, warning, off.`,
          );
        }
        config.ruleSeverities[ruleId.toUpperCase()] = normalizedSev;
      }
    }
  };

  applyLayer(fileConfig);
  applyLayer(overrides);

  return {
    ...config,
    configSource: sourcePath,
  };
}

export function getEffectiveSeverity(ruleId, defaultSeverity, config) {
  const id = String(ruleId).toUpperCase();
  if (config?.disableRules?.includes(id)) return 'off';
  const override = config?.ruleSeverities?.[id];
  if (override) return override;
  return defaultSeverity;
}

export function shouldFailGate({ errors, warnings, failOn = 'error', strict = false }) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (strict || mode === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
