import { getEffectiveSeverity } from '../config.mjs';
import { AGENT_RAIL_RULES } from './agentRail.mjs';
import { IAC_RULES } from './iac.mjs';
import { SBOM_RULES } from './sbom.mjs';
import { SECRET_RULES } from './secrets.mjs';
import { SQL_RULES } from './sql.mjs';

export const POLICY_META_RULES = Object.freeze([
  {
    id: 'POLICY_MAX_FILES_EXCEEDED',
    family: 'policy',
    defaultSeverity: 'warning',
    title: 'Change exceeds maxFilesPerChange limit',
    description: 'Warns when a change set modifies more files than allowed by .datadock-policy.json.',
    recommendation: 'Split large changes into smaller, focused pull requests.',
  },
  {
    id: 'POLICY_MAX_LINES_EXCEEDED',
    family: 'policy',
    defaultSeverity: 'warning',
    title: 'Change exceeds maxAddedLines limit',
    description: 'Warns when added lines exceed maxAddedLines configured in .datadock-policy.json.',
    recommendation: 'Reduce change blast radius by splitting edits into reviewable increments.',
  },
]);

export const ALL_RULES = Object.freeze([
  ...SECRET_RULES.map(({ pattern: _p, groupIndex: _g, ...meta }) => meta),
  ...SQL_RULES,
  ...IAC_RULES,
  ...SBOM_RULES,
  ...AGENT_RAIL_RULES,
  ...POLICY_META_RULES,
]);

export const RULE_MAP = new Map(ALL_RULES.map((rule) => [rule.id, rule]));

export function listRulesWithConfig(config) {
  return ALL_RULES.map((rule) => {
    const effectiveSeverity = getEffectiveSeverity(rule.id, rule.defaultSeverity, config);
    return {
      id: rule.id,
      family: rule.family,
      title: rule.title,
      description: rule.description,
      defaultSeverity: rule.defaultSeverity,
      effectiveSeverity,
      enabled: effectiveSeverity !== 'off',
      recommendation: rule.recommendation,
    };
  });
}
