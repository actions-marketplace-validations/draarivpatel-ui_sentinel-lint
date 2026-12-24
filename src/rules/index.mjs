/**
 * Built in rule pack. Every entry is a normal rule that any contributor could
 * have written: one descriptor, one check function, no special casing in the
 * engine.
 */

import { actionRules } from './actions.mjs';
import { agentRules } from './agent.mjs';
import { chainRules } from './chains.mjs';
import { circleciRules } from './circleci.mjs';
import { containerSecretRules } from './container-secrets.mjs';
import { containerRules } from './containers.mjs';
import { kubernetesRules } from './kubernetes.mjs';
import { mcpRules } from './mcp.mjs';
import { repoRules } from './repo.mjs';
import { supplyChainRules } from './supply-chain.mjs';

export const BUILTIN_RULES = Object.freeze([
  ...actionRules,
  ...agentRules,
  ...chainRules,
  ...circleciRules,
  ...containerRules,
  ...containerSecretRules,
  ...kubernetesRules,
  ...mcpRules,
  ...repoRules,
  ...supplyChainRules,
]);
export const RULE_COUNT = BUILTIN_RULES.length;

/**
 * @returns {readonly object[]}
 */
export function loadBuiltinRules() {
  return BUILTIN_RULES;
}
