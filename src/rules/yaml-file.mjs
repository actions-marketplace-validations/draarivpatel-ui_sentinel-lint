/** YAML files other than workflows, read once and shared by their rules. */

import { readYaml } from './yaml-reader.mjs';

// YAML 1.1 has more than one word for true and false. Compose and Kubernetes accept them.
export const YAML_TRUE_WORDS = new Set(['true', 'yes', 'on', 'y']);
export const YAML_FALSE_WORDS = new Set(['false', 'no', 'off', 'n']);

const files = new WeakMap();
const syntaxReported = new WeakSet();

/** The YAML tree of a file. Limits and syntax errors go to its diagnostics. */
export function readYamlFile(ctx) {
  let yaml = files.get(ctx.file);
  if (yaml === undefined) {
    yaml = readYaml(ctx.text);
    files.set(ctx.file, yaml);
  }
  if (yaml.truncated) {
    ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: YAML reader limit reached; later content was not analyzed`);
  }
  // A Helm template is not YAML before it is rendered, so that is no news.
  if (yaml.errors.length > 0 && !ctx.text.includes('{{') && !syntaxReported.has(ctx.file)) {
    syntaxReported.add(ctx.file);
    const [error] = yaml.errors;
    ctx.diagnostic?.('yaml-syntax', `${ctx.path}: not valid YAML at line ${error.line}, column ${error.column}: ${error.message}; the rest was still read`);
  }
  return yaml;
}
