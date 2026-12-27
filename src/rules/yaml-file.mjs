/** YAML files other than workflows, read once and shared by their rules. */

import { getHeapStatistics } from 'node:v8';
import { readYaml } from './yaml-reader.mjs';

// YAML 1.1 has more than one word for true and false. Compose and Kubernetes accept them.
export const YAML_TRUE_WORDS = new Set(['true', 'yes', 'on', 'y']);
export const YAML_FALSE_WORDS = new Set(['false', 'no', 'off', 'n']);

// Every rule for a file needs its tree, and a tree takes many times the memory of its
// text. So they are kept up to this share of the memory. After that each rule reads again.
const TREE_HEAP_SHARE = 0.15;
const NODE_BYTES = 200;
const scans = new WeakMap();
const syntaxReported = new WeakSet();

/** The tree that `read` makes of the file of `ctx`, made once for all rules as long as there is room. */
export function keptTree(ctx, kind, read) {
  const files = ctx.files ?? ctx.file;
  let scan = scans.get(files);
  if (scan === undefined) {
    scan = { bytesLeft: getHeapStatistics().heap_size_limit * TREE_HEAP_SHARE, kinds: {} };
    scans.set(files, scan);
  }
  scan.kinds[kind] ??= new WeakMap();
  const trees = scan.kinds[kind];
  if (trees.has(ctx.file)) return trees.get(ctx.file);
  const tree = read();
  const bytes = tree.nodes * NODE_BYTES + tree.text.length * 2;
  if (bytes <= scan.bytesLeft) {
    scan.bytesLeft -= bytes;
    trees.set(ctx.file, tree);
  }
  return tree;
}

/** The report needs the room next. */
export function dropTrees(files) {
  scans.delete(files);
}

/** The YAML tree of a file. Limits and syntax errors go to its diagnostics. */
export function readYamlFile(ctx) {
  const yaml = keptTree(ctx, 'plain', () => readYaml(ctx.text));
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
