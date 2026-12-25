import { defineRule } from '../rule-api.mjs';
import { positionAt, reportFindingLimit } from './helpers.mjs';

const DOCS = 'docs/rules.md#';

const MAX_FINDINGS_PER_FILE = 100;
const ACCESS_BLOCK = 'aws_s3_bucket_public_access_block';

const PUBLIC_ACL_NAMES = new Set(['acl', 'block_public_acls']);
const EBS_NAMES = new Set(['encrypted']);
const RDS_ENCRYPTION_NAMES = new Set(['storage_encrypted']);
const RDS_RESOURCE_TYPES = new Set(['aws_db_instance', 'aws_rds_cluster']);
const PUBLIC_ACL_VALUES = [
  'public-read',
  'public-read-write',
  'website',
];

// The parts of Terraform code that matter here, read from left to right.
const CODE_RE =
  /(?<skip>[^\S\n]+|(?:#|\/\/)[^\n]*)|\/\*|<<-?(?<heredoc>[\p{L}_][\p{L}\p{N}_-]*)[^\n]*|(?<word>[\p{L}\p{N}_][\p{L}\p{N}_-]*)|[=!<>]=|=>|[^]/gu;
// The parts of a string: escapes, the start of an interpolation, its end and the end of the line.
const STRING_RE = /\\[^\n]|\$\$\{|%%\{|[$%]\{|"|\n/g;

/** Where the line stands that ends a heredoc, the one that holds only its name. Its text starts at `start`. */
function heredocEnd(text, start, name) {
  let from = start;
  while (from < text.length) {
    const newline = text.indexOf('\n', from);
    const end = newline === -1 ? text.length : newline;
    if (text.slice(from, end).trim() === name) return end;
    from = end + 1;
  }
  return text.length;
}

/**
 * The assignments `name = value` of a Terraform file for the wanted names, outside
 * strings, comments and heredocs. Each has its value as `text` for a plain string
 * or as `word`, and the `block` around it: `{ type, labels, parent }`. An object
 * and every other pair of braces is a block with the type null.
 */
function readAssignments(text, names) {
  const found = [];
  // Strings, and the interpolations in them. An interpolation keeps what was read around it.
  const open = [];
  let block = null;
  // The words of this line that can be the head of a block, such as `resource "type" "name"`.
  let head = [];
  // The assignment whose value comes next.
  let pending = null;
  let afterDot = false;
  let index = 0;

  const readString = (string) => {
    STRING_RE.lastIndex = index;
    const match = STRING_RE.exec(text);
    index = match === null ? text.length : STRING_RE.lastIndex;
    if (match === null) return;
    if (match[0] === '${' || match[0] === '%{') {
      string.plain = false;
      open.push({ kind: 'interpolation', head, pending, block });
      head = [];
      pending = null;
      block = null;
    } else if (match[0] === '\n') {
      // A string ends on its line, so this one is broken.
      open.pop();
      head = [];
      pending = null;
    } else if (match[0] === '"') {
      open.pop();
      const value = string.plain ? text.slice(string.start, match.index) : undefined;
      if (pending !== null) pending.text = value;
      else if (head.length > 0) head.push({ value });
      pending = null;
    }
  };

  while (index < text.length) {
    const top = open.at(-1);
    if (top?.kind === 'string') {
      readString(top);
      continue;
    }
    CODE_RE.lastIndex = index;
    const match = CODE_RE.exec(text);
    const { word, heredoc, skip } = match.groups;
    index = CODE_RE.lastIndex;
    if (skip !== undefined) continue;
    if (match[0] === '/*') {
      const end = text.indexOf('*/', index);
      index = end === -1 ? text.length : end + 2;
      continue;
    }
    const dotted = afterDot;
    afterDot = match[0] === '.';
    if (match[0] === '"') {
      open.push({ kind: 'string', start: index, plain: true });
      continue;
    }
    // The value can stand in brackets.
    if (match[0] === '(' && pending !== null) continue;
    if (word !== undefined && pending === null && !dotted) {
      head.push({ value: word, offset: match.index });
      continue;
    }
    if (word !== undefined && pending !== null) pending.word = word;
    pending = null;

    if (heredoc !== undefined) {
      index = heredocEnd(text, index + 1, heredoc);
    } else if (match[0] === '=' && head.length === 1 && open.length === 0 && names.has(head[0].value)) {
      pending = { name: head[0].value, text: undefined, word: undefined, block, offset: head[0].offset };
      found.push(pending);
    } else if (match[0] === '{') {
      block = { type: head[0]?.value ?? null, labels: head.slice(1).map((label) => label.value), parent: block };
    } else if (match[0] === '}' && block !== null) {
      block = block.parent;
    } else if (match[0] === '}' && top !== undefined) {
      open.pop();
      ({ head, pending, block } = top);
      continue;
    }
    head = [];
  }
  return found;
}

const publicBucketAcl = defineRule({
  id: 'terraform/public-bucket-acl',
  title: 'S3 bucket allows a public ACL',
  category: 'terraform',
  severity: 'critical',
  cwe: 'CWE-732',
  docsUrl: DOCS + 'terraformpublic-bucket-acl',
  rationale:
    'Public S3 bucket ACLs can expose stored objects to unauthorized users. Public access can lead to unintended disclosure of sensitive data.',
  fix:
    'Remove the public ACL and use private bucket access. Enable S3 Block Public Access settings and grant access only through explicitly authorized policies.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { name, text, word, block, offset } of readAssignments(ctx.text, PUBLIC_ACL_NAMES)) {
      let message;
      if (name === 'acl' && PUBLIC_ACL_VALUES.includes(text)) {
        message = `S3 bucket ACL "${text}" grants public access. Remove the public ACL and keep the bucket private.`;
      } else if (name === 'block_public_acls' && word === 'false' && block?.type === 'resource' && block.labels[0] === ACCESS_BLOCK) {
        message = 'S3 public access block disables blocking public ACLs. Set block_public_acls to true.';
      } else {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({ ...positionAt(ctx.text, offset), message });
    }
    return findings;
  },
});

const unencryptedEbsVolume = defineRule({
  id: 'terraform/unencrypted-ebs-volume',
  title: 'EBS volume explicitly disables encryption',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformunencrypted-ebs-volume',
  rationale: 'Unencrypted EBS volumes can expose data at rest to unauthorized access.',
  fix: 'Set encrypted = true on the EBS volume and use an appropriate KMS key.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of readAssignments(ctx.text, EBS_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_ebs_volume') continue;
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'EBS volume sets encrypted = false, leaving data unencrypted at rest. Set encrypted = true.',
      });
    }
    return findings;
  },
});

const unencryptedRdsInstance = defineRule({
  id: 'terraform/unencrypted-rds-instance',
  title: 'RDS storage encryption is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformunencrypted-rds-instance',
  rationale:
    'RDS instances and clusters with explicit storage encryption disabled store data and snapshots unencrypted at rest. This can expose sensitive data if the underlying storage is accessed without authorization.',
  fix:
    'Set storage_encrypted = true. An existing instance has to be restored from an encrypted copy of its snapshot, because the setting cannot be changed in place.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of readAssignments(ctx.text, RDS_ENCRYPTION_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || !RDS_RESOURCE_TYPES.has(block.labels[0])) {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'RDS resource explicitly disables storage encryption. Set storage_encrypted to true.',
      });
    }
    return findings;
  },
});

export const terraformRules = Object.freeze([publicBucketAcl, unencryptedEbsVolume, unencryptedRdsInstance]);
