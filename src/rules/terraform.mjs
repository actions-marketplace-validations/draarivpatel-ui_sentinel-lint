import { defineRule } from '../rule-api.mjs';
import { positionAt, reportFindingLimit } from './helpers.mjs';

const DOCS = 'docs/rules.md#';

const MAX_FINDINGS_PER_FILE = 100;
const ACCESS_BLOCK = 'aws_s3_bucket_public_access_block';

const PUBLIC_ACL_NAMES = new Set(['acl', 'block_public_acls']);
const EBS_NAMES = new Set(['encrypted']);
const S3_VERSIONING_NAMES = new Set(['enabled', 'status']);
const DYNAMODB_PITR_NAMES = new Set(['enabled']);
const CLOUDTRAIL_VALIDATION_NAMES = new Set(['enable_log_file_validation']);
const RDS_ENCRYPTION_NAMES = new Set(['storage_encrypted']);
const ELASTICACHE_AT_REST_NAMES = new Set([
  'at_rest_encryption_enabled',
  'engine',
  'global_replication_group_id',
]);
const MEMORYDB_TLS_NAMES = new Set(['tls_enabled']);
const LB_LISTENER_NAMES = new Set(['protocol']);
const RDS_RESOURCE_TYPES = new Set(['aws_db_instance', 'aws_rds_cluster']);
const RDS_PUBLICLY_ACCESSIBLE_NAMES = new Set(['publicly_accessible']);
const RDS_PUBLIC_RESOURCE_TYPES = new Set(['aws_db_instance', 'aws_rds_cluster_instance']);
const KMS_ROTATION_NAMES = new Set([
  'enable_key_rotation',
  'customer_master_key_spec',
  'key_usage',
  'custom_key_store_id',
]);
const IMDS_NAMES = new Set(['http_tokens', 'http_endpoint']);
const IMDS_RESOURCES = new Set([
  'aws_instance',
  'aws_launch_template',
  'aws_launch_configuration',
  'aws_spot_instance_request',
]);
// The names of the rules that need no lists. A new rule of that kind adds its names.
const SETTING_NAMES = new Set([
  ...PUBLIC_ACL_NAMES,
  ...EBS_NAMES,
  ...S3_VERSIONING_NAMES,
  ...DYNAMODB_PITR_NAMES,
  ...CLOUDTRAIL_VALIDATION_NAMES,
  ...RDS_ENCRYPTION_NAMES,
  ...ELASTICACHE_AT_REST_NAMES,
  ...MEMORYDB_TLS_NAMES,
  ...LB_LISTENER_NAMES,
  ...RDS_PUBLICLY_ACCESSIBLE_NAMES,
  ...KMS_ROTATION_NAMES,
  ...IMDS_NAMES,
]);
const PUBLIC_ACL_VALUES = [
  'public-read',
  'public-read-write',
  'authenticated-read',
];

// The parts of Terraform code that matter here, read from left to right.
const CODE_RE =
  /(?<skip>[^\S\n]+|(?:#|\/\/)[^\n]*)|\/\*|<<-?(?<heredoc>[\p{L}_][\p{L}\p{N}_-]*)[^\n]*|(?<word>[\p{L}\p{N}_][\p{L}\p{N}_-]*)|[=!<>]=|=>|[^]/gu;
// The parts of a string: escapes, the start of an interpolation, its end and the end of the line.
const STRING_RE = /\\[^\n]|\$\$\{|%%\{|[$%]\{|"|\n/g;

// What matters in the rest of an expression: comments, strings, heredocs, brackets, line ends and operators.
const REST_RE = /(?<comment>#[^\n]*|\/\/[^\n]*|\/\*[^]*?(?:\*\/|$))|"|<<|\|\||&&|[=!<>]=|\n|[^\s\w]/g;
const MAX_EXPRESSION = 4096;

/** Where the string that starts at `start` ends, with the strings in its interpolations. */
function stringEnd(text, start, limit) {
  const open = ['"'];
  let index = start + 1;
  while (index < limit && open.length > 0) {
    const char = text[index];
    if (open.at(-1) !== '"') {
      if (char === '"' || char === '{') open.push(char);
      else if (char === '}') open.pop();
    } else if (char === '"') {
      open.pop();
    } else if (char === '\\') {
      index += 1;
    } else if ((char === '$' || char === '%') && text[index + 1] === '{') {
      open.push('{');
      index += 1;
    } else if ((char === '$' || char === '%') && text.startsWith(`${char}{`, index + 1)) {
      // "$${" is plain text.
      index += 2;
    }
    index += 1;
  }
  return index;
}

/**
 * True when the literal before `at` settles the whole expression: `false && x` is always false and `true || x`
 * always true. `parentheses` is the number of brackets that are open around the literal.
 */
function settlesExpression(text, at, word, parentheses) {
  const operator = text.slice(at, at + 2);
  if (!(word === 'false' && operator === '&&') && !(word === 'true' && operator === '||')) return false;
  const limit = Math.min(text.length, at + MAX_EXPRESSION);
  let around = parentheses;
  let inside = 0;
  // The brackets around the literal have just ended, so an operator that follows takes their result.
  let closed = false;
  let index = at + 2;
  while (index < limit) {
    REST_RE.lastIndex = index;
    const match = REST_RE.exec(text);
    if (match === null || match.index >= limit) break;
    index = REST_RE.lastIndex;
    const token = match[0];
    if (match.groups.comment !== undefined) continue;
    if (token === '"') {
      index = stringEnd(text, match.index, limit);
    } else if (token === '\n') {
      if (inside === 0 && around === 0) return true;
    } else if ('([{'.includes(token)) {
      inside += 1;
    } else if (inside > 0) {
      if (')]}'.includes(token)) inside -= 1;
    } else if (token === ')' && around > 0) {
      around -= 1;
      closed = true;
    } else if (')]},'.includes(token)) {
      return around === 0;
    } else if (token === operator) {
      // The same chain goes on, such as `false && a && b`.
      closed = false;
    } else if (closed || token === '?' || token === '<<' || (token === '||' && word === 'false')) {
      return false;
    }
  }
  return around === 0 && inside === 0 && limit === text.length;
}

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
 * strings, comments and heredocs. Each has its value as `text` for a plain string,
 * as `word`, or as `list` with the plain strings that are whole items of a list. The
 * `block` around it is `{ type, labels, parent, offset }`. An object and every other
 * pair of braces is a block with the type null.
 * Only the names in `listNames` get a `list`; an object in another list is read like the rest.
 * With an `initialBlock` the text is the inside of an object that starts at `baseOffset`.
 */
function readAssignments(text, names, listNames = names, initialBlock = null, baseOffset = 0) {
  const found = [];
  // Strings, and the interpolations in them. An interpolation keeps what was read around it.
  const open = [];
  let block = initialBlock;
  const inObject = initialBlock !== null;
  // The words of this line that can be the head of a block, such as `resource "type" "name"`.
  let head = [];
  // The assignment whose value comes next.
  let pending = null;
  let literal = null;
  let parentheses = 0;
  // The list that is the value of an assignment: its plain strings as `items`, the string
  // that is an item when a comma or the end follows, and whether an item can start here.
  let list = null;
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
      if (list !== null && open.length === 0) {
        list.item = list.fresh ? value : undefined;
        list.fresh = false;
      } else if (pending !== null) {
        pending.text = value;
        literal = pending;
      } else if (head.length > 0) head.push({ value });
      // Only the keys of an object can stand in quotes.
      else if (inObject && value !== undefined) head.push({ value, offset: string.start - 1 + baseOffset });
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
    // A literal can be the left operand of a comparison or calculation.
    // Look past comments and closing parentheses before accepting it.
    if (literal !== null) {
      if (match[0] === ')' && parentheses > 0) {
        parentheses -= 1;
        continue;
      }
      if (match[0] === '\n' && parentheses > 0) continue;
      if ('=!?<>+-*/%&|.['.includes(match[0][0]) && !settlesExpression(text, match.index, literal.word ?? literal.text, parentheses)) {
        literal.word = undefined;
        literal.text = undefined;
      }
      literal = null;
    }
    const dotted = afterDot;
    afterDot = match[0] === '.';
    if (match[0] === '"') {
      open.push({ kind: 'string', start: index, plain: true });
      continue;
    }
    // The value can stand in brackets.
    if (match[0] === '(' && pending !== null) {
      parentheses += 1;
      continue;
    }
    if (match[0] === '[' && pending !== null && listNames.has(pending.name)) {
      pending.list = [];
      pending.listOffset = match.index + baseOffset;
      list = { items: pending.list, item: undefined, fresh: true, depth: 1, setting: pending };
      pending = null;
      continue;
    }
    if (list !== null && top === undefined) {
      if (match[0] === '\n') continue;
      if (list.depth === 1 && (match[0] === ',' || match[0] === ']')) {
        if (list.item !== undefined) list.items.push(list.item);
        list.fresh = true;
      } else {
        list.fresh = false;
      }
      list.item = undefined;
      if (heredoc !== undefined) index = heredocEnd(text, index + 1, heredoc);
      else if ('[({'.includes(match[0])) list.depth += 1;
      else if ('])}'.includes(match[0])) list.depth -= 1;
      if (list.depth === 0) {
        list.setting.listEnd = index + baseOffset;
        list = null;
        head = [];
      }
      continue;
    }
    // A negative number, such as the protocol -1.
    if (match[0] === '-' && pending !== null) {
      pending.word = '-';
      continue;
    }
    if (word !== undefined && pending === null && !dotted) {
      head.push({ value: word, offset: match.index + baseOffset });
      continue;
    }
    if (word !== undefined && pending !== null) {
      pending.word = (pending.word ?? '') + word;
      literal = pending;
    }
    pending = null;

    if (heredoc !== undefined) {
      index = heredocEnd(text, index + 1, heredoc);
    } else if ((match[0] === '=' || (inObject && match[0] === ':')) && head.length === 1 && open.length === 0 && names.has(head[0].value)) {
      pending = {
        name: head[0].value,
        text: undefined,
        word: undefined,
        list: undefined,
        listOffset: undefined,
        listEnd: undefined,
        block,
        offset: head[0].offset,
      };
      parentheses = 0;
      found.push(pending);
    } else if (match[0] === '{') {
      block = {
        type: head[0]?.value ?? null,
        labels: head.slice(1).map((label) => label.value),
        parent: block,
        offset: head[0]?.offset ?? match.index + baseOffset,
      };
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

/**
 * The plain objects of the list from `listOffset` to `listEnd`. Expressions are left out. Only
 * the text of the list is read, so many broken lists do not each search the rest of the file.
 */
function literalObjectRanges(file, listOffset, listEnd) {
  const text = file.slice(listOffset, listEnd);
  const ranges = [];
  const delimiters = [{ close: ']' }];
  let objectStart;
  let itemStart = true;
  let afterObject = false;
  let index = 1;
  while (index < text.length) {
    CODE_RE.lastIndex = index;
    const match = CODE_RE.exec(text);
    const { heredoc, skip } = match.groups;
    index = CODE_RE.lastIndex;
    if (skip !== undefined) continue;
    if (match[0] === '/*') {
      const end = text.indexOf('*/', index);
      if (end === -1) return [];
      index = end + 2;
      continue;
    }
    if (match[0] === '"') {
      index = stringEnd(text, match.index, text.length);
      if (delimiters.length === 1) {
        if (itemStart) itemStart = false;
        afterObject = false;
      }
      continue;
    }
    if (heredoc !== undefined) {
      index = heredocEnd(text, index + 1, heredoc);
      if (delimiters.length === 1) {
        if (itemStart) itemStart = false;
        afterObject = false;
      }
      continue;
    }

    const current = delimiters.at(-1);
    if (delimiters.length === 1) {
      if (match[0] === ']') return ranges;
      if (match[0] === '\n') {
        if (itemStart || afterObject) itemStart = true;
        afterObject = false;
        continue;
      }
      if (match[0] === ',') {
        itemStart = true;
        afterObject = false;
        continue;
      }
      if (match[0] === '{' && itemStart) {
        objectStart = match.index;
        delimiters.push({ close: '}', object: true });
        itemStart = false;
        afterObject = false;
        continue;
      }
      itemStart = false;
      afterObject = false;
    }
    if ('[({'.includes(match[0])) {
      delimiters.push({ close: { '[': ']', '(': ')', '{': '}' }[match[0]] });
    } else if (')]}'.includes(match[0])) {
      if (current.close !== match[0]) return [];
      const closed = delimiters.pop();
      if (closed.object) {
        ranges.push({ start: listOffset + objectStart, end: listOffset + match.index + 1 });
        afterObject = true;
      }
    }
  }
  return [];
}

// Every rule for one setting needs the same reading, so each file is read once for all of them.
const settings = new WeakMap();

/** The assignments of the wanted names in the file of `ctx`. The names must be in SETTING_NAMES. */
function settingsOf(ctx, names) {
  let found = settings.get(ctx.file);
  if (found === undefined) {
    found = readAssignments(ctx.text, SETTING_NAMES, PUBLIC_ACL_NAMES);
    settings.set(ctx.file, found);
  }
  return found.filter((assignment) => names.has(assignment.name));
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
    for (const { name, text, word, block, offset } of settingsOf(ctx, PUBLIC_ACL_NAMES)) {
      let message;
      if (name === 'acl' && text === 'authenticated-read') {
        message =
          'S3 bucket ACL "authenticated-read" lets every AWS account read the bucket, not only the users of the owner\'s account. Remove the ACL and keep the bucket private.';
      } else if (name === 'acl' && PUBLIC_ACL_VALUES.includes(text)) {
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
    for (const { text, word, block, offset } of settingsOf(ctx, EBS_NAMES)) {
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
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_ENCRYPTION_NAMES)) {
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

const unencryptedDocdbCluster = defineRule({
  id: 'terraform/docdb-unencrypted-cluster',
  title: 'DocumentDB cluster storage encryption is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformdocdb-unencrypted-cluster',
  rationale:
    'A DocumentDB cluster with storage encryption explicitly disabled stores cluster data and snapshots unencrypted at rest, which can expose sensitive data if the underlying storage is accessed without authorization.',
  fix:
    'Set storage_encrypted = true when creating the cluster. For an existing unencrypted cluster, create an encrypted replacement and migrate its data; encryption cannot be enabled in place.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_ENCRYPTION_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_docdb_cluster') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'DocumentDB cluster explicitly disables storage encryption. Set storage_encrypted to true.',
      });
    }
    return findings;
  },
});

const unencryptedNeptuneCluster = defineRule({
  id: 'terraform/neptune-unencrypted-cluster',
  title: 'Neptune cluster storage encryption is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformneptune-unencrypted-cluster',
  rationale:
    'A Neptune cluster with storage encryption explicitly disabled stores cluster data and snapshots unencrypted at rest, which can expose sensitive graph data if the underlying storage is accessed without authorization.',
  fix:
    'Set storage_encrypted = true when creating the cluster. For an existing unencrypted cluster, create an encrypted replacement and migrate its data; encryption cannot be enabled in place.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_ENCRYPTION_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_neptune_cluster') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'Neptune cluster explicitly disables storage encryption. Set storage_encrypted to true.',
      });
    }
    return findings;
  },
});

const rdsPubliclyAccessible = defineRule({
  id: 'terraform/rds-publicly-accessible',
  title: 'RDS instance is publicly accessible',
  category: 'terraform',
  severity: 'error',
  cwe: 'CWE-284',
  docsUrl: DOCS + 'terraformrds-publicly-accessible',
  rationale:
    'An RDS instance with publicly_accessible enabled gets a public address, so only its security group keeps the internet out. Public database endpoints increase exposure to brute force, vulnerability scanning and unauthorized access.',
  fix:
    'Set publicly_accessible = false and place the database in private subnets. Expose access only through controlled application or bastion paths.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_PUBLICLY_ACCESSIBLE_NAMES)) {
      // Terraform reads the string "true" as the value true.
      if ((word ?? text) !== 'true' || block?.type !== 'resource' || !RDS_PUBLIC_RESOURCE_TYPES.has(block.labels[0])) {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'RDS instance sets publicly_accessible = true, so the database gets a public address. Set publicly_accessible to false.',
      });
    }
    return findings;
  },
});

const REDSHIFT_PUBLIC_RESOURCE_TYPES = new Set(['aws_redshift_cluster']);

const redshiftPubliclyAccessible = defineRule({
  id: 'terraform/redshift-publicly-accessible',
  title: 'Redshift cluster is publicly accessible',
  category: 'terraform',
  severity: 'error',
  cwe: 'CWE-284',
  docsUrl: DOCS + 'terraformredshift-publicly-accessible',
  rationale:
    'A Redshift cluster with publicly_accessible enabled gets a public address, so only its security group keeps the internet out. Public database endpoints increase exposure to brute force, vulnerability scanning and unauthorized access.',
  fix:
    'Set publicly_accessible = false and place the cluster in private subnets. Expose access only through controlled application or bastion paths.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_PUBLICLY_ACCESSIBLE_NAMES)) {
      // Terraform reads the string "true" as the value true.
      if ((word ?? text) !== 'true' || block?.type !== 'resource' || !REDSHIFT_PUBLIC_RESOURCE_TYPES.has(block.labels[0])) {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'Redshift cluster sets publicly_accessible = true, so the cluster gets a public address. Set publicly_accessible to false.',
      });
    }
    return findings;
  },
});

const unencryptedRedshiftCluster = defineRule({
  id: 'terraform/redshift-unencrypted-cluster',
  title: 'Redshift cluster encryption is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformredshift-unencrypted-cluster',
  rationale:
    'A Redshift cluster with encryption explicitly disabled stores warehouse data and snapshots unencrypted at rest, which can expose sensitive data if the underlying storage is accessed without authorization.',
  fix:
    'Set encrypted = true. An existing cluster can be changed in place: Redshift moves its data to a new encrypted cluster, and the cluster can be read-only until that is done. Turn off copying snapshots to another Region first.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, EBS_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_redshift_cluster') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'Redshift cluster sets encrypted = false, leaving data and snapshots unencrypted at rest. Set encrypted = true.',
      });
    }
    return findings;
  },
});

/** Only symmetric encryption keys outside a custom key store can rotate. A variable may be any of the others. */
function kmsKeyCannotRotate(values) {
  // Terraform reads null as a setting that is not there.
  const isOther = (name, usual) => {
    const setting = values.get(name);
    return setting !== undefined && setting.word !== 'null' && setting.text !== usual;
  };
  return (
    isOther('customer_master_key_spec', 'SYMMETRIC_DEFAULT') ||
    isOther('key_usage', 'ENCRYPT_DECRYPT') ||
    isOther('custom_key_store_id', '')
  );
}

const kmsKeyRotationDisabled = defineRule({
  id: 'terraform/kms-key-rotation-disabled',
  title: 'KMS key rotation is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-324',
  docsUrl: DOCS + 'terraformkms-key-rotation-disabled',
  rationale:
    'A KMS key with automatic rotation disabled keeps using the same key material indefinitely. Regular rotation limits the amount of data protected by one key version and reduces exposure if key material is compromised.',
  fix:
    'Set enable_key_rotation = true on the aws_kms_key resource so AWS rotates the key material automatically each year.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const groups = new Map();
    for (const assignment of settingsOf(ctx, KMS_ROTATION_NAMES)) {
      if (assignment.block === null) continue;
      let group = groups.get(assignment.block);
      if (group === undefined) {
        group = { block: assignment.block, values: new Map(), rotation: [] };
        groups.set(assignment.block, group);
      }
      if (assignment.name === 'enable_key_rotation') group.rotation.push(assignment);
      else group.values.set(assignment.name, assignment);
    }

    const findings = [];
    const ordered = [...groups.values()].sort((a, b) => a.block.offset - b.block.offset);
    for (const { block, values, rotation } of ordered) {
      if (block.type !== 'resource' || block.labels[0] !== 'aws_kms_key') continue;
      if (kmsKeyCannotRotate(values)) continue;
      for (const { text, word, offset } of rotation) {
        // Terraform reads the string "false" as the value false.
        if ((word ?? text) !== 'false') continue;
        if (findings.length === MAX_FINDINGS_PER_FILE) {
          reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
          return findings;
        }
        findings.push({
          ...positionAt(ctx.text, offset),
          message: 'KMS key explicitly disables automatic key rotation. Set enable_key_rotation to true.',
        });
      }
    }
    return findings;
  },
});

const cloudtrailLogValidationDisabled = defineRule({
  id: 'terraform/cloudtrail-log-validation-disabled',
  title: 'CloudTrail log file validation is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-778',
  docsUrl: DOCS + 'terraformcloudtrail-log-validation-disabled',
  rationale: 'Disabling CloudTrail log file validation prevents cryptographic verification that delivered logs have not been modified or deleted.',
  fix: 'Set enable_log_file_validation = true on the aws_cloudtrail resource.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, CLOUDTRAIL_VALIDATION_NAMES)) {
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_cloudtrail') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'CloudTrail explicitly disables log file validation. Set enable_log_file_validation to true.',
      });
    }
    return findings;
  },
});

const SECURITY_GROUP_NAMES = new Set([
  'type',
  'ingress',
  'from_port',
  'to_port',
  'protocol',
  'ip_protocol',
  'cidr_blocks',
  'ipv6_cidr_blocks',
  'cidr_ipv4',
  'cidr_ipv6',
]);
const PUBLIC_CIDRS = new Set(['0.0.0.0/0', '::/0']);
// The protocols that carry neither SSH nor RDP, by name and by number.
const OTHER_PROTOCOLS = new Set(['udp', '17', 'icmp', '1', 'icmpv6', '58']);
const CIDR_NAMES = ['cidr_blocks', 'ipv6_cidr_blocks', 'cidr_ipv4', 'cidr_ipv6'];

function assignmentValue(assignment) {
  return assignment.word ?? assignment.text;
}

function assignmentValues(assignment) {
  if (assignment === undefined) return [];
  const values = [];
  if (assignment.text !== undefined) values.push(assignment.text);
  if (assignment.word !== undefined) values.push(assignment.word);
  if (Array.isArray(assignment.list)) values.push(...assignment.list);
  return values;
}

function portNumber(assignment) {
  const value = assignment === undefined ? undefined : assignmentValue(assignment);
  return typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : null;
}

function portExposed(from, to, port) {
  return from === port || to === port || (from !== null && to !== null && from <= port && port <= to);
}

function publicCidrs(attrs) {
  const found = [];
  for (const name of CIDR_NAMES) {
    for (const value of assignmentValues(attrs.get(name))) {
      if (PUBLIC_CIDRS.has(value) && !found.includes(value)) found.push(value);
    }
  }
  return found;
}

function ingressRuleKind(block) {
  // The settings of `dynamic "ingress"` stand in its `content` block.
  const dynamic = block.type === 'content' && block.parent?.type === 'dynamic' && block.parent.labels[0] === 'ingress';
  const owner = dynamic ? block.parent.parent : block.type === 'ingress' ? block.parent : null;
  if (owner?.type === 'resource' && owner.labels[0] === 'aws_security_group') return 'inline';
  if (block.type !== 'resource') return null;
  if (block.labels[0] === 'aws_vpc_security_group_ingress_rule') return 'ingress-rule';
  if (block.labels[0] === 'aws_security_group_rule') return 'security-group-rule';
  return null;
}

const openSecurityGroupIngress = defineRule({
  id: 'terraform/open-security-group-ingress',
  title: 'Security group ingress is open to the internet',
  category: 'terraform',
  severity: 'critical',
  cwe: 'CWE-284',
  docsUrl: DOCS + 'terraformopen-security-group-ingress',
  rationale:
    'Security group ingress rules that expose SSH, RDP or every port to 0.0.0.0/0 or ::/0 allow any internet host to reach administrative services or the full port range.',
  fix: 'Restrict cidr_blocks, ipv6_cidr_blocks, cidr_ipv4 or cidr_ipv6 to trusted addresses and narrow the port range to the ports you need.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const assignments = readAssignments(ctx.text, SECURITY_GROUP_NAMES);
    const objectAssignments = [];
    for (const assignment of assignments) {
      if (assignment.name !== 'ingress' || assignment.listEnd === undefined) continue;
      for (const range of literalObjectRanges(ctx.text, assignment.listOffset, assignment.listEnd)) {
        const block = { type: 'ingress', labels: [], parent: assignment.block, offset: range.start };
        const inside = ctx.text.slice(range.start + 1, range.end - 1);
        for (const setting of readAssignments(inside, SECURITY_GROUP_NAMES, SECURITY_GROUP_NAMES, block, range.start + 1)) {
          objectAssignments.push(setting);
        }
      }
    }

    const groups = new Map();
    for (const assignment of [...assignments, ...objectAssignments]) {
      if (assignment.block === null) continue;
      let group = groups.get(assignment.block);
      if (group === undefined) {
        group = { block: assignment.block, values: new Map() };
        groups.set(assignment.block, group);
      }
      group.values.set(assignment.name, assignment);
    }

    const findings = [];
    const ordered = [...groups.values()].sort((a, b) => a.block.offset - b.block.offset);
    for (const { block, values } of ordered) {
      const kind = ingressRuleKind(block);
      if (kind === null) continue;
      if (kind === 'security-group-rule') {
        const type = values.get('type');
        if (type === undefined || assignmentValue(type) !== 'ingress') continue;
      }

      const from = portNumber(values.get('from_port'));
      const to = portNumber(values.get('to_port'));
      const setting = values.get('protocol') ?? values.get('ip_protocol');
      const protocol = (setting === undefined ? undefined : assignmentValue(setting))?.toLowerCase();
      const allPorts = (from === 0 && to === 65535) || protocol === '-1' || protocol === 'all';
      const ssh = !allPorts && !OTHER_PROTOCOLS.has(protocol) && portExposed(from, to, 22);
      const rdp = !allPorts && !OTHER_PROTOCOLS.has(protocol) && portExposed(from, to, 3389);
      if (!allPorts && !ssh && !rdp) continue;

      const cidrs = publicCidrs(values);
      if (cidrs.length === 0) continue;

      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      const exposes = [];
      if (allPorts) exposes.push('all ports');
      if (ssh) exposes.push('SSH (port 22)');
      if (rdp) exposes.push('RDP (port 3389)');
      findings.push({
        ...positionAt(ctx.text, block.offset),
        message: `Security group ingress exposes ${exposes.join(', ')} to ${cidrs.join(', ')}. Restrict the CIDR blocks to trusted networks and narrow the port range.`,
      });
    }
    return findings;
  },
});

const unencryptedRdsGlobalCluster = defineRule({
  id: 'terraform/rds-global-cluster-unencrypted',
  title: 'RDS global cluster storage encryption is disabled',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformrds-global-cluster-unencrypted',
  rationale:
    'An RDS global cluster with storage encryption explicitly disabled stores cluster data without encryption at rest.',
  fix:
    'Set storage_encrypted = true when creating the global cluster. For an existing unencrypted global cluster, create a new encrypted global cluster and migrate the data.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_ENCRYPTION_NAMES)) {
      // Terraform reads the string "false" as the value false.
      if (
        (word ?? text) !== 'false' ||
        block?.type !== 'resource' ||
        block.labels[0] !== 'aws_rds_global_cluster'
      ) {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message:
          'RDS global cluster explicitly disables storage encryption. Set storage_encrypted to true.',
      });
    }
    return findings;
  },
});

const dmsPubliclyAccessible = defineRule({
  id: 'terraform/dms-publicly-accessible',
  title: 'DMS replication instance is publicly accessible',
  category: 'terraform',
  severity: 'error',
  cwe: 'CWE-284',
  docsUrl: DOCS + 'terraformdms-publicly-accessible',
  rationale:
    'A DMS replication instance with publicly_accessible enabled gets a public address, exposing migration endpoints beyond private subnets.',
  fix:
    'Set publicly_accessible = false and place the replication instance in private subnets. Expose access only through controlled network paths.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, RDS_PUBLICLY_ACCESSIBLE_NAMES)) {
      // Terraform reads the string "true" as the value true.
      if ((word ?? text) !== 'true' || block?.type !== 'resource' || block.labels[0] !== 'aws_dms_replication_instance') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'DMS replication instance sets publicly_accessible = true, exposing migration endpoints beyond private subnets. Set publicly_accessible to false.',
      });
    }
    return findings;
  },
});

const s3BucketVersioningDisabled = defineRule({
  id: 'terraform/s3-bucket-versioning-disabled',
  title: 'S3 bucket versioning is explicitly disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-770',
  docsUrl: DOCS + 'terraforms3-bucket-versioning-disabled',
  rationale:
    'With versioning turned off, S3 keeps no new object versions, so a later accidental overwrite or delete, or a ransomware event, can be final.',
  fix:
    'Use an aws_s3_bucket_versioning resource with status = "Enabled" in its versioning_configuration block, or set enabled = true where the bucket still has the older versioning block. Do not use both for one bucket.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { name, text, word, block, offset } of settingsOf(ctx, S3_VERSIONING_NAMES)) {
      const owner = block?.parent;
      if (owner?.type !== 'resource') continue;
      let message;
      // Terraform reads the string "false" as the value false.
      if (name === 'enabled' && block.type === 'versioning' && owner.labels[0] === 'aws_s3_bucket' && (word ?? text) === 'false') {
        message = 'S3 bucket sets versioning enabled = false, so S3 keeps no new versions of overwritten or deleted objects. Set enabled = true.';
      } else if (name === 'status' && block.type === 'versioning_configuration' && owner.labels[0] === 'aws_s3_bucket_versioning' && text === 'Disabled') {
        message = 'S3 bucket versioning sets status = "Disabled", so S3 keeps no versions of overwritten or deleted objects. Set status to "Enabled".';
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

const dynamodbPitrDisabled = defineRule({
  id: 'terraform/dynamodb-pitr-disabled',
  title: 'DynamoDB point-in-time recovery is explicitly disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-770',
  docsUrl: DOCS + 'terraformdynamodb-pitr-disabled',
  rationale:
    'With point-in-time recovery turned off, a DynamoDB table has no continuous backup. After an accidental write or delete, only a separate backup can bring the data back.',
  fix:
    'Set enabled = true in the point_in_time_recovery block of the aws_dynamodb_table resource.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, DYNAMODB_PITR_NAMES)) {
      const owner = block?.parent;
      // Terraform reads the string "false" as the value false.
      if (
        block?.type !== 'point_in_time_recovery' ||
        owner?.type !== 'resource' ||
        owner.labels[0] !== 'aws_dynamodb_table' ||
        (word ?? text) !== 'false'
      ) {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message:
          'DynamoDB table sets point_in_time_recovery enabled = false, leaving no continuous backup. Set enabled = true.',
      });
    }
    return findings;
  },
});

const elasticacheAtRestEncryptionDisabled = defineRule({
  id: 'terraform/elasticache-at-rest-encryption-disabled',
  title: 'ElastiCache at-rest encryption is disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-311',
  docsUrl: DOCS + 'terraformelasticache-at-rest-encryption-disabled',
  rationale:
    'An ElastiCache replication group with at-rest encryption disabled or left out for the redis engine stores cached data and backups unencrypted on disk. This can expose sensitive data if the underlying storage or a backup is accessed without authorization.',
  fix: 'Set at_rest_encryption_enabled = true on the aws_elasticache_replication_group resource.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    // Group the settings by resource block, so an engine and the at-rest setting
    // of one group are judged together.
    const groups = new Map();
    for (const assignment of settingsOf(ctx, ELASTICACHE_AT_REST_NAMES)) {
      const { block } = assignment;
      if (block?.type !== 'resource' || block.labels[0] !== 'aws_elasticache_replication_group') continue;
      let group = groups.get(block);
      if (group === undefined) {
        group = { block, atRest: [], engine: [], global: [] };
        groups.set(block, group);
      }
      if (assignment.name === 'at_rest_encryption_enabled') group.atRest.push(assignment);
      else if (assignment.name === 'engine') group.engine.push(assignment);
      else group.global.push(assignment);
    }

    const findings = [];
    const ordered = [...groups.values()].sort((a, b) => a.block.offset - b.block.offset);
    for (const { block, atRest, engine, global } of ordered) {
      if (atRest.length > 0) {
        for (const { text, word, offset } of atRest) {
          // Terraform reads the string "false" as the value false.
          if ((word ?? text) !== 'false') continue;
          if (findings.length === MAX_FINDINGS_PER_FILE) {
            reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
            return findings;
          }
          findings.push({
            ...positionAt(ctx.text, offset),
            message:
              'ElastiCache replication group explicitly disables at-rest encryption. Set at_rest_encryption_enabled to true.',
          });
        }
        continue;
      }
      // A group in a global replication group takes its settings from the global one.
      if (global.length > 0) continue;
      // Only the plain written text counts. Other engines, variables and expressions stay quiet.
      if (engine.length === 0 || engine.some((assignment) => assignment.text !== 'redis')) continue;
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, block.offset),
        message:
          'ElastiCache replication group uses engine "redis" without at_rest_encryption_enabled, so at-rest encryption stays off by default. Set at_rest_encryption_enabled to true.',
      });
    }
    return findings;
  },
});

const memorydbTlsDisabled = defineRule({
  id: 'terraform/memorydb-tls-disabled',
  title: 'MemoryDB cluster has TLS disabled',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-319',
  docsUrl: DOCS + 'terraformmemorydb-tls-disabled',
  rationale:
    'Without TLS, MemoryDB sends traffic in plain text and requires the open-access ACL, which allows clients to connect without authentication.',
  fix: 'Set tls_enabled = true. Enabling TLS on an existing MemoryDB cluster requires replacing the cluster.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    for (const { text, word, block, offset } of settingsOf(ctx, MEMORYDB_TLS_NAMES)) {
      if ((word ?? text) !== 'false' || block?.type !== 'resource' || block.labels[0] !== 'aws_memorydb_cluster') {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message: 'MemoryDB cluster sets tls_enabled = false, leaving traffic unencrypted. Set tls_enabled = true.',
      });
    }
    return findings;
  },
});

/**
 * The resource that owns a metadata_options block, for a plain block and for
 * `dynamic "metadata_options"` whose settings stand in its `content` block.
 */
function imdsOwnerResource(block) {
  if (block === null) return null;
  // The settings of `dynamic "metadata_options"` stand in its `content` block.
  const dynamic =
    block.type === 'content' &&
    block.parent?.type === 'dynamic' &&
    block.parent.labels[0] === 'metadata_options';
  const owner = dynamic ? block.parent.parent : block.type === 'metadata_options' ? block.parent : null;
  if (owner?.type === 'resource' && IMDS_RESOURCES.has(owner.labels[0])) return owner;
  return null;
}

const imdsV1Allowed = defineRule({
  id: 'terraform/imds-v1-allowed',
  title: 'EC2 instance or launch template allows IMDSv1',
  category: 'terraform',
  severity: 'error',
  cwe: 'CWE-918',
  docsUrl: DOCS + 'terraformimds-v1-allowed',
  rationale:
    'Setting http_tokens to "optional" in metadata_options keeps AWS Instance Metadata Service v1 (IMDSv1) enabled. An SSRF vulnerability on the instance can query IMDSv1 without a session token to steal temporary IAM credentials.',
  fix:
    'Set http_tokens = "required" inside metadata_options to enforce IMDSv2 session tokens.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    // Group the settings by their metadata_options block, so http_endpoint = "disabled"
    // in the same block keeps http_tokens = "optional" quiet.
    const groups = new Map();
    for (const assignment of settingsOf(ctx, IMDS_NAMES)) {
      const owner = imdsOwnerResource(assignment.block);
      if (owner === null) continue;
      const key = assignment.block;
      let group = groups.get(key);
      if (group === undefined) {
        group = { owner, tokens: [], endpoint: [] };
        groups.set(key, group);
      }
      if (assignment.name === 'http_tokens') group.tokens.push(assignment);
      else group.endpoint.push(assignment);
    }

    const findings = [];
    const ordered = [...groups.values()].sort((a, b) => a.owner.offset - b.owner.offset);
    for (const { owner, tokens, endpoint } of ordered) {
      // A disabled metadata endpoint makes the token setting unreachable.
      const disabled = endpoint.some((a) => (a.word ?? a.text) === 'disabled');
      if (disabled) continue;
      for (const { text, word, offset } of tokens) {
        if ((word ?? text) !== 'optional') continue;
        if (findings.length === MAX_FINDINGS_PER_FILE) {
          reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
          return findings;
        }
        findings.push({
          ...positionAt(ctx.text, offset),
          message: `${owner.labels[0]} sets http_tokens = "optional" in metadata_options, allowing IMDSv1. Set http_tokens to "required" to enforce IMDSv2.`,
        });
      }
    }
    return findings;
  },
});

/** The listener whose redirect this block is, also through `dynamic` blocks, or null. */
function redirectedListener(block) {
  let inRedirect = false;
  for (let at = block; at; at = at.parent) {
    if (at.type === 'resource') return inRedirect && at.labels[0] === 'aws_lb_listener' ? at : null;
    if (at.type === 'redirect' || (at.type === 'dynamic' && at.labels[0] === 'redirect')) inRedirect = true;
  }
  return null;
}

const lbListenerHttp = defineRule({
  id: 'terraform/lb-listener-http',
  title: 'Load balancer listener uses cleartext HTTP',
  category: 'terraform',
  severity: 'warning',
  cwe: 'CWE-319',
  docsUrl: DOCS + 'terraformlb-listener-http',
  rationale:
    'An aws_lb_listener with protocol = "HTTP" accepts unencrypted traffic unless it redirects requests to HTTPS. Credentials and request data sent over HTTP can be read or modified on the network path.',
  fix:
    'Set protocol = "HTTPS" on the aws_lb_listener resource, or configure a default_action redirect block with protocol = "HTTPS".',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    // Group protocol assignments by owning aws_lb_listener resource so a redirect
    // block with protocol = "HTTPS" only silences its own listener.
    const protocols = [];
    const redirected = new Set();
    for (const assignment of settingsOf(ctx, LB_LISTENER_NAMES)) {
      const { block, text, word } = assignment;
      if (block?.type === 'resource' && block.labels[0] === 'aws_lb_listener') {
        protocols.push(assignment);
        continue;
      }
      const value = word ?? text;
      // A redirect to a variable can be one to HTTPS, so it stays quiet too.
      if (value === undefined || value === 'HTTPS' || value.includes('${')) redirected.add(redirectedListener(block));
    }

    const findings = [];
    for (const { block, text, word, offset } of protocols) {
      if ((word ?? text) !== 'HTTP' || redirected.has(block)) continue;
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, offset),
        message:
          'aws_lb_listener uses protocol = "HTTP" without an HTTPS redirect. Use protocol = "HTTPS" or redirect traffic to HTTPS.',
      });
    }
    return findings;
  },
});

export const terraformRules = Object.freeze([
  publicBucketAcl,
  unencryptedEbsVolume,
  unencryptedRdsInstance,
  rdsPubliclyAccessible,
  kmsKeyRotationDisabled,
  cloudtrailLogValidationDisabled,
  openSecurityGroupIngress,
  redshiftPubliclyAccessible,
  unencryptedDocdbCluster,
  unencryptedNeptuneCluster,
  unencryptedRedshiftCluster,
  unencryptedRdsGlobalCluster,
  dmsPubliclyAccessible,
  s3BucketVersioningDisabled,
  dynamodbPitrDisabled,
  imdsV1Allowed,
  elasticacheAtRestEncryptionDisabled,
  memorydbTlsDisabled,
  lbListenerHttp,
]);
