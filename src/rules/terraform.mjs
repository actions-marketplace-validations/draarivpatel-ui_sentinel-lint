import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';

const DOCS = 'docs/rules.md#';

const MAX_FINDINGS_PER_FILE = 100;
const ACCESS_BLOCK = 'aws_s3_bucket_public_access_block';

const PUBLIC_ACL_VALUES = [
  'public-read',
  'public-read-write',
  'website',
];

// The parts of a line that matter here, read from left to right. Strings and
// comments come as one piece, so nothing inside them counts as code.
const TOKEN_RE = new RegExp([
  /resource\s+"(?<resource>[^"]*)"\s+"[^"]*"\s*\{/,
  /(?<![\w.-])(?<name>acl|block_public_acls|encrypted)\s*=(?!=)\s*(?:"(?<text>[^"]*)"|(?<word>\w+))/,
  /"(?:\\.|[^"\\])*"?/,
  /<<-?(?<heredoc>\w+)/,
  /(?<comment>\/\*)/,
  /(?:#|\/\/).*/,
  /(?<brace>[{}])/,
].map((part) => part.source).join('|'), 'g');

/** Read settings only outside comments, strings and heredoc bodies. */
function readAssignments(lines) {
  // A single token stream also accepts resource headers split across lines.
  const source = lines.join('\n');
  const found = [];
  const blocks = [];
  let cursor = 0;
  let line = 1;
  let lineStart = 0;
  TOKEN_RE.lastIndex = 0;

  for (;;) {
    const match = TOKEN_RE.exec(source);
    if (match === null) break;
    for (; cursor < match.index; cursor += 1) {
      if (source[cursor] === '\n') {
        line += 1;
        lineStart = cursor + 1;
      }
    }
    const { resource, name, text, word, brace, comment, heredoc } = match.groups;
    if (resource !== undefined) blocks.push(resource);
    else if (brace === '{') blocks.push(null);
    else if (brace === '}') blocks.pop();
    else if (comment !== undefined) {
      const end = source.indexOf('*/', TOKEN_RE.lastIndex);
      TOKEN_RE.lastIndex = end === -1 ? source.length : end + 2;
    } else if (heredoc !== undefined) {
      // Delimiters are identifiers, so this expression contains no user regex.
      const end = new RegExp('^\\s*' + heredoc + '[ \\t]*$', 'gm');
      end.lastIndex = source.indexOf('\n', TOKEN_RE.lastIndex);
      if (end.lastIndex < 0) break;
      const terminator = end.exec(source);
      TOKEN_RE.lastIndex = terminator === null ? source.length : end.lastIndex;
    } else if (name !== undefined) {
      // A boolean prefix of a conditional or comparison is not a literal value.
      const tail = source.slice(TOKEN_RE.lastIndex).match(/^[ \t]*(?:\/\*[^]*?\*\/[ \t]*)*/)[0];
      const next = source[TOKEN_RE.lastIndex + tail.length];
      const literal = next === undefined || next === '\n' || next === '\r'
        || next === '}' || next === '#' || source.startsWith('//', TOKEN_RE.lastIndex + tail.length);
      found.push({ name, text, word, literal, resource: blocks.at(-1), line, column: match.index - lineStart + 1 });
    }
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
    for (const { name, text, word, resource, line, column } of readAssignments(ctx.lines)) {
      let message;
      if (name === 'acl' && PUBLIC_ACL_VALUES.includes(text)) {
        message = `S3 bucket ACL "${text}" grants public access. Remove the public ACL and keep the bucket private.`;
      } else if (name === 'block_public_acls' && word === 'false' && resource === ACCESS_BLOCK) {
        message = 'S3 public access block disables blocking public ACLs. Set block_public_acls to true.';
      } else {
        continue;
      }
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({ line, column, message });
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
    for (const { name, word, literal, resource, line, column } of readAssignments(ctx.lines)) {
      if (name !== 'encrypted' || word !== 'false' || !literal || resource !== 'aws_ebs_volume') continue;
      if (findings.length === MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({ line, column, message: 'EBS volume sets encrypted = false, leaving data unencrypted at rest. Set encrypted = true.' });
    }
    return findings;
  },
});

export const terraformRules = Object.freeze([publicBucketAcl, unencryptedEbsVolume]);
