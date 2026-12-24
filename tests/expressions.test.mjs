import test from 'node:test';
import assert from 'node:assert/strict';
import { describeExpression, EMPTY_SCOPE, nestScope } from '../src/rules/expressions.mjs';
import { mapEntries, readYaml, scalarNode } from '../src/rules/yaml-reader.mjs';

const OUTER = nestScope(EMPTY_SCOPE, [
  { name: 'B', value: '${{ github.event.comment.body }}' },
  { name: 'D', value: '${{ github.sha }}' },
]);
const SCOPE = nestScope(OUTER, [{ name: 'C', value: 'x ${{ env.B }}' }]);

const UNTRUSTED = [
  'github.head_ref',
  'GitHub.Event.Comment.Body',
  "github.event.comment['body']",
  "github['event']['comment'].body",
  'toJSON(github.event)',
  'toJSON(github)',
  'fromJSON(toJSON(github.event.comment)).body',
  '(github.event).comment.body',
  "github.event.comment[format('b{0}','ody')]",
  'join(github.event.*.body)',
  "join(github.event.commits.*.message, ' ')",
  "inputs['x']",
  'toJSON(inputs)',
  'env.B',
  'ENV.B',
  'toJSON(env)',
  'env.C',
  '(github.event.comment || github.event.issue).body',
  "'}}' && github.event.comment.body",
];

const TRUSTED = [
  'github.sha',
  'github.event.issue.user.login',
  'secrets.X',
  'github.event',
  "contains(toJSON(github.event),'x')",
  "env.B == 'x'",
  "env.B && 'x'",
  'env.D',
  'steps.a.outputs.body',
  'myinputs.x',
  "'github.event.comment.body'",
];

for (const expression of UNTRUSTED) {
  test(`untrusted: ${expression}`, () => assert.equal(describeExpression(expression, SCOPE).untrusted, true));
}
for (const expression of TRUSTED) {
  test(`not untrusted: ${expression}`, () => assert.equal(describeExpression(expression, SCOPE).untrusted, false));
}

function valueOf(text) {
  const { documents } = readYaml(text);
  return scalarNode(mapEntries(documents[0], 'k')[0].value).value;
}

const VALUES = [
  ['plain over lines', 'k: a\n  b\n\n  c\nz: 1\n', 'a b\nc'],
  ['literal', 'k: |\n  a\n   b\n', 'a\n b\n'],
  ['folded and stripped', 'k: >-\n  a\n  b\n', 'a b'],
  ['indentation indicator', 'k: |1\n  a\n', ' a\n'],
  ['double quoted escapes', 'k: "\\x61\\u0062\\\n  c"\n', 'abc'],
  ['single quoted', "k: 'it''s'\n", "it's"],
  ['alias', 'a: &x v\nk: *x\n', 'v'],
  ['tag and anchor', 'k: !!str &y v\n', 'v'],
  ['explicit key', '? k\n: v\n', 'v'],
  ['flow', '{"k":v}', 'v'],
  ['comment', 'k: v # c\n', 'v'],
  ['hash inside a word', 'k: v#c\n', 'v#c'],
  ['lone carriage return', 'a: 1\rk: v\r', 'v'],
];
for (const [name, text, expected] of VALUES) {
  test(`YAML value: ${name}`, () => assert.equal(valueOf(text), expected));
}

test('positions count the lines an editor shows', () => {
  const yaml = readYaml('a: 1\nb:\n  - "x\\u0041"\n');
  const list = mapEntries(yaml.documents[0], 'b')[0].value;
  const position = yaml.position(list.items[0].start);
  assert.deepEqual([position.line, position.column], [3, 5]);
});

test('broken YAML is reported and the rest is still read', () => {
  const yaml = readYaml('a: "x" y\nk: v\n');
  assert.ok(yaml.errors.length > 0);
  assert.equal(scalarNode(mapEntries(yaml.documents[0], 'k')[0].value).value, 'v');
});
