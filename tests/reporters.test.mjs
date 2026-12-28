import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { RULE_COUNT } from '../src/rules/index.mjs';
import { REPORTER_NAMES, formatReport } from '../src/reporters/index.mjs';
import {
  SARIF_VERSION,
  artifactUri,
  fingerprintFor,
  formatSarif,
  toSarif,
} from '../src/reporters/sarif.mjs';
import { JSON_REPORT_VERSION, formatJson, toJson } from '../src/reporters/json.mjs';
import { formatTerminal, supportsColor } from '../src/reporters/terminal.mjs';
import { makeFinding, makeResult, scanTree } from './helpers.mjs';

test('SARIF output declares the 2.1.0 schema', () => {
  const log = toSarif(makeResult());
  assert.equal(log.version, SARIF_VERSION);
  assert.equal(log.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(log.runs.length, 1);
});

test('the SARIF driver lists every rule sorted by id', () => {
  const driver = toSarif(makeResult(), { version: '9.9.9' }).runs[0].tool.driver;
  assert.equal(driver.name, 'sentinel-lint');
  assert.equal(driver.version, '9.9.9');
  assert.equal(driver.rules.length, RULE_COUNT);
  const ids = driver.rules.map((rule) => rule.id);
  assert.deepEqual(ids, [...ids].sort());
});

test('SARIF results map severity onto levels', () => {
  const result = makeResult({
    findings: [
      makeFinding({ ruleId: 'repo/hardcoded-token', severity: 'critical' }),
      makeFinding({ ruleId: 'actions/unpinned-action', severity: 'warning', line: 4 }),
      makeFinding({ ruleId: 'repo/dangerous-eval', severity: 'error' }),
    ],
  });
  const levels = toSarif(result).runs[0].results.map((entry) => entry.level);
  assert.deepEqual(levels, ['error', 'warning', 'error']);
});

test('SARIF results point at the matching rule index', () => {
  const log = toSarif(makeResult());
  const entry = log.runs[0].results[0];
  assert.equal(log.runs[0].tool.driver.rules[entry.ruleIndex].id, entry.ruleId);
});

test('SARIF spans the whole Unicode tag character in an instruction file', async (t) => {
  const tag = String.fromCodePoint(0xe0020);
  const line = `\u{1f331}a${tag}\u200bb`;
  const result = await scanTree(t, { 'SECURITY.md': '', 'docs and notes/AGENTS.md': `start\r\n${line}` });
  const [run] = JSON.parse(formatSarif(result)).runs;
  const spans = run.results.map((entry) => {
    const { artifactLocation, region } = entry.locations[0].physicalLocation;
    assert.equal(artifactLocation.uri, 'docs%20and%20notes/AGENTS.md');
    assert.equal(region.startLine, 2);
    return line.slice(region.startColumn - 1, region.endColumn - 1);
  });
  assert.deepEqual(spans, [tag, '\u200b']);
});

test('SARIF regions carry 1 based positions', () => {
  const log = toSarif(makeResult({ findings: [makeFinding({ line: 7, column: 12 })] }));
  const region = log.runs[0].results[0].locations[0].physicalLocation.region;
  assert.equal(region.startLine, 7);
  assert.equal(region.startColumn, 12);
});

test('artifact URIs encode spaces and normalize separators', () => {
  assert.equal(artifactUri('src/my app.js'), 'src/my%20app.js');
  assert.equal(artifactUri('src\\app.js'), 'src/app.js');
});

test('SARIF results carry the encoded artifact URI', () => {
  const log = toSarif(makeResult({ findings: [makeFinding({ file: 'docs/my file.md' })] }));
  const location = log.runs[0].results[0].locations[0].physicalLocation;
  assert.equal(location.artifactLocation.uri, 'docs/my%20file.md');
});

test('fingerprints are stable for identical findings', () => {
  const finding = makeFinding();
  assert.equal(fingerprintFor(finding), fingerprintFor({ ...finding }));
  assert.notEqual(fingerprintFor(finding), fingerprintFor({ ...finding, message: 'other' }));
});

test('fingerprints do not depend on the line number', () => {
  const first = makeFinding({ line: 1, column: 1 });
  const second = makeFinding({ line: 90, column: 4 });
  assert.equal(fingerprintFor(first), fingerprintFor(second));
});

test('invalid MCP config fingerprints ignore only the parse position', async (t) => {
  const first = await scanTree(t, { '.mcp.json': '{ "mcpServers": nope }\n' });
  const moved = await scanTree(t, { '.mcp.json': '\n\n{ "mcpServers": nope }\n' });
  const before = first.findings.find((finding) => finding.ruleId === 'mcp/invalid-config');
  const after = moved.findings.find((finding) => finding.ruleId === 'mcp/invalid-config');
  assert.ok(before !== undefined && after !== undefined);
  assert.notEqual(before.message, after.message);
  assert.equal(fingerprintFor(before), fingerprintFor(after));
  assert.notEqual(
    fingerprintFor(before),
    fingerprintFor({ ...after, message: 'MCP configuration is not valid JSON: different at line 9, column 2.' }),
  );

  const beforeResult = toSarif(first).runs[0].results.find((result) => result.ruleId === 'mcp/invalid-config');
  const afterResult = toSarif(moved).runs[0].results.find((result) => result.ruleId === 'mcp/invalid-config');
  assert.deepEqual(beforeResult.partialFingerprints, afterResult.partialFingerprints);
});

test('formatSarif emits parseable text with a trailing newline', () => {
  const text = formatSarif(makeResult());
  assert.equal(text.endsWith('\n'), true);
  assert.equal(JSON.parse(text).version, '2.1.0');
});

test('diagnostics become invocation notifications', () => {
  const log = toSarif(
    makeResult({
      diagnostics: [{ code: 'rule-error', ruleId: 'repo/dangerous-eval', message: 'rule threw' }],
    }),
  );
  const notifications = log.runs[0].invocations[0].toolExecutionNotifications;
  assert.equal(notifications.length, 1);
  assert.equal(notifications[0].descriptor.id, 'rule-error');
  assert.equal(notifications[0].message.text, 'rule threw');
});

test('a scan with rule errors is marked unsuccessful', () => {
  const clean = toSarif(makeResult());
  const broken = toSarif(makeResult({ stats: { ruleErrors: 1 } }));
  assert.equal(clean.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(broken.runs[0].invocations[0].executionSuccessful, false);
});

test('toJson reports a versioned shape', () => {
  const report = toJson(makeResult(), { version: '9.9.9' });
  assert.equal(report.reportVersion, JSON_REPORT_VERSION);
  assert.equal(report.tool.name, 'sentinel-lint');
  assert.equal(report.tool.version, '9.9.9');
  assert.equal(report.summary.findings, 1);
  assert.equal(report.findings[0].ruleId, 'repo/dangerous-eval');
  assert.equal(report.findings[0].severity, 'error');
  assert.ok(Array.isArray(report.rules));
});

test('formatJson emits parseable text with a trailing newline', () => {
  const text = formatJson(makeResult());
  assert.equal(text.endsWith('\n'), true);
  assert.equal(JSON.parse(text).summary.findings, 1);
});

test('the JSON summary schema accepts full scans and paired --changed counts', async () => {
  const schema = JSON.parse(await readFile(new URL('../schemas/report-summary.schema.json', import.meta.url), 'utf8'));
  const validate = new Ajv().compile(schema);
  const full = toJson(makeResult()).summary;
  const changed = toJson(makeResult({ summary: { omittedUnchanged: 2, omittedRepository: 1 } })).summary;
  assert.equal(validate(full), true, JSON.stringify(validate.errors));
  assert.equal(validate(changed), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...full, omittedRepository: 1 }), false);
  assert.equal(validate({ ...changed, omittedRepository: -1 }), false);
});

test('the terminal reporter shows position, severity, rule and message', () => {
  const text = formatTerminal(makeResult());
  assert.match(text, /3:11/);
  assert.match(text, /ERROR/);
  assert.match(text, /repo\/dangerous-eval/);
  assert.match(text, /eval\(\) executes a string as code/);
});

test('the terminal reporter groups findings under one file header', () => {
  const text = formatTerminal(
    makeResult({
      findings: [makeFinding({ line: 1 }), makeFinding({ line: 5, column: 1 })],
    }),
  );
  assert.equal(text.split('src/app.js').length - 1, 1);
});

test('the terminal reporter prints the remediation line', () => {
  const text = formatTerminal(makeResult());
  assert.match(text, /fix: Replace it with a parser\./);
});

test('the terminal reporter quiet mode prints only the summary', () => {
  const text = formatTerminal(makeResult(), { quiet: true });
  assert.equal(text.includes('repo/dangerous-eval'), false);
  assert.equal(text.includes('sentinel-lint'), false);
  assert.match(text, /3 files scanned, 1 finding \(1 error\)/);
});

test('the terminal reporter truncates at maxFindings', () => {
  const findings = [makeFinding({ line: 1 }), makeFinding({ line: 2 }), makeFinding({ line: 3 })];
  const text = formatTerminal(makeResult({ findings }), { maxFindings: 1 });
  assert.match(text, /2 more findings not shown/);
  assert.equal(text.includes('1:11'), true);
});

test('the terminal reporter adds color only when asked', () => {
  const plain = formatTerminal(makeResult(), { color: false });
  const colored = formatTerminal(makeResult(), { color: true });
  assert.equal(plain.includes('\u001b['), false);
  assert.equal(colored.includes('\u001b['), true);
});

test('the terminal reporter summarises a clean scan', () => {
  const text = formatTerminal(makeResult({ findings: [] }));
  assert.match(text, /no findings/);
});

test('the terminal reporter names the config file below scan root when one is used', () => {
  const text = formatTerminal(makeResult(), { configPath: '/repo/.sentinelrc.json' });
  const lines = text.split('\n');
  const rootIndex = lines.findIndex((line) => line.includes('scan root '));
  assert.equal(lines[rootIndex + 1], 'config /repo/.sentinelrc.json');
});

test('the terminal reporter cleans the config path and leaves it out when quiet', () => {
  const text = formatTerminal(makeResult(), { configPath: '/re\u001b[2Jpo/a\nb.json' });
  assert.equal(text.includes('\u001b'), false);
  assert.equal(text.split('\n').filter((line) => line.startsWith('config ')).length, 1);
  assert.equal(formatTerminal(makeResult(), { configPath: '/repo/a.json', quiet: true }).includes('config '), false);
});

test('JSON and SARIF reports do not change with a config path', () => {
  for (const format of ['json', 'sarif']) {
    assert.equal(formatReport(format, makeResult(), { configPath: '/repo/a.json' }), formatReport(format, makeResult()), format);
  }
});

test('the terminal reporter omits the config line when no config is used', () => {
  const text = formatTerminal(makeResult());
  assert.equal(text.includes('config '), false);
});

test('formatReport dispatches by name and rejects unknown names', () => {
  assert.deepEqual([...REPORTER_NAMES], ['terminal', 'json', 'sarif', 'agent']);
  assert.equal(JSON.parse(formatReport('json', makeResult())).reportVersion, JSON_REPORT_VERSION);
  assert.equal(JSON.parse(formatReport('sarif', makeResult())).version, '2.1.0');
  assert.match(formatReport('terminal', makeResult()), /repo\/dangerous-eval/);
  assert.throws(() => formatReport('xml', makeResult()), TypeError);
});

test('supportsColor respects the terminal and the environment', () => {
  assert.equal(supportsColor({ isTTY: false }, {}), false);
  assert.equal(supportsColor({ isTTY: true }, {}), true);
  assert.equal(supportsColor({ isTTY: true }, { NO_COLOR: '1' }), false);
  assert.equal(supportsColor({ isTTY: false }, { FORCE_COLOR: '1' }), true);
});

test('artifact URIs never carry an absolute host path', () => {
  assert.equal(artifactUri('/etc/passwd'), 'etc/passwd');
  assert.equal(artifactUri('C:\\Users\\name\\secret.txt'), 'Users/name/secret.txt');
  assert.equal(artifactUri('../../etc/passwd'), 'etc/passwd');
  assert.equal(artifactUri('./src/app.js'), 'src/app.js');
  assert.equal(artifactUri('src//app.js'), 'src/app.js');
});

test('terminal output neutralizes control characters from scanned content', () => {
  const result = makeResult({
    findings: [
      makeFinding({
        file: 'evil\u001b[31m.js',
        message: 'payload \u001b]52;c;ZXZpbA==\u0007 here',
        fix: 'do\u000dnot',
      }),
    ],
    diagnostics: [{ code: 'bad\u001b[2J', message: 'diag\u0007' }],
  });
  const text = formatTerminal(result);
  assert.equal(text.includes('\u001b'), false);
  assert.equal(text.includes('\u0007'), false);
  assert.equal(text.includes('\u000d'), false);
  assert.match(text, /evil/);
});

test('json reporter emits normalized related evidence without changing report version', () => {
  const result = makeResult({
    findings: [
      makeFinding({
        related: [
          {
            file: 'src/app.js',
            line: 2,
            column: 4,
            message: 'supporting evidence',
            kind: 'repo/evidence',
          },
        ],
      }),
    ],
  });
  const parsed = JSON.parse(formatJson(result));
  assert.equal(parsed.reportVersion, JSON_REPORT_VERSION);
  assert.equal(parsed.findings[0].related.length, 1);
  assert.equal(parsed.findings[0].related[0].kind, 'repo/evidence');
});

test('sarif reporter emits official relatedLocations', () => {
  const result = makeResult({
    findings: [
      makeFinding({
        related: [
          {
            file: 'src/app.js',
            line: 2,
            column: 4,
            endLine: 2,
            endColumn: 9,
            message: 'supporting evidence',
            kind: 'repo/evidence',
          },
        ],
      }),
    ],
  });
  const sarif = JSON.parse(formatSarif(result));
  const related = sarif.runs[0].results[0].relatedLocations;
  assert.equal(related.length, 1);
  assert.equal(related[0].id, 1);
  assert.equal(Number.isInteger(related[0].id), true);
  assert.ok(related[0].id >= 0);
  assert.equal(related[0].physicalLocation.artifactLocation.uri, 'src/app.js');
  assert.equal(related[0].physicalLocation.region.startLine, 2);
  assert.equal(related[0].message.text, 'supporting evidence');
  assert.equal(related[0].properties.kind, 'repo/evidence');
});

test('generated SARIF validates against the official 2.1.0 schema', async () => {
  const schema = JSON.parse(await readFile(new URL('../schemas/sarif-2.1.0.json', import.meta.url), 'utf8'));
  const ajv = new Ajv({ strict: false, allErrors: true });
  addFormats(ajv);
  const validate = ajv.compile(schema);
  const sarif = JSON.parse(formatSarif(makeResult({
    summary: { omittedUnchanged: 2, omittedRepository: 1 },
    findings: [
      makeFinding({
        related: [
          { file: 'src/first file.js', line: 2, column: 4, message: 'first evidence', kind: 'repo/evidence' },
          { file: 'src/second.js', line: 3, column: 1, endLine: 3, endColumn: 8, message: 'second evidence', kind: 'repo/evidence' },
        ],
      }),
    ],
  })));
  const valid = validate(sarif);
  assert.equal(valid, true, JSON.stringify(validate.errors));
  assert.equal(sarif.runs[0].properties.omittedRepository, 1);
  assert.deepEqual(sarif.runs[0].results[0].relatedLocations.map((entry) => entry.id), [1, 2]);
});

test('sarif reporter omits relatedLocations when a finding has none', () => {
  const sarif = JSON.parse(formatSarif(makeResult()));
  assert.equal('relatedLocations' in sarif.runs[0].results[0], false);
});

test('SARIF never has an empty address', async (t) => {
  for (const value of ['.', '', './', '/', '..', '../..', 'C:\\']) assert.equal(artifactUri(value), '.sentinelrc.json', value);
  const result = await scanTree(t, { 'a.txt': 'no README here\n' });
  assert.equal(result.findings.find((finding) => finding.ruleId === 'repo/missing-security-policy').file, '.');
  const [{ results }] = toSarif(result).runs;
  assert.ok(results.length > 0);
  for (const { locations } of results) assert.equal(locations[0].physicalLocation.artifactLocation.uri, '.sentinelrc.json');
});
