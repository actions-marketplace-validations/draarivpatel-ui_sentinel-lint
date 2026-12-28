import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, cpuNow, scanTree } from './helpers.mjs';

const RULE = 'container/secret-in-layer';

async function findings(t, lines) {
  const result = await scanTree(t, { Dockerfile: `${lines.join('\n')}\n` });
  assert.equal(result.stats.ruleErrors, 0);
  assert.equal(result.diagnostics.length, 0);
  return byRule(result, RULE);
}

async function linesOf(t, lines) {
  return (await findings(t, lines)).map((finding) => finding.line);
}

/** Lines reported for the instructions of a single stage that declares NPM_TOKEN on line 2. */
function inFinalStage(t, ...lines) {
  return linesOf(t, ['FROM node:22', 'ARG NPM_TOKEN', ...lines]);
}

/** Lines reported when only the files of a build stage can leak. */
function throughCopy(t, run, copy = 'COPY --from=build /app /app') {
  return linesOf(t, ['FROM node:22 AS build', 'ARG NPM_TOKEN', 'WORKDIR /app', run, 'FROM node:22', copy]);
}

test('container/secret-in-layer reports the RUN that writes a secret a later RUN deletes', async (t) => {
  const found = await findings(t, [
    `FROM node:22@sha256:${'a'.repeat(64)}`,
    'ARG NPM_TOKEN',
    'RUN echo "//registry.npmjs.org/:_authToken=$NPM_TOKEN" > .npmrc && npm ci',
    'RUN rm .npmrc',
    'USER 10001',
  ]);
  assert.deepEqual(found.map((finding) => [finding.line, finding.column]), [[3, 1]]);
  assert.equal(found[0].severity, 'error');
  assert.equal(found[0].cwe, 'CWE-538');
  assert.match(found[0].message, /secret "NPM_TOKEN" to \/\.npmrc/);
});

test('container/secret-in-layer accepts a file written and removed in the same RUN of a build stage', async (t) => {
  const write = 'RUN echo "$NPM_TOKEN" > .npmrc && npm ci';
  assert.deepEqual(await throughCopy(t, `${write} && rm -f .npmrc`), []);
  assert.deepEqual(await throughCopy(t, `${write}; rm -rf /app/.npm*; true`), []);
  assert.deepEqual(await throughCopy(t, `${write}; rm -rf /app/.npm*`, 'COPY --from=build /app/dist /app'), []);
  assert.deepEqual(await throughCopy(t, `RUN trap 'rm -f .npmrc' EXIT; echo "$NPM_TOKEN" > .npmrc && npm ci`), []);
  assert.deepEqual(await throughCopy(t, 'RUN cd /tmp && echo "$NPM_TOKEN" > t && rm t'), []);
  // These do not remove it.
  assert.deepEqual(await throughCopy(t, `${write} || rm -f .npmrc`), [6]);
  assert.deepEqual(await throughCopy(t, `RUN rm -f .npmrc && echo "$NPM_TOKEN" > .npmrc`), [6]);
  assert.deepEqual(await throughCopy(t, `${write} && rm -rf ./*`), [6]);
});

test('container/secret-in-layer reports a secret ARG in the final stage once', async (t) => {
  const found = await findings(t, ['FROM node:22', 'ARG NODE_ENV=production NPM_TOKEN', 'ARG NPM_TOKEN', 'RUN npm ci']);
  assert.deepEqual(found.map((finding) => finding.line), [2]);
  assert.match(found[0].message, /Build argument "NPM_TOKEN"/);
  // The same RUN removes the file, but the argument is still in the history.
  assert.deepEqual(await inFinalStage(t, 'RUN echo "$NPM_TOKEN" > .npmrc && npm ci && rm .npmrc'), [2]);
});

test('container/secret-in-layer reports ENV with a literal secret or a secret ARG', async (t) => {
  const value = ['hunter', '2', 'hunter'].join('');
  const found = await findings(t, ['FROM node:22', `ENV PORT=80 DB_PASSWORD="${value}"`]);
  assert.deepEqual(found.map((finding) => finding.line), [2]);
  assert.match(found[0].message, /"DB_PASSWORD"/);
  assert.ok(!found[0].message.includes(value));
  assert.deepEqual(await linesOf(t, ['FROM node:22', `ENV DB_PASSWORD ${value}`]), [2]);
  assert.deepEqual(await inFinalStage(t, 'ENV NODE_AUTH=${NPM_TOKEN}'), [3]);
  assert.deepEqual(await inFinalStage(t, 'ENV REGISTRY=//npm/:$NPM_TOKEN', 'RUN npm ci'), [3]);
});

test('container/secret-in-layer accepts names and values that are not secrets', async (t) => {
  assert.deepEqual(
    await linesOf(t, [
      'FROM node:22',
      'ARG AUTHOR=me',
      'ARG TOKEN_FILE NEXT_PUBLIC_API_KEY AUTH_URL MAX_TOKENS AUTH_DOMAIN AUTHSERVER AWS_ACCESS_KEY_ID',
      'ENV API_KEY_HEADER=X-Api-Key-Name PASSWORD_MIN=12 PASSWORD_MAX=64',
      'ENV TOKENIZERS_PARALLELISM=false ALWAYS_AUTH=true TOKEN_TTL=3600',
      'ENV DB_PASSWORD="" API_KEY=changeme API_TOKEN=/run/secrets/token OTHER_TOKEN=$UNDECLARED_TOKEN',
      'RUN echo "$AUTHOR" > author.txt',
    ]),
    [],
  );
});

test('container/secret-in-layer accepts a secret mount', async (t) => {
  assert.deepEqual(
    await linesOf(t, [
      'FROM node:22',
      'RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci',
      'RUN --mount=type=secret,id=npm NPM_TOKEN=$(cat /run/secrets/npm) npm ci',
      'RUN --mount=type=secret,id=npm,env=NPM_TOKEN npm ci',
    ]),
    [],
  );
});

test('container/secret-in-layer leaves a build stage alone when nothing is copied from it', async (t) => {
  const build = ['ARG NPM_TOKEN', 'FROM node:22 AS build', 'ARG NPM_TOKEN', 'ENV TOKEN=$NPM_TOKEN', 'WORKDIR /app'];
  const run = 'RUN echo "$TOKEN" > .npmrc && npm ci && npm run build';
  assert.deepEqual(await linesOf(t, [...build, run, 'FROM nginx:1.27']), []);
  assert.deepEqual(await linesOf(t, [...build, run, 'FROM nginx:1.27', 'COPY --from=build /app/dist /srv']), []);
  assert.deepEqual(await linesOf(t, [...build, run, 'RUN rm .npmrc', 'FROM nginx:1.27', 'COPY --from=0 /app /srv']), []);
  assert.deepEqual(await linesOf(t, [...build, run, 'FROM nginx:1.27', 'COPY --from=nginx:1.27 /app /srv']), []);
});

test('container/secret-in-layer follows COPY --from and links to the write', async (t) => {
  const found = await findings(t, [
    'FROM node:22 AS Build',
    'ARG NPM_TOKEN',
    'WORKDIR /app',
    'RUN echo "$NPM_TOKEN" > .npmrc',
    'FROM scratch AS files',
    'COPY --from=0 /app/. /out/',
    'FROM nginx:1.27',
    'COPY --chown=1:1 --from=files ["/out", "/srv"]',
  ]);
  assert.deepEqual(found.map((finding) => finding.line), [8]);
  assert.match(found[0].message, /brings \/out\/\.npmrc into the image/);
  assert.deepEqual(found[0].related.map((entry) => [entry.file, entry.line]), [['Dockerfile', 4]]);

  const write = 'RUN echo "$NPM_TOKEN" > .npmrc';
  assert.deepEqual(await throughCopy(t, write, 'COPY --from=build /app/.npm* ./'), [6]);
  assert.deepEqual(await throughCopy(t, write, 'COPY --from=build / /'), [6]);
  assert.deepEqual(await throughCopy(t, write, 'COPY --from=build --exclude=.npmrc /app /app'), []);
  assert.deepEqual(await throughCopy(t, write, 'COPY --from=build /application /app'), []);
});

test('container/secret-in-layer keeps secret values out of the paths it prints', async (t) => {
  const value = ['hunter', '2', 'xyz'].join('');
  const messages = async (...lines) => {
    const found = await findings(t, lines);
    for (const { message } of found) assert.ok(!message.includes(value), message);
    return found.map(({ message }) => message).join('\n');
  };
  assert.match(
    await messages('FROM node', `ENV DB_PASSWORD=${value}`, 'RUN echo "$DB_PASSWORD" > /tmp/$DB_PASSWORD'),
    /to \/tmp\/\$DB_PASSWORD and/,
  );
  assert.match(
    await messages('FROM node', 'ARG NPM_TOKEN', `RUN echo "$NPM_TOKEN" > /tmp/\${DB_PASSWORD:-${value}}`),
    /to \/tmp\/\$DB_PASSWORD and/,
  );
  assert.match(
    await messages(
      'FROM node AS build',
      `ARG DB_PASSWORD=${value}`,
      'WORKDIR /app/$DB_PASSWORD',
      'RUN echo "$DB_PASSWORD" > file',
      'FROM node',
      'COPY --from=build /app /app',
    ),
    /brings \/app\/\$DB_PASSWORD\/file into/,
  );
});

test('container/secret-in-layer ignores COPY --from of the same or a later stage', async (t) => {
  assert.deepEqual(
    await linesOf(t, [
      'FROM node:22',
      'COPY --from=0 /app /app',
      'COPY --from=1 /app /app',
      'FROM node:22 AS later',
      'ARG NPM_TOKEN',
      'RUN echo "$NPM_TOKEN" > /app/token',
      'FROM node:22',
    ]),
    [],
  );
});

test('container/secret-in-layer gives up on paths that are too long', async (t) => {
  const write = 'RUN echo "$NPM_TOKEN" > token';
  const deep = `/${'a/'.repeat(2100)}`;
  assert.deepEqual(await inFinalStage(t, `WORKDIR ${deep}`, write), [2]);
  // An absolute path is known again.
  assert.deepEqual(await inFinalStage(t, `WORKDIR ${deep}`, 'WORKDIR /app', write), [5]);
});

test('container/secret-in-layer counts the stages the final stage starts from', async (t) => {
  assert.deepEqual(
    await linesOf(t, [
      'ARG BASE=deps',
      'FROM node:22 AS deps',
      'ARG NPM_TOKEN',
      'RUN echo "$NPM_TOKEN" > .npmrc',
      'FROM node:22 AS unused',
      'ARG OTHER_TOKEN',
      'FROM ${BASE}',
      'RUN rm .npmrc',
      'RUN printf %s "$NPM_TOKEN" > again',
    ]),
    [4, 9],
  );
});

test('container/secret-in-layer reads the common ways to write a file', async (t) => {
  for (const run of [
    'RUN echo "$NPM_TOKEN" | base64 | tee -a /etc/token',
    'RUN sed -i "s/@@/${NPM_TOKEN}/" config.ini',
    'RUN (echo a; echo $NPM_TOKEN) > file',
    'RUN { echo a; echo $NPM_TOKEN; } >> file',
    'RUN set -e; \\\n  T="$NPM_TOKEN"; \\\n  printf "%s" "$T" 1>file 2>/dev/null',
    'RUN ["/bin/sh", "-c", "echo $NPM_TOKEN > file"]',
    'RUN sh -c \'echo "$NPM_TOKEN" > file\'',
    'RUN cat <<< "$NPM_TOKEN" > file',
    'RUN echo "$(echo $NPM_TOKEN | tr a b)" > file',
  ]) {
    assert.deepEqual(await inFinalStage(t, run), [3], run);
  }
});

test('container/secret-in-layer does not mistake other output for the secret', async (t) => {
  for (const run of [
    'RUN curl -H "Authorization: Bearer $NPM_TOKEN" https://example.com/a > a.json',
    'RUN echo $(curl -u "$NPM_TOKEN:" https://example.com/version) > version',
    "RUN echo '$NPM_TOKEN' > template",
    'RUN echo \\$NPM_TOKEN > template',
    'RUN echo "$NPM_TOKEN" >&2',
    'RUN echo "$NPM_TOKEN" > /dev/null',
    'RUN echo "$NPM_TOKEN" | docker login --password-stdin > log',
    'RUN echo "a > b $NPM_TOKEN"',
    'RUN echo ${NPM_TOKEN:+set} > flag',
    'RUN echo a # $NPM_TOKEN > file',
    'RUN ["echo", "$NPM_TOKEN", ">", "file"]',
    'RUN --mount=type=tmpfs,target=/tmp echo "$NPM_TOKEN" > /tmp/token',
    'RUN NPM_TOKEN=x; echo "$NPM_TOKEN" > file',
  ]) {
    // Only the argument itself is reported.
    assert.deepEqual(await inFinalStage(t, run), [2], run);
  }
});

test('container/secret-in-layer stays fast on hostile input', async (t) => {
  const many = (count, line) => Array.from({ length: count }, (_, index) => line(index));
  const files = [
    ['FROM a', `RUN ${'$('.repeat(50_000)}`, `RUN ${'"${'.repeat(50_000)}`, `RUN ${'( '.repeat(50_000)}`],
    ['FROM a AS s0', ...many(4000, (index) => `ARG A${index}_TOKEN`), ...many(4000, (index) => `FROM s${index} AS s${index + 1}`)],
    [
      'FROM a AS b',
      'ARG A_TOKEN',
      `RUN ${many(4000, (index) => `echo $A_TOKEN > f${index}`).join(';')}`,
      'FROM a',
      ...many(4000, () => 'COPY --from=b /x* /y'),
      ...many(4000, () => 'RUN rm *a*a*a*b'),
    ],
  ];
  const long = 'x'.repeat(400_000);
  const deep = `/${'a/'.repeat(1900)}`;
  const writes = (count) => many(count, (index) => `echo $A_TOKEN >f${index}`).join(';');
  files.push(
    ['FROM a', ...many(100_000, () => 'WORKDIR a')],
    ['FROM a', `RUN ${'cd a;'.repeat(190_000)}`],
    ['FROM a', `WORKDIR ${deep}`, ...many(90_000, () => 'WORKDIR .')],
    ['FROM a', ...many(15_000, (index) => `ARG TOKEN${index + 1}\nENV X${index + 1}=$TOKEN${index + 1}$X${index}`)],
    ['FROM a', `ENV B=${long}`, 'ARG A_TOKEN', `RUN echo $A_TOKEN > ${'$B'.repeat(200_000)}`],
    ['FROM a', `ENV B=${long}`, `RUN ${'cd $B;'.repeat(90_000)}`],
    [`ARG B=${long}`, `FROM ${'$B'.repeat(200_000)}`],
    [`ARG B=${long}`, ...many(60_000, () => 'FROM $B')],
    [`ARG B=${long}`, ...many(35_000, () => 'FROM a\nARG B')],
    ['FROM a', 'ARG A_TOKEN', `RUN ${many(20_000, (index) => `--mount=target=/m${index}`).join(' ')} ${writes(20_000)}`],
    ['FROM a AS b', 'ARG A_TOKEN', `WORKDIR ${deep}`, `RUN ${writes(2000)}`, 'FROM a', ...many(1000, () => 'COPY --from=b /a/b /')],
  );
  const started = cpuNow();
  for (const lines of files) {
    const result = await scanTree(t, { Dockerfile: lines.join('\n') });
    assert.equal(result.stats.ruleErrors, 0);
  }
  assert.ok(cpuNow() - started < 20_000);
});

test('container/secret-in-layer reports an argument once, however many secrets a line stores', async (t) => {
  const names = Array.from({ length: 150 }, (_, index) => `A${index}_TOKEN`);
  const args = names.map((name) => `ARG ${name}`);
  const count = async (line) => byRule(await scanTree(t, { Dockerfile: ['FROM a', ...args, line].join('\n') }), 'container/secret-in-layer').length;
  assert.equal(await count(`ENV ${names.map((name) => `X_${name}=$${name}`).join(' ')}`), 1);
  assert.equal(await count(`RUN ${names.map((name) => `echo $${name} > /${name}`).join(' && ')}`), 1);
});

test('container/secret-in-layer reads a long global argument the same in every stage', async (t) => {
  // Paths are no secrets, however often a stage declares the argument again.
  const text = [`ARG A_TOKEN=/${'a/'.repeat(100_000)}`, ...Array.from({ length: 30 }, () => 'FROM a\nARG A_TOKEN')].join('\n');
  assert.deepEqual(byRule(await scanTree(t, { Dockerfile: text }), 'container/secret-in-layer'), []);
});

test('container/secret-in-layer reports a placeholder in ARG and not in ENV', async (t) => {
  const count = async (line) => byRule(await scanTree(t, { Dockerfile: `FROM a\n${line}\n` }), 'container/secret-in-layer').length;
  assert.equal(await count('ARG API_TOKEN=changeme'), 1);
  for (const line of ['ENV API_TOKEN=changeme', 'ARG API_TOKEN=/run/token', 'ARG API_TOKEN=https://a.example/x', 'ARG API_TOKEN=true']) assert.equal(await count(line), 0, line);
});

test('container/secret-in-layer marks long operand paths incomplete instead of expanding without bound', async (t) => {
  const long = `/${'a/'.repeat(2000)}`;
  const operands = Array.from({ length: 700 }, (_, index) => `$D/${index}`).join(' ');
  const result = await scanTree(t, {
    Dockerfile: ['FROM a', 'ARG A_TOKEN', `ENV D=${long}`, `RUN echo $A_TOKEN | tee ${operands}`].join('\n'),
  });
  assert.equal(result.complete, false);
  assert.ok(result.incomplete.some((entry) => entry.code === 'container-secret-work-limit'));
  const found = byRule(result, RULE);
  assert.ok(found.some((finding) => finding.message.startsWith('RUN writes the secret')), found.map((finding) => finding.message).join('\n'));
  assert.ok(!found.some((finding) => finding.message.startsWith('Build argument')));
});

test('container/secret-in-layer caps the events of one RUN and marks the scan incomplete', async (t) => {
  const writes = Array.from({ length: 1100 }, (_, index) => `echo $A_TOKEN > /f${index}`).join(';');
  const result = await scanTree(t, { Dockerfile: ['FROM a', 'ARG A_TOKEN', `RUN ${writes}`].join('\n') });
  assert.equal(result.complete, false);
  assert.ok(result.incomplete.some((entry) => entry.code === 'container-secret-work-limit'));
});

test('container/secret-in-layer reports its finding limit', async (t) => {
  const lines = Array.from({ length: 150 }, (_, index) => `ENV A${index}_TOKEN=Zq9x${index}Kp2m`);
  const result = await scanTree(t, { Dockerfile: ['FROM a', ...lines].join('\n') });
  assert.equal(byRule(result, RULE).length, 100);
  assert.equal(result.complete, false);
  assert.ok(result.incomplete.some((entry) => entry.code === 'finding-limit'));
});

test('container/secret-in-layer keeps inherited build arguments through repeated empty stages', async (t) => {
  const text = [
    'FROM a AS base',
    ...Array.from({ length: 5000 }, (_, index) => `ARG V${index}`),
    'ARG API_TOKEN',
    ...Array.from({ length: 500 }, () => 'FROM base'),
    'FROM base',
    'RUN echo $API_TOKEN > /etc/token',
  ].join('\n');
  const result = await scanTree(t, { Dockerfile: text });
  assert.equal(result.complete, true);
  const found = byRule(result, RULE);
  assert.deepEqual(found.map((finding) => [finding.line, finding.message.startsWith('RUN writes the secret')]), [[5504, true]]);
});

test('container/secret-in-layer marks copy comparison work incomplete', async (t) => {
  const writes = Array.from({ length: 1000 }, (_, index) => `echo $A_TOKEN > /d/f${index}`).join(';');
  const copies = Array.from({ length: 2100 }, () => 'COPY --from=b /d/* /o/');
  const result = await scanTree(t, {
    Dockerfile: ['FROM a AS b', 'ARG A_TOKEN', `RUN ${writes}`, 'FROM a', ...copies].join('\n'),
  });
  assert.equal(result.complete, false);
  assert.ok(result.incomplete.some((entry) => entry.code === 'container-secret-work-limit'));
});
