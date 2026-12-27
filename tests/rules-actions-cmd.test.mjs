import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCmdTaint } from '../src/rules/cmd-taint.mjs';
import { byRule, scanTree } from './helpers.mjs';

const analyze = (script) => analyzeCmdTaint(script, [{ name: 'B', sourceEnv: 'B' }]);
const delayed = 'setlocal EnableDelayedExpansion\n';

function uses(script) {
  const { events, diagnostics } = analyze(script);
  assert.deepEqual(diagnostics, [], script);
  return events.map(({ start, end }) => script.slice(start, end));
}

test('cmd expands percent references before parsing quotes, carets and commands', () => {
  for (const [script, expected] of [
    ['echo %B%', ['%B%']],
    ['@echo "%b%"', ['%b%']],
    ['echo ^%B%', ['%B%']],
    ['echo ^%B^%', []],
    ['echo 100%% %B%', ['%B%']],
    ['echo %A%B%C%', []],
    ['echo %A%%B%', ['%B%']],
    ['echo %B:b=z% %b:~0,5%', ['%B:b=z%', '%b:~0,5%']],
    ['echo %1 %* %~dp0 %%i %B%', ['%B%']],
    ['echo %%B%%', []],
    ['echo %PATH% %GITHUB_WORKSPACE%', []],
    ['iex $env:B', []],
    ['echo hello', []],
    ['if "%B%"=="x" echo ok', ['%B%']],
    ['if /i not "%B%" == "x" (echo ok) else (echo %B%)', ['%B%', '%B%']],
    ['echo hi >"%B%" 2>&1', ['%B%']],
    ['>"%B%"', ['%B%']],
    ['echo a & echo %B% && echo %B% || echo %B% | more', ['%B%', '%B%', '%B%']],
    ['echo ^\r\n  "%B%"', ['%B%']],
    ['for %%i in (%B%) do echo %%i', ['%B%']],
    ['for %%i in (one two) do (echo %B%)', ['%B%']],
  ]) assert.deepEqual(uses(script), expected, script);
  const caretName = 'echo ^%B^%';
  const [event] = analyzeCmdTaint(caretName, [{ name: 'B^', sourceEnv: 'B^' }]).events;
  assert.equal(caretName.slice(event.start, event.end), '%B^%');
});

test('cmd skips remarks and labels, including remarks after a command separator', () => {
  assert.deepEqual(uses('rem x %B%\n@REM fixed "%B%" & echo %B%\n:: %B%\n:label %B%'), []);
  assert.deepEqual(uses('echo a & @rem x %B%\necho a && rem x %B%\necho a || rem x %B%'), []);
  assert.deepEqual(uses('if x==x (\n rem x %B%\n :: %B%\n echo %B%\n)'), ['%B%']);
  // Real cmd.exe (10.0.26100) ran nothing behind REM, also when the value starts with `&`.
  assert.deepEqual(uses('rem %B% x\nrem "%B%"\n(\nrem %B%\n)'), []);
  assert.deepEqual(uses('echo rem %B%\necho "%B% & rem"'), ['%B%', '%B%']);
});

test('cmd ends an unset name at its colon and reads the text behind it', () => {
  for (const [script, expected] of [
    ['echo 100% done: %B%', ['%B%']],
    ['echo 50%: %B%', ['%B%']],
    ['echo 100% of %B%', []],
    ['echo %PATH:a=b% %B%', ['%B%']],
    ['cmd /c echo 5%% x %%B%%', ['%%B%%']],
    [delayed + 'cmd /c echo done! ok: !B!', ['!B!']],
  ]) assert.deepEqual(uses(script), expected, script);
});

test('cmd reads a workflow expression as one plain value', () => {
  assert.deepEqual(uses(delayed + 'cmd /c tool ${{ inputs.a || inputs.b }} !B!\necho ${{ 100 % 3 }} %B%'), ['!B!', '%B%']);
});

test('cmd starts another cmd for its own commands in a pipe', () => {
  assert.deepEqual(uses(delayed + 'echo !B! | findstr x\necho(!B!|more\necho x | build.bat !B!'), ['!B!', '!B!', '!B!']);
  assert.deepEqual(uses('echo %%B%% | findstr x'), ['%%B%%']);
  assert.deepEqual(uses(delayed + 'echo x | findstr "!B!"\ngit log "!B!" | more'), []);
});

test('cmd finds inline code behind other options, prefixes and languages', () => {
  for (const command of [
    'cmd /r echo !B!', 'cmd /d/s/c"echo !B!"', 'start "" cmd /c !B!', 'start /wait cmd /c !B!', 'wsl -d Ubuntu bash -c "x !B!"',
    'powershell "tool !B!"', 'powershell -NoProfile tool !B!', 'python -Ic "x !B!"', 'py -3 -c "x !B!"', 'perl -e "x !B!"',
    'ruby -e "x !B!"', 'php -r "x !B!"', 'deno eval "x !B!"', 'bun -e "x !B!"', 'bash -o pipefail -c "x !B!"',
    '!B!', '"!B!" arg', 'start "" !B!',
  ]) assert.deepEqual(uses(delayed + command), ['!B!'], command);
  for (const command of ['pwsh "!B!"', 'pwsh x.ps1 !B!', 'start "!B!" tool', 'echo.!B!', 'tool /c !B!', 'perl x.pl -e !B!']) {
    assert.deepEqual(uses(delayed + command), [], command);
  }
});

test('cmd reads percent escapes again for CALL, including subroutine arguments', () => {
  assert.deepEqual(uses('call echo %%B%%\ncall call echo %%%%B%%%%'), ['%%B%%', '%%%%B%%%%']);
  assert.deepEqual(uses('call echo 100%%%% %%B%%\necho %%B%%\ncall /? %%B%%'), ['%%B%%']);
  const script = 'call :label %%B%%\nexit /b\n:label\necho %1';
  assert.deepEqual(uses(script), ['%%B%%']);
});

test('cmd delayed expansion stays data until passed to a parser', () => {
  for (const script of [
    'echo !B!',
    'cmd /c echo !B!',
    delayed + 'echo "!B!"',
    delayed + 'git commit -m "!B!"',
    delayed + 'bash -c "echo ok" fixed "!B!"',
    delayed + 'python script.py -c "!B!"',
    delayed + 'node script.js -e "!B!"',
    delayed + 'pwsh -File script.ps1 -c "!B!"',
    delayed + 'for /f %%i in ("!B!") do echo %%i',
    delayed + 'setlocal DisableDelayedExpansion\ncmd /c echo !B!',
    delayed + 'endlocal\ncmd /c echo !B!',
  ]) assert.deepEqual(uses(script), [], script);

  for (const script of [
    'cmd /c echo !B!',
    'cmd.exe /d /c"echo !B!"',
    '@cmd/c"!B!"',
    '"C:\\Windows\\System32\\cmd.exe" /k echo !B!',
    '%ComSpec% /c echo !B!',
    'for /f %%i in (\'tool !B!\') do echo %%i',
    'for /f "usebackq" %%i in (`tool !B!`) do echo %%i',
    'powershell -NoProfile -Command "tool !B!"',
    'pwsh -ExecutionPolicy Bypass -c tool !B!',
    'bash -euc "tool !B!"',
    'python -c "tool !B!"',
    'node -e "tool !B!"',
    'node --eval="tool !B!"',
    'if x==x cmd /c echo !B!',
    'echo ok && cmd /c echo else !B!',
    'call !B!',
    'call :label "!B!"',
  ]) assert.deepEqual(uses(delayed + script), ['!B!'], script);
  // CALL gives up on a line in which a late value holds `&` or `|`.
  assert.deepEqual(uses(delayed + 'call echo !B!\ncall npm version "!B!"\ncall tool.cmd !B!'), []);
  // The program behind CALL can still take the value as code.
  for (const command of ['call powershell -NoProfile -Command "!B!"', 'call cmd /c "echo !B!"', 'call %ComSpec% /c !B!', 'call python -c "!B!"', 'call bash -c "!B!"', 'call call node -e "!B!"', 'call call !B!', 'call call :label !B!']) {
    assert.deepEqual(uses(delayed + command), ['!B!'], command);
  }
  assert.deepEqual(uses(delayed + 'call call tool.cmd "!B!"\ncall python script.py -c "!B!"\ncall pwsh -File x.ps1 "!B!"'), []);
  // The copy of a CALL SET is not followed, so the CALL itself is reported.
  assert.deepEqual(uses(delayed + 'call set "X=!B!"\necho %X%'), ['!B!']);

  // The new cmd expands late there, so the value stays data until that one hands it on.
  assert.deepEqual(uses('cmd /V:ON /c echo !B!\ncmd /v:on /c "echo !B!"'), []);
  assert.deepEqual(uses('cmd /v:on /c powershell -Command "!B!"\ncmd /v /c "echo ok & bash -c !B!"\ncmd /v:on /c "echo !B! | more"'), ['!B!', '!B!', '!B!']);
  assert.deepEqual(uses(delayed + 'setlocal DisableDelayedExpansion\nendlocal\ncmd /c echo !B!'), ['!B!']);
});

test('cmd reads the rest of an IF or FOR line as part of it', () => {
  for (const line of ['if x==y echo a & set "B=fixed"', 'if x==y (echo a) & set "B=fixed"', 'if x==x (echo a) else echo b & set "B=fixed"', 'for %%i in () do echo a & set "B=fixed"', '(if x==y echo a & set "B=fixed")']) {
    assert.deepEqual(uses(`${line}\necho %B%`), ['%B%'], line);
  }
  assert.deepEqual(uses('if x==y echo a\nset "B=fixed"\necho %B%'), []);
  assert.deepEqual(uses('(if x==y echo a) & set "B=fixed"\necho %B%'), []);
});

test('cmd follows copies and clears them only after a sure assignment', () => {
  const copy = delayed + 'set "X=!B!"\n';
  assert.deepEqual(uses('set X=%B%\necho %x%'), ['%B%', '%x%']);
  const [event] = analyze(copy + 'echo %x%').events;
  assert.deepEqual(
    [event.sourceEnv, event.variableName, event.copied, event.copyName, event.copyStart, event.copyEnd, event.start, event.end],
    ['B', 'x', true, 'X', delayed.length, copy.length - 1, copy.length + 5, copy.length + 8],
  );
  assert.deepEqual(uses(copy + 'set "X=fixed"\necho %X%'), []);
  assert.deepEqual(uses(copy + 'endlocal\necho %X%'), []);
  assert.deepEqual(uses('set "B=fixed"\necho %B%'), []);
  assert.deepEqual(uses(copy + 'set "X=fixed" & echo %X%'), ['%X%']);
  for (const conditional of [
    'if x==x set "X=fixed"',
    'if x==x (set "X=fixed")',
    'if x==x (echo a) else (set "X=fixed")',
    'for %%i in (a) do set "X=fixed"',
    'echo a && set "X=fixed"',
    'echo a || set "X=fixed"',
    'echo a | set "X=fixed"',
    'set /p X=prompt',
    '(set X=fixed)>value.txt',
  ]) assert.deepEqual(uses(copy + conditional + '\necho %X%'), ['%X%'], conditional);

  const jump = analyze('set X=%B%\ngoto label\nset X=fixed\n:label\necho %X%');
  assert.equal(jump.events.at(-1).copyName, 'X');
  assert.deepEqual(jump.diagnostics, []);
  assert.deepEqual(uses('goto start\n:show\necho %X%\ngoto :eof\n:start\nset X=%B%\ngoto show'), ['%X%', '%B%']);
  assert.deepEqual(uses('set "B=fixed"\nif errorlevel 1 goto :eof\necho %B%'), []);
  assert.deepEqual(uses('set X=%B%\n(\n set X=fixed\n echo %X%\n)\necho %X%'), ['%B%', '%X%']);
  assert.deepEqual(uses('set X=%B%\nsetlocal\nset X=fixed\nendlocal & echo %X%\necho %X%'), ['%B%', '%X%']);
  const restore = analyze('setlocal\nset B=fixed\nif x==x endlocal\necho %B%');
  assert.equal(restore.events.length, 1);
  assert.deepEqual(restore.diagnostics, []);
  assert.deepEqual(uses('set X=%B%\nset X=%Y%\necho %X%'), ['%B%']);
});

test('cmd reports unread constructs and bounds depth and work', () => {
  const diag = (script) => analyze(script).diagnostics.map(({ code }) => code);
  assert.deepEqual(diag('echo %B%\nif x==x (\necho hi'), ['shell-parser-unread']);
  assert.ok(diag('('.repeat(100)).includes('shell-parser-depth-limit'));
  assert.ok(diag('echo %B% & '.repeat(30_000)).includes('shell-parser-work-limit'));
  assert.equal(analyze('echo %B%\nfor %%i in (').events.length, 1);
});

function workflow(script, { shell, top = [], job = [] } = {}) {
  return [
    'on: issue_comment',
    'permissions: {}',
    ...top,
    'jobs:',
    '  a:',
    '    runs-on: windows-latest',
    ...job,
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    ...(shell === undefined ? [] : [`        shell: ${shell}`]),
    '        run: |',
    ...script.trimEnd().split('\n').map((line) => `          ${line}`),
    '',
  ].join('\n');
}

const scan = async (t, script, options) => byRule(await scanTree(t, {
  '.github/workflows/a.yml': workflow(script, options),
}), 'actions/expression-dataflow');

test('actions/expression-dataflow selects cmd only through an effective shell setting', async (t) => {
  const finds = async (options) => (await scan(t, 'echo "%B%"', options)).length;
  assert.equal(await finds(), 0);
  for (const shell of ['cmd', 'CMD.EXE', 'cmd.exe /d /c {0}']) assert.equal(await finds({ shell }), 1, shell);
  assert.equal((await scan(t, 'cmd /c echo !B!', { shell: 'cmd' })).length, 0);
  const [late] = await scan(t, '!B!', { shell: 'cmd /V:ON /C {0}' });
  assert.match(late.message, /chooses the command that cmd runs/);
  const top = ['defaults:', '  run:', '    shell: cmd.exe'];
  const job = ['    defaults:', '      run:', '        shell: cmd'];
  assert.equal(await finds({ top }), 1);
  assert.equal(await finds({ job }), 1);
  assert.equal(await finds({ top, shell: 'pwsh' }), 0);
  assert.equal(await finds({ top, job: ['    defaults:', '      run:', '        shell: bash'] }), 0);
});

test('actions/expression-dataflow explains cmd expansion and locates the use and copy', async (t) => {
  const [direct] = await scan(t, 'echo ok\necho "%B%"', { shell: 'cmd' });
  assert.deepEqual([direct.line, direct.column, direct.endLine, direct.endColumn], [12, 17, 12, 20]);
  assert.match(direct.message, /expanded before cmd parses.*Double quotes do not protect.*pwsh or bash/);
  assert.deepEqual(direct.related.map(({ kind }) => kind), ['actions/env-assignment', 'actions/unsafe-use']);
  const [copied] = await scan(t, delayed + 'set "X=!B!"\necho %X%', { shell: 'cmd' });
  assert.match(copied.message, /cmd variable "X" \(a copy of step env variable "B"\)/);
  assert.deepEqual(copied.related.map(({ kind, line, column }) => [kind, line, column]), [
    ['actions/env-assignment', 8, 11],
    ['actions/copy-assignment', 12, 11],
    ['actions/unsafe-use', 13, 16],
  ]);
  const [inline] = await scan(t, delayed + 'python -c "tool !B!"', { shell: 'cmd' });
  assert.match(inline.message, /part of the code that python reads/);
});
