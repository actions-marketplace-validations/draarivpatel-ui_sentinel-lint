import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePowerShellTaint } from '../src/rules/powershell-taint.mjs';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/a.yml';
const analyze = (script) => analyzePowerShellTaint(script, [{ name: 'B', sourceEnv: 'B' }]);

/** Every script has an unsafe use of the given kind, at a variable. */
function reports(kind, scripts) {
  for (const script of scripts) {
    const { events, diagnostics } = analyze(script);
    assert.ok(events.some((event) => event.kind === kind), script);
    for (const { start, end } of events) assert.match(script.slice(start, end), /^\$/, script);
    assert.deepEqual(diagnostics, [], script);
  }
}

function accepts(scripts) {
  for (const script of scripts) assert.deepEqual(analyze(script), { events: [], diagnostics: [] }, script);
}

function workflow(script, { shell = null, runsOn = 'windows-latest', top = [], job = [] } = {}) {
  return [
    'on: issue_comment',
    'permissions: {}',
    ...top,
    'jobs:',
    '  a:',
    `    runs-on: ${runsOn}`,
    ...job,
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    ...(shell === null ? [] : [`        shell: ${shell}`]),
    '        run: |',
    ...script.split('\n').map((line) => `          ${line}`),
    '',
  ].join('\n');
}

const scan = async (t, text) => byRule(await scanTree(t, { [WORKFLOW]: text }), 'actions/expression-dataflow');

test('PowerShell: text that Invoke-Expression or a script block runs is reported', () => {
  reports('dangerous-consumer', [
    'Invoke-Expression $env:B',
    'iex $env:B',
    'IEX ${ENV:b}',
    'iex "tool $env:B"',
    'iex -Command $env:B',
    'iex -c:$env:B',
    'Microsoft.PowerShell.Utility\\Invoke-Expression $env:B',
    '& iex $env:B',
    "& 'iex' $env:B",
    '$env:B | iex',
    '$env:B |\n  iex',
    '$env:B\n  # next\n  | iex',
    '[scriptblock]::Create($env:B)',
    '& ([ScriptBlock]::Create("a $env:B"))',
    '[System.Management.Automation.ScriptBlock]::Create($env:B).Invoke()',
    'iex @"\ntool $env:B\n"@',
    '"a $(iex $env:B) b"',
    'iex $env:B 2>$null',
    'iex `\n  $env:B',
    'true && iex $env:B',
    'Start-Job { iex $env:B }',
  ]);
});

test('PowerShell: a value that picks the command is reported', () => {
  reports('command-word', ['& $env:B', '. $env:B', '&$env:B a', '& "$env:B" a', '& "tools/$env:B.exe"', '& (Join-Path tools $env:B)', '$x = $env:B\n& $x']);
});

test('PowerShell: code for a new PowerShell is reported', () => {
  reports('dangerous-consumer', [
    'pwsh -Command $env:B',
    'pwsh -c $env:B',
    'pwsh -NoProfile -com "tool $env:B"',
    'pwsh --command $env:B',
    'pwsh /c $env:B',
    'pwsh -cwa $env:B',
    'pwsh.exe -ExecutionPolicy Bypass -c $env:B',
    'powershell -c tool a $env:B',
    'powershell "$env:B"',
    'powershell.exe -NoProfile $env:B',
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -c $env:B',
    'sudo pwsh -c $env:B',
    "pwsh -Command 'iex $env:B'",
    'pwsh -Command { iex $env:B }',
    'pwsh -Command "iex `$env:B"',
  ]);
  reports('shell-input', ['$env:B | pwsh -Command -', '$env:B | pwsh -', '$env:B | pwsh -NoProfile', '$env:B | powershell -c -', '$env:B | pwsh -File -']);
  accepts(['pwsh $env:B', 'pwsh -File a.ps1 $env:B', "pwsh -Command 'Write-Output $env:B'", 'pwsh -Command { Write-Output $env:B }', '$env:B | pwsh -File a.ps1', '$x = $env:B; pwsh -c \'iex $x\'']);
});

test('PowerShell: inline code of other programs is reported', () => {
  reports('interpreter-code', ['cmd /c $env:B', 'cmd.exe /d /c "tool $env:B"', 'cmd /ctool$env:B', 'bash -c $env:B', 'bash -euc "tool $env:B"', 'python -c $env:B', 'python3 -I -c "x $env:B"', 'node -e $env:B', 'node --eval=$env:B', 'perl -ne $env:B', 'php -r $env:B', 'deno eval $env:B', 'wsl bash -c $env:B']);
  reports('shell-input', ['$env:B | bash', '$env:B | cmd', '$env:B | python -']);
  accepts(["bash -c 'echo a' $env:B", 'python a.py $env:B', 'python -m tool -c $env:B', 'node a.js -e $env:B', '$env:B | python a.py', '$env:B | bash a.sh', 'cmd $env:B']);
});

test('PowerShell: values that are only data are accepted', () => {
  accepts([
    'Write-Output "$env:B"',
    'Write-Output $env:B',
    'Write-Host $env:B.Trim()',
    '$env:B',
    'git checkout $env:B',
    'git commit -m "a $env:B"',
    "iex 'Write-Output $env:B'",
    'iex "Write-Output `$env:B"',
    "iex '$env:B'",
    '$env:B | Out-File a.txt',
    '$env:B > a.txt',
    '# iex $env:B',
    '<# iex $env:B #>',
    "Write-Output 'iex $env:B'",
    "@'\niex $env:B\n'@ | Set-Content a.txt",
    'iex $env:OTHER',
    'iex "$env:B:x"',
    'Write-Output iex $env:B',
    'Write-$env:B a',
    'if ($env:B -eq "x") { iex "tool" }',
  ]);
});

test('PowerShell: copies are followed', () => {
  reports('dangerous-consumer', [
    '$x = $env:B\niex $x',
    '$x = "tool $env:B"; iex $X',
    '$script:x = $env:B; iex $x',
    '[string]$x = $env:B; iex $x',
    '$x = "a"; $x += $env:B; iex $x',
    '$x, $y = "a", $env:B; iex $y',
    '$env:C = $env:B; iex $env:C',
    "$env:C = $env:B; pwsh -c 'iex $env:C'",
    'iex ($env:B + "a")',
    "iex ('a {0}' -f $env:B)",
    "iex ($env:B -replace 'a', 'b')",
    "iex 'a'.Replace('a', $env:B)",
    "iex ($env:B -split ',')[0]",
    "iex ($env:B -split ',' -match 'a')",
    "iex (($env:B -split ',') -join ' ')",
    'iex $env:B.Trim().ToLower()',
    'iex $($env:B)',
    'iex ($x = $env:B)',
    'iex ($true ? $env:B : "a")',
    '$h = @{ a = $env:B }; iex $h.a',
    '$h = @{}; $h.a = $env:B; iex $h["a"]',
    '$l = [System.Collections.ArrayList]@(); [void]$l.Add($env:B); iex $l[0]',
    '$env:B | ForEach-Object { iex $_ }',
    '$env:B -split "`n" | Where-Object { $_ } | % { iex "tool $_" }',
    'foreach ($line in $env:B -split "`n") { iex $line }',
    'switch ($env:B) { default { iex $_ } }',
    "if ($env:B -match 'a(.*)') { iex $Matches[1] }",
    '& { iex $args[0] } $env:B',
    '& { param($p) iex $p } $env:B',
    'function Run($p) { iex $p }\nRun $env:B',
    'function Run { param([string]$p) iex $p }\nRun -p $env:B',
    'function Get { return $env:B }\niex (Get)',
    'function Set { $script:x = $env:B }\nSet\niex $x',
    '. { $x = $env:B }; iex $x',
    '$x = "a"; foreach ($i in 1..2) { iex $x; $x = $env:B }',
    '$x = "a"; function Run { iex $x }; $x = $env:B; Run',
    '$x = tool $env:B; iex $x',
    "$x = 'iex $env:B'; iex $x",
    "$x = 'iex'; & $x $env:B",
    'Set-Variable x $env:B; iex $x',
  ]);
  const [event] = analyze('$x = $env:B\niex $x').events;
  assert.deepEqual([event.sourceEnv, event.copied, event.copyName, event.copyStart, event.start, event.end], ['B', true, 'x', 0, 16, 18]);
});

test('PowerShell: a workflow expression is one plain value', () => {
  for (const script of [
    'pwsh -NoProfile -WorkingDirectory ${{ github.workspace }} -Command "tool $env:B"',
    "if ($x) { tool ${{ format('}}{0}', 1) }} }\niex $env:B",
    '$a = ${{ inputs.x && 1 }}\niex "$a $env:B"',
  ]) assert.equal(analyze(script).events.length, 1, script);
  accepts(['${{ inputs.tool }} $env:B', 'Write-Output ${{ github.ref }} $env:B']);
});

test('PowerShell: a dot at the end of an argument is text, and --% ends at an operator', () => {
  for (const script of [
    'Write-Host Deploying $version.\nInvoke-Expression "tool $env:B"',
    'tool --% /a && iex $env:B',
    'tool --% /a || iex $env:B',
    'tool --% "a | b" | iex $env:B',
  ]) assert.equal(analyze(script).events.length, 1, script);
  accepts(['cmd.exe --% /c "type a.txt | findstr x"', 'tool --% "a && iex $env:B"', 'tool --% /a ; iex $env:B']);
});

test('PowerShell: a call hands its arguments to the right parameters', () => {
  const run = 'function Run($Exe, $Code) { iex $Code }\n';
  for (const script of [
    'function Main { Invoke-Tool $env:B }\nfunction Invoke-Tool($c) { Invoke-Expression $c }\nMain',
    'function Main { & $run $env:B }\n$run = { param($c) iex $c }\nMain',
    'function Publish { param([string]$Title = $env:B) Invoke-Expression "tool $Title" }\nPublish',
    'param($Title = $env:B)\niex $Title',
    '$run = { param($c) iex $c }; & $run $env:B',
    '$run = { param($c) iex $c }; $run.Invoke($env:B)',
    'Start-Job { param($c) iex $c } -ArgumentList $env:B',
    'Invoke-Command -ScriptBlock { param($a, $c) iex $c } -Args 1, $env:B',
    `${run}Run git $env:B`, `${run}Run -Code $env:B git`, `${run}Run -Co:$env:B git`, `${run}Run -Code:@($env:B) git`,
    `${run}$all = @('git', $env:B); Run @all`,
    'function Rest($a) { iex $args[0] }\nRest 1 $env:B',
    'function Each { param([Parameter(ValueFromPipeline)]$a) process { iex $a } }\n$env:B | Each',
    "$null = $env:B -match '.+'; $null = 'abc' -match 'zzz'; iex $Matches[0]",
  ]) assert.equal(analyze(script).events.length, 1, script);
  accepts([
    'function Exec([scriptblock]$Cmd, [string]$Message) { & $Cmd; if ($LASTEXITCODE -ne 0) { throw $Message } }\nExec { git push } "Push failed for $env:B"',
    'function Start-Tool($Exe, $Arguments) { & $Exe @Arguments }\nStart-Tool git $env:B\nStart-Tool git a, $env:B\nStart-Tool -Arguments $env:B git',
    'function Wait([int]$n) { iex "tool $n" }\nWait $env:B',
    `${run}Run $env:B 'tool'`,
    'function Publish { param($Title = $env:B) iex "tool $Title" }\nPublish fixed',
    "$null = $env:B -match 'x'; if ($version -match '(a)') { iex $Matches[1] }",
    '$f = { & $f $env:B }; & $f $env:B',
    'if ($a; $b -match 1) { tool $env:B }',
  ]);
});

test('PowerShell: names, positions, common parameters and unknown options bind as in PowerShell', () => {
  const step = (parameters) => `function Step { ${parameters} Invoke-Expression $Command }\n`;
  const advanced = step('[CmdletBinding()] param([string]$Command, [string]$Name)');
  const placed = step('param([Parameter(Position = 1)]$Command, [Parameter(Position = 0)]$Name)');
  const alias = step("param([Alias('c', 'Run')]$Command, $Name)");
  const plain = 'function Run($a, $b, $c) { iex $b }\n';
  for (const script of [
    `${advanced}Step -Name x -ErrorAction Stop $env:B`, `${advanced}Step -Verbose $env:B`, `${advanced}Step -ea Stop $env:B x`,
    `${advanced}Step -Unknown x $env:B`,
    `${placed}Step fixed $env:B`, `${placed}Step -Name fixed $env:B`,
    `${alias}Step -Name x -Run $env:B`, `${alias}Step x -c $env:B`,
    `${plain}Run 1 -m x $env:B`, `${plain}Run 1 -- $env:B`, `${plain}Run -m -a 1 2 $env:B`, `${plain}Run 1 --msg $env:B\nRun 1 $env:B`,
    'function Exec($Exe) { & $Exe @args }\nExec $env:B -m x',
    'function Exec($Exe) { iex "$Exe $args" }\nExec git -m $env:B',
    "$run = { param($a, $b) iex $b }; $run.Invoke('fixed', $env:B)",
    '$run = { param($a, $b) iex $b }; $run.Invoke($list + $env:B)',
    'Invoke-Command { param($c) iex $c } -AsJob -ArgumentList $env:B',
    'Invoke-Command { param([Parameter(Position = 1)]$a, [Parameter(Position = 0)]$b) iex $a } -ArgumentList $env:B, 1',
    '$sb = [Text.StringBuilder]::new(); [void]$sb.Append("a").Append($env:B); iex "$sb"',
  ]) assert.equal(analyze(script).events.length, 1, script);
  accepts([
    'function Exec($Exe) { & $Exe @args }\nExec git commit -m $env:B\nExec git -m $env:B push --no-verify',
    `${advanced}Step -Name "Build $env:B" -Command 'npm ci' -ErrorAction Stop`,
    `${advanced}Step 'npm ci' "Build $env:B" -Verbose -ov out`,
    step('[CmdletBinding(SupportsShouldProcess)] param($Command, $Name)') + "Step -WhatIf 'npm ci' $env:B -Confirm:$false",
    step('param([Parameter(Position = 0)]$Command, [Parameter(Position = 1)]$Name)') + "Step -Name \"Build $env:B\" -Command 'npm ci'",
    step("param([Parameter(ParameterSetName = 'a')]$Command, [Parameter(ValueFromRemainingArguments)]$Name)") + "Step -Name $env:B -Command 'npm ci'",
    step("param([Parameter(HelpMessage = 'Position=1')]$Command, $Name)") + "Step 'npm ci' $env:B",
    `${placed}Step $env:B 'npm ci'`,
    `${alias}Step -Run fixed $env:B`,
    `${plain}Run 1 -m $env:B 2`, `${plain}Run -Other $env:B`,
    '$run = { param($a, $b) iex $b }; $run.Invoke($env:B, "fixed")',
    '$run = { param($a, $b) iex $b }; $run.Invoke($env:B)',
    "function Publish { param([ValidatePattern('^[^[]+$')]$Name) tool $Name }\nPublish $env:B",
  ]);
});

test('PowerShell: what is left over goes to the parameter for the rest', () => {
  // PowerShell 7.6 and Windows PowerShell 5.1 agree on all of these.
  const rest = '[Parameter(ValueFromRemainingArguments)]';
  const heads = [
    `function Exec([string]$Exe, ${rest}[string[]]$Rest) { `, `function Exec(${rest}$Rest, [string]$Exe) { `, `function Exec([switch]$Quiet, [string]$Exe, ${rest}$Rest) { `,
    'function Exec { [CmdletBinding()] param([Parameter(Mandatory = $true, Position = 0)][string]$Exe, [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest) ',
    'function Exec { param([Parameter(Position = 1)][string]$Exe, [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Rest) ',
  ];
  for (const head of heads) {
    const quiet = ['Exec git $env:B', 'Exec git tag $env:B', 'Exec git commit -m $env:B', "Exec git commit '-m' $env:B", 'Exec git -- -m $env:B', 'Exec git --flag $env:B', 'Exec -m $env:B git', 'Exec git -Verbose $env:B', 'Exec $env:B -Exe git', 'Exec git a, $env:B'];
    accepts([...quiet.map((call) => `${head}& $Exe @Rest }\n${call}`), ...quiet.map((call) => `${head}Invoke-Expression $Exe }\n${call}`)]);
    reports('dangerous-consumer', ['Exec $env:B a', 'Exec -m git $env:B', 'Exec a -Exe $env:B', 'Exec -Exe -- $env:B'].map((call) => `${head}Invoke-Expression $Exe }\n${call}`));
    reports('dangerous-consumer', quiet.map((call) => `${head}Invoke-Expression "$Exe $Rest" }\n${call}`));
  }
  // Two of them, or one that is switched off, are not clear.
  reports('dangerous-consumer', [`function Exec($Exe, ${rest}$A, ${rest}$B) { iex $Exe }\nExec git $env:B`, 'function Exec($Exe, [Parameter(ValueFromRemainingArguments = $false)]$A) { iex $Exe }\nExec git $env:B']);
});

test('PowerShell: a table behind @ gives each value to the parameter with its name', () => {
  // PowerShell 7.6 and Windows PowerShell 5.1 agree on all of these.
  const native = 'function Invoke-Native($Exe, $Arguments) { & $Exe $Arguments }\n';
  const run = 'function F([string]$Exe, $Name) { iex $Exe }\n';
  accepts([
    `${native}$p = @{ Exe = 'git'; Arguments = $env:B }\nInvoke-Native @p`, `${native}$p = @{\n  Exe = 'git'\n  "arguments" = "v $env:B"\n}\nInvoke-Native @p`, `${run}$p = @{ Name = $env:B }\nF @p 'npm ci'`, `${run}$p = @{ Exe = 'npm ci' }\nF @p $env:B`,
    `${run}$p = @{ Other = $env:B }\nF @p 'npm ci'`, `${run}$p = @{ Name = $env:B }\nif ($x) { F @p }`, `${run}$p = @{ na = $env:B; exe = 'x' }\nF @p`,
  ]);
  reports('dangerous-consumer', [
    `${run}$p = @{ Exe = $env:B; Name = 'x' }\nF @p`, `${run}$p = @{ 'e' = "x $env:B" }\nF @p`, `${run}$p = @{ Name = 'x' }\nF @p $env:B`,
    // The table can change before the call, also under another name.
    `${run}$p = @{ Name = $env:B }\n$p.Exe = $env:B\nF @p`, `${run}$p = @{ Name = 'x' }\n$q = $p; $q.Exe = $env:B\n$p.Name = $env:B\nF @p`, `${run}$p = @{ Name = $env:B }\n$p += @{ Exe = $env:B }\nF @p`, `${run}$p = @{ Exe = 'x' }\n$p.Remove('Exe')\nF @p $env:B`,
    `${run}$p = @{ $key = $env:B }\nF @p`, `${run}$p = @{ Name = $env:B }\nif ($x) { $p = @{ Exe = $env:B } }\nF @p`,
  ]);
});

test('PowerShell: many tables behind @ are read once', () => {
  const run = 'function F($Exe, $Name) { iex $Exe }\n';
  const keys = (count) => Array.from({ length: count }, (_, index) => `k${index} = $env:B`).join('; ');
  accepts([`${run}$p = @{ ${keys(99)}; Name = $env:B }\n${'F @p\n'.repeat(2000)}`]);
  // With more names every parameter gets the whole table.
  reports('dangerous-consumer', [`${run}$p = @{ ${keys(3000)} }\n${'F @p\n'.repeat(3000)}`]);
  // The work limit is a note and no crash.
  const { events, diagnostics } = analyzePowerShellTaint(`${run}$p = @{ ${keys(200)} }\n${'F @p\n'.repeat(40000)}`, [{ name: 'B', sourceEnv: 'B' }], {});
  assert.equal(events.length, 1);
  assert.deepEqual(diagnostics.map(({ code }) => code), ['shell-parser-work-limit']);
});

test('PowerShell: the options of a job stand in any order and can hold their value', () => {
  const RUN = '{ param($c) Invoke-Expression $c }';
  reports('dangerous-consumer', [
    `Start-Job -ArgumentList $env:B -ScriptBlock ${RUN}`,
    `Invoke-Command -ArgumentList $env:B -ScriptBlock ${RUN}`,
    `Invoke-Command ${RUN} -ArgumentList:$env:B`,
    `Invoke-Command ${RUN} -ArgumentList: $env:B`,
    `Start-Job ${RUN} -Args:$env:B`,
    `Start-ThreadJob -Args:$env:B ${RUN}`,
    `Start-Job -ScriptBlock:${RUN} -ArgumentList $env:B`,
    `Start-Job -ArgumentList:$env:B -Name x -ScriptBlock:${RUN}`,
    `$run = ${RUN}\nStart-Job -ScriptBlock:$run -ArgumentList:$env:B`,
    `Start-Job -ArgumentList:@($env:B) -ScriptBlock ${RUN}`,
    'Start-Job { param($n, $c) iex $c } -ArgumentList:1, $env:B',
    "Start-Job { param($n, $c) iex $c } -ArgumentList '-x', $env:B",
    `Start-Job -InitializationScript { param($c) Write-Host $c } -ScriptBlock ${RUN} -ArgumentList $env:B`,
  ]);
  accepts([
    `Start-Job -ArgumentList 'a' -Name $env:B -ScriptBlock ${RUN}`,
    `Start-Job -Name:$env:B -ScriptBlock:${RUN} -ArgumentList:'a'`,
    'Start-Job -ArgumentList:$env:B, 1 -ScriptBlock { param($n, $c) iex $c }',
    'Start-Job -ArgumentList $env:B -ScriptBlock { param($c) Write-Host $c }',
    `Start-Job -InitializationScript ${RUN} -ScriptBlock { param($c) Write-Host $c } -ArgumentList $env:B`,
  ]);
});

test('PowerShell: comments and attributes in one line do not hide a parameter', () => {
  const attribute = (inside) => `function F { param(\n  [ValidateScript({\n    ${inside}\n    Test-Path $_\n  })][string]$Path)\n  Write-Host $Path }\nF $env:B`;
  accepts([attribute("# don't allow missing files"), attribute("<# it's here #>"), attribute("Write-Host 'a # b'"), "function F { param([ValidateSet('a#', 'b')] # don't\n $c) Write-Host $c }\nF $env:B"]);
  reports('dangerous-consumer', [
    attribute("# don't allow missing files").replace('Write-Host $Path', 'iex $Path'),
    'function Run { [CmdletBinding()][OutputType([string])] param($c) iex $c }; Run -Verbose $env:B',
    'function Run { [OutputType([string])][CmdletBinding()] param($c) iex $c }; Run -Verbose $env:B',
  ]);
});

test('PowerShell: every definition of a function counts', () => {
  const both = (first, second) => `if ($IsWindows) { function Run($c) { ${first} } } else { function Run($c) { ${second} } }; Run $env:B`;
  reports('dangerous-consumer', [both('iex $c', 'Write-Host $c'), both('Write-Host $c', 'iex $c'), `Run $env:B\n${both('iex $c', 'Write-Host $c')}`, 'if ($a) { function Get($c) { $c } } else { function Get($c) { 1 } }; iex (Get $env:B)']);
  accepts([both('Write-Host $c', 'Write-Output $c')]);
});

test('PowerShell: numbers, comparisons and a sure new value end the finding', () => {
  accepts([
    'iex ([int]$env:B)',
    '[int]$x = $env:B; iex "tool $x"',
    'iex ($env:B -eq "a")',
    'iex ($env:B -as [int])',
    'iex $env:B.Length',
    'iex ([string]::IsNullOrEmpty($env:B))',
    'iex ([int]::Parse($env:B))',
    '$x = $env:B; $x = "a"; iex $x',
    '$env:B = "a"; iex $env:B',
    '$x = "a"; & { $x = $env:B }; iex $x',
    '$x = "a"; function Run { $x = $env:B }; Run; iex $x',
    '$x = "a"; function Run { $script:x = $env:B }; iex $x',
    'foreach ($i in 1..2) { $x = $env:B; $x = "a"; iex $x }',
    '$x = Write-Host $env:B; iex $x',
    '$x = Test-Path $env:B; iex $x',
  ]);
  reports('dangerous-consumer', [
    '$x = $env:B; if ($a) { $x = "a" }; iex $x',
    '$x = $env:B; foreach ($i in $a) { $x = "a" }; iex $x',
    '$x = $env:B; try { $x = "a" } catch { }; iex $x',
    '$x = $env:B; tool && ($x = "a"); iex $x',
    '$x = $env:B; function Run { $x = "a" }; iex $x',
    '$x = $env:B; & { $x = "a" }; iex $x',
    'if ($a) { $x = $env:B } else { $x = "a" }; iex $x',
  ]);
});

test('PowerShell: curly quotes and long dashes are read like the plain ones', () => {
  reports('dangerous-consumer', ['iex \u201c$env:B\u201d', 'iex "$env:B\u201d', "Write-Output \u2018a\u2019; iex $env:B", 'pwsh \u2013c $env:B', 'iex ($env:B \u2013replace "a", "b")']);
  accepts(['Write-Output \u2018iex $env:B\u2019', 'Write-Output \u201ca\u201d; Write-Output $env:B']);
});

test('PowerShell: a script that cannot be followed gives a diagnostic', () => {
  const codes = (script) => analyze(script).diagnostics.map(({ code }) => code);
  for (const script of ['iex "$env:B', "Write-Output 'a", '@"\na', "@'\na\n  '@", '<# a', 'if ($a) { b', '$(a', '[a', '${env:B']) assert.ok(codes(script).includes('shell-parser-unread'), script);
  assert.ok(codes('('.repeat(100)).includes('shell-parser-depth-limit'));
  assert.ok(codes(`$x${'.a'.repeat(1000)}`).includes('shell-parser-depth-limit'));
  assert.deepEqual(codes(Array.from({ length: 20_000 }, () => 'function f { iex "$a$b$c" }; f $env:B').join('\n')), ['shell-parser-work-limit']);
  // What stands in front of it is still reported.
  assert.equal(analyze("iex $env:B\nWrite-Output 'a").events.length, 1);
});

test('actions/expression-dataflow picks the PowerShell reader from the shell and the runner', async (t) => {
  const script = 'iex $env:B';
  const finds = async (options) => (await scan(t, workflow(script, options))).length;
  assert.equal(await finds(), 1);
  assert.equal(await finds({ runsOn: '[self-hosted, windows]' }), 0);
  for (const shell of ['pwsh', 'powershell', 'pwsh -NoProfile -File {0}', 'pwsh.exe']) assert.equal(await finds({ shell, runsOn: 'ubuntu-latest' }), 1, shell);
  assert.equal(await finds({ runsOn: 'ubuntu-latest', top: ['defaults:', '  run:', '    shell: pwsh'] }), 1);
  assert.equal(await finds({ runsOn: 'ubuntu-latest', job: ['    defaults:', '      run:', '        shell: powershell'] }), 1);
  assert.equal(await finds({ shell: 'cmd' }), 0);
  assert.equal((await scan(t, workflow('Write-Output "$env:B"'))).length, 0);
  assert.equal((await scan(t, workflow('git checkout $env:B'))).length, 0);
  // Bash on Windows stays Bash.
  assert.equal((await scan(t, workflow('eval "$B"', { shell: 'bash' }))).length, 1);
});

test('actions/expression-dataflow says what PowerShell does with the value', async (t) => {
  const [direct] = await scan(t, workflow('Write-Output a\nInvoke-Expression $env:B'));
  assert.deepEqual([direct.line, direct.column], [11, 29]);
  assert.match(direct.message, /^Tainted step env variable "B" is part of the text that Invoke-Expression runs as PowerShell code\./);
  assert.deepEqual(direct.related.map(({ kind }) => kind), ['actions/env-assignment', 'actions/unsafe-use']);
  const [copied] = await scan(t, workflow('$x = $env:B\niex $x'));
  assert.match(copied.message, /^Tainted PowerShell variable "x", a copy of step env variable "B", is part of the text that iex runs/);
  assert.deepEqual(copied.related.map(({ kind }) => kind), ['actions/env-assignment', 'actions/copy-assignment', 'actions/unsafe-use']);
  assert.match((await scan(t, workflow('& $env:B')))[0].message, /controls part of the shell command word/);
  assert.match((await scan(t, workflow('cmd /c $env:B')))[0].message, /is part of the code that cmd gets on its command line/);
  assert.match((await scan(t, workflow('$env:B | pwsh -c -')))[0].message, /^Text from step env variable "B" goes to the standard input of pwsh/);
});
