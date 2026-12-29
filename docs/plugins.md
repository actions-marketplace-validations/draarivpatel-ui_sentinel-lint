# Plugins and API

## Write a plugin

```js
// tools/sentinel/team-rules.mjs
export const rules = [
  {
    id: 'team/internal-host',
    title: 'Internal hostname is hardcoded',
    severity: 'error',
    category: 'team',
    cwe: 'CWE-200',
    appliesTo: ['**/*.js', '**/*.mjs'],
    check(ctx) {
      return ctx.text.includes('internal.example.corp')
        ? [{ line: 1, column: 1, message: 'Use the service discovery name.' }]
        : [];
    },
  },
];
```

```bash
npx sentinel-lint scan . --plugin tools/sentinel/team-rules.mjs
```

The scanner checks the object when it loads the plugin. To get the same check and
the types in your editor, run `npm install --save-dev sentinel-lint`, add
`import { defineRule } from 'sentinel-lint';` and wrap the object in `defineRule(...)`.
Then the package must be installed wherever the plugin runs, also in the GitHub
Action, where `npm ci` has to come first.

A rule can report some findings with a lower severity: give it a `lesserSeverity`
below its `severity`, and set `lesser: true` on those findings. A `note` on a
finding is shown below its message. It is not part of the fingerprint, so a
baseline still matches when the note changes.

A plugin may default export one rule, an array of rules, or export a named
`rules` array. Plugin code runs in the same process as the scanner, so a config
file from an untrusted repository is exactly as dangerous as a `postinstall`
script. Read plugin paths before scanning.

Plugin paths declared in a config file must resolve inside the directory that
holds that config, after symlinks are resolved, so a committed config cannot
reach into an unrelated directory. Pass `--plugin` on the command line for a
module stored elsewhere; paths named on the command line are not restricted.

That path check is not a sandbox. A loaded plugin can read files and use the
network like any other Node.js program. Use `--config` with your own file to
scan a project you do not trust.

## Programmatic API

Run `npm install sentinel-lint` in your project first.

```js
import { scan, formatSarif } from 'sentinel-lint';

const result = await scan({ root: process.cwd() });
process.stdout.write(formatSarif(result, { version: '0.20.0' }));
```

`scan` never throws for a rule failure. A rule that crashes or returns junk
produces a diagnostic, increments `stats.ruleErrors`, and the scan continues,
so one bad plugin cannot hide every other finding. `result.complete` is then
`false` and `result.incomplete` names the rule, because its findings may be
missing. The command line exits with code 4 in that case.
