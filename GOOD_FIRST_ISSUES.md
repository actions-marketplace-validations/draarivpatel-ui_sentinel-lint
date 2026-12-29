# Good first issues

The open ones are in the issue list, so that this page never offers work that is
already done:
[good first issues that nobody has yet](https://github.com/draarivpatel-ui/sentinel-lint/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22good%20first%20issue%22%20no%3Aassignee).

1. Pick one and write in it that you would like it.
2. Wait until it is assigned to you, so that two people do not do the same work.
3. Read [CONTRIBUTING.md](CONTRIBUTING.md) and open a pull request. A draft is
   fine if you want an early look.

Each issue says what is wrong or missing, which files to change and which tests
to have. If the list is empty, or if you have an idea of your own, open an issue
with the new rule template first.

## What a new rule needs

- one `defineRule` descriptor in the matching module under `src/rules/`, and one
  line in `src/rules/index.mjs` if the module is new
- a section in `docs/rules.md` with a heading whose text is the rule id
- a row in the README rule table, and the new number of rules there
- tests with a finding fixture, a clean fixture and a near miss
- a line in `CHANGELOG.md` under "Unreleased"
- `npm test` and `npm run self-scan` without a failure

No rule needs a new dependency.
