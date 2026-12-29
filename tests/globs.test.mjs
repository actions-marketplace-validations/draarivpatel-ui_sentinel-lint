import test from 'node:test';
import assert from 'node:assert/strict';
import { assertValidGlob, globToRegExp, matchesAnyGlob, matchesGlob } from '../src/globs.mjs';

test('double star matches files at any depth', () => {
  assert.equal(matchesGlob('src/app.js', '**/*.js'), true);
  assert.equal(matchesGlob('app.js', '**/*.js'), true);
  assert.equal(matchesGlob('a/b/c/d.js', '**/*.js'), true);
});

test('double star respects the extension', () => {
  assert.equal(matchesGlob('src/app.ts', '**/*.js'), false);
});

test('a pattern without a slash matches at any depth', () => {
  assert.equal(matchesGlob('deep/nested/app.js', '*.js'), true);
  assert.equal(matchesGlob('app.js', '*.js'), true);
});

test('workflow globs are anchored to the directory', () => {
  assert.equal(matchesGlob('.github/workflows/ci.yml', '.github/workflows/*.yml'), true);
  assert.equal(matchesGlob('.github/workflows/nested/ci.yml', '.github/workflows/*.yml'), false);
});

test('question mark matches exactly one character', () => {
  assert.equal(matchesGlob('a.js', '?.js'), true);
  assert.equal(matchesGlob('ab.js', '?.js'), false);
});

test('brace alternation matches any branch', () => {
  assert.equal(matchesGlob('x.ts', '*.{js,ts}'), true);
  assert.equal(matchesGlob('x.js', '*.{js,ts}'), true);
  assert.equal(matchesGlob('x.css', '*.{js,ts}'), false);
});

test('character classes match a range', () => {
  assert.equal(matchesGlob('a1.js', 'a[0-9].js'), true);
  assert.equal(matchesGlob('ax.js', 'a[0-9].js'), false);
});

test('negated character classes match the complement', () => {
  assert.equal(matchesGlob('ax.js', 'a[!0-9].js'), true);
  assert.equal(matchesGlob('a1.js', 'a[!0-9].js'), false);
});

test('dotfiles match a star pattern', () => {
  assert.equal(matchesGlob('.sentinelrc.json', '*.json'), true);
});

test('double star with no slash matches every path', () => {
  assert.equal(matchesGlob('a/b/c', '**'), true);
});

test('directory scoped double star matches descendants', () => {
  assert.equal(matchesGlob('src/a/b.js', 'src/**'), true);
  assert.equal(matchesGlob('lib/b.js', 'src/**'), false);
});

test('leading dot slash is normalized', () => {
  assert.equal(matchesGlob('./src/app.js', 'src/*.js'), true);
});

test('backslashes are normalized to forward slashes', () => {
  assert.equal(matchesGlob('src\\app.js', 'src/*.js'), true);
});

test('matchesAnyGlob is true when one pattern matches', () => {
  assert.equal(matchesAnyGlob('app.mjs', ['*.js', '*.mjs']), true);
  assert.equal(matchesAnyGlob('app.css', ['*.js', '*.mjs']), false);
  assert.equal(matchesAnyGlob('app.css', []), false);
});

test('globToRegExp is anchored at both ends', () => {
  const regexp = globToRegExp('*.js');
  assert.equal(regexp.test('a.js'), true);
  assert.equal(regexp.test('a.jsx'), false);
});

test('an unbalanced brace is rejected', () => {
  assert.throws(() => globToRegExp('src/{a,b'), SyntaxError);
  assert.throws(() => assertValidGlob('src/{a,b'), SyntaxError);
});

test('an unbalanced bracket is rejected', () => {
  assert.throws(() => globToRegExp('src/[abc'), SyntaxError);
});

test('an empty pattern is rejected', () => {
  assert.throws(() => globToRegExp(''), TypeError);
});

test('assertValidGlob accepts ordinary patterns', () => {
  assert.doesNotThrow(() => assertValidGlob('**/*.mjs'));
  assert.doesNotThrow(() => assertValidGlob('.github/workflows/*.yml'));
});

test('brace alternation supports wildcards and character classes', () => {
  assert.equal(matchesGlob('foo.py', '{*.py,*.js}'), true);
  assert.equal(matchesGlob('src/foo.js', '{*.py,*.js}'), true);
  assert.equal(matchesGlob('foo.txt', '{*.py,*.js}'), false);

  assert.equal(matchesGlob('examples/a.yml', '{examples/**,fixtures/**}'), true);
  assert.equal(matchesGlob('fixtures/nested/b.yml', '{examples/**,fixtures/**}'), true);
  assert.equal(matchesGlob('src/a.yml', '{examples/**,fixtures/**}'), false);

  assert.equal(matchesGlob('a1.js', '{a[0-9].js,b?.ts}'), true);
  assert.equal(matchesGlob('bx.ts', '{a[0-9].js,b?.ts}'), true);
  assert.equal(matchesGlob('ab.ts', '{a[0-9].js,b?.ts}'), false);

  assert.equal(matchesGlob('a.js', '{[a,b].js,c.ts}'), true);
  assert.equal(matchesGlob('b.js', '{[a,b].js,c.ts}'), true);
  assert.equal(matchesGlob('c.ts', '{[a,b].js,c.ts}'), true);
  assert.equal(matchesGlob('d.js', '{[a,b].js,c.ts}'), false);

  assert.equal(matchesGlob('src/app.test.ts', '**/*.{test,spec}.ts'), true);
  assert.equal(matchesGlob('src/app.spec.ts', '**/*.{test,spec}.ts'), true);
  assert.equal(matchesGlob('src/app.ts', '**/*.{test,spec}.ts'), false);

  assert.throws(() => globToRegExp('{*.py,*.js'), SyntaxError);
  assert.throws(() => globToRegExp('{[a-c.js,*.py}'), SyntaxError);
  assert.doesNotThrow(() => assertValidGlob('{examples/**,fixtures/**}'));
});

test('a pattern decides the same as its whole regular expression', () => {
  const parts = ['src', 'a', 'app.js', '.js', 'x.yaml', '/', '//', './', '*', '**/', '**', '?', '{js,ts}', '{*.py,*.js}', '[a-c]', '[!a]', '.', '\\', ''];
  const texts = ['src/app.js', 'a/x.yaml', 'app.js', '.js', 'a//app.js', '/app.js', 'src/a', 'x.yaml/', 'src/appxjs', 'a/b/c/app.ts', 'foo.py', 'src/foo.js', './a.js', 'src\\app.js', 'a\n.js', ''];
  for (const one of parts) for (const two of parts) for (const three of parts) {
    const pattern = one + two + three;
    if (pattern === '') continue;
    const regexp = globToRegExp(pattern);
    for (const text of texts) {
      const plain = text.replace(/\\/g, '/').replace(/^\.\//, '');
      assert.equal(matchesGlob(text, pattern), regexp.test(plain), `${JSON.stringify(text)} against ${pattern}`);
      assert.equal(matchesAnyGlob(text, ['no', pattern]), regexp.test(plain), `${JSON.stringify(text)} against any of ${pattern}`);
    }
  }
});
