/**
 * Which files are tests. This is the only place that decides it: rules that report
 * code in tests with a lower severity ask here, and docs/configuration.md has the list.
 *
 * A name proves nothing about a file, and who writes a repository chooses its names. So
 * the answer may lower a finding or its place in a list. It must never hide a finding,
 * and rules about credentials must not ask at all.
 */

const TEST_FOLDER = /^(?:(?:unit|integration|e2e)?[-_]?tests?|e2e|specs?|test[-_]?(?:data|cases?|fixtures?|suites?)|fixtures?|bench(?:es|marks?)?|__(?:tests?|specs?|fixtures?|mocks?|snapshots?|bench(?:es|marks?)?)__)$/i;
const TEST_FILE = /^test_|[._-](?:tests?|specs?|bench(?:mark)?)\.\w+$/i;

/**
 * True when the path of a file, relative to the scan root, says that it is a test, a
 * fixture or a benchmark. Below .github it is not: scripts there run with the rights
 * of a workflow.
 * @param {string} filePath
 */
export function isTestFile(filePath) {
  const folders = filePath.split('/');
  if (folders[0].toLowerCase() === '.github') return false;
  return TEST_FILE.test(folders.pop()) || folders.some((name) => TEST_FOLDER.test(name));
}
