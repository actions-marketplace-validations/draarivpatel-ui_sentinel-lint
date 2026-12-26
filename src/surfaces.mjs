/**
 * Files whose content decides what a CI job, a container or an agent does.
 *
 * The walker reads them first and refuses to call a scan complete when one of
 * them could not be read. The list follows the matchers of the built in rules.
 */

const AGENT_NAMES = new Set(['.cursorrules', 'claude.md', 'agents.md', 'skill.md', 't3.json']);
export const MCP_NAMES = new Set(['mcp.json', '.mcp.json', 'claude_desktop_config.json', 'mcp-config.json', 'mcp_servers.json']);

/** Extensions that make a lower case dockerfile.* name source code, not a Dockerfile. */
const SOURCE_CODE_EXTENSIONS = new Set([
  '.py', '.pyi', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx',
  '.go', '.rb', '.rs', '.java', '.kt', '.php', '.cs', '.sh',
]);

/**
 * True for Dockerfile, Dockerfile.prod, Web.Dockerfile and any name ending in
 * .dockerfile. Not a Dockerfile: a name that starts with dockerfile. in any
 * case and ends in .md, or one that starts with exactly lower case dockerfile.
 * and ends in a source code extension, such as dockerfile.py or
 * dockerfile.test.ts. Dockerfile.go and Dockerfile.py keep the capital D, so
 * they stay Dockerfiles.
 */
export function isDockerfile(file) {
  const name = String(file?.name ?? '');
  const lower = name.toLowerCase();
  if (lower === 'dockerfile' || lower.endsWith('.dockerfile')) return true;
  if (!lower.startsWith('dockerfile.') || lower.endsWith('.md')) return false;
  if (!name.startsWith('dockerfile.')) return true;
  return !SOURCE_CODE_EXTENSIONS.has(name.slice(name.lastIndexOf('.')));
}

/**
 * @param {string} filePath Repository relative path with forward slashes.
 * @returns {'actions' | 'agent' | 'container' | 'compose' | 'mcp' | 'package' | 'kubernetes' | 'circleci' | null}
 */
export function securitySurface(filePath) {
  const normalized = String(filePath).toLowerCase();
  const name = normalized.slice(normalized.lastIndexOf('/') + 1);
  const yaml = name.endsWith('.yml') || name.endsWith('.yaml');
  if (yaml && (name === 'action.yml' || name === 'action.yaml' || /(?:^|\/)\.github\//.test(normalized))) return 'actions';
  if (AGENT_NAMES.has(name) || normalized === '.github/copilot-instructions.md') return 'agent';
  if (isDockerfile({ name: String(filePath).split('/').pop() })) return 'container';
  if (yaml && name.includes('compose')) return 'compose';
  if (MCP_NAMES.has(name)) return 'mcp';
  if (name === 'package.json' || name === '.npmrc') return 'package';
  if (yaml && /(?:^|\/)(?:k8s|manifests|deploy|charts)\//.test(normalized)) return 'kubernetes';
  if (/(?:^|\/)\.circleci\/config\.ya?ml$/.test(normalized)) return 'circleci';
  return null;
}
