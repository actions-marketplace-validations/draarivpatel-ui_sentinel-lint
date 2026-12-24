/**
 * Files whose content decides what a CI job, a container or an agent does.
 *
 * The walker reads them first and refuses to call a scan complete when one of
 * them could not be read. The list follows the matchers of the built in rules.
 */

const AGENT_NAMES = new Set(['.cursorrules', 'claude.md', 'agents.md', 'skill.md']);
const MCP_NAMES = new Set(['mcp.json', '.mcp.json', 'claude_desktop_config.json', 'mcp-config.json', 'mcp_servers.json']);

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
  if (name === 'dockerfile' || name.startsWith('dockerfile.') || name.endsWith('.dockerfile')) return 'container';
  if (yaml && name.includes('compose')) return 'compose';
  if (MCP_NAMES.has(name)) return 'mcp';
  if (name === 'package.json' || name === '.npmrc') return 'package';
  if (yaml && /(?:^|\/)(?:k8s|manifests|deploy|charts)\//.test(normalized)) return 'kubernetes';
  if (/(?:^|\/)\.circleci\/config\.ya?ml$/.test(normalized)) return 'circleci';
  return null;
}
