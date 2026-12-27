/**
 * Look up the commit behind a tag or a branch with the GitHub REST API.
 *
 * This is the only module that uses the network, and only the pin command
 * imports it. A request names an owner, a repository and a ref, or the id of a
 * tag that an earlier answer gave. Answers are data: nothing but a checked
 * commit id and the name of a version tag leaves this module.
 */

import { compareText, singleLine } from './text.mjs';

const DEFAULT_API = 'https://api.github.com';
const TIMEOUT_MS = 30_000;
// 1200 tags are half a megabyte.
const MAX_ANSWER_BYTES = 20 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const MAX_NESTED_TAGS = 5;
const COMMIT = /^[0-9a-f]{40}$/;
const VERSION_TAG = /^[A-Za-z0-9._+/-]+$/;

export class ApiSettingsError extends Error {}

/** One lookup failed. With `stop` every later one would fail the same way. */
class LookupError extends Error {
  constructor(message, stop = false) {
    super(message);
    this.stop = stop;
  }
}

/**
 * The address and the optional token, from the environment only. A scanned
 * repository cannot set either of them.
 */
export function readApiSettings(env) {
  let url;
  try {
    url = new URL(env.GITHUB_API_URL?.trim() || DEFAULT_API);
  } catch {
    throw new ApiSettingsError('GITHUB_API_URL is not a valid address');
  }
  // Without the address in the text, because it could hold a password.
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new ApiSettingsError('GITHUB_API_URL must be a plain https:// address');
  }
  const name = ['GITHUB_TOKEN', 'GH_TOKEN'].find((key) => (env[key] ?? '').trim() !== '');
  const token = name === undefined ? null : env[name].trim();
  // fetch() quotes a header that it refuses, so a broken token must not get there.
  if (token !== null && !/^[\x21-\x7e]+$/.test(token)) throw new ApiSettingsError(`${name} has characters that a token cannot have`);
  return { base: url.href.replace(/\/+$/, ''), origin: url.origin, host: url.host, token, tokenName: name };
}

/** "13:05 UTC" from the header with the time when the limit ends, or null. */
function limitEnd(headers) {
  const time = new Date(Number(headers.get('x-ratelimit-reset') ?? NaN) * 1000);
  return Number.isNaN(time.getTime()) ? null : `${time.toISOString().slice(11, 16)} UTC`;
}

/** The parts of the text behind "v4", as numbers, or null when it is no version. */
function versionBehind(name, ref) {
  const rest = name.startsWith(`${ref}.`) ? name.slice(ref.length + 1) : '';
  return /^\d+(?:\.\d+)*$/.test(rest) && VERSION_TAG.test(name) ? rest.split('.').map(Number) : null;
}

function newestFirst(left, right) {
  if (left.version.length !== right.version.length) return right.version.length - left.version.length;
  const index = left.version.findIndex((part, at) => part !== right.version[at]);
  return index === -1 ? compareText(left.name, right.name) : right.version[index] - left.version[index];
}

/**
 * @param {ReturnType<typeof readApiSettings>} settings
 * @param {typeof fetch} fetchFn
 */
export function createLookup(settings, fetchFn) {
  const { base, origin, host, token, tokenName } = settings;
  const tagLists = new Map();
  const stats = { requests: 0, stopped: null };
  let hasFailed = false;
  const headers = {
    accept: 'application/vnd.github+json',
    'user-agent': 'sentinel-lint',
    'x-github-api-version': '2022-11-28',
    ...(token === null ? {} : { authorization: `Bearer ${token}` }),
  };

  function limitReached(response) {
    const end = limitEnd(response.headers);
    const again = `run it again ${end === null ? 'later' : `after ${end}`}`;
    return new LookupError(
      token === null
        ? `the request limit of ${host} without a token is used up. Set GITHUB_TOKEN or GH_TOKEN, or ${again}`
        : `the request limit of the token is used up, so ${again}`,
      true,
    );
  }

  async function readBody(response) {
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      size += chunk.length;
      if (size > MAX_ANSWER_BYTES) throw new LookupError(`${host} gave an answer that is too large`);
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  /** The JSON of an answer, or null for "not found". */
  async function get(path) {
    let url = new URL(`${base}${path}`);
    for (let hop = 0; ; hop += 1) {
      stats.requests += 1;
      let response;
      let body = null;
      try {
        response = await fetchFn(url, { headers, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
        if (response.status === 200) body = await readBody(response);
        else await response.body?.cancel();
        hasFailed = false;
      } catch (error) {
        if (error instanceof LookupError) {
          hasFailed = false;
          throw error;
        }
        // One failure can be chance. After two in a row the others would only wait as well.
        const stop = hasFailed;
        hasFailed = true;
        throw new LookupError(`${host} could not be reached (${singleLine(error.cause?.code ?? error.name)})`, stop);
      }
      const { status } = response;
      if (status === 200) {
        try {
          return JSON.parse(body);
        } catch {
          throw new LookupError(`${host} gave an answer that is not JSON`);
        }
      }
      if (status === 404) return null;
      if ([301, 302, 303, 307, 308].includes(status)) {
        // A renamed repository. fetch() would follow to any host, so this does it.
        const location = response.headers.get('location');
        const next = location !== null && URL.canParse(location, url.href) ? new URL(location, url) : null;
        if (next === null || next.origin !== origin || hop === MAX_REDIRECTS) {
          throw new LookupError(`${host} answered with a redirect that is not followed`);
        }
        url = next;
        continue;
      }
      if (status === 401) {
        throw new LookupError(token === null ? `${host} asks for a token. Set GITHUB_TOKEN or GH_TOKEN` : `${host} refused the token in ${tokenName}. Replace it or unset it`, true);
      }
      if (status === 429 || (status === 403 && (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')))) {
        throw limitReached(response);
      }
      throw new LookupError(`${host} answered with status ${status}${status === 403 && token !== null ? ', so the token may not be allowed to read this repository' : ''}`);
    }
  }

  /** The type and id in an answer about one ref or one annotated tag. */
  function readObject(answer) {
    const object = answer?.object;
    if (!COMMIT.test(object?.sha ?? '') || typeof object.type !== 'string') throw new LookupError(`${host} gave an answer without a commit id`);
    return { type: object.type, sha: object.sha };
  }

  /**
   * An annotated tag is an object of its own that leads to the commit, or to
   * another tag. Gives every id on the way, the commit last.
   */
  async function idsOf(repository, object) {
    let current = object;
    const ids = [current.sha];
    for (let depth = 0; current.type === 'tag' && depth < MAX_NESTED_TAGS; depth += 1) {
      current = readObject(await get(`/repos/${repository}/git/tags/${current.sha}`));
      ids.push(current.sha);
    }
    if (current.type !== 'commit') throw new LookupError('the tag does not lead to a commit');
    return ids;
  }

  /** All tags that start with a text, or null when the repository is not there. */
  async function tagsLike(repository, ref) {
    const key = repository.toLowerCase();
    if (!tagLists.has(key)) tagLists.set(key, []);
    const lists = tagLists.get(key);
    const known = lists.find(({ start }) => ref.startsWith(start));
    if (known !== undefined) return known.tags;
    const answer = await get(`/repos/${repository}/git/matching-refs/tags/${encodeRef(ref)}`);
    if (answer !== null && !Array.isArray(answer)) throw new LookupError(`${host} gave an answer that is not a list of tags`);
    const tags = answer && new Map(answer.map((item) => [String(item?.ref).replace(/^refs\/tags\//, ''), item]));
    // A repository that is not there has no other tags either.
    lists.push({ start: tags === null ? '' : ref, tags });
    return tags;
  }

  /** The most exact version tag on the same commit, for example v4.2.2 for v4. */
  async function exactVersion(repository, ref, ids, tags) {
    if (!/(?:^|[^0-9.])\d+(?:\.\d+)?$/.test(ref)) return ref;
    const versions = [...tags]
      .map(([name, item]) => ({ name, item, version: versionBehind(name, ref) }))
      .filter(({ version }) => version !== null)
      .sort(newestFirst);
    const same = versions.find(({ item }) => ids.includes(item?.object?.sha));
    if (same !== undefined) return same.name;
    // Each annotated tag costs a request. The newest is nearly always the one.
    const annotated = versions.find(({ item }) => item?.object?.type === 'tag');
    if (annotated === undefined) return ref;
    return (await idsOf(repository, readObject(annotated.item))).at(-1) === ids.at(-1) ? annotated.name : ref;
  }

  async function find(repository, ref) {
    const tags = await tagsLike(repository, ref);
    if (tags === null) return { missing: `${repository} was not found on ${host}${token === null ? ', or only a token can read it' : ', or the token cannot read it'}` };
    // GitHub takes the tag when a branch has the same name.
    if (tags.has(ref)) {
      const ids = await idsOf(repository, readObject(tags.get(ref)));
      return { kind: 'tag', commit: ids.at(-1), version: await exactVersion(repository, ref, ids, tags) };
    }
    const branch = await get(`/repos/${repository}/git/ref/heads/${encodeRef(ref)}`);
    if (branch === null) return { missing: `${repository} has no tag or branch with this name` };
    return { kind: 'branch', commit: (await idsOf(repository, readObject(branch))).at(-1), version: ref };
  }

  return {
    host,
    stats,
    /** Never throws. After a failure that ends all lookups, no request is sent. */
    async lookUp(repository, ref) {
      if (stats.stopped !== null) return { failed: stats.stopped, notAsked: true };
      try {
        return await find(repository, ref);
      } catch (error) {
        if (!(error instanceof LookupError)) throw error;
        if (error.stop) stats.stopped = error.message;
        return { failed: error.message, notAsked: error.stop };
      }
    },
  };
}

function encodeRef(ref) {
  return ref.split('/').map(encodeURIComponent).join('/');
}
