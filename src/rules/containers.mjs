/**
 * Adapter: Dockerfile and Compose configuration.
 *
 * Dockerfiles are read with Docker's own line rules, including here-documents.
 * Compose files go through the shared YAML reader, so a setting is found in
 * block, flow, quoted, escaped and aliased form.
 */

import { defineRule } from '../rule-api.mjs';
import {
  imageRepositoryMatchesPrefix,
  parseImageReference,
} from '../image-ref.mjs';
import { isDockerfile } from '../surfaces.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { DANGEROUS_CAPABILITIES, isZero } from './kubernetes.mjs';
import { maskShellQuotes, remoteShellMatches } from './remote-shell.mjs';
import { unclearRemoteShell } from './shell-safety.mjs';
import { YAML_TRUE_WORDS, readYamlFile } from './yaml-file.mjs';
import { firstAtLeast, lowerText, mapEntries, readYaml, resolveNode, scalarNode, scalarOffset } from './yaml-reader.mjs';

export { isDockerfile };

const DOCS = 'docs/rules.md#';
const OWASP_MISCONFIGURATION = 'A05:2021-Security Misconfiguration';
const OWASP_INTEGRITY = 'A08:2021-Software and Data Integrity Failures';

function textLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

/** True for compose YAML files such as compose.yml or docker-compose.yaml. */
export function isComposeFile(file) {
  const name = String(file?.name ?? '').toLowerCase();
  return name.includes('compose') && (name.endsWith('.yml') || name.endsWith('.yaml'));
}

function isDockerWhitespace(char) {
  return /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$/u.test(char);
}

function stripLeadingDockerWhitespace(line) {
  const text = String(line);
  let index = 0;
  while (index < text.length && isDockerWhitespace(text[index])) index += 1;
  return text.slice(index);
}

function isDockerCommentLine(line) {
  return stripLeadingDockerWhitespace(line).startsWith('#');
}

function isEmptyDockerContinuationLine(line) {
  return stripLeadingDockerWhitespace(line).length === 0;
}

function trimDockerContinuation(line, escapeToken) {
  let end = line.length;
  while (end > 0 && (line[end - 1] === ' ' || line[end - 1] === '\t')) end -= 1;
  if (end === 0 || line[end - 1] !== escapeToken) return { text: line, endOfLine: true };
  if (end >= 2 && line[end - 2] === escapeToken) return { text: line, endOfLine: true };
  return { text: line.slice(0, end - 1), endOfLine: false };
}

function readDockerParserDirective(line, state) {
  if (state.done) return false;
  if (!line.startsWith('#')) {
    state.done = true;
    return false;
  }

  const match = /^([a-zA-Z][a-zA-Z0-9]*)\s*=([\s\S]+)$/u.exec(line.slice(1).trimStart());
  if (match === null || !['syntax', 'check', 'escape'].includes(match[1].toLowerCase())) {
    state.done = true;
    return false;
  }

  const name = match[1].toLowerCase();
  if (state.seen.has(name)) {
    state.reliable = false;
    return true;
  }
  state.seen.add(name);

  if (name !== 'escape') return true;
  const value = match[2].trim();
  if (value !== '\\' && value !== '`') {
    state.reliable = false;
    return true;
  }
  state.escapeToken = value;
  return true;
}

const HEREDOC_INSTRUCTIONS = new Set(['RUN', 'COPY', 'ADD', 'ONBUILD']);

function withoutTabs(line) {
  return line.replace(/^\t+/, '');
}

/** Line numbers of every distinct line, so no terminator is searched for twice. */
function linePlaces(lines, key) {
  const places = new Map();
  lines.forEach((line, at) => {
    const text = key(line);
    const known = places.get(text);
    if (known === undefined) places.set(text, [at]);
    else known.push(at);
  });
  return places;
}

/**
 * Lines of the here-documents that an instruction opens. Without this the
 * body would be read as instructions of its own. BuildKit rejects a file whose
 * here-document never ends, so in that case nothing is skipped.
 */
function readHeredocs(text, lines, startIndex, ends) {
  if (!text.includes('<<')) return null;
  const names = [];
  for (const word of text.split(/\s+/)) {
    const match = /^\d*<<(-?)(["']?)([^\s<"']+)\2$/.exec(word);
    if (match !== null) names.push({ name: match[3], tabs: match[1] === '-' });
  }
  if (names.length === 0) return null;
  const body = [];
  let index = startIndex;
  const parts = [];
  for (const { name, tabs } of names) {
    const places = (tabs ? ends.stripped : ends.exact).get(name) ?? [];
    const end = places[firstAtLeast(places, index)];
    if (end === undefined) return null;
    parts.push({ from: index, end, tabs });
    index = end + 1;
  }
  for (const { from, end, tabs } of parts) {
    for (let at = from; at < end; at += 1) body.push(tabs ? withoutTabs(lines[at]) : lines[at]);
  }
  return { body: body.join('\n'), nextIndex: index };
}

export function collectDockerInstructionResult(text) {
  const lines = textLines(text);
  if (lines.length > 0 && lines[0].startsWith('\ufeff')) lines[0] = lines[0].slice(1);
  const state = { done: false, seen: new Set(), escapeToken: '\\', reliable: true };
  const instructions = [];
  let index = 0;
  const ends = text.includes('<<')
    ? { exact: linePlaces(lines, (line) => line), stripped: linePlaces(lines, withoutTabs) }
    : null;

  while (index < lines.length) {
    const raw = lines[index];
    const line = stripLeadingDockerWhitespace(raw);
    readDockerParserDirective(line, state);
    index += 1;

    if (line === '' || line.startsWith('#')) continue;

    const startLine = index;
    const column = raw.length - line.length + 1;
    let piece = trimDockerContinuation(line, state.escapeToken);
    if (piece.endOfLine && piece.text.length === 0) continue;

    let logical = piece.text;
    let endOfLine = piece.endOfLine;
    while (!endOfLine && index < lines.length) {
      const continuation = lines[index];
      index += 1;
      if (isDockerCommentLine(continuation)) continue;
      if (isEmptyDockerContinuationLine(continuation)) continue;
      piece = trimDockerContinuation(continuation, state.escapeToken);
      logical += piece.text;
      endOfLine = piece.endOfLine;
    }

    const trimmed = logical.trim();
    const match = /^([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(trimmed);
    if (match === null) continue;
    const entry = {
      instruction: match[1].toUpperCase(),
      line: startLine,
      column,
      text: (match[2] ?? '').trim(),
    };
    if (HEREDOC_INSTRUCTIONS.has(entry.instruction)) {
      const heredoc = readHeredocs(entry.text, lines, index, ends);
      if (heredoc !== null) {
        entry.heredoc = heredoc.body;
        index = heredoc.nextIndex;
      }
    }
    instructions.push(entry);
  }

  return { instructions, reliable: state.reliable, escapeToken: state.escapeToken };
}

/**
 * Collect Dockerfile instructions using Docker's continuation rules while
 * retaining each instruction's first line for findings.
 */
export function collectDockerInstructions(text) {
  return collectDockerInstructionResult(text).instructions;
}

export function parseFromInstruction(text) {
  const tokens = text.trim().split(/\s+/).filter(Boolean);
  while (tokens.length > 0 && tokens[0].startsWith('--')) tokens.shift();
  if (tokens.length === 0) return { image: null, alias: null };
  let alias = null;
  if (tokens.length === 3 && tokens[1].toLowerCase() === 'as') {
    alias = tokens[2].toLowerCase();
  }
  return { image: tokens[0], alias };
}

export function extractDockerBuilderFlags(line, escapeToken) {
  const flags = [];
  let index = 0;
  while (index < line.length) {
    while (index < line.length && isDockerWhitespace(line[index])) index += 1;
    if (index >= line.length) break;
    if (line[index] !== '-' || line[index + 1] !== '-') {
      return { flags, rest: line.slice(index) };
    }

    let word = '';
    let quote = null;
    while (index < line.length) {
      const char = line[index];
      if (quote !== null) {
        if (char === quote) {
          quote = null;
          index += 1;
          continue;
        }
        if (char === escapeToken) {
          if (index + 1 >= line.length) {
            index += 1;
            continue;
          }
          index += 1;
          word += line[index];
          index += 1;
          continue;
        }
        word += char;
        index += 1;
        continue;
      }

      if (isDockerWhitespace(char)) break;
      if (char === '"' || char === "'") {
        quote = char;
        index += 1;
        continue;
      }
      if (char === escapeToken) {
        if (index + 1 >= line.length) {
          index += 1;
          continue;
        }
        index += 1;
        word += line[index];
        index += 1;
        continue;
      }
      word += char;
      index += 1;
    }

    if (word === '--') return { flags, rest: line.slice(index) };
    if (word.length > 0) flags.push(word);
  }
  return { flags, rest: '' };
}

export function copyFromValue(text, escapeToken) {
  const { flags } = extractDockerBuilderFlags(text, escapeToken);
  let value = null;
  let seen = false;
  let invalid = false;
  for (const flag of flags) {
    if (!flag.startsWith('--')) {
      invalid = true;
      continue;
    }
    const equal = flag.indexOf('=');
    const name = equal === -1 ? flag.slice(2) : flag.slice(2, equal);
    if (name !== 'from') continue;
    if (seen) invalid = true;
    seen = true;
    if (equal === -1 || equal === flag.length - 1) {
      invalid = true;
    } else {
      value = flag.slice(equal + 1);
    }
  }
  return invalid ? { value: null, invalid: true } : { value, invalid: false };
}

function copySourceIsEarlierStage(source, current) {
  if (!/^[0-9]+$/.test(source)) return false;
  const index = Number(source);
  return Number.isSafeInteger(index) && index >= 0 && index < current.index;
}

function collectStages(instructions, escapeToken = '\\') {
  const stages = [];
  let current = null;
  for (const instruction of instructions) {
    if (instruction.instruction === 'FROM') {
      const parsed = parseFromInstruction(instruction.text);
      current = {
        index: stages.length,
        line: instruction.line,
        column: instruction.column,
        image: parsed.image,
        alias: parsed.alias,
        users: [],
        hasFiles: false,
        unpacksArchive: false,
        hasNonArtifactInstruction: false,
        hasCrossStageCopy: false,
      };
      stages.push(current);
      continue;
    }
    if (current !== null && (instruction.instruction === 'COPY' || instruction.instruction === 'ADD')) {
      current.hasFiles = true;
      // ADD unpacks a local archive, which can be a whole system with its programs.
      if (instruction.instruction === 'ADD' && /\.t(?:ar|gz|bz2?|xz|zst)\b|[$*?]/i.test(instruction.text)) current.unpacksArchive = true;
    }
    if (current !== null && instruction.instruction === 'COPY') {
      const copyFrom = copyFromValue(instruction.text, escapeToken);
      if (copyFrom.value !== null && copySourceIsEarlierStage(copyFrom.value, current)) {
        current.hasCrossStageCopy = true;
      }
    }
    if (
      current !== null &&
      !['COPY', 'ADD', 'ARG', 'LABEL', 'USER'].includes(instruction.instruction)
    ) {
      current.hasNonArtifactInstruction = true;
    }
    if (instruction.instruction === 'USER' && current !== null) {
      current.users.push(instruction);
    }
  }
  return stages;
}

function cleanUserValue(text) {
  let value = String(text).trim();
  if (value.length >= 2) {
    const quote = value[0];
    if ((quote === '"' || quote === "'") && value[value.length - 1] === quote) {
      value = value.slice(1, -1);
    }
  }
  return value.split(/\s+/)[0] ?? '';
}

function effectiveUser(stage) {
  if (stage.users.length === 0) return null;
  const instruction = stage.users[stage.users.length - 1];
  return { value: cleanUserValue(instruction.text), instruction, inherited: false };
}

function isRootUserValue(value) {
  const user = String(value).split(':')[0].trim().toLowerCase();
  return user === 'root' || /^0+$/.test(user);
}

function finalStageContext(text) {
  const collected = collectDockerInstructionResult(text);
  const stages = collectStages(collected.instructions, collected.escapeToken);
  if (stages.length === 0) return null;
  const stage = stages[stages.length - 1];
  return { stage, user: effectiveUser(stage), reliable: collected.reliable };
}

function hasNonRootTagComponent(tag) {
  return typeof tag === 'string' && tag.split(/[-_.]/).includes('nonroot');
}

function configuredNonRootImagePrefixes(config) {
  if (config === null || typeof config !== 'object' || !Array.isArray(config.trustedNonRootImages)) return [];
  return config.trustedNonRootImages.map((entry) => String(entry).trim()).filter((entry) => entry.length > 0);
}

function configuredArtifactOnlyScratchStages(config) {
  if (config === null || typeof config !== 'object' || !Array.isArray(config.trustedArtifactOnlyScratchStages)) return [];
  return config.trustedArtifactOnlyScratchStages.map((entry) => String(entry).toLowerCase());
}

function isKnownNonRootBase(image, configuredPrefixes = []) {
  const parsed = parseImageReference(image);
  if (!parsed.valid || parsed.digest !== null || !hasNonRootTagComponent(parsed.tag)) return false;
  const trusted = ['gcr.io/distroless/', ...configuredPrefixes];
  return trusted.some((prefix) => imageRepositoryMatchesPrefix(parsed.name, prefix));
}

/** True for a literal scratch stage that only takes files, so the image has no command. */
function isScratchWithFilesOnly(stage) {
  return stage.image === 'scratch' && stage.hasFiles && !stage.hasNonArtifactInstruction;
}

function isArtifactOnlyScratchStage(stage, trustedStages = []) {
  if (stage.alias === null || !trustedStages.includes(stage.alias)) return false;
  return isScratchWithFilesOnly(stage) && stage.hasCrossStageCopy;
}

const NO_COMMAND_NOTE = 'This image has no command of its own. A program in it only runs as root when it is started with one, as in "docker run IMAGE PROGRAM".';

const missingNonRootUser = defineRule({
  id: 'container/missing-non-root-user',
  title: 'Final container image has no non-root USER instruction',
  category: 'container',
  severity: 'warning',
  lesserSeverity: 'info',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containermissing-non-root-user',
  rationale:
    'Without a USER instruction the container process defaults to root unless the base image has a documented non-root contract. A root process inside the container makes kernel, volume and container breakout weaknesses much more damaging.',
  fix: 'Create or reuse a dedicated unprivileged account and end the final image stage with USER <name or uid>. Verify any inherited user when building FROM another stage.',
  match: isDockerfile,
  check(ctx) {
    const finalStage = finalStageContext(ctx.text);
    if (finalStage === null || finalStage.user !== null) return [];
    if (finalStage.reliable && isArtifactOnlyScratchStage(finalStage.stage, configuredArtifactOnlyScratchStages(ctx.config))) return [];
    if (finalStage.reliable && isKnownNonRootBase(finalStage.stage.image, configuredNonRootImagePrefixes(ctx.config))) return [];
    return [
      {
        line: finalStage.stage.line,
        column: finalStage.stage.column,
        message:
          'The final image stage never establishes a non-root USER. Add a dedicated unprivileged USER before the image entrypoint.',
        ...(finalStage.reliable && isScratchWithFilesOnly(finalStage.stage) && !finalStage.stage.unpacksArchive ? { lesser: true, note: NO_COMMAND_NOTE } : {}),
      },
    ];
  },
});

const explicitRootUser = defineRule({
  id: 'container/explicit-root-user',
  title: 'Final container image explicitly runs as root',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containerexplicit-root-user',
  rationale:
    'USER root or uid 0 is an explicit choice to run the final image with full container privileges. That choice removes an important layer of containment for application compromise and mounted file access.',
  fix: 'Use a dedicated non-root account or numeric non-zero uid in the final stage. If a build step needs root, switch back to an unprivileged USER afterward.',
  match: isDockerfile,
  check(ctx) {
    const finalStage = finalStageContext(ctx.text);
    if (finalStage === null || finalStage.user === null || !isRootUserValue(finalStage.user.value)) return [];
    return [
      {
        line: finalStage.user.instruction.line,
        column: finalStage.user.instruction.column,
        message: `The final image effective USER is "${finalStage.user.value}". Use a dedicated non-root account instead.`,
      },
    ];
  },
});

/** Shell text of a RUN instruction: shell form, exec form and here-documents. */
function shellCommands(instruction) {
  let text = instruction.text;
  if (instruction.instruction === 'ONBUILD') {
    const trigger = /^RUN\s+([\s\S]*)$/i.exec(text);
    if (trigger === null) return [];
    text = trigger[1];
  } else if (instruction.instruction !== 'RUN') {
    return [];
  }
  const { rest } = extractDockerBuilderFlags(text, '\\');
  if (rest.startsWith('[')) {
    try {
      const args = JSON.parse(rest);
      if (Array.isArray(args) && args.every((arg) => typeof arg === 'string')) {
        // Quoted the way a shell would need it, so every argument stays one word.
        text = args.map((arg) => (/^[\w@%+=:,./-]+$/.test(arg) ? arg : `"${arg.replace(/["\\$`]/g, '\\$&')}"`)).join(' ');
      }
    } catch {
      // Not a JSON array, so Docker runs it in shell form.
    }
  }
  const commands = [text];
  if (instruction.heredoc !== undefined) {
    const program = text.replace(/(?<!\d)\d*<<-?\S+/g, ' ').trim().split(/\s+/)[0];
    // The body is a script only when a shell reads it. "cat <<EOF" is data.
    if (program === '' || program.startsWith('--') || /^(?:\S*\/)?(?:sh|bash|zsh|dash|ksh|ash)$/.test(program)) {
      for (const line of instruction.heredoc.replace(/(\\|\|)[ \t]*\n/g, (match, end) => (end === '|' ? '| ' : ' ')).split('\n').filter((line) => !/^\s*#/.test(line))) commands.push(line);
    }
  }
  return commands;
}

const curlPipeShell = defineRule({
  id: 'container/curl-pipe-shell',
  title: 'Image build pipes downloaded content directly into a shell',
  category: 'container',
  severity: 'critical',
  cwe: 'CWE-494',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'containercurl-pipe-shell',
  rationale:
    'A curl or wget pipe into sh executes whatever the network or a compromised host returns at build time. The result is baked into the image and can reach every runtime secret mounted into the container.',
  fix: 'Download a pinned artifact, verify a cryptographic checksum or signature, then execute a reviewed local file. Prefer a package manager lockfile where possible.',
  match: isDockerfile,
  check(ctx) {
    const findings = [];
    for (const instruction of collectDockerInstructions(ctx.text)) {
      const commands = shellCommands(instruction);
      const found = commands.some((command) => remoteShellMatches(command, maskShellQuotes(command)).length > 0);
      if (!found && (instruction.instruction !== 'RUN' || unclearRemoteShell(instruction.text, commands[0]) === -1)) continue;
      findings.push({
        line: instruction.line,
        column: instruction.column,
        message:
          'RUN pipes curl or wget output into a shell. Download a pinned artifact, verify it, and execute a reviewed local installer instead.',
      });
    }
    return findings;
  },
});

const MAX_MUTABLE_BASE_FINDINGS = 100;
const MAX_IMAGE_REF_LENGTH = 200;
const FLOATING_BASE_TAGS = new Set(['stable', 'edge', 'nightly', 'canary']);

function mutableBaseImageReason(reference, priorStages) {
  const trimmed = String(reference).trim();
  if (trimmed === '') return null;
  const lower = trimmed.toLowerCase();
  if (lower === 'scratch' || priorStages.has(lower)) return null;
  if (/\s/.test(trimmed) || /[$]|<<|\{\{/.test(trimmed)) return null;
  const parsed = parseImageReference(trimmed);
  if (!parsed.valid || parsed.digest !== null) return null;
  if (parsed.tag === null) return 'has no tag';
  const lowerTag = parsed.tag.toLowerCase();
  if (lowerTag === 'latest') return 'uses the latest tag';
  if (FLOATING_BASE_TAGS.has(lowerTag)) return `uses the floating "${parsed.tag}" tag`;
  return null;
}

const mutableBaseImage = defineRule({
  id: 'container/mutable-base-image',
  title: 'Dockerfile base image is not pinned to an immutable version',
  category: 'container',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'containermutable-base-image',
  rationale:
    'A Dockerfile FROM image without a tag, on latest, or on a floating channel tag changes whenever the image publisher pushes a new build. Builds stop being reproducible and can pull unreviewed code or vulnerabilities without any change to the repository.',
  fix: 'Pin every external FROM image to a full version tag such as node:20.11.1-bookworm-slim or, better, an immutable @sha256 digest, and update it through reviewed changes.',
  match: isDockerfile,
  check(ctx) {
    const findings = [];
    const priorStages = new Set();
    for (const instruction of collectDockerInstructions(ctx.text)) {
      if (instruction.instruction !== 'FROM') continue;
      const { image, alias } = parseFromInstruction(instruction.text);
      if (image !== null) {
        const reason = mutableBaseImageReason(image, priorStages);
        if (reason !== null) {
          if (findings.length >= MAX_MUTABLE_BASE_FINDINGS) {
            reportFindingLimit(ctx, MAX_MUTABLE_BASE_FINDINGS);
            return findings;
          }
          const reference =
            image.length > MAX_IMAGE_REF_LENGTH
              ? `${image.slice(0, MAX_IMAGE_REF_LENGTH)}...`
              : image;
          findings.push({
            line: instruction.line,
            column: instruction.column,
            message: `Base image "${reference}" ${reason}. Pin a full version tag such as node:20.11.1-bookworm-slim or an @sha256 digest.`,
          });
        }
      }
      if (alias !== null) priorStages.add(alias);
    }
    return findings;
  },
});

/**
 * Docker Official Images (docker-library/official-images, December 2026) and a
 * few retired ones that can still be pulled. Only these have a one-word name on
 * Docker Hub, so any other word is taken as a named build context.
 */
const OFFICIAL_IMAGES = new Set(`
  adminer aerospike almalinux alpine alt amazoncorretto amazonlinux api-firewall arangodb archlinux azul-zulu
  backdrop bash bonita buildpack-deps busybox caddy cassandra centos chronograf cirros clearlinux clickhouse
  clojure composer consul convertigo couchbase couchdb crate dart debian docker drupal eclipse-mosquitto
  eclipse-temurin eggdrop elasticsearch elixir emqx erlang espocrm fedora flink fluentd friendica gazebo gcc
  geonetwork ghost golang gradle groovy haproxy haskell haxe hello-world hitch httpd hylang ibm-semeru-runtimes
  ibmjava influxdb irssi java jenkins jetty joomla jruby julia kapacitor kibana kong krakend lightstreamer
  liquibase logstash mageia mariadb matomo maven mediawiki memcached mongo mongo-express monica mono mysql nats
  nats-streaming neo4j neurodebian nextcloud nginx nim node notary odoo open-liberty openjdk opensuse
  oraclelinux orientdb percona perl photon php php-zendserver phpmyadmin plone postfixadmin postgres pypy python
  r-base rabbitmq rakudo-star redis redmine registry rethinkdb rocket.chat rockylinux ros ruby rust sapmachine
  satosa silverpeas solr sonarqube spark spiped storm swift swipl teamspeak telegraf tomcat tomee traefik ubuntu
  varnish vault websphere-liberty wordpress xwiki yourls znc zookeeper
`.trim().split(/\s+/));

/** `--from=resources` can only be a build context that the build command or Compose file names. */
function isNamedBuildContext(reference) {
  return /^[^/:@]+$/.test(reference) && !OFFICIAL_IMAGES.has(reference.toLowerCase());
}

const mutableCopyImage = defineRule({
  id: 'container/mutable-copy-image',
  title: 'Dockerfile COPY --from uses an external image with a floating tag',
  category: 'container',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'containermutable-copy-image',
  rationale:
    'COPY --from can pull a separate image when the source is not a build stage. An external image without a tag, on latest, or on a floating channel tag can change when its publisher pushes a new build, changing the files copied into this image without a repository change.',
  fix: 'Pin every external COPY --from image to a full version tag such as nginx:1.27.4 or, better, an immutable @sha256 digest, and update it through reviewed changes.',
  match: isDockerfile,
  check(ctx) {
    const collected = collectDockerInstructionResult(ctx.text);
    const priorStages = new Set();
    const findings = [];
    for (const instruction of collected.instructions) {
      if (instruction.instruction === 'FROM') {
        const { alias } = parseFromInstruction(instruction.text);
        if (alias !== null) priorStages.add(alias);
        continue;
      }
      if (instruction.instruction !== 'COPY') continue;
      const copyFrom = copyFromValue(instruction.text, collected.escapeToken);
      if (copyFrom.invalid || copyFrom.value === null) continue;
      const reference = copyFrom.value.trim();
      // Numeric sources name build stages, not external images.
      if (/^[0-9]+$/.test(reference) || isNamedBuildContext(reference)) continue;
      const reason = mutableBaseImageReason(reference, priorStages);
      if (reason === null) continue;
      if (findings.length >= MAX_MUTABLE_BASE_FINDINGS) {
        reportFindingLimit(ctx, MAX_MUTABLE_BASE_FINDINGS);
        return findings;
      }
      const shown = reference.length > MAX_IMAGE_REF_LENGTH ? `${reference.slice(0, MAX_IMAGE_REF_LENGTH)}...` : reference;
      findings.push({
        line: instruction.line,
        column: instruction.column,
        message: `COPY --from image "${shown}" ${reason}. Pin a full version tag or an @sha256 digest.`,
      });
    }
    return findings;
  },
});

const remoteAdd = defineRule({
  id: 'container/remote-add',
  title: 'Dockerfile ADD fetches a remote HTTP URL',
  category: 'container',
  severity: 'warning',
  cwe: 'CWE-494',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'containerremote-add',
  rationale:
    'ADD with a remote URL hides a network fetch inside image build metadata and historically bypassed the review expectations of COPY. Without a checksum the fetched bytes can change between builds.',
  fix: 'Use COPY for local files. For remote artifacts, download a pinned version and verify --checksum or a signature before adding it to the image.',
  match: isDockerfile,
  check(ctx) {
    const findings = [];
    const collected = collectDockerInstructionResult(ctx.text);
    for (const instruction of collected.instructions) {
      if (instruction.instruction !== 'ADD') continue;
      if (!/https?:\/\//i.test(instruction.text)) continue;
      const { flags } = extractDockerBuilderFlags(instruction.text, collected.escapeToken);
      if (flags.some((flag) => flag.startsWith('--checksum='))) continue;
      findings.push({
        line: instruction.line,
        column: instruction.column,
        message:
          'ADD fetches a remote URL without a checksum. Pin the artifact and verify it, or copy a reviewed local file instead.',
      });
    }
    return findings;
  },
});

const DOCKER_SOCKET_RE = /^\/+(?:var\/+)?run\/+docker\.sock$/;

/**
 * Compose replaces ${NAME:-default} before it reads a value, and the default
 * can hold another one. The text is read once from left to right.
 */
function withDefaults(value) {
  if (!value.includes('$')) return value;
  const opening = /\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-)?/y;
  const open = [];
  let text = '';
  for (let index = 0; index < value.length;) {
    const char = value[index];
    if (char === '$' && value[index + 1] === '$') {
      // "$$" is a plain dollar sign.
      text += '$';
      index += 2;
      continue;
    }
    opening.lastIndex = index;
    const found = char === '$' ? opening.exec(value) : null;
    if (found !== null) {
      open.push({ before: text, source: found[0], hasDefault: found[2] !== undefined });
      text = '';
      index += found[0].length;
      continue;
    }
    if (char === '}' && open.length > 0) {
      const variable = open.pop();
      text = variable.hasDefault ? variable.before + text : variable.before;
    } else {
      text += char;
    }
    index += 1;
  }
  while (open.length > 0) {
    const variable = open.pop();
    text = variable.before + variable.source + text;
  }
  return text;
}

/** Value of a node as Compose reads it. An aliased one is worked out once. */
function composeValue(node) {
  const scalar = scalarNode(node);
  if (scalar === null) return '';
  scalar.compose ??= withDefaults(scalar.value).trim();
  return scalar.compose;
}

/** Resolve shared defaults once, including settings inherited by multiple services. */
function effectiveEntries(nodes, name) {
  return [...new Set(nodes.map(createServiceKeyResolver(name)))].flat();
}

/** The items of the lists that `name` holds in these mappings, each list once. */
function listItems(nodes, name) {
  const lists = new Set(effectiveEntries(nodes, name).map((entry) => resolveNode(entry.value)));
  return [...lists].flatMap((list) => (list?.kind === 'seq' ? list.items : []));
}

function composeSettings(ctx, name, accepts) {
  const yaml = readYamlFile(ctx);
  const services = composeServices(yaml);
  const scopes = [...services];
  if (name === 'privileged') {
    // Builds, lifecycle commands and watch commands can request privileges independently.
    for (const entry of effectiveEntries(services, 'build')) scopes.push(entry.value);
    scopes.push(...listItems(services, 'post_start'), ...listItems(services, 'pre_stop'));
    const develop = effectiveEntries(services, 'develop').map((entry) => entry.value);
    for (const entry of effectiveEntries(listItems(develop, 'watch'), 'exec')) scopes.push(entry.value);
  }
  return effectiveEntries(scopes, name)
    .filter((entry) => accepts(composeValue(entry.value)))
    .map((entry) => yaml.position(entry.key.start));
}

const privilegedMode = defineRule({
  id: 'container/privileged-mode',
  title: 'Compose service runs in privileged mode',
  category: 'container',
  severity: 'critical',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containerprivileged-mode',
  rationale:
    'privileged: true gives the container nearly all host capabilities, including device access and kernel operations. A compromised service can escape the container boundary instead of being contained by it.',
  fix: 'Remove privileged: true and grant only the specific capability or device the service needs, after confirming no narrower runtime or host integration exists.',
  match: isComposeFile,
  check(ctx) {
    return composeSettings(ctx, 'privileged', (value) => value.length < 10 && YAML_TRUE_WORDS.has(value.toLowerCase())).map((position) => ({
      ...position,
      message:
        'This Compose service sets privileged: true. Remove it or replace it with the smallest specific capability the workload requires.',
    }));
  },
});

const hostNetwork = defineRule({
  id: 'container/host-network',
  title: 'Compose service uses the host network namespace',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-668',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containerhost-network',
  rationale:
    'network_mode: host removes network isolation. The service can bind or reach host interfaces directly, bypass port mapping review and expose listeners that were never declared in Compose.',
  fix: 'Use an explicit Compose network and publish only required ports. Reserve host networking for a documented host-level agent that cannot work another way.',
  match: isComposeFile,
  check(ctx) {
    return composeSettings(ctx, 'network_mode', (value) => value.length < 10 && value.toLowerCase() === 'host').map((position) => ({
      ...position,
      message:
        'This Compose service uses network_mode: host. Use an isolated Compose network with explicit published ports instead.',
    }));
  },
});

/** The same file by every path that names it: //var/run, /run, /var/run/../run. */
function isDockerSocketPath(value) {
  if (!value.startsWith('/')) return false;
  const segments = [];
  for (const segment of value.split('/')) {
    if (segment === '..') segments.pop();
    else if (segment !== '' && segment !== '.') segments.push(segment);
  }
  return DOCKER_SOCKET_RE.test(`/${segments.join('/')}`);
}

/** True when a scalar names the Docker socket, up to the first colon or as a whole. */
function namesDockerSocket(node, whole) {
  if (node === null) return false;
  const known = whole ? 'socketPath' : 'socketVolume';
  node[known] ??= isDockerSocketPath(whole ? composeValue(node) : composeValue(node).split(':', 1)[0]);
  return node[known];
}

/** Scalar that names the host side of one volume entry, or null. */
function volumeSource(item) {
  const volume = resolveNode(item);
  if (volume === null) return null;
  if (volume.kind === 'scalar') return namesDockerSocket(volume, false) ? volume : null;
  if (volume.kind !== 'map') return null;
  for (const entry of volume.entries) {
    const key = lowerText(scalarNode(entry.key));
    if ((key === 'source' || key === 'src') && namesDockerSocket(scalarNode(entry.value), true)) return scalarNode(entry.value);
  }
  return null;
}

/** True when a compose volume entry uses the host Docker socket as source. */
export function isDockerSocketVolumeLine(line) {
  const root = readYaml(line).documents[0];
  if (root === undefined) return false;
  return (root.kind === 'seq' ? root.items : [root]).some((item) => volumeSource(item) !== null);
}

const dockerSocketMount = defineRule({
  id: 'container/docker-socket-mount',
  title: 'Compose service mounts the host Docker socket',
  category: 'container',
  severity: 'critical',
  cwe: 'CWE-732',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containerdocker-socket-mount',
  rationale:
    'The Docker socket controls the host daemon. A container that can write to it can start a privileged container, mount host paths and take over the host, so the socket is effectively root on the machine.',
  fix: 'Remove the socket mount. Use a remote, least privilege API proxy or a tightly scoped external job when container orchestration is truly required.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const findings = [];
    // An aliased list, entry or source is one place in the file.
    const read = new Set();
    const seen = new Set();
    for (const entry of effectiveEntries(composeServices(yaml), 'volumes')) {
      const volumes = resolveNode(entry.value);
      if (volumes === null || volumes.kind !== 'seq' || read.has(volumes)) continue;
      read.add(volumes);
      for (const item of volumes.items) {
        const volume = resolveNode(item);
        if (volume === null || read.has(volume)) continue;
        read.add(volume);
        const source = volumeSource(volume);
        if (source === null || seen.has(source)) continue;
        seen.add(source);
        findings.push({
          ...yaml.position(scalarOffset(source, Math.max(0, source.value.indexOf('/')))),
          message:
            'This service mounts /var/run/docker.sock, which grants control of the host Docker daemon. Remove the mount or use a least privilege proxy.',
        });
      }
    }
    return findings;
  },
});

const MAX_CAP_ADD_FINDINGS = 100;

/**
 * The mapping of every container a Compose file describes: its services, its jobs and what runs before a service starts.
 * Behind a YAML mistake, a loose mapping may be the rest of a service.
 */
function composeServices(yaml) {
  // Shared by the whole file, so that many `services` keys with one mapping stay cheap. Documents share no mappings.
  const read = new Set();
  const resolveServices = createServiceKeyResolver('services');
  const resolveJobs = createServiceKeyResolver('jobs');
  // A job can have the name `image` or `build` too, but then it has an image or build of its own.
  const resolvers = ['image', 'build'].map(createServiceKeyResolver);
  const settings = (node) => resolvers.flatMap((resolve) => resolve(node));
  const services = yaml.documents.flatMap((root) => {
    const entries = resolveServices(root);
    const jobs = resolveJobs(root);
    if (entries.length > 0) return [...entries, ...jobs].flatMap((entry) => servicesIn(entry.value, read));
    // Legacy Compose files put services directly at the document root, where one can be named `jobs`.
    const groups = jobs.filter((entry) => !settings(entry.value).some((setting) => settings(setting.value).length === 0));
    return [...groups.flatMap((entry) => servicesIn(entry.value, read)), ...servicesIn(root, read)];
  });
  services.push(...yaml.strays);
  return [...services, ...listItems(services, 'pre_start')];
}

/**
 * The services of one `services:` mapping, with those it merges in through `<<`, also from a
 * list and from a merged mapping's own `<<`. As in Compose, a service written directly below
 * `services:` replaces a merged one of the same name, and the first mapping in a list wins.
 * `read` holds the mappings and lists that were read already, so one merged twice or into itself is not read again.
 */
function servicesIn(node, read) {
  const services = [];
  const names = new Set();
  const root = resolveNode(node);
  const stack = root?.kind === 'map' ? [root] : [];
  while (stack.length > 0) {
    const target = resolveNode(stack.pop());
    if (target === null || read.has(target)) continue;
    read.add(target);
    // What it merges, in order. A list waits as a whole, so that one shared by many mappings is read once.
    const merged = [];
    if (target.kind === 'seq') {
      for (const item of target.items) merged.push(item);
    } else if (target.kind === 'map') {
      // A name that is twice in the same mapping is read twice, because tools differ in which one they take.
      const own = [];
      for (const entry of target.entries) {
        const name = scalarNode(entry.key)?.value;
        if (name === '<<') {
          merged.push(entry.value);
          continue;
        }
        if (name !== undefined && names.has(name)) continue;
        if (name !== undefined) own.push(name);
        services.push(entry.value);
      }
      for (const name of own) names.add(name);
    }
    // The first one has to be on top, together with its own merges.
    for (let index = merged.length - 1; index >= 0; index -= 1) stack.push(merged[index]);
  }
  return services;
}

/**
 * Memoized resolver returning the entries that `name` really has in a mapping:
 * its own, or else those of the first merged mapping that has one. Walks each
 * mapping and each merge list at most once per file.
 */
function createServiceKeyResolver(name) {
  const cache = new Map();
  const active = new Set();

  /** What a mapping merges, or the items of a merge list. A list is a step of its own, so that one shared by many mappings is read once. */
  function mergeTargets(node) {
    const targets = new Set();
    const nodes = node.kind === 'seq' ? node.items : mapEntries(node, '<<').map((merge) => merge.value);
    for (const item of nodes) {
      const target = resolveNode(item);
      if (target?.kind === 'map' || (target?.kind === 'seq' && node.kind === 'map')) targets.add(target);
    }
    return [...targets];
  }

  return function resolve(node) {
    const root = resolveNode(node);
    if (root === null || root.kind !== 'map') return [];
    if (cache.has(root)) return cache.get(root);

    const stack = [{ map: root, targets: null, next: 0 }];
    active.add(root);
    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      if (frame.targets === null) {
        const own = frame.map.kind === 'map' ? mapEntries(frame.map, name) : [];
        if (own.length > 0) {
          cache.set(frame.map, own);
          active.delete(frame.map);
          stack.pop();
          continue;
        }
        frame.targets = mergeTargets(frame.map);
      }
      if (frame.next > 0 && (cache.get(frame.targets[frame.next - 1])?.length ?? 0) > 0) {
        frame.next = frame.targets.length;
      }
      while (frame.next < frame.targets.length) {
        const child = frame.targets[frame.next];
        frame.next += 1;
        if (cache.has(child) || active.has(child)) continue;
        active.add(child);
        stack.push({ map: child, targets: null, next: 0 });
        break;
      }
      if (stack[stack.length - 1] !== frame) continue;

      let resolved = [];
      for (const child of frame.targets) {
        const lists = cache.get(child);
        if (lists !== undefined && lists.length > 0) {
          resolved = lists;
          break;
        }
      }
      cache.set(frame.map, resolved);
      active.delete(frame.map);
      stack.pop();
    }
    return cache.get(root);
  };
}

const composeCapAddDangerous = defineRule({
  id: 'container/compose-cap-add-dangerous',
  title: 'Compose service adds a dangerous Linux capability',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containercompose-cap-add-dangerous',
  rationale:
    'Capabilities such as ALL, SYS_ADMIN or SYS_MODULE give a container much of the power of root on the host. A compromised service can use them to modify the kernel or host network, inspect other processes or escape the container.',
  fix: 'Remove the dangerous capability from cap_add. Use cap_drop: [ALL] and add back only narrow capabilities the service requires, such as NET_BIND_SERVICE.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const resolveCapAdd = createServiceKeyResolver('cap_add');
    const findings = [];
    const seenLists = new Set();
    const seenItems = new Set();

    for (const entries of new Set(composeServices(yaml).map(resolveCapAdd))) {
      for (const entry of entries) {
        const list = resolveNode(entry.value);
        if (list === null || list.kind !== 'seq' || seenLists.has(list)) continue;
        seenLists.add(list);
        for (const item of list.items) {
          const scalar = scalarNode(item);
          if (scalar === null || seenItems.has(scalar)) continue;
          const name = composeValue(scalar).toUpperCase().replace(/^CAP_/, '');
          if (!DANGEROUS_CAPABILITIES.has(name)) continue;
          seenItems.add(scalar);
          if (findings.length >= MAX_CAP_ADD_FINDINGS) {
            reportFindingLimit(ctx, MAX_CAP_ADD_FINDINGS);
            return findings;
          }
          const offset = scalarOffset(scalar, Math.max(0, scalar.value.search(/\S/)));
          findings.push({
            ...yaml.position(offset),
            message: `This Compose service adds the ${name} capability via cap_add. Remove it and grant only the narrow capabilities the workload needs.`,
          });
        }
      }
    }

    return findings;
  },
});

/** Compose settings that share a namespace of the host when their value is `host`. */
const HOST_NAMESPACES = [
  ['pid', 'This Compose service sets pid: host, sharing the host process namespace. Remove it to preserve container process isolation.'],
  ['ipc', 'This Compose service sets ipc: host, sharing the host IPC namespace. Remove it or use ipc: shareable instead.'],
];

const composePidIpcHost = defineRule({
  id: 'container/compose-pid-ipc-host',
  title: 'Compose service shares the host PID or IPC namespace',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containercompose-pid-ipc-host',
  rationale:
    'pid: host and ipc: host share the host process or inter-process communication namespace with the container. A compromised service can inspect host processes or attach to host shared memory across container boundaries.',
  fix: 'Remove pid: host and ipc: host so Docker isolates each container namespace. Use a service-scoped or shareable namespace only when explicitly required.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const services = composeServices(yaml);
    const found = new Map();
    for (const [key, message] of HOST_NAMESPACES) {
      const resolve = createServiceKeyResolver(key);
      for (const entries of new Set(services.map(resolve))) {
        for (const entry of entries) {
          const value = composeValue(entry.value);
          if (value.length < 10 && value.toLowerCase() === 'host') found.set(entry, message);
        }
      }
    }
    return [...found]
      .sort(([a], [b]) => a.key.start - b.key.start)
      .map(([entry, message]) => ({ ...yaml.position(entry.key.start), message }));
  },
});

const MAX_SECURITY_OPT_FINDINGS = 100;

/** True when a security_opt value disables AppArmor confinement. */
function isApparmorUnconfined(value) {
  const lower = String(value).trim().toLowerCase();
  return lower === 'apparmor:unconfined' || lower === 'apparmor=unconfined';
}

const composeApparmorUnconfined = defineRule({
  id: 'container/compose-apparmor-unconfined',
  title: 'Compose service disables AppArmor confinement',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containercompose-apparmor-unconfined',
  rationale:
    'security_opt: apparmor:unconfined disables the AppArmor profile that restricts what the container process can do. A compromised service then loses a kernel-enforced confinement layer and can access host resources that the profile would have denied.',
  fix: 'Remove the apparmor:unconfined entry from security_opt. Use the default profile or a named profile such as apparmor:docker-default, and keep only security options the workload requires.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const resolveSecurityOpt = createServiceKeyResolver('security_opt');
    const findings = [];
    const seenLists = new Set();
    const seenItems = new Set();

    for (const entries of new Set(composeServices(yaml).map(resolveSecurityOpt))) {
      for (const entry of entries) {
        const value = resolveNode(entry.value);
        if (value === null || seenLists.has(value)) continue;
        seenLists.add(value);
        const items = value.kind === 'seq' ? value.items : [value];
        for (const item of items) {
          const scalar = scalarNode(item);
          if (scalar === null || seenItems.has(scalar)) continue;
          if (!isApparmorUnconfined(composeValue(scalar))) continue;
          seenItems.add(scalar);
          if (findings.length >= MAX_SECURITY_OPT_FINDINGS) {
            reportFindingLimit(ctx, MAX_SECURITY_OPT_FINDINGS);
            return findings;
          }
          const offset = scalarOffset(scalar, Math.max(0, scalar.value.search(/\S/)));
          findings.push({
            ...yaml.position(offset),
            message:
              'This Compose service disables AppArmor confinement via security_opt. Remove the apparmor:unconfined entry or use a named profile such as apparmor:docker-default.',
          });
        }
      }
    }

    return findings;
  },
});

const MAX_USER_ROOT_FINDINGS = 100;

const composeUserRoot = defineRule({
  id: 'container/compose-user-root',
  title: 'Compose service explicitly runs as root',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: [OWASP_MISCONFIGURATION],
  docsUrl: DOCS + 'containercompose-user-root',
  rationale:
    'Setting user to root or uid 0 runs the container process with full root privileges inside the container. A compromised service then has broader access to container files, mounted volumes and any granted capabilities.',
  fix: 'Set user to a dedicated non-root account or non-zero uid:gid (for example, "1000:1000"). Ensure any writable volumes match that uid and gid.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const resolveUser = createServiceKeyResolver('user');
    const found = new Map();
    for (const entries of new Set(composeServices(yaml).map(resolveUser))) {
      for (const entry of entries) {
        const value = composeValue(entry.value);
        if (!isRootUserValue(value) && !isZero(scalarNode(entry.value))) continue;
        const shown = value.length > 40 ? `${value.slice(0, 40)}...` : value;
        found.set(
          entry,
          `This Compose service sets user to "${shown}", running the container process as root. Use a dedicated non-root account or non-zero uid:gid instead.`,
        );
      }
    }
    const entries = [...found].sort(([a], [b]) => a.key.start - b.key.start);
    if (entries.length > MAX_USER_ROOT_FINDINGS) {
      reportFindingLimit(ctx, MAX_USER_ROOT_FINDINGS);
      entries.length = MAX_USER_ROOT_FINDINGS;
    }
    return entries.map(([entry, message]) => ({ ...yaml.position(entry.key.start), message }));
  },
});

/** The `pull_policy` values that pull a service's image again although a copy is there. */
const PULLS_AGAIN = /^(?:always|refresh|daily|weekly|every_(?:[0-9]+[wdhms])+)$/;

const composeMutableImage = defineRule({
  id: 'container/compose-mutable-image',
  title: 'Compose service image has no tag or uses a floating tag',
  category: 'container',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'containercompose-mutable-image',
  rationale:
    'A Compose service image without a tag, on latest, or on a floating channel tag can change when the publisher pushes a new build. A later pull or deployment can then run unreviewed code without any change to the repository.',
  fix: 'Pin every pulled Compose image to a full version tag such as node:20.11.1-bookworm-slim or, better, an immutable @sha256 digest, and update it through reviewed changes.',
  match: isComposeFile,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const services = composeServices(yaml);
    const resolveImage = createServiceKeyResolver('image');
    const resolveBuild = createServiceKeyResolver('build');
    const resolvePullPolicy = createServiceKeyResolver('pull_policy');
    const found = new Map();
    for (const service of services) {
      // Next to `build` the image is mostly the name of the project's own build.
      // It is judged only when the pull policy asks for the registry's copy.
      if (resolveBuild(service).length > 0 && !resolvePullPolicy(service).some((entry) => PULLS_AGAIN.test(composeValue(entry.value)))) continue;
      for (const entry of resolveImage(service)) {
        if (found.has(entry)) continue;
        const reference = composeValue(entry.value);
        const reason = mutableBaseImageReason(reference, new Set());
        if (reason === null) continue;
        const shown = reference.length > MAX_IMAGE_REF_LENGTH ? `${reference.slice(0, MAX_IMAGE_REF_LENGTH)}...` : reference;
        found.set(entry, `Compose service image "${shown}" ${reason}. Pin a full version tag or an @sha256 digest.`);
      }
    }
    const entries = [...found].sort(([a], [b]) => a.key.start - b.key.start);
    if (entries.length > MAX_MUTABLE_BASE_FINDINGS) {
      reportFindingLimit(ctx, MAX_MUTABLE_BASE_FINDINGS);
      entries.length = MAX_MUTABLE_BASE_FINDINGS;
    }
    return entries.map(([entry, message]) => ({ ...yaml.position(entry.key.start), message }));
  },
});

export const containerRules = Object.freeze([
  missingNonRootUser,
  explicitRootUser,
  curlPipeShell,
  mutableBaseImage,
  remoteAdd,
  privilegedMode,
  hostNetwork,
  dockerSocketMount,
  composeCapAddDangerous,
  composePidIpcHost,
  composeApparmorUnconfined,
  composeUserRoot,
  composeMutableImage,
  mutableCopyImage,
]);
