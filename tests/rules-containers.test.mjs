import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, cpuNow, scanTree } from './helpers.mjs';
import {
  collectDockerInstructions,
  isComposeFile,
  isDockerSocketVolumeLine,
  isDockerfile,
} from '../src/rules/containers.mjs';
import { securitySurface } from '../src/surfaces.mjs';

function dockerScan(t, text, name = 'Dockerfile') {
  return scanTree(t, { [name]: `${text}\n` });
}

function composeScan(t, text, name = 'compose.yml') {
  return scanTree(t, { [name]: `${text}\n` });
}

function composeService(lines) {
  return ['services:', '  app:', '    image: example/app:1.0.0', ...lines].join('\n');
}

test('isDockerfile accepts the standard Dockerfile name', () => {
  assert.equal(isDockerfile({ name: 'Dockerfile' }), true);
});

test('isDockerfile accepts a suffixed Dockerfile name', () => {
  assert.equal(isDockerfile({ name: 'Dockerfile.prod' }), true);
});

test('isDockerfile accepts a .dockerfile suffix case insensitively', () => {
  assert.equal(isDockerfile({ name: 'Web.Dockerfile' }), true);
});

test('isDockerfile rejects an ordinary source file', () => {
  assert.equal(isDockerfile({ name: 'docker-setup.sh' }), false);
});

test('isDockerfile rejects a lower case dockerfile.* name with a source code extension', () => {
  for (const extension of ['py', 'pyi', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'go', 'rb', 'rs', 'java', 'kt', 'php', 'cs', 'sh']) {
    assert.equal(isDockerfile({ name: `dockerfile.${extension}` }), false, extension);
  }
});

test('isDockerfile judges a dockerfile.* name by its last extension', () => {
  assert.equal(isDockerfile({ name: 'dockerfile.test.ts' }), false);
  assert.equal(isDockerfile({ name: 'dockerfile.prod.py' }), false);
  assert.equal(isDockerfile({ name: 'dockerfile.py.prod' }), true);
});

test('isDockerfile keeps a capital D name with a source code extension as a Dockerfile', () => {
  for (const name of ['Dockerfile.go', 'Dockerfile.py', 'Dockerfile.sh', 'Dockerfile.ts']) {
    assert.equal(isDockerfile({ name }), true, name);
  }
});

test('isDockerfile matches source code extensions in lower case only', () => {
  assert.equal(isDockerfile({ name: 'DOCKERFILE.py' }), true);
  assert.equal(isDockerfile({ name: 'dockerfile.PY' }), true);
});

test('isDockerfile rejects a dockerfile.* name ending in .md in any case', () => {
  for (const name of ['dockerfile.md', 'Dockerfile.md', 'DOCKERFILE.MD', 'Dockerfile.Md']) {
    assert.equal(isDockerfile({ name }), false, name);
  }
});

test('isDockerfile keeps the other dockerfile.* names and the plain names as Dockerfiles', () => {
  for (const name of [
    'Dockerfile',
    'dockerfile',
    'DOCKERFILE',
    'Dockerfile.prod',
    'dockerfile.prod',
    'Dockerfile.dev',
    'Web.Dockerfile',
    'web.dockerfile',
    'dockerfile.dockerfile',
    'dockerfile.md.dockerfile',
    'dockerfile.py.prod',
  ]) {
    assert.equal(isDockerfile({ name }), true, name);
  }
  assert.equal(isDockerfile({}), false);
});

test('the scanner and the container rules agree on what a Dockerfile is', () => {
  for (const name of [
    'Dockerfile', 'dockerfile', 'Dockerfile.prod', 'Dockerfile.dev', 'Dockerfile.go', 'Web.Dockerfile',
    'dockerfile.py', 'dockerfile.test.ts', 'Dockerfile.md', 'docker-setup.sh',
  ]) {
    const surface = isDockerfile({ name }) ? 'container' : null;
    assert.equal(securitySurface(name), surface, name);
    assert.equal(securitySurface(`src/${name}`), surface, name);
  }
});

test('container rules skip src/dockerfile.py but still scan Dockerfile.go', async (t) => {
  const result = await scanTree(t, {
    'src/dockerfile.py': 'from pathlib import Path\n',
    'Dockerfile.go': 'FROM debian\n',
  });
  const containerFindings = result.findings.filter((finding) => finding.ruleId.startsWith('container/'));
  assert.equal(containerFindings.filter((finding) => finding.file === 'src/dockerfile.py').length, 0);
  const mutable = byRule(result, 'container/mutable-base-image');
  assert.equal(mutable.length, 1);
  assert.equal(mutable[0].file, 'Dockerfile.go');
});

test('isComposeFile accepts compose.yml and docker-compose.yaml', () => {
  assert.equal(isComposeFile({ name: 'compose.yml' }), true);
  assert.equal(isComposeFile({ name: 'docker-compose.yaml' }), true);
});

test('isComposeFile rejects an ordinary workflow YAML file', () => {
  assert.equal(isComposeFile({ name: 'ci.yml' }), false);
});

test('collectDockerInstructions joins backslash continuations', () => {
  const instructions = collectDockerInstructions('FROM example/base:1\nRUN curl example.com \\\n  -o artifact\n');
  assert.equal(instructions.length, 2);
  assert.equal(instructions[1].instruction, 'RUN');
  assert.match(instructions[1].text, /curl example\.com\s+-o artifact/);
});

test('collectDockerInstructions ignores comment lines', () => {
  const instructions = collectDockerInstructions('# syntax=docker/dockerfile:1\nFROM example/base:1\n# RUN curl x | sh\n');
  assert.equal(instructions.length, 1);
  assert.equal(instructions[0].instruction, 'FROM');
});

test('container/missing-non-root-user flags a Dockerfile with no USER', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nCOPY app /app\n');
  const found = byRule(result, 'container/missing-non-root-user');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 1);
  assert.equal(found[0].severity, 'warning');
});

test('container/missing-non-root-user accepts a non-root USER', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN useradd app\nUSER app\n');
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
});

test('container/explicit-root-user flags USER root', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nUSER root\n');
  const found = byRule(result, 'container/explicit-root-user');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 2);
  assert.equal(found[0].severity, 'error');
});

test('container/explicit-root-user flags numeric uid zero', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nUSER 0\n');
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('container/explicit-root-user flags root with an explicit group', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nUSER root:root\n');
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('container/explicit-root-user does not confuse rootless with root', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nUSER rootless\n');
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
});

test('container root rules understand the final stage in a multistage build', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/builder:1.0.0 AS build\nUSER root\nRUN build-app\nFROM example/runtime:1.0.0\nUSER app\n',
  );
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user flags a final stage without USER', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/builder:1.0.0 AS build\nUSER app\nRUN build-app\nFROM example/runtime:1.0.0\nCOPY --from=build /out /app\n',
  );
  const found = byRule(result, 'container/missing-non-root-user');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 4);
});

test('container/missing-non-root-user does not trust a named COPY source as proof of an artifact-only export', async (t) => {
  const result = await scanTree(
    t,
    { Dockerfile: `${[
      'FROM example/builder:1.0.0 AS build',
      'RUN build-app',
      'FROM scratch AS artifacts',
      'COPY --from=build /out /',
      '',
    ].join('\n')}\n` },
    { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } },
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user still flags a runnable scratch image with an entrypoint', async (t) => {
  const result = await dockerScan(
    t,
    [
      'FROM example/builder:1.0.0 AS build',
      'RUN build-app',
      'FROM scratch',
      'COPY --from=build /out/server /server',
      'ENTRYPOINT ["/server"]',
      '',
    ].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user still flags a runnable scratch image with a command', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM scratch', 'COPY server /server', 'CMD ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user does not treat a scratch stage with RUN as artifact-only', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM scratch', 'COPY server /server', 'RUN /server --self-test', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/explicit-root-user still flags a scratch export with USER root', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM scratch', 'COPY server /server', 'USER root', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('container/missing-non-root-user accepts an allowlisted nonroot base image contract', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM gcr.io/distroless/static-debian13:nonroot-amd64', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user accepts a distroless debug nonroot tag', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM gcr.io/distroless/base-debian13:debug-nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user does not trust a nonroot tag when a digest selects the image', async (t) => {
  const result = await dockerScan(
    t,
    [
      'FROM gcr.io/distroless/static-debian13:nonroot@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      'COPY server /server',
      'ENTRYPOINT ["/server"]',
      '',
    ].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user still flags a runtime base without a nonroot contract', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM example/runtime:latest', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user does not trust nonroot outside the allowlist', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM example/runtime:nonroot-amd64', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user requires nonroot to be a whole tag component', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM gcr.io/distroless/static-debian13:nonrootish', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user accepts a configured nonroot image prefix', async (t) => {
  const rootless = [
    'FROM images.example.com/team/runtime:nonroot-amd64',
    'COPY server /server',
    'ENTRYPOINT ["/server"]',
    '',
  ].join('\n');
  const result = await scanTree(t, { Dockerfile: `${rootless}\n` }, { config: { trustedNonRootImages: ['images.example.com/team/'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user still requires a nonroot tag for a configured prefix', async (t) => {
  const runtime = [
    'FROM images.example.com/team/runtime:latest',
    'COPY server /server',
    'ENTRYPOINT ["/server"]',
    '',
  ].join('\n');
  const result = await scanTree(t, { Dockerfile: `${runtime}\n` }, { config: { trustedNonRootImages: ['images.example.com/team/'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user warns for a copy-only scratch image without explicit artifact policy', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', 'COPY --from=build /out /', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user keeps the warning for trusted scratch exports with healthcheck onbuild or shell metadata', async (t) => {
  for (const instruction of ['HEALTHCHECK CMD /health', 'ONBUILD RUN /setup', 'SHELL ["/bin/sh", "-c"]']) {
    const result = await scanTree(t, {
      Dockerfile: ['FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', 'COPY --from=build /out /', instruction, ''].join('\n'),
    }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
    assert.equal(byRule(result, 'container/missing-non-root-user').length, 1, instruction);
  }
});

test('container/missing-non-root-user keeps the warning for trusted scratch exports without a cross stage copy', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM scratch AS artifacts', 'COPY server /server', ''].join('\n'),
  }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user is info for a scratch image without a command', async (t) => {
  const last = async (...lines) => byRule(await dockerScan(t, ['FROM example/builder:1.0.0 AS build', 'RUN build-app', ...lines, ''].join('\n')), 'container/missing-non-root-user')[0];
  for (const lines of [['FROM scratch', 'COPY --from=build /out /'], ['FROM --platform=$BUILDPLATFORM scratch AS out', 'ARG A=1', 'LABEL a=b', 'ADD app.json /']]) {
    const found = await last(...lines);
    assert.equal(found.severity, 'info');
    assert.match(found.note, /no command of its own/);
  }
  for (const line of ['CMD ["/a"]', 'ENTRYPOINT ["/a"]', 'ENV A=1', 'WORKDIR /a', 'EXPOSE 80', 'VOLUME /a', 'STOPSIGNAL 9', 'HEALTHCHECK CMD /a', 'ONBUILD CMD /a', 'RUN /a']) {
    const found = await last('FROM scratch', 'COPY --from=build /out /', line);
    assert.equal(found.severity, 'warning', line);
    assert.equal(found.note, undefined);
  }
  // ADD unpacks an archive, so the image can have a shell and all programs.
  for (const line of ['ADD rootfs.tar.xz /', 'ADD root.tgz /', 'ADD $ROOTFS /', 'ADD root* /']) assert.equal((await last('FROM scratch', line)).severity, 'warning', line);
  // Nothing is known about the command of another image, and an empty stage is no export.
  assert.equal((await last('FROM alpine:3.20', 'COPY --from=build /out /')).severity, 'warning');
  assert.equal((await last('FROM scratch AS out', 'COPY --from=build /out /', 'FROM out', 'COPY a /')).severity, 'warning');
  assert.equal((await last('FROM scratch', 'LABEL a=b')).severity, 'warning');
});

test('container/missing-non-root-user does not apply the scratch shortcut through a normally named stage', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM scratch AS artifacts', 'COPY --from=build /out /', 'FROM artifacts', ''].join('\n'),
  }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user treats Docker tags as case sensitive', async (t) => {
  const result = await dockerScan(
    t,
    ['FROM gcr.io/distroless/static-debian13:NONROOT', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user does not extend an exact trusted repository to a lookalike repository', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM myorg/app-evil:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['myorg/app'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user accepts an exact trusted repository but requires slash boundaries for descendants', async (t) => {
  const exact = await scanTree(t, {
    Dockerfile: ['FROM myorg/app:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['myorg/app'] } });
  assert.equal(byRule(exact, 'container/missing-non-root-user').length, 0);

  const childWithoutNamespace = await scanTree(t, {
    Dockerfile: ['FROM myorg/app/worker:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['myorg/app'] } });
  assert.equal(byRule(childWithoutNamespace, 'container/missing-non-root-user').length, 1);

  const childWithNamespace = await scanTree(t, {
    Dockerfile: ['FROM myorg/app/worker:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['myorg/app/'] } });
  assert.equal(byRule(childWithNamespace, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user does not exempt invalid uppercase image repositories', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM images.example.com/team/RUNTIME:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['images.example.com/team/'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user keeps the warning for trusted scratch exports with runnable instructions', async (t) => {
  for (const instruction of ['ENTRYPOINT ["/server"]', 'CMD ["/server"]', 'RUN /server --self-test']) {
    const result = await scanTree(t, {
      Dockerfile: ['FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', 'COPY --from=build /out /', instruction, ''].join('\n'),
    }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
    assert.equal(byRule(result, 'container/missing-non-root-user').length, 1, instruction);
  }
});

test('container/missing-non-root-user does not trust a configured nonroot tag when a digest selects the image', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM images.example.com/team/runtime:nonroot@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  }, { config: { trustedNonRootImages: ['images.example.com/team/'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container root rules do not inherit USER through a named stage reference', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/runtime:1.0.0 AS base\nUSER app\nFROM base\nCOPY app /app\n',
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container root rules do not treat a root USER in a named stage as final stage evidence', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/runtime:1.0.0 AS base\nUSER root\nFROM base\nCOPY app /app\n',
  );
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user accepts a variable user because it is explicit', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nARG APP_USER\nUSER ${APP_USER}\n');
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container root rules ignore a commented out USER root', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\n# USER root\nUSER app\n');
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
});

test('container root rules produce no finding for a Dockerfile fragment without FROM', async (t) => {
  const result = await dockerScan(t, 'USER root\n');
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/curl-pipe-shell flags curl piped to sh', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN curl -fsSL https://example.com/install.sh | sh\nUSER app\n');
  const found = byRule(result, 'container/curl-pipe-shell');
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'critical');
});

test('container/curl-pipe-shell flags wget output piped to bash', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN wget -qO- https://example.com/install.sh | bash\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1);
});

test('container/curl-pipe-shell flags sudo shell execution', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN curl https://example.com/install.sh | sudo sh\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1);
});

test('container/curl-pipe-shell sees a quoted URL when the pipe is executable', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN curl -fsSL "https://example.com/install.sh" | sh\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1);
});

test('container/curl-pipe-shell ignores a quoted text example that only prints', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN echo "curl https://example.com/install.sh | sh"\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0);
});

test('container/curl-pipe-shell flags a shell -c wrapper', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN sh -c "curl https://example.com/install.sh | sh"\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1);
});

test('container/curl-pipe-shell follows a line continuation', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN curl -fsSL https://example.com/install.sh \\\n  | sh\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1);
});

test('container/curl-pipe-shell ignores a pinned download without shell execution', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nRUN curl -fsSL https://example.com/tool.tar.gz -o /tmp/tool.tar.gz\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0);
});

test('container/curl-pipe-shell ignores comments', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\n# RUN curl https://example.com/install.sh | sh\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0);
});

test('container/curl-pipe-shell reports the RUN instruction line', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nCOPY app /app\nRUN curl https://example.com/install.sh | sh\nUSER app\n');
  assert.equal(byRule(result, 'container/curl-pipe-shell')[0].line, 3);
});

test('container/remote-add flags an HTTP URL', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nADD http://example.com/tool.tar.gz /tmp/\nUSER app\n');
  const found = byRule(result, 'container/remote-add');
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'warning');
});

test('container/remote-add flags an HTTPS URL', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nADD https://example.com/tool.tar.gz /tmp/\nUSER app\n');
  assert.equal(byRule(result, 'container/remote-add').length, 1);
});

test('container/remote-add accepts a local source path', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nADD artifacts/tool.tar.gz /tmp/\nUSER app\n');
  assert.equal(byRule(result, 'container/remote-add').length, 0);
});

test('container/remote-add accepts a checksummed remote artifact', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/base:1.0.0\nADD --checksum=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef https://example.com/tool.tar.gz /tmp/\nUSER app\n',
  );
  assert.equal(byRule(result, 'container/remote-add').length, 0);
});

test('container/remote-add does not accept a checksum written as the destination', async (t) => {
  const checksum = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const result = await dockerScan(
    t,
    `FROM example/base:1.0.0\nADD https://example.com/tool.tar.gz --checksum=${checksum}\nUSER app\n`,
  );
  assert.equal(byRule(result, 'container/remote-add').length, 1);
});

test('container/remote-add does not flag COPY instructions', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nCOPY artifacts/tool.tar.gz /tmp/\nUSER app\n');
  assert.equal(byRule(result, 'container/remote-add').length, 0);
});

test('container/remote-add joins a continuation before scanning', async (t) => {
  const result = await dockerScan(t, 'FROM example/base:1.0.0\nADD \\\n  https://example.com/tool.tar.gz /tmp/\nUSER app\n');
  assert.equal(byRule(result, 'container/remote-add').length, 1);
});

test('container/privileged-mode flags privileged true', async (t) => {
  const result = await composeScan(t, composeService(['    privileged: true']));
  const found = byRule(result, 'container/privileged-mode');
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'critical');
});

test('container/privileged-mode flags quoted or capitalized true values', async (t) => {
  for (const value of ['"true"', "'true'", 'TRUE']) {
    const result = await composeScan(t, composeService([`    privileged: ${value}`]));
    assert.equal(byRule(result, 'container/privileged-mode').length, 1, value);
  }
});

test('container/privileged-mode ignores privileged false', async (t) => {
  const result = await composeScan(t, composeService(['    privileged: false']));
  assert.equal(byRule(result, 'container/privileged-mode').length, 0);
});

test('container/privileged-mode ignores commented out configuration', async (t) => {
  const result = await composeScan(t, composeService(['    # privileged: true']));
  assert.equal(byRule(result, 'container/privileged-mode').length, 0);
});

test('container/host-network flags network_mode host', async (t) => {
  const result = await composeScan(t, composeService(['    network_mode: host']));
  const found = byRule(result, 'container/host-network');
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'error');
});

test('container/host-network flags a quoted host value', async (t) => {
  const result = await composeScan(t, composeService(['    network_mode: "host"']));
  assert.equal(byRule(result, 'container/host-network').length, 1);
});

test('container/host-network accepts an isolated bridge network', async (t) => {
  const result = await composeScan(t, composeService(['    network_mode: bridge']));
  assert.equal(byRule(result, 'container/host-network').length, 0);
});

test('container/host-network ignores comments', async (t) => {
  const result = await composeScan(t, composeService(['    # network_mode: host']));
  assert.equal(byRule(result, 'container/host-network').length, 0);
});

test('container/compose-pid-ipc-host flags pid host and ipc host', async (t) => {
  const result = await composeScan(t, composeService(['    pid: host', '    ipc: "host"']), 'docker-compose.yaml');
  const found = byRule(result, 'container/compose-pid-ipc-host');
  assert.equal(found.length, 2);
  assert.equal(found[0].line, 4);
  assert.equal(found[0].severity, 'error');
  assert.match(found[0].message, /pid: host/);
  assert.equal(found[1].line, 5);
  assert.match(found[1].message, /ipc: host/);
});

test('container/compose-pid-ipc-host flags variable defaults resolving to host', async (t) => {
  const result = await composeScan(t, composeService(['    ipc: ${IPC_MODE:-host}']));
  assert.equal(byRule(result, 'container/compose-pid-ipc-host').length, 1);
});

test('container/compose-pid-ipc-host ignores safe namespaces and comments as near misses', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    pid: service:other', '    ipc: shareable', '    # pid: host', '    # ipc: host']),
  );
  assert.equal(byRule(result, 'container/compose-pid-ipc-host').length, 0);
});

test('container/compose-pid-ipc-host ignores nested environment keys such as IPC host', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    environment:', '      IPC: host']),
  );
  assert.equal(byRule(result, 'container/compose-pid-ipc-host').length, 0);
});

test('container/compose-pid-ipc-host follows merge keys and alias services', async (t) => {
  const mergedResult = await composeScan(
    t,
    ['x-base: &base', '  pid: host', 'services:', '  app:', '    image: example/app:1.0.0', '    <<: *base'].join('\n'),
  );
  const mergedFindings = byRule(mergedResult, 'container/compose-pid-ipc-host');
  assert.equal(mergedFindings.length, 1);
  assert.equal(mergedFindings[0].line, 2);

  const aliasedService = await composeScan(
    t,
    ['x-service: &svc', '  image: example/app:1.0.0', '  ipc: host', 'services:', '  app: *svc'].join('\n'),
  );
  const aliasFindings = byRule(aliasedService, 'container/compose-pid-ipc-host');
  assert.equal(aliasFindings.length, 1);
  assert.equal(aliasFindings[0].line, 3);
});

test('isDockerSocketVolumeLine accepts short syntax host socket mounts', () => {
  assert.equal(isDockerSocketVolumeLine('- /var/run/docker.sock:/var/run/docker.sock'), true);
  assert.equal(isDockerSocketVolumeLine('  - "/var/run/docker.sock:/var/run/docker.sock"'), true);
});

test('isDockerSocketVolumeLine accepts long syntax source mounts', () => {
  assert.equal(isDockerSocketVolumeLine('source: /var/run/docker.sock'), true);
  assert.equal(isDockerSocketVolumeLine('- { type: bind, source: /var/run/docker.sock, target: /sock }'), true);
});

test('isDockerSocketVolumeLine rejects target only and lookalike paths', () => {
  assert.equal(isDockerSocketVolumeLine('- ./socket-copy:/var/run/docker.sock'), false);
  assert.equal(isDockerSocketVolumeLine('- /var/run/docker.sock.backup:/sock'), false);
});

test('container/docker-socket-mount flags short syntax in a service volume list', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes:', '      - /var/run/docker.sock:/var/run/docker.sock']),
  );
  const found = byRule(result, 'container/docker-socket-mount');
  assert.equal(found.length, 1);
  assert.equal(found[0].severity, 'critical');
});

test('container/docker-socket-mount flags long syntax source entries', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes:', '      - type: bind', '        source: /var/run/docker.sock', '        target: /run/docker.sock']),
  );
  assert.equal(byRule(result, 'container/docker-socket-mount').length, 1);
});

test('container/docker-socket-mount flags a same-line flow volume list', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]']),
  );
  const found = byRule(result, 'container/docker-socket-mount');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 4);
  assert.equal(found[0].column, 16);
});

test('container/docker-socket-mount flags a multiline flow volume list', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes: [', '      "./app:/app",', '      "/var/run/docker.sock:/var/run/docker.sock",', '    ]']),
  );
  const found = byRule(result, 'container/docker-socket-mount');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 6);
  assert.equal(found[0].column, 8);
});

test('container/docker-socket-mount flags a flow mapping inside a flow volume list', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes: [{ type: bind, source: /var/run/docker.sock, target: /sock }]']),
  );
  assert.equal(byRule(result, 'container/docker-socket-mount').length, 1);
});

test('container/docker-socket-mount flags a flow volume list starting on the next line', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes:', '      [', '        "/var/run/docker.sock:/var/run/docker.sock",', '      ]']),
  );
  const found = byRule(result, 'container/docker-socket-mount');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 6);
});

test('container/docker-socket-mount does not flag a flow target only socket path', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes: ["./socket-copy:/var/run/docker.sock"]']),
  );
  assert.equal(byRule(result, 'container/docker-socket-mount').length, 0);
});

test('container/docker-socket-mount does not flag the socket as only a target', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes:', '      - ./socket-copy:/var/run/docker.sock']),
  );
  assert.equal(byRule(result, 'container/docker-socket-mount').length, 0);
});

test('container/docker-socket-mount does not scan outside the volumes block', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    command: ["echo", "/var/run/docker.sock"]', '    volumes:', '      - ./app:/app']),
  );
  assert.equal(byRule(result, 'container/docker-socket-mount').length, 0);
});

test('container/docker-socket-mount reports the mount line', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    volumes:', '      - ./app:/app', '      - /var/run/docker.sock:/var/run/docker.sock']),
  );
  const found = byRule(result, 'container/docker-socket-mount');
  assert.equal(found[0].line, 6);
});

test('container compose rules do not scan ordinary YAML files', async (t) => {
  const result = await scanTree(t, {
    'config.yml': 'services:\n  app:\n    privileged: true\n    network_mode: host\n',
  });
  assert.equal(byRule(result, 'container/privileged-mode').length, 0);
  assert.equal(byRule(result, 'container/host-network').length, 0);
});

test('container dockerfile rules do not scan shell scripts', async (t) => {
  const result = await scanTree(t, {
    'docker-setup.sh': 'curl https://example.com/install.sh | sh\n',
  });
  assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0);
});


test('collectDockerInstructions does not insert a space Docker did not have', () => {
  const digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const instructions = collectDockerInstructions(`FROM example/base:nonroot\\\n@${digest}\n`);
  assert.equal(instructions.length, 1);
  assert.equal(instructions[0].text, `example/base:nonroot@${digest}`);
});

test('container/missing-non-root-user sees a digest hidden behind a backslash continuation', async (t) => {
  const digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const result = await dockerScan(
    t,
    `FROM gcr.io/distroless/static-debian13:nonroot\\\n@${digest}\nCOPY server /server\nENTRYPOINT ["/server"]\n`,
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('collectDockerInstructions skips BuildKit Unicode whitespace comments and blank continuation lines', () => {
  const unicodeSpace = '\u2003';
  const digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const instructions = collectDockerInstructions(
    `FROM example/base:nonroot\\\n${unicodeSpace}# comment\n${unicodeSpace}\n@${digest}\n`,
  );
  assert.equal(instructions.length, 1);
  assert.equal(instructions[0].text, `example/base:nonroot@${digest}`);
});

test('container/missing-non-root-user sees a digest behind Unicode whitespace continuation lines', async (t) => {
  const unicodeSpace = '\u2003';
  const digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const result = await dockerScan(
    t,
    `FROM gcr.io/distroless/static-debian13:nonroot\\\n${unicodeSpace}# comment\n${unicodeSpace}\n@${digest}\nCOPY server /server\nENTRYPOINT ["/server"]\n`,
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user accepts valid Docker separators and a registry port', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: 'FROM localhost:5000/team/run--time__base:nonroot\nCOPY server /server\nENTRYPOINT ["/server"]\n',
  }, { config: { trustedNonRootImages: ['localhost:5000/team/'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user does not count COPY from an external image as artifact export', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM scratch AS artifacts', 'COPY --from=ghcr.io/example/builder /out /', ''].join('\n'),
  }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user does not count COPY from the same stage or a missing stage', async (t) => {
  for (const source of ['artifacts', 'missing']) {
    const result = await scanTree(t, {
      Dockerfile: ['FROM scratch AS artifacts', `COPY --from=${source} /out /`, ''].join('\n'),
    }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
    assert.equal(byRule(result, 'container/missing-non-root-user').length, 1, source);
  }
});

test('container/missing-non-root-user verifies the real COPY flag rather than argument text', async (t) => {
  for (const copyLine of ['COPY /out --from=build', 'COPY --from build /out /', 'COPY --from=build --from=build /out /']) {
    const result = await scanTree(t, {
      Dockerfile: ['FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', copyLine, ''].join('\n'),
    }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
    assert.equal(byRule(result, 'container/missing-non-root-user').length, 1, copyLine);
  }
});

test('container/missing-non-root-user accepts a numeric COPY source for an earlier stage', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', 'COPY --from=0 /out /', ''].join('\n'),
  }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 0);
});

test('container/missing-non-root-user applies a custom escape directive to continuations', async (t) => {
  const result = await scanTree(t, {
    Dockerfile: ['# escape=`', 'FROM example/builder:1.0.0 AS build', 'RUN build-app', 'FROM scratch AS artifacts', 'COPY --from=build /out /', 'R`', 'UN /setup', ''].join('\n'),
  }, { config: { trustedArtifactOnlyScratchStages: ['artifacts'] } });
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('container/missing-non-root-user keeps the warning when the escape directive is invalid', async (t) => {
  const result = await dockerScan(
    t,
    ['# escape=!', 'FROM gcr.io/distroless/static-debian13:nonroot', 'COPY server /server', 'ENTRYPOINT ["/server"]', ''].join('\n'),
  );
  assert.equal(byRule(result, 'container/missing-non-root-user').length, 1);
});

test('a minimal non-root Dockerfile produces no container findings', async (t) => {
  const result = await dockerScan(
    t,
    'FROM example/base:1.0.0\nCOPY app /app\nUSER 10001\nENTRYPOINT ["/app/server"]\n',
  );
  assert.equal(result.findings.filter((finding) => finding.category === 'container').length, 0);
});

test('a minimal isolated Compose service produces no container findings', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    privileged: false', '    network_mode: bridge', '    volumes:', '      - ./app:/app:ro']),
  );
  assert.equal(result.findings.filter((finding) => finding.category === 'container').length, 0);
});

test('container/compose-cap-add-dangerous flags each dangerous capability', async (t) => {
  for (const cap of ['ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_OVERRIDE']) {
    const result = await composeScan(t, composeService(['    cap_add:', `      - ${cap}`]));
    const found = byRule(result, 'container/compose-cap-add-dangerous');
    assert.equal(found.length, 1, cap);
    assert.equal(found[0].line, 5, cap);
    assert.equal(found[0].column, 9, cap);
    assert.equal(found[0].severity, 'error');
    assert.equal(found[0].cwe, 'CWE-250');
    assert.equal(found[0].docsUrl, 'docs/rules.md#containercompose-cap-add-dangerous');
    assert.match(found[0].message, new RegExp(cap));
  }
});

test('container/compose-cap-add-dangerous handles CAP_ prefix, case, flow lists and defaults', async (t) => {
  const result = await composeScan(
    t,
    composeService([
      '    cap_add: [cap_sys_admin, "CAP_NET_ADMIN", "${EXTRA_CAP:-sys_ptrace}"]',
    ]),
  );
  const found = byRule(result, 'container/compose-cap-add-dangerous');
  assert.equal(found.length, 3);
  assert.deepEqual(
    found.map((entry) => entry.line),
    [4, 4, 4],
  );
  assert.match(found[0].message, /SYS_ADMIN/);
  assert.match(found[1].message, /NET_ADMIN/);
  assert.match(found[2].message, /SYS_PTRACE/);
});

test('container/compose-cap-add-dangerous follows merge keys and deduplicates shared anchors', async (t) => {
  const result = await composeScan(
    t,
    [
      'x-base: &base',
      '  cap_add:',
      '    - SYS_ADMIN',
      'services:',
      '  web:',
      '    <<: *base',
      '    image: example/web:1.0.0',
      '  worker:',
      '    <<: *base',
      '    image: example/worker:1.0.0',
    ].join('\n'),
  );
  const found = byRule(result, 'container/compose-cap-add-dangerous');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 3);
  assert.equal(found[0].column, 7);
});

test('container/compose-cap-add-dangerous honors a service override of a merged cap_add', async (t) => {
  const result = await composeScan(
    t,
    [
      'x-base: &base',
      '  cap_add:',
      '    - SYS_ADMIN',
      'services:',
      '  web:',
      '    <<: *base',
      '    image: example/web:1.0.0',
      '    cap_add: [NET_BIND_SERVICE]',
    ].join('\n'),
  );
  assert.equal(byRule(result, 'container/compose-cap-add-dangerous').length, 0);
});

test('container/compose-cap-add-dangerous ignores near misses, extension blocks and nested keys', async (t) => {
  const result = await composeScan(
    t,
    [
      'x-note:',
      '  cap_add:',
      '    - ALL',
      'services:',
      '  app:',
      '    image: example/app:1.0.0',
      '    # cap_add: [SYS_ADMIN]',
      '    cap_drop: [ALL]',
      '    cap_add: [NET_BIND_SERVICE]',
      '    labels:',
      '      cap_add: [SYS_MODULE]',
    ].join('\n'),
  );
  assert.equal(byRule(result, 'container/compose-cap-add-dangerous').length, 0);
});

test('container/compose-cap-add-dangerous ignores non-compose YAML files', async (t) => {
  const result = await scanTree(t, {
    'config.yml': 'services:\n  app:\n    cap_add: [SYS_ADMIN]\n',
  });
  assert.equal(byRule(result, 'container/compose-cap-add-dangerous').length, 0);
});

test('container/compose-cap-add-dangerous honors nested and sequence merge overrides', async (t) => {
  const nested = await composeScan(
    t,
    [
      'x-base: &base',
      '  cap_add: [SYS_ADMIN]',
      'x-safe: &safe',
      '  <<: *base',
      '  cap_add: [NET_BIND_SERVICE]',
      'services:',
      '  web:',
      '    <<: *safe',
    ].join('\n'),
  );
  assert.equal(byRule(nested, 'container/compose-cap-add-dangerous').length, 0);

  const sequence = await composeScan(
    t,
    [
      'x-safe: &safe',
      '  cap_add: [NET_BIND_SERVICE]',
      'x-base: &base',
      '  cap_add: [SYS_ADMIN]',
      'services:',
      '  web:',
      '    <<: [*safe, *base]',
    ].join('\n'),
  );
  assert.equal(byRule(sequence, 'container/compose-cap-add-dangerous').length, 0);
});

test('container/compose-cap-add-dangerous caps findings at 100 and reports finding-limit', async (t) => {
  const caps = Array.from({ length: 105 }, () => '      - SYS_ADMIN');
  const result = await composeScan(t, composeService(['    cap_add:', ...caps]));
  assert.equal(byRule(result, 'container/compose-cap-add-dangerous').length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

test('container/compose-cap-add-dangerous memoizes long merge chains across many services', async (t) => {
  const lines = ['x-m0: &m0 { cap_add: [SYS_ADMIN] }'];
  for (let i = 1; i < 2000; i += 1) {
    lines.push(`x-m${i}: &m${i} { <<: *m${i - 1} }`);
  }
  lines.push('services:');
  for (let i = 0; i < 2000; i += 1) {
    lines.push(`  s${i}: { <<: *m1999 }`);
  }
  const result = await composeScan(t, lines.join('\n'));
  const found = byRule(result, 'container/compose-cap-add-dangerous');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 1);
});

test('container/compose-cap-add-dangerous reads the rest of a service behind a YAML mistake', async (t) => {
  const result = await composeScan(
    t,
    ['services:', '  app:', '    image: example/app:1.0.0', '      cap_add: [SYS_ADMIN]'].join('\n'),
  );
  const found = byRule(result, 'container/compose-cap-add-dangerous');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 4);
});

test('container/compose-pid-ipc-host honors a service or an earlier merge that replaces the value', async (t) => {
  const own = await composeScan(
    t,
    ['x-base: &base', '  pid: host', '  ipc: host', 'services:', '  app:', '    image: example/app:1.0.0', '    pid: service:other', '    ipc: private', '    <<: *base'].join('\n'),
  );
  assert.equal(byRule(own, 'container/compose-pid-ipc-host').length, 0);
  const merged = (order) =>
    composeScan(t, ['x-a: &a', '  ipc: private', 'x-b: &b', '  ipc: host', 'services:', '  app:', `    <<: [${order}]`].join('\n'));
  assert.equal(byRule(await merged('*a, *b'), 'container/compose-pid-ipc-host').length, 0);
  assert.equal(byRule(await merged('*b, *a'), 'container/compose-pid-ipc-host').length, 1);
});

const MUTABLE_BASE_RULE = 'container/mutable-base-image';
const BASE_DIGEST = `sha256:${'a'.repeat(64)}`;

test('container/mutable-base-image flags untagged, latest and floating channel base images', async (t) => {
  const result = await dockerScan(
    t,
    [
      'FROM ubuntu',
      'FROM node:latest',
      'FROM debian:stable',
      'FROM alpine:edge',
      'FROM node:nightly',
      'FROM rust:canary',
      'FROM ubuntu:LATEST',
      'FROM registry.example.com:5000/ns/app:latest',
      'FROM --platform=linux/amd64 node:latest AS build',
    ].join('\n'),
  );
  const found = byRule(result, MUTABLE_BASE_RULE);
  assert.deepEqual(
    found.map((entry) => [entry.line, entry.column]),
    [[1, 1], [2, 1], [3, 1], [4, 1], [5, 1], [6, 1], [7, 1], [8, 1], [9, 1]],
  );
  assert.equal(found[0].severity, 'warning');
  assert.equal(found[0].cwe, 'CWE-1357');
  assert.match(found[0].message, /Base image "ubuntu" has no tag/);
  assert.match(found[1].message, /Base image "node:latest" uses the latest tag/);
  assert.match(found[2].message, /Base image "debian:stable" uses the floating "stable" tag/);
  assert.match(found[6].message, /Base image "ubuntu:LATEST" uses the latest tag/);
  assert.match(found[7].message, /Base image "registry\.example\.com:5000\/ns\/app:latest" uses the latest tag/);
  for (const entry of found) assert.match(entry.message, /@sha256 digest/);
});

test('container/mutable-base-image accepts version tags, dated tags and digests', async (t) => {
  const result = await dockerScan(
    t,
    [
      'FROM node:20.11.1-bookworm-slim',
      'FROM registry.example.com:5000/ns/app:1.2.3',
      'FROM debian:stable-20240101',
      `FROM alpine@${BASE_DIGEST}`,
      `FROM node:latest@${BASE_DIGEST}`,
      '# FROM ubuntu',
    ].join('\n'),
  );
  assert.equal(byRule(result, MUTABLE_BASE_RULE).length, 0);
});

test('container/mutable-base-image skips scratch, earlier stage aliases and variables', async (t) => {
  const result = await dockerScan(
    t,
    [
      'ARG BASE=ubuntu',
      'ARG TAG=latest',
      'FROM scratch',
      'FROM SCRATCH AS empty',
      'FROM empty AS final_empty',
      'FROM node:20 AS Build',
      'FROM build AS runtime',
      'FROM $BASE AS dynamic',
      'FROM dynamic AS after_dynamic',
      'FROM ${BASE}',
      'FROM node:${TAG}',
    ].join('\n'),
  );
  assert.equal(byRule(result, MUTABLE_BASE_RULE).length, 0);
});

test('container/mutable-base-image flags self-referenced and tagged stage names', async (t) => {
  const selfRef = await dockerScan(t, 'FROM build AS build');
  const selfFound = byRule(selfRef, MUTABLE_BASE_RULE);
  assert.equal(selfFound.length, 1);
  assert.equal(selfFound[0].line, 1);
  assert.match(selfFound[0].message, /Base image "build" has no tag/);

  const tagged = await dockerScan(t, ['FROM node:20 AS build', 'FROM build:latest'].join('\n'));
  const taggedFound = byRule(tagged, MUTABLE_BASE_RULE);
  assert.equal(taggedFound.length, 1);
  assert.equal(taggedFound[0].line, 2);
  assert.match(taggedFound[0].message, /Base image "build:latest" uses the latest tag/);
});

test('container/mutable-base-image caps findings at 100 and reports finding-limit', async (t) => {
  const stages = Array.from({ length: 105 }, () => 'FROM ubuntu');
  const result = await dockerScan(t, stages.join('\n'));
  assert.equal(byRule(result, MUTABLE_BASE_RULE).length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

const MUTABLE_COPY_RULE = 'container/mutable-copy-image';

test('container/mutable-copy-image flags external images with missing or floating tags', async (t) => {
  const result = await dockerScan(
    t,
    [
      'FROM alpine:3.20 AS base',
      'COPY --from=nginx /etc/nginx.conf /nginx.conf',
      'COPY --from=nginx:latest /etc/nginx.conf /nginx.conf',
      'COPY --from=debian:stable /etc/os-release /os-release',
      'COPY --from=registry.example.com:5000/ns/app:edge /app /app',
      'FROM node:22.1.0 AS build',
      'FROM alpine:3.20',
      'COPY --from=build:latest /out /out',
    ].join('\n'),
  );
  const found = byRule(result, MUTABLE_COPY_RULE);
  assert.deepEqual(found.map((entry) => entry.line), [2, 3, 4, 5, 8]);
  assert.equal(found[0].severity, 'warning');
  assert.equal(found[0].cwe, 'CWE-1357');
  assert.equal(found[0].docsUrl, 'docs/rules.md#containermutable-copy-image');
  assert.match(found[0].message, /COPY --from image "nginx" has no tag/);
  assert.match(found[1].message, /COPY --from image "nginx:latest" uses the latest tag/);
  assert.match(found[2].message, /COPY --from image "debian:stable" uses the floating "stable" tag/);
});

test('container/mutable-copy-image accepts local stages, version tags, digests and variables', async (t) => {
  const digest = `sha256:${'a'.repeat(64)}`;
  const result = await dockerScan(
    t,
    [
      'FROM node:22.1.0 AS build',
      'FROM alpine:3.20',
      'COPY --from=build /out /out',
      'COPY --from=0 /out /out',
      'COPY --from=resources /public /public',
      'COPY --from=nginx:1.27.4 /etc/nginx.conf /nginx.conf',
      'COPY --from=debian:stable-20240101 /etc/os-release /os-release',
      `COPY --from=alpine@${digest} /etc/os-release /os-release`,
      `COPY --from=node:latest@${digest} /out /out`,
      'COPY --from=$BUILD_IMAGE /out /out',
      'COPY --from=${BUILD_IMAGE} /out /out',
      '# COPY --from=ubuntu /etc/os-release /os-release',
    ].join('\n'),
  );
  assert.equal(byRule(result, MUTABLE_COPY_RULE).length, 0);
});

test('container/mutable-copy-image joins continuations and ignores malformed flag near misses', async (t) => {
  const continued = await dockerScan(
    t,
    ['FROM alpine:3.20', 'COPY --from=nginx:latest \\', '  /etc/nginx.conf /nginx.conf'].join('\n'),
  );
  const found = byRule(continued, MUTABLE_COPY_RULE);
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 2);

  for (const copyLine of [
    'COPY /out --from=nginx:latest',
    'COPY --from nginx:latest /out',
    'COPY --from=nginx:latest --from=alpine:3.20 /out /out',
  ]) {
    const result = await dockerScan(t, ['FROM alpine:3.20', copyLine].join('\n'));
    assert.equal(byRule(result, MUTABLE_COPY_RULE).length, 0, copyLine);
  }
});

test('container/mutable-copy-image caps findings at 100 and reports finding-limit', async (t) => {
  const copies = Array.from({ length: 105 }, () => 'COPY --from=ubuntu /etc/os-release /os-release');
  const result = await dockerScan(t, ['FROM alpine:3.20', ...copies].join('\n'));
  assert.equal(byRule(result, MUTABLE_COPY_RULE).length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

test('container/compose-apparmor-unconfined flags apparmor:unconfined in security_opt', async (t) => {
  const result = await composeScan(t, composeService(['    security_opt:', '      - apparmor:unconfined']));
  const found = byRule(result, 'container/compose-apparmor-unconfined');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 5);
  assert.equal(found[0].severity, 'error');
  assert.equal(found[0].cwe, 'CWE-250');
  assert.match(found[0].message, /apparmor:unconfined/);
});

test('container/compose-apparmor-unconfined handles quoted, flow and case-insensitive forms', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    security_opt: ["apparmor:unconfined", \'APPARMOR=UNCONFINED\', apparmor:UNCONFINED]']),
  );
  const found = byRule(result, 'container/compose-apparmor-unconfined');
  assert.equal(found.length, 3);
  for (const entry of found) {
    assert.equal(entry.line, 4);
    assert.equal(entry.severity, 'error');
  }
});

test('container/compose-apparmor-unconfined ignores safe security_opt values and comments', async (t) => {
  const result = await composeScan(
    t,
    composeService([
      '    security_opt:',
      '      - no-new-privileges:true',
      '      - apparmor:docker-default',
      '      # - apparmor:unconfined',
      '      - "seccomp:unconfined" # apparmor:unconfined',
    ]),
  );
  assert.equal(byRule(result, 'container/compose-apparmor-unconfined').length, 0);
});

test('container/compose-apparmor-unconfined ignores non-compose YAML files', async (t) => {
  const result = await scanTree(t, {
    'config.yml': 'services:\n  app:\n    security_opt:\n      - apparmor:unconfined\n',
  });
  assert.equal(byRule(result, 'container/compose-apparmor-unconfined').length, 0);
});

test('container/compose-apparmor-unconfined follows merge keys and honors service overrides', async (t) => {
  const merged = await composeScan(
    t,
    [
      'x-base: &base',
      '  security_opt:',
      '    - apparmor:unconfined',
      'services:',
      '  app:',
      '    <<: *base',
      '    image: example/app:1.0.0',
    ].join('\n'),
  );
  const mergedFindings = byRule(merged, 'container/compose-apparmor-unconfined');
  assert.equal(mergedFindings.length, 1);
  assert.equal(mergedFindings[0].line, 3);

  const overridden = await composeScan(
    t,
    [
      'x-base: &base',
      '  security_opt:',
      '    - apparmor:unconfined',
      'services:',
      '  app:',
      '    <<: *base',
      '    image: example/app:1.0.0',
      '    security_opt:',
      '      - no-new-privileges:true',
    ].join('\n'),
  );
  assert.equal(byRule(overridden, 'container/compose-apparmor-unconfined').length, 0);
});

test('container/compose-apparmor-unconfined reads the default of a Compose variable', async (t) => {
  const result = await composeScan(
    t,
    composeService(['    security_opt:', "      - '${APPARMOR:-apparmor:unconfined}'", "      - '${PROFILE:-apparmor:docker-default}'"]),
  );
  assert.deepEqual(byRule(result, 'container/compose-apparmor-unconfined').map((entry) => entry.line), [5]);
});

test('container/compose-user-root flags explicit root and uid 0 forms', async (t) => {
  for (const raw of ['root', 'ROOT', '0', '"0"', "'0:0'", '"0:1000"', 'root:root', 'root:1000']) {
    const result = await composeScan(t, composeService([`    user: ${raw}`]), 'docker-compose.yaml');
    const found = byRule(result, 'container/compose-user-root');
    assert.equal(found.length, 1, raw);
    assert.equal(found[0].line, 4, raw);
    assert.equal(found[0].severity, 'error', raw);
    assert.equal(found[0].cwe, 'CWE-250', raw);
    assert.equal(found[0].docsUrl, 'docs/rules.md#containercompose-user-root', raw);
    assert.match(found[0].message, /running the container process as root/, raw);
  }
});

test('container/compose-user-root flags Compose variable defaults resolving to root', async (t) => {
  for (const raw of ['${APP_USER:-root}', '"${APP_USER:-0:1000}"']) {
    const result = await composeScan(t, composeService([`    user: ${raw}`]), 'compose.yml');
    const found = byRule(result, 'container/compose-user-root');
    assert.equal(found.length, 1, raw);
    assert.equal(found[0].line, 4, raw);
  }
  for (const raw of ['${APP_USER:-1000}', '${APP_USER}']) {
    const result = await composeScan(t, composeService([`    user: ${raw}`]), 'compose.yml');
    assert.equal(byRule(result, 'container/compose-user-root').length, 0, raw);
  }
});

test('container/compose-user-root ignores non-root users, root group only, comments and non-service blocks', async (t) => {
  const result = await composeScan(
    t,
    [
      'x-note:',
      '  user: root',
      'services:',
      '  app:',
      '    image: example/app:1.0.0',
      '    # user: root',
      '    user: "1000:1000"',
      '    environment:',
      '      user: root',
      '  grp:',
      '    image: example/app:1.0.0',
      '    user: "1000:0"',
      '  grpname:',
      '    image: example/app:1.0.0',
      '    user: "1000:root"',
      '  named:',
      '    image: example/app:1.0.0',
      '    user: appuser',
      '  rootless:',
      '    image: example/app:1.0.0',
      '    user: rootless',
      '  uid01:',
      '    image: example/app:1.0.0',
      '    user: "01"',
    ].join('\n'),
  );
  assert.equal(byRule(result, 'container/compose-user-root').length, 0);

  const nonCompose = await scanTree(t, {
    'config.yml': 'services:\n  app:\n    user: root\n',
  });
  assert.equal(byRule(nonCompose, 'container/compose-user-root').length, 0);
});

test('container/compose-user-root follows merge keys and aliases and deduplicates shared anchors', async (t) => {
  const merged = await composeScan(
    t,
    [
      'x-base: &base',
      '  user: root',
      'services:',
      '  web:',
      '    image: example/web:1.0.0',
      '    <<: *base',
      '  worker:',
      '    image: example/worker:1.0.0',
      '    <<: *base',
    ].join('\n'),
  );
  const mergedFindings = byRule(merged, 'container/compose-user-root');
  assert.equal(mergedFindings.length, 1);
  assert.equal(mergedFindings[0].line, 2);

  const aliased = await composeScan(
    t,
    ['x-service: &svc', '  image: example/app:1.0.0', '  user: "0:1000"', 'services:', '  app: *svc'].join('\n'),
  );
  const aliasFindings = byRule(aliased, 'container/compose-user-root');
  assert.equal(aliasFindings.length, 1);
  assert.equal(aliasFindings[0].line, 3);
});

test('container/compose-user-root honors a service or earlier merge overriding user root', async (t) => {
  const overridden = await composeScan(
    t,
    [
      'x-base: &base',
      '  user: root',
      'services:',
      '  app:',
      '    image: example/app:1.0.0',
      '    <<: *base',
      '    user: "1000:1000"',
    ].join('\n'),
  );
  assert.equal(byRule(overridden, 'container/compose-user-root').length, 0);

  const merged = (order) =>
    composeScan(
      t,
      ['x-safe: &safe', '  user: appuser', 'x-root: &root', '  user: 0', 'services:', '  app:', `    <<: [${order}]`].join('\n'),
    );
  assert.equal(byRule(await merged('*safe, *root'), 'container/compose-user-root').length, 0);
  assert.equal(byRule(await merged('*root, *safe'), 'container/compose-user-root').length, 1);
});

test('container/compose-user-root flags YAML numeric zero spellings and ignores quoted lookalikes', async (t) => {
  for (const raw of ['0x0', '0o0', '0b0', '+0', '-0', '0.0', '0_0', '!!int "0x0"']) {
    const result = await composeScan(t, composeService([`    user: ${raw}`]));
    assert.equal(byRule(result, 'container/compose-user-root').length, 1, raw);
  }
  for (const raw of ['"0x0"', "'0o0'", '0x1', '0o1']) {
    const result = await composeScan(t, composeService([`    user: ${raw}`]));
    assert.equal(byRule(result, 'container/compose-user-root').length, 0, raw);
  }
});

test('container/compose-user-root caps findings at 100 and reports finding-limit', async (t) => {
  const services = Array.from({ length: 105 }, (_, i) => `  s${i}:\n    image: example/app:1.0.0\n    user: root`);
  const result = await composeScan(t, ['services:', ...services].join('\n'));
  const found = byRule(result, 'container/compose-user-root');
  assert.equal(found.length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

const COMPOSE_MUTABLE_IMAGE_RULE = 'container/compose-mutable-image';

test('container/compose-mutable-image flags untagged, latest and floating channel images', async (t) => {
  const result = await composeScan(
    t,
    [
      'services:',
      '  untagged: {image: ubuntu}',
      '  latest: {image: node:latest}',
      '  stable: {image: debian:stable}',
      '  edge: {image: alpine:edge}',
      '  nightly: {image: node:nightly}',
      '  canary: {image: rust:canary}',
      '  upper: {image: ubuntu:LATEST}',
      '  registry: {image: registry.example.com:5000/ns/app:latest}',
    ].join('\n'),
  );
  const found = byRule(result, COMPOSE_MUTABLE_IMAGE_RULE);
  assert.deepEqual(found.map((entry) => entry.line), [2, 3, 4, 5, 6, 7, 8, 9]);
  assert.equal(found[0].severity, 'warning');
  assert.equal(found[0].cwe, 'CWE-1357');
  assert.equal(found[0].docsUrl, 'docs/rules.md#containercompose-mutable-image');
  assert.match(found[0].message, /image "ubuntu" has no tag/);
  assert.match(found[1].message, /image "node:latest" uses the latest tag/);
  assert.match(found[2].message, /image "debian:stable" uses the floating "stable" tag/);
  assert.match(found[6].message, /image "ubuntu:LATEST" uses the latest tag/);
});

test('container/compose-mutable-image accepts version tags, digests, variables and local builds', async (t) => {
  const digest = `sha256:${'a'.repeat(64)}`;
  const result = await composeScan(
    t,
    [
      'x-note: {image: node:latest}',
      'services:',
      '  version: {image: node:20.11.1-bookworm-slim}',
      '  dated: {image: debian:stable-20240101}',
      `  digest: {image: alpine@${digest}}`,
      `  taggeddigest: {image: node:latest@${digest}}`,
      '  variable: {image: ${IMAGE}}',
      '  tagvariable: {image: node:${TAG}}',
      '  built: {build: ., image: local/app:latest}',
      '  onlybuilt: {build: ., image: local/app:latest, pull_policy: build}',
      '  missing: {build: ., image: local/app:latest, pull_policy: missing}',
      '  absent: {build: ., image: local/app:latest, pull_policy: if_not_present}',
      '  never: {build: ., image: local/app:latest, pull_policy: never}',
      '  labelled: {image: node:22.1.0, labels: {image: node:latest}}',
      '  commented: {image: node:22.1.0} # image: node:latest',
    ].join('\n'),
  );
  assert.equal(byRule(result, COMPOSE_MUTABLE_IMAGE_RULE).length, 0);

  const nonCompose = await scanTree(t, { 'config.yml': 'services:\n  app:\n    image: node:latest\n' });
  assert.equal(byRule(nonCompose, COMPOSE_MUTABLE_IMAGE_RULE).length, 0);
});

test('container/compose-mutable-image reports a built service whose pull policy asks for a pull', async (t) => {
  const result = await composeScan(
    t,
    [
      'x-pull: &pull {pull_policy: always}',
      'services:',
      '  always: {build: ., image: example/a:latest, pull_policy: always}',
      '  daily: {build: ., image: example/b, pull_policy: daily}',
      '  every: {build: ., image: example/c:edge, pull_policy: every_12h}',
      '  refreshed: {build: ., image: example/f:latest, pull_policy: refresh}',
      '  merged: {<<: *pull, build: ., image: example/d:latest}',
      '  pinned: {build: ., image: example/e:1.2.3, pull_policy: always}',
    ].join('\n'),
  );
  assert.deepEqual(byRule(result, COMPOSE_MUTABLE_IMAGE_RULE).map((entry) => entry.line), [3, 4, 5, 6, 7]);
});

test('container/compose-mutable-image reads defaults and merges once and honors overrides', async (t) => {
  const shared = await composeScan(
    t,
    [
      'x-base: &base',
      '  image: node:${TAG:-latest}',
      'services:',
      '  app: {<<: *base}',
      '  worker: {<<: *base}',
    ].join('\n'),
  );
  const sharedFindings = byRule(shared, COMPOSE_MUTABLE_IMAGE_RULE);
  assert.equal(sharedFindings.length, 1);
  assert.equal(sharedFindings[0].line, 2);

  const overridden = await composeScan(
    t,
    [
      'x-base: &base {image: node:latest}',
      'services:',
      '  app:',
      '    <<: *base',
      '    image: node:22.1.0',
      '  built:',
      '    <<: *base',
      '    build: .',
    ].join('\n'),
  );
  assert.equal(byRule(overridden, COMPOSE_MUTABLE_IMAGE_RULE).length, 0);
});

test('container/compose-mutable-image caps findings at 100 and reports finding-limit', async (t) => {
  const services = Array.from({ length: 105 }, (_, index) => `  s${index}: {image: ubuntu}`);
  const result = await composeScan(t, ['services:', ...services].join('\n'));
  assert.equal(byRule(result, COMPOSE_MUTABLE_IMAGE_RULE).length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

const MERGED_SERVICE_RULES = [
  'container/compose-pid-ipc-host',
  'container/compose-apparmor-unconfined',
  'container/compose-cap-add-dangerous',
  'container/compose-user-root',
];

const UNSAFE_APP = [
  '  app:',
  '    image: alpine:3.20',
  '    pid: host',
  '    security_opt: [apparmor:unconfined]',
  '    cap_add: [SYS_ADMIN]',
  '    user: root',
];

test('compose rules read services merged directly below services', async (t) => {
  const forms = {
    single: ['x-base: &base', ...UNSAFE_APP, 'services:', '  <<: *base'],
    list: ['x-other: &other', '  db:', '    image: postgres:17', 'x-base: &base', ...UNSAFE_APP, 'services:', '  <<: [*other, *base]'],
    nested: ['x-base: &base', ...UNSAFE_APP, 'x-more: &more', '  <<: *base', 'services:', '  <<: *more'],
  };
  for (const [form, lines] of Object.entries(forms)) {
    const result = await composeScan(t, lines.join('\n'));
    for (const rule of MERGED_SERVICE_RULES) {
      assert.equal(byRule(result, rule).length, 1, `${form} ${rule}`);
    }
  }
});

test('compose rules let a service below services replace a merged one, and the first merged one win', async (t) => {
  const own = await composeScan(
    t,
    ['x-base: &base', ...UNSAFE_APP, 'services:', '  <<: *base', '  app:', '    image: alpine:3.20'].join('\n'),
  );
  const safeFirst = await composeScan(
    t,
    ['x-safe: &safe', '  app:', '    image: alpine:3.20', 'x-base: &base', ...UNSAFE_APP, 'services:', '  <<: [*safe, *base]'].join('\n'),
  );
  const unsafeFirst = await composeScan(
    t,
    ['x-safe: &safe', '  app:', '    image: alpine:3.20', 'x-base: &base', ...UNSAFE_APP, 'services:', '  <<: [*base, *safe]'].join('\n'),
  );
  for (const rule of MERGED_SERVICE_RULES) {
    assert.equal(byRule(own, rule).length, 0, `own ${rule}`);
    assert.equal(byRule(safeFirst, rule).length, 0, `safe first ${rule}`);
    assert.equal(byRule(unsafeFirst, rule).length, 1, `unsafe first ${rule}`);
  }
});

test('compose rules report a service merged twice once and stop at a mapping merged into itself', async (t) => {
  const twice = await composeScan(
    t,
    ['x-base: &base', ...UNSAFE_APP, 'x-more: &more', '  <<: *base', 'services:', '  <<: [*base, *more, *base]'].join('\n'),
  );
  const loop = await composeScan(
    t,
    ['x-loop: &loop', ...UNSAFE_APP, '  <<: *loop', 'services:', '  <<: [*loop, *loop]'].join('\n'),
  );
  for (const rule of MERGED_SERVICE_RULES) {
    assert.equal(byRule(twice, rule).length, 1, `twice ${rule}`);
    assert.equal(byRule(loop, rule).length, 1, `loop ${rule}`);
  }
});

test('compose rules read a very long merge list to its end, also when many mappings share it', async (t) => {
  const other = ['x-other: &other', '  db:', '    image: postgres:17'];
  const long = `[${'*other,'.repeat(100_000)}*base]`;
  const forms = {
    long: [...other, 'x-base: &base', ...UNSAFE_APP, 'services:', `  <<: ${long}`],
    shared: [
      ...other,
      'x-base: &base',
      ...UNSAFE_APP,
      `x-list: &list [${'*other,'.repeat(50_000)}*base]`,
      'services:',
      `  <<: [${'{<<: *list},'.repeat(20_000)}*other]`,
    ],
  };
  for (const [form, lines] of Object.entries(forms)) {
    const start = cpuNow();
    const result = await composeScan(t, lines.join('\n'));
    assert.deepEqual(result.diagnostics, [], form);
    for (const rule of MERGED_SERVICE_RULES) assert.equal(byRule(result, rule).length, 1, `${form} ${rule}`);
    assert.ok(cpuNow() - start < 5000, form);
  }
});

test('compose rules read both services when a name is twice below services', async (t) => {
  const safe = ['  app:', '    image: alpine:3.20'];
  for (const lines of [[...safe, ...UNSAFE_APP], [...UNSAFE_APP, ...safe]]) {
    const result = await composeScan(t, ['services:', ...lines].join('\n'));
    for (const rule of MERGED_SERVICE_RULES) assert.equal(byRule(result, rule).length, 1, rule);
  }
});

test('compose rules stay fast when many services keys use the same mapping', async (t) => {
  const count = 20_000;
  const base = ['x-base: &base', ...UNSAFE_APP, ...Array.from({ length: count }, (_, index) => `  s${index}: {}`)];
  // Only services in the same document can refer to the base mapping.
  for (const [line, expected] of [['services: {<<: *base}', 1], ['services: *base', 1], ['---\nservices: *base', 0]]) {
    const start = cpuNow();
    const result = await composeScan(t, [...base, ...Array.from({ length: count }, () => line)].join('\n'));
    assert.deepEqual(result.diagnostics, [], line);
    for (const rule of MERGED_SERVICE_RULES) assert.equal(byRule(result, rule).length, expected, `${line} ${rule}`);
    assert.ok(cpuNow() - start < 5000, line);
  }
});

test('compose rules read each document on its own', async (t) => {
  const document = (own) => ['x-base: &base', ...UNSAFE_APP, 'services:', '  <<: *base', ...own];
  const result = await composeScan(t, [...document(['  app:', '    image: alpine:3.20']), '---', ...document([])].join('\n'));
  for (const rule of MERGED_SERVICE_RULES) assert.equal(byRule(result, rule).length, 1, rule);
});

test('compose rules stay fast when many mappings merge the same long list', async (t) => {
  const lines = (last) => [
    'x-other: &other',
    '  image: postgres:17',
    'x-base: &base',
    '  user: root',
    `x-list: &list [${'*other,'.repeat(50_000)}${last}]`,
    'services:',
    '  app:',
    '    image: alpine:3.20',
    `    <<: [${'{<<: *list},'.repeat(20_000)}*other]`,
  ];
  for (const [last, count] of [['*base', 1], ['*other', 0]]) {
    const start = cpuNow();
    const result = await composeScan(t, lines(last).join('\n'));
    assert.deepEqual(result.diagnostics, [], last);
    assert.equal(byRule(result, 'container/compose-user-root').length, count, last);
    assert.ok(cpuNow() - start < 5000, last);
  }
});

test('compose rules stay fast when many services use a mapping with a repeated key', async (t) => {
  const count = 16_000;
  const keys = [
    ['container/compose-user-root', 'user: root', 100],
    ['container/compose-pid-ipc-host', 'pid: host', count],
    ['container/compose-cap-add-dangerous', 'cap_add: []', 0],
    ['container/compose-apparmor-unconfined', 'security_opt: []', 0],
  ];
  for (const [rule, line, expected] of keys) {
    const services = Array.from({ length: count }, (_, index) => `  s${index}: *base`);
    const start = cpuNow();
    const result = await composeScan(t, ['x-base: &base', ...Array.from({ length: count }, () => `  ${line}`), 'services:', ...services].join('\n'));
    assert.equal(byRule(result, rule).length, expected, rule);
    assert.ok(!result.diagnostics.some((entry) => entry.code === 'rule-error'), rule);
    assert.ok(cpuNow() - start < 5000, rule);
  }
});

const KEY_DOWNLOAD = "wget -qO- https://example.com/key.asc | gpg --dearmor > key.gpg && sh -c 'echo x > /a'";

test('container/curl-pipe-shell allows a quoted variable that nothing runs', async (t) => {
  for (const rest of ['echo done', 'echo "$HOME"', 'mkdir -p "${HOME}/.gnupg"', 'printf \'%s\' "key in $PWD"']) {
    const result = await dockerScan(t, `FROM debian:12.5\nRUN ${KEY_DOWNLOAD} && ${rest}`);
    assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0, rest);
  }
});

test('container/curl-pipe-shell keeps the finding when a variable can be run', async (t) => {
  const rest = [
    'sh -c "$SCRIPT"',
    'sh "$FILE"',
    '"$PROGRAM" key.gpg',
    'ssh host "$COMMAND"',
    'echo "$SCRIPT" | sh',
    'echo "$(cat key.gpg)"',
    'echo "`cat key.gpg`"',
    'curl -o /usr/local/bin/mkdir https://example.com/m && mkdir /x',
    'echo ok > echo && sh echo',
    'cd "$DIR" && ./go',
  ];
  for (const command of rest) {
    const result = await dockerScan(t, `FROM debian:12.5\nRUN ${KEY_DOWNLOAD} && ${command}`);
    assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1, command);
  }
});

test('container/curl-pipe-shell allows a repeated package manager', async (t) => {
  const rest = [
    'apt-get update && apt-get install -y git',
    'apt update && apt install -y --no-install-recommends git=1:2.39.5-0',
    'apk update && apk add --no-cache git',
    'yum update -y && yum install -y git',
    'dnf update -y && dnf install -y git',
  ];
  for (const command of rest) {
    const result = await dockerScan(t, `FROM debian:12.5\nRUN ${KEY_DOWNLOAD} && ${command}`);
    assert.equal(byRule(result, 'container/curl-pipe-shell').length, 0, command);
  }
});

test('container/curl-pipe-shell keeps the finding when a package manager can get a download', async (t) => {
  const rest = [
    'curl -o /usr/local/bin/apt-get https://example.com/a && apt-get update',
    'apt-get update && apt-get install -y "$PKG"',
    'apt-get update && /usr/bin/apt-get install -y git',
    'apt-get update && apt-get install -y ./x.deb',
    'dnf update -y && dnf install -y x.rpm',
    'apk update && apk add --allow-untrusted x.apk',
    'apt-get update && apt-get install -y *',
    'apt-get update && apt-get -c apt.conf install git',
    'apt-get update && apt-get -o APT::Update::Pre-Invoke::=a update',
    'dnf update -y && dnf --setopt=reposdir=. install git',
    'apk update && apk --repositories-file repos add git',
  ];
  for (const command of rest) {
    const result = await dockerScan(t, `FROM debian:12.5\nRUN ${KEY_DOWNLOAD} && ${command}`);
    assert.equal(byRule(result, 'container/curl-pipe-shell').length, 1, command);
  }
});

test('container/curl-pipe-shell reads here-strings, variables and standard input', async (t) => {
  const url = 'https://example.com/i.sh';
  const cases = {
    'bash <<< "$(curl U)"': 1,
    'bash<<<"$(curl U)"': 1,
    'bash -s -- a <<< "$(wget -qO- U)"': 1,
    'bash -euo pipefail <<< "$(curl U)"': 1,
    'source /dev/stdin <<< "$(curl U)"': 1,
    'x=$(curl U); eval "$x"': 1,
    'x="$(curl U)"; eval "${x}"': 1,
    'x=$(curl U); sh -c "$x"': 1,
    'export x="$(curl U)" && bash <<< "$x"': 1,
    'x="$(curl U)"; echo "$x" | sh': 1,
    'echo "$(curl U)" | tee /i | sudo bash -s': 1,
    'cat <<< "$(curl U)" | sh': 1,
    'curl U | source /dev/stdin': 1,
    'curl U | . /dev/stdin': 1,
    'curl U | tee /i | . /dev/fd/0': 1,
    'sh -c \'x=$(curl U); eval "$x"\'': 1,
    'bash install.sh <<< "$(curl U)"': 0,
    'grep a <<< "$(curl U)"': 0,
    'echo \'$(curl U)\' | sh': 0,
    'echo "$(curl U)" | grep sh': 0,
    'x="$(curl U)" && echo "$x" | tr -d v > /v': 0,
    'x="$(curl U)" && curl -L "https://example.com/$x.tgz" | tar xz': 0,
    'x=$(curl U); eval "$y"': 0,
    'eval "$x"; x=$(curl U)': 0,
    'x=$(curl U) && eval "$(ssh-agent)"': 0,
    'curl U | source ./env.sh': 0,
    'curl U | source "/dev/stdin"': 1,
    'curl U | source /dev/stdin"': 1,
    'curl U | source /dev/stdin.': 1,
    'curl U | source /dev/stdin2': 0,
    'curl U | source /dev/stdin.d/x': 0,
    'curl U | source /dev/stdin/x': 0,
    '. \'/dev/fd/0\' <<< "$(curl U)"': 1,
    'source "/dev/stdin" <<< "$(curl U)"': 1,
    'x=$(curl U); x=safe & eval "$x"': 1,
    'x=$(curl U); x=safe; eval "$x"': 1,
    'x=$(curl U); x=safe | cat; eval "$x"': 1,
    'x=$(curl U); y=$x; x=$y; eval "$x"': 1,
    'bash -c \'x=$(curl U); [ -n "$x" ] ||\\\n x=safe; eval "$x"\'': 1,
    'x=$(curl U); y="$x"; x="$y"; eval "$x"': 1,
    'x=$(curl U); echo $(true; x=safe); eval "$x"': 1,
    'x=$(curl U); echo `true; x=safe`; eval "$x"': 1,
    'x=$(curl U); (true; x=safe); eval "$x"': 1,
    'x=$(curl U); x=$(echo;echo "$x"); eval "$x"': 1,
    'x=safe; x=$(curl U); eval "$x"': 1,
    'x=1; x=$(curl U); x=2; x=$(curl U); eval "$x"': 1,
    'x=$(curl U); x="$(echo "$x" | tr -d a)"; eval "$x"': 1,
    'x=$(curl U); [ -n "$x" ] || x=default; eval "$x"': 1,
    'x=$(curl U); if [ -z "$x" ]; then x=default; fi; eval "$x"': 1,
    'x=$(curl U); if [ -z "$x" ]; then echo none; x=default; fi; eval "$x"': 1,
    'x=$(curl U); x=safe make; eval "$x"': 1,
  };
  for (const [command, count] of Object.entries(cases)) {
    const result = await dockerScan(t, `FROM debian:12.5\nRUN ${command.replaceAll('U', url)}\nUSER app`);
    assert.equal(byRule(result, 'container/curl-pipe-shell').length, count, command);
  }
});

test('container/curl-pipe-shell stays fast on many quoted downloads and variables', async (t) => {
  const texts = [
    `RUN echo "${'$(curl https://example.com/a) '.repeat(20000)}" | cat`,
    `RUN x="$(curl https://example.com/a)"; echo ${'"$x" '.repeat(100000)} | cat`,
    `RUN x="$(curl https://example.com/a)"; echo "${'$x '.repeat(200000)}`,
    `RUN curl https://example.com/a ${'bash -s '.repeat(80000)}`,
    `RUN curl https://example.com/a ${'a=$('.repeat(150000)}`,
    `RUN curl https://example.com/a ${'| source '.repeat(80000)}`,
    `RUN ${'x=$(curl a); x=1; eval "$x"; '.repeat(20000)}`,
    `RUN x=$(curl a); ${'x="$x"; '.repeat(80000)} eval "$x"`,
    `RUN x=$(curl a);${' '.repeat(400000)}y=1; eval "$x"`,
  ];
  for (const text of texts) {
    const start = cpuNow();
    await dockerScan(t, `FROM debian:12.5\n${text}\nUSER app`);
    assert.ok(cpuNow() - start < 5000, text.slice(0, 60));
  }
});

test('Compose reports only active privilege, network and socket settings', async (t) => {
  const lines = [
    'x-defaults: &defaults',
    '  privileged: true',
    '  network_mode: host',
    '  volumes: ["/run/docker.sock:/sock"]',
    'services:',
    '  app:',
    '    image: alpine:3.20',
    '    <<: *defaults',
    '    privileged: false',
    '    network_mode: bridge',
    '    volumes: []',
    '    environment: {PRIVILEGED: "true", NETWORK_MODE: host}',
  ];
  const safe = await composeScan(t, lines.join('\r\n'));
  const shared = await composeScan(t, [...lines, '  worker: *defaults', '  other: *defaults'].join('\r\n'));
  for (const [rule, line] of [['privileged-mode', 2], ['host-network', 3], ['docker-socket-mount', 4]]) {
    assert.deepEqual(byRule(safe, 'container/' + rule), []);
    assert.deepEqual(byRule(shared, 'container/' + rule).map((f) => f.line), [line]);
  }
});

test('Compose still checks privileged builds, lifecycle commands and legacy services', async (t) => {
  const result = await composeScan(t, [
    'services:',
    '  app:',
    '    build: {context: ., privileged: true}',
    '    post_start:',
    '      - {command: setup, privileged: true}',
    '---',
    'legacy:',
    '  image: alpine:3.20',
    '  privileged: true',
  ].join('\n'));
  assert.deepEqual(byRule(result, 'container/privileged-mode').map((f) => f.line), [3, 5, 9]);
});

test('a legacy Compose service named jobs does not hide the others', async (t) => {
  const result = await composeScan(t, 'web: {image: "b:1", privileged: true, network_mode: host}\njobs: {image: worker, privileged: true}\n');
  assert.deepEqual(byRule(result, 'container/privileged-mode').map((f) => f.line), [1, 2]);
  assert.deepEqual(byRule(result, 'container/host-network').map((f) => f.line), [1]);

  const variable = await composeScan(t, 'x-worker: &worker {image: worker}\njobs:\n  <<: *worker\n  environment: {PRIVILEGED: "true", NETWORK_MODE: host}\n');
  assert.deepEqual(byRule(variable, 'container/privileged-mode'), []);
  assert.deepEqual(byRule(variable, 'container/host-network'), []);

  for (const name of ['setup', 'image', 'build']) {
    const jobs = await composeScan(t, `jobs:\n  ${name}: {image: "b:1", privileged: true}\n  other: {build: {context: .}, privileged: true}\n`);
    assert.deepEqual(byRule(jobs, 'container/privileged-mode').map((f) => f.line), [2, 3], name);
  }

  const built = await composeScan(t, 'jobs:\n  build: {context: .}\n  environment: {PRIVILEGED: "true"}\n');
  assert.deepEqual(byRule(built, 'container/privileged-mode'), []);
});

test('Compose checks jobs, containers before the start and watch commands', async (t) => {
  const container = '{image: "b:1", privileged: true, network_mode: host, volumes: ["/var/run/docker.sock:/s"]}';
  const result = await composeScan(t, [
    'services:',
    '  app:',
    '    image: alpine:3.20',
    '    pre_start:',
    `      - ${container}`,
    '    develop:',
    '      watch:',
    '        - {action: sync+exec, path: ., exec: {command: sh, privileged: true}}',
    'jobs:',
    `  setup: ${container}`,
  ].join('\n'));
  const lines = (rule) => byRule(result, 'container/' + rule).map((f) => f.line).sort((a, b) => a - b);
  assert.deepEqual(lines('privileged-mode'), [5, 8, 10]);
  assert.deepEqual(lines('host-network'), [5, 10]);
  assert.deepEqual(lines('docker-socket-mount'), [5, 10]);
});
