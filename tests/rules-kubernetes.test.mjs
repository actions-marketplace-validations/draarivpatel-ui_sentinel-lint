import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'k8s/privileged-container';

function pod(containerLines) {
  return [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  containers:',
    '    - name: app',
    ...containerLines,
    '',
  ].join('\n');
}

async function positions(t, text, file = 'k8s/pod.yaml') {
  const result = await scanTree(t, { [file]: text });
  return byRule(result, RULE).map((finding) => [finding.line, finding.column]);
}

test('k8s/privileged-container flags a privileged security context', async (t) => {
  const text = pod([
    '      securityContext:',
    '        # needed for the device plugin',
    '        capabilities:',
    '          drop: [ALL]',
    '',
    '        privileged: true # temporary',
  ]);
  const result = await scanTree(t, { 'k8s/pod.yaml': text });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].cwe, 'CWE-250');
  assert.equal(findings[0].line, 11);
  assert.equal(findings[0].column, 9);
  assert.match(findings[0].message, /privileged: true/);
});

test('k8s/privileged-container flags a flow mapping and a list item key', async (t) => {
  const flow = '      securityContext: { runAsUser: 0, privileged: true }';
  assert.deepEqual(await positions(t, pod([flow])), [[6, flow.indexOf('privileged') + 1]]);
  assert.deepEqual(
    await positions(t, 'containers:\n- securityContext:\n    privileged: true\n  name: app\n'),
    [[3, 5]],
  );
});

test('k8s/privileged-container flags --privileged in command and args', async (t) => {
  assert.deepEqual(await positions(t, pod(['      args: ["--debug", "--privileged"]'])), [[6, 26]]);
  assert.deepEqual(
    await positions(t, pod(['      command:', '      - dockerd', '      - --privileged=true', '      image: app:1.0.0'])),
    [[8, 9]],
  );
  assert.deepEqual(
    await positions(t, pod(['      args:', '        - |', '          docker run --privileged app'])),
    [[8, 22]],
  );
});

test('k8s/privileged-container covers every manifest directory and only those', async (t) => {
  const text = pod(['      securityContext:', '        privileged: true']);
  for (const file of ['k8s/a.yml', 'ops/manifests/a.yaml', 'deploy/prod/a.yaml', 'charts/app/templates/a.yaml']) {
    assert.equal((await positions(t, text, file)).length, 1, file);
  }
  assert.equal((await positions(t, text, 'config/a.yaml')).length, 0);
});

test('k8s/privileged-container reads through Helm control lines', async (t) => {
  const text = pod([
    '      securityContext:',
    '{{- if .Values.debug }}',
    '        privileged: true',
    '{{- end }}',
  ]);
  assert.deepEqual(await positions(t, text, 'charts/app/templates/pod.yaml'), [[8, 9]]);
});

test('k8s/privileged-container accepts a hardened security context', async (t) => {
  const text = pod([
    '      securityContext:',
    '        privileged: false',
    '        allowPrivilegeEscalation: false',
    '        # privileged: true',
    '      args: ["--privileged=false", "--privileged-ports", "--no-privileged"]',
  ]);
  assert.deepEqual(await positions(t, text), []);
});

test('k8s/privileged-container ignores the same words outside a container spec', async (t) => {
  const text = [
    'kind: ConfigMap',
    'metadata:',
    '  annotations:',
    '    note: never pass --privileged',
    'securityContext:',
    '  runAsNonRoot: true',
    'settings:',
    '  privileged: true',
    'data:',
    '  pod.yaml: |',
    '    securityContext:',
    '      privileged: true',
    '',
  ].join('\n');
  assert.deepEqual(await positions(t, text), []);
});

const HOST_RULE = 'k8s/host-network-enabled';

async function hostPositions(t, text, file = 'k8s/workload.yaml') {
  const result = await scanTree(t, { [file]: text });
  return byRule(result, HOST_RULE).map((finding) => [finding.line, finding.column]);
}

test('k8s/host-network-enabled flags each host namespace of a bare Pod', async (t) => {
  const text = [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  hostNetwork: true # needed by the agent',
    '  containers:',
    '  - name: app',
    '  hostPID: True',
    '  "hostIPC": true',
    '',
  ].join('\n');
  const findings = byRule(await scanTree(t, { 'k8s/pod.yaml': text }), HOST_RULE);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[4, 3], [7, 3], [8, 3]]);
  assert.deepEqual(
    findings.map((finding) => /sets (\w+): true/.exec(finding.message)[1]),
    ['hostNetwork', 'hostPID', 'hostIPC'],
  );
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-250');
});

test('k8s/host-network-enabled finds the pod template of workload kinds', async (t) => {
  const deployment = [
    'spec:',
    '  template:',
    '    metadata:',
    '      labels:',
    '        app.kubernetes.io/name: app',
    '    spec:',
    '{{- if .Values.host }}',
    '      hostNetwork: true',
    '{{- end }}',
    'kind: "Deployment"',
    '---',
    'kind: CronJob',
    'spec:',
    '  jobTemplate:',
    '    spec:',
    '      template:',
    '        spec:',
    '          hostPID: true',
    '          hostIPC: true',
    '',
  ].join('\n');
  assert.deepEqual(await hostPositions(t, deployment, 'charts/app/templates/a.yaml'), [[8, 7], [18, 11], [19, 11]]);
});

test('k8s/host-network-enabled reads flow mappings and List items', async (t) => {
  const flow = 'spec: { containers: [{ name: app }], hostNetwork: true }';
  assert.deepEqual(await hostPositions(t, `kind: Pod\n${flow}\n`), [[2, flow.indexOf('hostNetwork') + 1]]);
  const nested = '  template: {"spec": {"hostPID":true}}';
  assert.deepEqual(
    await hostPositions(t, `kind: DaemonSet\nspec:\n${nested}\n`),
    [[3, nested.indexOf('"hostPID') + 1]],
  );
  const list = [
    'kind: List',
    'items:',
    '- kind: ConfigMap',
    '  spec:',
    '    hostNetwork: true',
    '-',
    '  spec:',
    '    hostIPC: true',
    '  kind: Pod',
    '',
  ].join('\n');
  assert.deepEqual(await hostPositions(t, list), [[8, 5]]);
});

test('k8s/host-network-enabled reads the items of a one line List', async (t) => {
  const items = [
    '{kind: Pod, spec: {hostNetwork: true}}',
    '{kind: ConfigMap, spec: {hostIPC: true}}',
    '{kind: Pod, spec: {hostPID: false, hostIPC: true}}',
  ];
  const line = `items: [${items.join(', ')}] # two pods`;
  assert.deepEqual(await hostPositions(t, `kind: List\n${line}\n`), [
    [2, line.indexOf('hostNetwork') + 1],
    [2, line.lastIndexOf('hostIPC') + 1],
  ]);
  assert.deepEqual(await hostPositions(t, `kind: Pod\n${line}\n`), []);
});

test('k8s/host-network-enabled looks through anchors and boolean tags', async (t) => {
  const text = [
    'kind: Pod',
    'spec:',
    '  hostNetwork: &enabled true',
    '  hostPID: !!bool true',
    '  hostIPC: !!str true',
    '---',
    'kind: Pod',
    'spec: { hostNetwork: &on !!bool true, hostPID: &off false, hostIPC: "true" }',
    '',
  ].join('\n');
  assert.deepEqual(await hostPositions(t, text), [[3, 3], [4, 3], [8, 9]]);
});

test('k8s/host-network-enabled stays fast on an unclosed quote full of backslashes', async (t) => {
  const slashes = '\\'.repeat(5000);
  const text = `kind: Pod\nspec: { a: "${slashes}\n---\nkind: Pod\nspec: { a: '${slashes}', hostPID: true }\n`;
  const started = Date.now();
  const found = await hostPositions(t, text);
  assert.ok(Date.now() - started < 5000);
  assert.deepEqual(found, [[5, 5016]]);
});

test('k8s/host-network-enabled accepts values that are not boolean true', async (t) => {
  const text = [
    'kind: Pod',
    'spec:',
    '  hostNetwork: false',
    '  hostPID: "true"',
    '  hostIPC: {{ .Values.hostIPC }}',
    '  # hostNetwork: true',
    '---',
    'kind: Pod',
    'spec: { hostNetwork: false, hostPID: "true" }',
    '---',
    'kind: Pod',
    'spec:',
    '  containers: []',
    '',
  ].join('\n');
  assert.deepEqual(await hostPositions(t, text), []);
});

test('k8s/host-network-enabled ignores the keys outside a pod spec', async (t) => {
  const text = [
    'kind: ConfigMap',
    'data:',
    '  hostNetwork: true',
    '  pod.yaml: |',
    '    kind: Pod',
    '    spec:',
    '      hostNetwork: true',
    'spec:',
    '  hostNetwork: true',
    '---',
    'kind: Pod',
    'metadata:',
    '  annotations:',
    '    hostNetwork: true',
    '    example.com/spec:',
    '      hostPID: true',
    '  labels: { hostIPC: true }',
    'spec:',
    '  containers:',
    '    - name: app',
    '      hostNetwork: true',
    '      args:',
    '        - |',
    '          hostPID: true',
    '---',
    'kind: Deployment',
    'spec:',
    '  hostNetwork: true',
    '---',
    '# not a Kubernetes manifest',
    'spec:',
    '  hostNetwork: true',
    'hostPID: true',
    '',
  ].join('\n');
  assert.deepEqual(await hostPositions(t, text), []);
  assert.deepEqual(await hostPositions(t, 'kind: Pod\nspec:\n  hostNetwork: true\n', 'config/pod.yaml'), []);
});

const ESCALATION_RULE = 'k8s/allow-privilege-escalation';

async function escalationFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), ESCALATION_RULE);
}

test('k8s/allow-privilege-escalation flags container security contexts in every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    for (const container of ['containers', 'initContainers', 'ephemeralContainers']) {
      const lines = keys.map((key, index) => `${'  '.repeat(index)}${key}:`);
      const indent = '  '.repeat(keys.length);
      lines.push(`${indent}${container}:`, `${indent}- name: app`, `${indent}  securityContext:`,
        `${indent}    allowPrivilegeEscalation: true # temporary`);
      // Kinds can appear after their spec.
      const text = [...lines, `kind: ${kind}`, ''].join('\n');
      const found = await escalationFindings(t, text);
      assert.equal(found.length, 1, `${kind}/${container}`);
      assert.equal(found[0].line, lines.length);
      assert.equal(found[0].column, indent.length + 5);
      assert.equal(found[0].severity, 'error');
      assert.equal(found[0].cwe, 'CWE-250');
      assert.match(found[0].message, /allowPrivilegeEscalation: false/);
    }
  }
});

test('k8s/allow-privilege-escalation reads flow mappings, Helm and List items', async (t) => {
  const flow = 'spec: {containers: [{name: app, securityContext: {allowPrivilegeEscalation: true}}]}';
  const found = await escalationFindings(t, `kind: Pod\n${flow}\n`);
  assert.deepEqual(found.map((f) => [f.line, f.column]), [[2, flow.indexOf('allowPrivilegeEscalation') + 1]]);
  const sequence = '  containers: [{securityContext: {allowPrivilegeEscalation: true}}, {securityContext: {allowPrivilegeEscalation: true}}]';
  assert.deepEqual((await escalationFindings(t, `kind: Pod\nspec:\n${sequence}\n`)).map((f) => f.column),
    [sequence.indexOf('allowPrivilegeEscalation') + 1, sequence.lastIndexOf('allowPrivilegeEscalation') + 1]);
  const text = [
    'kind: List', 'items:', '- kind: Pod', '  spec:', '    containers:',
    '    - securityContext:', '{{- if .Values.debug }}', '        allowPrivilegeEscalation: !!bool true',
    '{{- end }}', '---', 'kind: ConfigMap', 'spec:', '  containers:',
    '  - securityContext: {allowPrivilegeEscalation: true}', '',
  ].join('\n');
  assert.deepEqual((await escalationFindings(t, text)).map((f) => [f.line, f.column]), [[8, 9]]);
});

test('k8s/allow-privilege-escalation separates inline List items and quoted keys', async (t) => {
  const spec = '{containers: [{securityContext: {"allowPrivilegeEscalation": true}}]}';
  const line = `items: [{kind: Pod, spec: ${spec}}, {kind: ConfigMap, spec: ${spec}}]`;
  assert.deepEqual((await escalationFindings(t, `kind: List\n${line}\n`)).map((f) => [f.line, f.column]),
    [[2, line.indexOf('"allowPrivilegeEscalation"') + 1]]);
  assert.deepEqual(await escalationFindings(t, pod([
    '      securityContext: {example: "allowPrivilegeEscalation: true", allowPrivilegeEscalation: "true"}',
  ])), []);
});

test('k8s/allow-privilege-escalation accepts hardened, missing and string values', async (t) => {
  for (const value of ['false', '"true"', "'true'", '!!str true', '{{ .Values.escalation }}']) {
    assert.deepEqual(await escalationFindings(t, pod([
      '      securityContext:', `        allowPrivilegeEscalation: ${value}`,
      '        # allowPrivilegeEscalation: true',
    ])), [], value);
  }
  assert.deepEqual(await escalationFindings(t, pod(['      image: app:1.0.0'])), []);
});

test('k8s/allow-privilege-escalation ignores strings and keys outside container securityContext', async (t) => {
  const text = pod([
    '      allowPrivilegeEscalation: true',
    '      env:', '      - name: EXAMPLE', '        value: "allowPrivilegeEscalation: true"',
    '      securityContext:', '        example: {allowPrivilegeEscalation: true}',
    '      args:', '      - |', '        securityContext:', '          allowPrivilegeEscalation: true',
    '  securityContext:', '    allowPrivilegeEscalation: true',
    'metadata:', '  annotations:', '    securityContext: {allowPrivilegeEscalation: true}',
  ]);
  assert.deepEqual(await escalationFindings(t, text), []);
  assert.deepEqual(await escalationFindings(t, 'kind: ConfigMap\ndata:\n  example: |\n    kind: Pod\n    spec: {containers: [{securityContext: {allowPrivilegeEscalation: true}}]}\n'), []);
  assert.deepEqual(await escalationFindings(t, 'kind: Pod\nspec:\n  containers:\n    securityContext:\n      allowPrivilegeEscalation: true\n'), []);
});

test('k8s/allow-privilege-escalation uses manifest globs and caps findings', async (t) => {
  const text = pod(['      securityContext: {allowPrivilegeEscalation: true}']);
  for (const file of ['k8s/a.yml', 'ops/manifests/a.yaml', 'deploy/prod/a.yaml', 'charts/app/templates/a.yaml']) {
    assert.equal((await escalationFindings(t, text, file)).length, 1, file);
  }
  assert.deepEqual(await escalationFindings(t, text, 'config/a.yaml'), []);
  assert.equal((await escalationFindings(t, Array(105).fill(text).join('---\n'))).length, 100);
});

const ROOT_RULE = 'k8s/run-as-root-user';
async function rootFindings(t, text, file = 'k8s/root.yaml') {
  return byRule(await scanTree(t, { [file]: text }), ROOT_RULE);
}

test('k8s/run-as-root-user checks every supported workload pod context', async (t) => {
  for (const [kind, path] of [
    ['Pod', ['spec']],
    ...['Deployment', 'DaemonSet', 'StatefulSet', 'Job'].map((kind) => [kind, ['spec', 'template', 'spec']]),
    ['CronJob', ['spec', 'jobTemplate', 'spec', 'template', 'spec']],
  ]) {
    const lines = [`kind: ${kind}`];
    path.forEach((key, i) => lines.push(`${'  '.repeat(i)}${key}:`));
    const pad = '  '.repeat(path.length);
    lines.push(`${pad}securityContext:`, `${pad}  runAsUser: 0`);
    const findings = await rootFindings(t, lines.join('\n'));
    assert.equal(findings.length, 1, kind);
    assert.equal(findings[0].line, lines.length);
    assert.equal(findings[0].column, pad.length + 3);
    assert.equal(findings[0].cwe, 'CWE-250');
    assert.match(findings[0].message, /runAsUser: 0/);
  }
});

test('k8s/run-as-root-user checks container, init and ephemeral contexts and flow YAML', async (t) => {
  for (const name of ['containers', 'initContainers', 'ephemeralContainers']) {
    const text = `kind: Pod\nspec:\n  ${name}:\n  - name: app\n    securityContext: {runAsNonRoot: false}\n`;
    const findings = await rootFindings(t, text);
    assert.deepEqual(findings.map((f) => [f.line, f.column]), [[5, 23]]);
    assert.match(findings[0].message, /runAsNonRoot: false/);
    const flow = `kind: Pod\nspec: {${name}: [{securityContext: {runAsUser: 0}}]}\n`;
    assert.equal((await rootFindings(t, flow)).length, 1);
    assert.equal((await rootFindings(t, `kind: Pod\nspec:\n  ${name}: [{securityContext: {runAsUser: 0}}]\n`)).length, 1);
  }
});

test('k8s/run-as-root-user ignores safe values, comments, strings and wrong scopes', async (t) => {
  const text = `kind: Pod
metadata:
  securityContext: {runAsUser: 0}
spec:
  runAsUser: 0
  securityContext:
    runAsUser: 1000
    runAsNonRoot: true
    nested: {runAsUser: 0}
  containers:
  - name: app
    env: [{name: NOTE, value: 'securityContext: {runAsUser: 0}'}]
    command: |
      securityContext:
        runAsUser: 0
    securityContext: {runAsUser: "0", runAsNonRoot: "false"}
  # securityContext: {runAsUser: 0}
---
kind: ConfigMap
spec: {securityContext: {runAsUser: 0}}
`;
  assert.deepEqual(await rootFindings(t, text), []);
  assert.deepEqual(await rootFindings(t, 'kind: Pod\nspec: {securityContext: {runAsUser: 0}}', 'config/pod.yaml'), []);
});

test('k8s/run-as-root-user preserves explicit pod and container settings across overrides', async (t) => {
  // An explicit unsafe pod default remains visible even if a container overrides it.
  const text = `kind: Pod
spec:
  securityContext: {runAsUser: 0}
  containers:
  - name: safe
    securityContext: {runAsUser: 1000, runAsNonRoot: true}
  - name: root
    securityContext: {runAsUser: 0}
---
kind: Pod
spec:
  securityContext: {runAsUser: 1000, runAsNonRoot: true}
  containers:
  - securityContext: {runAsNonRoot: false}
`;
  assert.deepEqual((await rootFindings(t, text)).map((f) => f.line), [3, 8, 14]);
});

test('k8s/run-as-root-user handles Lists, late kinds, anchors and a bounded result', async (t) => {
  const text = `kind: List
items:
- spec: {securityContext: {runAsUser: &root !!int 0}}
  kind: Pod
- kind: ConfigMap
  spec: {securityContext: {runAsUser: 0}}
- kind: Pod
  spec: {securityContext: {runAsNonRoot: &off !!bool false}}
`;
  assert.deepEqual((await rootFindings(t, text)).map((f) => f.line), [3, 8]);
  const repeated = 'kind: Pod\nspec: {securityContext: {runAsUser: 0}}\n---\n'.repeat(105);
  const first = await rootFindings(t, repeated);
  assert.equal(first.length, 100);
  assert.deepEqual(await rootFindings(t, repeated), first);
});


test('k8s/host-network-enabled ignores an unnamed nested flow mapping', async (t) => {
  assert.deepEqual(await hostPositions(t, 'kind: Pod\nspec: {{hostNetwork: true}}\n'), []);
});

test('k8s/allow-privilege-escalation ignores unsupported ReplicaSets', async (t) => {
  assert.deepEqual(await escalationFindings(t, 'kind: ReplicaSet\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        securityContext: {allowPrivilegeEscalation: true}\n'), []);
});


test('k8s/run-as-root-user detects bare numeric zero spellings', async (t) => {
  for (const value of ['0', '+0', '-0', '00', '0.0', '-0.00', '0_0', '0x0', '0x0_0', '0o0', '0b0', '+0b0_0', '&root !!int 0x0_0']) {
    const text = `kind: Pod\nspec:\n  securityContext:\n    runAsUser: ${value}\n`;
    assert.equal((await rootFindings(t, text)).length, 1, value);
  }
  for (const value of ['10', '1_0', '0.5', '0x1', '0o1', '0b1', '0x', '0x_', '"0"', "'0'", '!!str 0', '!!int "0"', '*root']) {
    const text = `kind: Pod\nspec:\n  securityContext:\n    runAsUser: ${value}\n`;
    assert.deepEqual(await rootFindings(t, text), [], value);
  }
});

test('k8s/run-as-root-user ignores unsupported ReplicaSets', async (t) => {
  assert.deepEqual(await rootFindings(t, 'kind: ReplicaSet\nspec:\n  template:\n    spec:\n      securityContext: {runAsUser: 0}\n      containers:\n      - securityContext: {runAsUser: 0}\n'), []);
});

test('k8s/run-as-root-user requires container list items', async (t) => {
  for (const name of ['containers', 'initContainers', 'ephemeralContainers']) {
    assert.deepEqual(await rootFindings(t, `kind: Pod\nspec:\n  ${name}:\n    securityContext:\n      runAsUser: 0\n`), []);
    assert.deepEqual(await rootFindings(t, `kind: Pod\nspec: {${name}: {securityContext: {runAsUser: 0}}}\n`), []);
    assert.equal((await rootFindings(t, `kind: Pod\nspec:\n  ${name}:\n  - securityContext:\n      runAsUser: 0\n`)).length, 1);
  }
});
