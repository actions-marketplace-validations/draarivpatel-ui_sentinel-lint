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

test('k8s/share-process-namespace flags a Pod and a CronJob template with boolean true', async (t) => {
  const result = await scanTree(t, {
    'k8s/workload.yaml': [
      'kind: Pod',
      'spec:',
      '  shareProcessNamespace: true',
      '---',
      'kind: CronJob',
      'spec:',
      '  jobTemplate:',
      '    spec:',
      '      template:',
      '        spec:',
      '          hostPID: &enabled true',
      '          shareProcessNamespace: *enabled',
      '',
    ].join('\n'),
  });
  const findings = byRule(result, 'k8s/share-process-namespace');
  assert.deepEqual(findings.map(({ line, column }) => [line, column]), [[3, 3], [12, 11]]);
});

test('k8s/share-process-namespace ignores false, omitted, quoted and misplaced settings', async (t) => {
  const result = await scanTree(t, {
    'k8s/false.yaml': 'kind: Pod\nspec: { shareProcessNamespace: false }\n',
    'k8s/omitted.yaml': 'kind: Pod\nspec: { containers: [{ name: app, image: nginx }] }\n',
    'k8s/quoted.yaml': 'kind: Pod\nspec: { shareProcessNamespace: "true" }\n',
    'k8s/misplaced.yaml': 'kind: ConfigMap\ndata: { shareProcessNamespace: true }\n',
  });
  assert.deepEqual(byRule(result, 'k8s/share-process-namespace'), []);
});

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


test('k8s/run-as-root-user detects bare numeric zero spellings', async (t) => {
  for (const value of ['0', '+0', '-0', '00', '0.0', '-0.00', '0_0', '0x0', '0x0_0', '0o0', '0b0', '+0b0_0', '&root !!int 0x0_0', '!!int "0"', "!!int '0'", '!<tag:yaml.org,2002:int> "0"']) {
    const text = `kind: Pod\nspec:\n  securityContext:\n    runAsUser: ${value}\n`;
    assert.equal((await rootFindings(t, text)).length, 1, value);
  }
  for (const value of ['10', '1_0', '0.5', '0x1', '0o1', '0b1', '0x', '0x_', '"0"', "'0'", '!!str 0', '!!int "1"', '!!str "0"', '*root']) {
    const text = `kind: Pod\nspec:\n  securityContext:\n    runAsUser: ${value}\n`;
    assert.deepEqual(await rootFindings(t, text), [], value);
  }
});

test('the container rules for Kubernetes check every kind with a pod template', async (t) => {
  const spec = '{hostNetwork: true, containers: [{name: a, securityContext: {allowPrivilegeEscalation: true, runAsUser: 0}}]}';
  for (const text of [
    `kind: ReplicaSet\nspec: {template: {spec: ${spec}}}\n`,
    `kind: ReplicationController\nspec: {template: {spec: ${spec}}}\n`,
    `kind: PodTemplate\ntemplate: {spec: ${spec}}\n`,
  ]) {
    const result = await scanTree(t, { 'k8s/a.yaml': text });
    for (const rule of [HOST_RULE, ESCALATION_RULE, ROOT_RULE]) assert.equal(byRule(result, rule).length, 1, `${rule} ${text}`);
  }
});

test('the container rules for Kubernetes read typed lists', async (t) => {
  const spec = '{hostNetwork: true, containers: [{name: a, securityContext: {allowPrivilegeEscalation: true, runAsUser: 0}}]}';
  const template = `{spec: {template: {spec: ${spec}}}}`;
  for (const [text, expected] of [
    [`kind: PodList\nitems:\n- kind: Pod\n  spec: ${spec}\n`, 1],
    // The items of a typed list are of its kind when they do not say one.
    [`kind: PodList\nitems:\n- spec: ${spec}\n- {spec: ${spec}}\n`, 2],
    [`{"kind": "DeploymentList", "items": [${template}]}\n`, 1],
    [`kind: CronJobList\nitems: [{spec: {jobTemplate: ${template}}}]\n`, 1],
    [`kind: PodTemplateList\nitems: [{template: {spec: ${spec}}}]\n`, 1],
    [`kind: DeploymentList\nitems: [{kind: Pod, spec: ${spec}}]\n`, 1],
    [`kind: List\nitems: [{kind: PodList, items: [{spec: ${spec}}]}, {kind: DeploymentList, items: [${template}]}]\n`, 2],
    [`kind: List\nitems: [{kind: NodeList, items: [{spec: ${spec}}]}]\n`, 0],
    [`kind: PodList\nitems: [${template}]\n`, 0],
    [`kind: List\nitems: [{spec: ${spec}}]\n`, 0],
    [`kind: NodeList\nitems: [{spec: ${spec}}]\n`, 0],
  ]) {
    const result = await scanTree(t, { 'k8s/a.yaml': text });
    for (const rule of [HOST_RULE, ESCALATION_RULE, ROOT_RULE]) assert.equal(byRule(result, rule).length, expected, `${rule} ${text}`);
  }
});

test('k8s/run-as-root-user requires container list items', async (t) => {
  for (const name of ['containers', 'initContainers', 'ephemeralContainers']) {
    assert.deepEqual(await rootFindings(t, `kind: Pod\nspec:\n  ${name}:\n    securityContext:\n      runAsUser: 0\n`), []);
    assert.deepEqual(await rootFindings(t, `kind: Pod\nspec: {${name}: {securityContext: {runAsUser: 0}}}\n`), []);
    assert.equal((await rootFindings(t, `kind: Pod\nspec:\n  ${name}:\n  - securityContext:\n      runAsUser: 0\n`)).length, 1);
  }
});

test('the container rules for Kubernetes read every YAML form', async (t) => {
  const context = 'x: &x {allowPrivilegeEscalation: yes, runAsNonRoot: no}\n';
  const forms = [
    `${context}kind: Pod\nspec:\n  containers:\n  - securityContext: *x\n`,
    `${context}kind: Pod\nspec:\n  containers:\n  - securityContext:\n      <<: *x\n`,
    '{"kind": "Pod", "spec": {"containers": [{"securityContext":\n  {"allowPrivilegeEscalation": true, "runAsUser": 0}}]}}\n',
    'kind: Pod\nspec:\n  containers: [\n    {securityContext: {"allowPrivilege\\x45scalation": true,\n      runAsUser: 0}}]\n',
  ];
  for (const text of forms) {
    assert.equal((await escalationFindings(t, text)).length, 1, text);
    assert.equal((await rootFindings(t, text)).length, 1, text);
  }
});

test('Kubernetes rules read settings after every Helm action form of the review', async (t) => {
  const forms = [
    [['{{- if .Values.sc }}{{- toYaml .Values.sc | nindent 6 }}{{- end }}']],
    [['{{- end }}{{- end }}']],
    [['{{ .a }}{{ .b }}']],
    [['{{- if .Values.p }}priorityClassName: {{ .Values.p }}{{- end }}']],
    [['{{- if eq .Values.k "}}" }}']],
    [[String.raw`{{- fail "a \"}} b" }}`]],
    [['{{/* a {{ x }} b */}}']],
    [['{{`{{ raw }}`}}']],
    [['# {{ old }}', '{{- if .Values.sc }}']],
  ];
  for (const [actions] of forms) {
    const text = [
      'kind: Deployment',
      'spec:',
      '  template:',
      '    spec:',
      ...actions.map((line) => `      ${line}`),
      '      hostNetwork: true',
      '      containers:',
      '        - name: a',
      '          securityContext:',
      '            privileged: true',
      '            runAsUser: 0',
      '            allowPrivilegeEscalation: true',
      '',
    ].join('\n');
    const result = await scanTree(t, { 'charts/a/templates/d.yaml': text });
    assert.deepEqual(result.diagnostics, [], actions[0]);
    const host = 4 + actions.length + 1;
    const lines = new Map();
    for (const finding of result.findings) {
      if (finding.ruleId.startsWith('k8s/')) lines.set(finding.ruleId, finding.line);
    }
    assert.deepEqual(Object.fromEntries(lines), {
      'k8s/allow-privilege-escalation': host + 6,
      'k8s/host-network-enabled': host,
      'k8s/privileged-container': host + 4,
      'k8s/run-as-root-user': host + 5,
    }, actions[0]);
  }
});

test('Kubernetes rules keep a Helm action inside a value readable', async (t) => {
  const text = [
    'kind: Deployment',
    'metadata:',
    '  labels:',
    '    name: {{ .Release.Name }}-x',
    '    image: "{{ .Values.r }}:{{ .Values.t }}"',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: a',
    '          securityContext:',
    '            runAsUser: 0',
    '',
  ].join('\n');
  const result = await scanTree(t, { 'charts/a/templates/d.yaml': text });
  assert.deepEqual(result.diagnostics, []);
  assert.deepEqual(byRule(result, 'k8s/run-as-root-user').map((finding) => finding.line), [12]);
});

test('Kubernetes rules diagnose a syntax error that remains after Helm masking', async (t) => {
  const text = [
    'kind: Pod',
    'metadata:',
    '  name: "unclosed',
    '{{- if .Values.x }}',
    'spec:',
    '  containers:',
    '  - name: a',
    '',
  ].join('\n');
  const result = await scanTree(t, { 'charts/a/templates/d.yaml': text });
  assert.ok(result.diagnostics.some((entry) => entry.code === 'yaml-syntax'));
});

test('Kubernetes rules give one yaml-syntax diagnostic for one broken manifest', async (t) => {
  const text = 'kind: Pod\nmetadata:\n  name: "unclosed\nspec:\n  containers:\n  - name: a\n';
  const result = await scanTree(t, { 'k8s/pod.yaml': text });
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'yaml-syntax').length, 1);
});

test('Kubernetes rules read a line with many Helm actions once', async (t) => {
  const start = 'kind: Pod\nspec:\n  hostNetwork: true\n  subdomain: ';
  const text = `${start}${'{{ .a }}b'.repeat(100_000)}\n`;
  const before = process.memoryUsage().rss;
  const result = await scanTree(t, { 'charts/a/templates/d.yaml': text });
  assert.deepEqual(byRule(result, 'k8s/host-network-enabled').map((finding) => finding.line), [3]);
  assert.ok(process.memoryUsage().rss - before < 1_000_000_000);
});

test('Kubernetes rules read on after a quote character inside a Helm action', async (t) => {
  const text = [
    'kind: Pod',
    'spec:',
    `  subdomain: {{ printf "%c" '"' }}`,
    '  {{- if .a }}{{ .b }}{{ end }}',
    '  hostNetwork: true',
    '',
  ].join('\n');
  const result = await scanTree(t, { 'charts/a/templates/d.yaml': text });
  assert.deepEqual(result.diagnostics, []);
  assert.deepEqual(byRule(result, 'k8s/host-network-enabled').map((finding) => finding.line), [5]);
});

const HOST_PATH_RULE = 'k8s/host-path-volume';

async function hostPathFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), HOST_PATH_RULE);
}

test('k8s/host-path-volume flags hostPath volumes in every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    const indent = '  '.repeat(keys.length);
    const lines = [
      `kind: ${kind}`,
      ...keys.map((key, depth) => `${'  '.repeat(depth)}${key}:`),
      `${indent}volumes:`,
      `${indent}- name: runtime`,
      `${indent}  hostPath:`,
      `${indent}    type: Socket`,
      `${indent}    path: /var/run/docker.sock`,
    ];
    const found = await hostPathFindings(t, `${lines.join('\n')}\n`);
    assert.equal(found.length, 1, kind);
    assert.equal(found[0].line, lines.length);
    assert.equal(found[0].column, indent.length + 5);
    assert.equal(found[0].severity, 'error');
    assert.equal(found[0].cwe, 'CWE-250');
    assert.match(found[0].message, /emptyDir/);
  }
});

test('k8s/host-path-volume reads flow collections, Lists and late kinds', async (t) => {
  const list = '  volumes: [{name: a, emptyDir: {}}, {name: b, hostPath: {path: /etc}}]';
  assert.deepEqual((await hostPathFindings(t, `spec:\n${list}\nkind: Pod\n`)).map((f) => [f.line, f.column]),
    [[2, list.indexOf('path: /etc') + 1]]);
  const spec = 'spec: {volumes: [{hostPath: {path: "/"}}, {hostPath: {path: /proc}}]}';
  assert.deepEqual((await hostPathFindings(t, `kind: Pod\n${spec}\n`)).map((f) => f.column),
    [spec.indexOf('path: "/"') + 1, spec.indexOf('path: /proc') + 1]);
  const text = `kind: List
items:
- kind: ConfigMap
  spec: {volumes: [{hostPath: {path: /}}]}
- kind: DaemonSet
  spec:
    template:
      spec:
        volumes:
        - hostPath: {path: /var/log}
          name: logs
        - hostPath:
{{- if .Values.root }}
            path: {{ .Values.root }}
{{- end }}
          name: root
`;
  assert.deepEqual((await hostPathFindings(t, text, 'charts/app/templates/agent.yaml')).map((f) => f.line), [10, 14]);
});

test('k8s/host-path-volume leaves other volumes and near misses clean', async (t) => {
  const text = `kind: Pod
spec:
  hostPath: {path: /etc}
  containers:
  - name: app
    env: [{name: hostPath, value: "path: /etc"}]
    volumeMounts:
    - {name: cache, mountPath: /var/run}
    command:
    - |
      volumes:
      - hostPath:
          path: /etc
  volumes:
  - name: cache
    emptyDir: {}
  - name: settings
    configMap: {name: settings, items: [{key: hostPath, path: hostPath}]}
  - name: data
    persistentVolumeClaim:
      claimName: hostPath
  - name: unset
    hostPath:
      path: null
  # - hostPath: {path: /}
---
kind: PersistentVolume
spec:
  hostPath: {path: /mnt/data}
`;
  assert.deepEqual(await hostPathFindings(t, text), []);
  const unsafe = 'kind: Pod\nspec: {volumes: [{hostPath: {path: /}}]}\n';
  assert.deepEqual(await hostPathFindings(t, unsafe, 'config/pod.yaml'), []);
  assert.equal((await hostPathFindings(t, `${unsafe}---\n`.repeat(105))).length, 100);
});

test('k8s/host-path-volume reads aliases, merge keys and flow over several lines', async (t) => {
  const text = `x-host: &host {path: /etc}
kind: Pod
spec:
  volumes:
  - {name: a,
     hostPath: {
       path: /proc}}
  - name: b
    hostPath: *host
  - name: c
    hostPath:
      <<: *host
      type: Directory
  - name: d
    hostPath:
      path:
`;
  assert.deepEqual((await hostPathFindings(t, text)).map((f) => f.line), [1, 7]);
});

test('k8s/host-path-volume reports a path from Helm on the next line', async (t) => {
  const text = `kind: Pod
spec:
  volumes:
  - name: root
    hostPath:
      path:
        {{/* paths, in order */}}{{ .Values.root }}
`;
  assert.deepEqual((await hostPathFindings(t, text, 'charts/app/templates/pod.yaml')).map((f) => f.line), [6]);
});

const CAPABILITIES_RULE = 'k8s/dangerous-linux-capabilities';

async function capabilityFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), CAPABILITIES_RULE);
}

test('k8s/dangerous-linux-capabilities flags added capabilities in every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    const indent = '  '.repeat(keys.length);
    for (const container of ['containers', 'initContainers', 'ephemeralContainers']) {
      const lines = [
        `kind: ${kind}`,
        ...keys.map((key, depth) => `${'  '.repeat(depth)}${key}:`),
        `${indent}${container}:`,
        `${indent}- name: app`,
        `${indent}  securityContext:`,
        `${indent}    capabilities:`,
        `${indent}      add:`,
        `${indent}      - NET_BIND_SERVICE`,
        `${indent}      - SYS_ADMIN`,
      ];
      const found = await capabilityFindings(t, `${lines.join('\n')}\n`);
      assert.equal(found.length, 1, `${kind}/${container}`);
      assert.equal(found[0].line, lines.length);
      assert.equal(found[0].column, indent.length + 9);
      assert.equal(found[0].severity, 'error');
      assert.equal(found[0].cwe, 'CWE-250');
      assert.match(found[0].message, /adds the SYS_ADMIN capability/);
    }
  }
});

test('k8s/dangerous-linux-capabilities reads each name and spelling', async (t) => {
  for (const value of ['ALL', 'all', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_OVERRIDE', 'CAP_SYS_ADMIN', '"NET_ADMIN"', "'ALL'", '&cap SYS_ADMIN', '!!str ALL']) {
    const head = 'kind: Pod\nspec:\n  containers:\n  - securityContext:\n      capabilities:\n        add:';
    assert.equal((await capabilityFindings(t, `${head}\n          - ${value} # why\n`)).length, 1, value);
    assert.equal((await capabilityFindings(t, `${head} [CHOWN, ${value}]\n`)).length, 1, value);
  }
});

test('k8s/dangerous-linux-capabilities reads flow collections, Lists and late kinds', async (t) => {
  const nested = 'spec: {containers: [{name: a, securityContext: {capabilities: {drop: [ALL], add: [SYS_PTRACE, CHOWN, NET_ADMIN]}}}]}';
  assert.deepEqual((await capabilityFindings(t, `${nested}\nkind: Pod\n`)).map((f) => [f.line, f.column]),
    [[1, nested.indexOf('SYS_PTRACE') + 1], [1, nested.indexOf('NET_ADMIN') + 1]]);
  const text = `kind: List
items:
- kind: ConfigMap
  spec: {containers: [{securityContext: {capabilities: {add: [ALL]}}}]}
- kind: Pod
  spec:
    containers:
    - securityContext:
        capabilities:
          add:
{{- if .Values.debug }}
          - SYS_PTRACE
{{- end }}
`;
  assert.deepEqual((await capabilityFindings(t, text, 'charts/app/templates/pod.yaml')).map((f) => f.line), [12]);
});

test('k8s/dangerous-linux-capabilities leaves dropped, narrow and unrelated names clean', async (t) => {
  const text = `kind: Pod
spec:
  add: [ALL]
  securityContext: {capabilities: {add: [SYS_ADMIN]}}
  containers:
  - name: SYS_ADMIN
    args: [--cap-add, SYS_ADMIN]
    env: [{name: ALL, value: "add: [ALL]"}]
    command:
    - |
      capabilities:
        add:
        - ALL
    securityContext:
      capabilities:
        drop:
        - ALL
        add:
        - NET_BIND_SERVICE
        - SYS_ADMINISTRATOR
        # - SYS_ADMIN
  - securityContext: {capabilities: {drop: [ALL, SYS_ADMIN], add: [CHOWN]}}
  - securityContext: {capabilities: {add: []}}
`;
  assert.deepEqual(await capabilityFindings(t, text), []);
  const unsafe = 'kind: Pod\nspec: {containers: [{securityContext: {capabilities: {add: [ALL]}}}]}\n';
  assert.deepEqual(await capabilityFindings(t, unsafe, 'config/pod.yaml'), []);
  assert.equal((await capabilityFindings(t, `${unsafe}---\n`.repeat(105))).length, 100);
});

test('k8s/dangerous-linux-capabilities reads aliases and flow over several lines', async (t) => {
  const text = `kind: Pod
spec:
  containers:
  - name: a
    securityContext: &strong
      capabilities: {add: [
        NET_ADMIN,
        CHOWN]}
  - name: b
    securityContext: *strong
  - name: c
    securityContext:
      capabilities:
        add:
        - {{ .Values.capability }}
`;
  assert.deepEqual((await capabilityFindings(t, text)).map((f) => f.line), [7]);
});

test('k8s/seccomp-profile-unconfined flags pod and container security contexts', async (t) => {
  const result = await scanTree(t, {
    'k8s/workloads.yaml': [
      'kind: Pod',
      'spec:',
      '  securityContext:',
      '    seccompProfile: &profile {type: Unconfined}',
      '  containers:',
      '    - securityContext: {seccompProfile: *profile}',
      '  initContainers:',
      '    - securityContext: {seccompProfile: {type: "Unconfined"}}',
      '  ephemeralContainers:',
      '    - securityContext: {seccompProfile: {type: Unconfined}}',
      '---',
      'kind: CronJob',
      'spec:',
      '  jobTemplate:',
      '    spec:',
      '      template:',
      '        spec:',
      '          securityContext:',
      '            seccompProfile:',
      '              type: Unconfined',
      '',
    ].join('\n'),
  });
  const findings = byRule(result, 'k8s/seccomp-profile-unconfined');
  assert.deepEqual(findings.map((finding) => finding.line), [4, 8, 10, 20]);
});

test('k8s/seccomp-profile-unconfined keeps confined, omitted and misplaced profiles clean', async (t) => {
  const result = await scanTree(t, {
    'k8s/pod.yaml': [
      'kind: Pod',
      'metadata: {seccompProfile: {type: Unconfined}}',
      'spec:',
      '  securityContext: {seccompProfile: {type: RuntimeDefault}}',
      '  containers:',
      '    - securityContext: {seccompProfile: {type: Localhost, localhostProfile: app.json}}',
      '    - securityContext: {runAsNonRoot: true}',
      '    - securityContext: {seccompProfile: {type: unconfined}}',
      '',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'k8s/seccomp-profile-unconfined'), []);
});

test('the volume, capability and procMount rules read every kind with a pod template and typed lists', async (t) => {
  const spec = '{volumes: [{hostPath: {path: /}}], containers: [{securityContext: {procMount: Unmasked, capabilities: {add: [ALL]}}}]}';
  for (const text of [
    `kind: ReplicaSet\nspec: {template: {spec: ${spec}}}\n`,
    `kind: ReplicationController\nspec: {template: {spec: ${spec}}}\n`,
    `kind: PodTemplate\ntemplate: {spec: ${spec}}\n`,
    `kind: PodList\nitems: [{spec: ${spec}}]\n`,
  ]) {
    assert.equal((await hostPathFindings(t, text)).length, 1, text);
    assert.equal((await capabilityFindings(t, text)).length, 1, text);
    assert.equal(byRule(await scanTree(t, { 'k8s/a.yaml': text }), 'k8s/proc-mount-unmasked').length, 1, text);
  }
});

test('k8s/proc-mount-unmasked flags containers, initContainers and ephemeralContainers with Unmasked', async (t) => {
  const text = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      initContainers:
      - name: init
        securityContext:
          procMount: Unmasked
      ephemeralContainers:
      - name: debug
        securityContext:
          procMount: "unmasked"
      containers:
      - name: app
        securityContext:
          procMount: Unmasked
`;
  const result = await scanTree(t, { 'deploy/web.yaml': text });
  const found = byRule(result, 'k8s/proc-mount-unmasked');
  assert.equal(found.length, 3);
  assert.deepEqual(found.map((f) => f.line), [11, 15, 19]);
  assert.equal(found[0].severity, 'error');
  assert.match(found[0].message, /procMount: Unmasked/);
});

test('k8s/proc-mount-unmasked keeps Default, comments, annotations and non-k8s files clean', async (t) => {
  const text = `apiVersion: v1
kind: Pod
metadata:
  name: safe
  annotations:
    note: "procMount: Unmasked"
spec:
  containers:
  - name: app
    # procMount: Unmasked
    securityContext:
      procMount: Default
`;
  const k8sResult = await scanTree(t, { 'k8s/safe.yaml': text });
  assert.equal(byRule(k8sResult, 'k8s/proc-mount-unmasked').length, 0);

  const nonK8s = await scanTree(t, {
    'config/pod.yaml': 'kind: Pod\nspec:\n  containers:\n  - name: app\n    securityContext:\n      procMount: Unmasked\n',
  });
  assert.equal(byRule(nonK8s, 'k8s/proc-mount-unmasked').length, 0);
});

const AUTOMOUNT_RULE = 'k8s/automount-service-account-token';

async function automountFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), AUTOMOUNT_RULE);
}

test('k8s/automount-service-account-token flags the pod spec of every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    const indent = '  '.repeat(keys.length);
    const lines = [
      `kind: ${kind}`,
      ...keys.map((key, depth) => `${'  '.repeat(depth)}${key}:`),
      `${indent}automountServiceAccountToken: true`,
    ];
    const found = await automountFindings(t, `${lines.join('\n')}\n`);
    assert.equal(found.length, 1, kind);
    assert.equal(found[0].line, lines.length);
    assert.equal(found[0].column, indent.length + 1);
    assert.equal(found[0].severity, 'warning');
    assert.equal(found[0].cwe, 'CWE-250');
    assert.match(found[0].message, /automountServiceAccountToken: true/);
  }
});

test('k8s/automount-service-account-token reads Lists and Helm templates', async (t) => {
  const text = `kind: List
items:
- kind: Pod
  spec: {automountServiceAccountToken: true}
- kind: Deployment
  spec:
    template:
      spec:
{{- if .Values.api }}
        automountServiceAccountToken: true
{{- end }}
        containers: []
`;
  assert.deepEqual((await automountFindings(t, text, 'charts/app/templates/web.yaml')).map((f) => f.line), [4, 10]);
});

test('k8s/automount-service-account-token leaves false and near misses clean', async (t) => {
  const text = `kind: Pod
metadata:
  annotations: {note: "automountServiceAccountToken: true"}
spec:
  # automountServiceAccountToken: true
  automountServiceAccountToken: false
  containers:
  - name: app
    env: [{name: automountServiceAccountToken, value: "true"}]
---
kind: Pod
spec:
  containers: [{name: app}]
---
kind: Pod
spec: {automountServiceAccountToken: "true"}
---
kind: ServiceAccount
automountServiceAccountToken: true
`;
  assert.deepEqual(await automountFindings(t, text), []);
  assert.deepEqual(await automountFindings(t, 'kind: Pod\nspec: {automountServiceAccountToken: true}\n', 'config/pod.yaml'), []);
});

async function apparmorFindings(t, text, file = 'k8s/app.yaml') {
  const result = await scanTree(t, { [file]: text });
  return result.findings.filter((f) => f.ruleId === 'k8s/apparmor-profile-unconfined');
}

test('k8s/apparmor-profile-unconfined flags pod-level, container-level, and legacy annotation unconfined profiles', async (t) => {
  const workloads = [
    ['Pod', `kind: Pod
metadata:
  name: web
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  securityContext:
    appArmorProfile:
      type: Unconfined
  containers:
  - name: app
    securityContext:
      appArmorProfile:
        type: Unconfined
`],
    ['Deployment', `kind: Deployment
spec:
  template:
    metadata:
      annotations:
        container.apparmor.security.beta.kubernetes.io/app: unconfined
    spec:
      containers:
      - name: app
        securityContext:
          appArmorProfile:
            type: Unconfined
`],
    ['StatefulSet', `kind: StatefulSet
spec:
  template:
    spec:
      securityContext:
        appArmorProfile:
          type: Unconfined
      containers: [{name: db}]
`],
    ['DaemonSet', `kind: DaemonSet
spec:
  template:
    spec:
      initContainers:
      - name: init
        securityContext:
          appArmorProfile:
            type: Unconfined
      containers: [{name: agent}]
`],
    ['Job', `kind: Job
spec:
  template:
    spec:
      containers:
      - name: worker
        securityContext:
          appArmorProfile:
            type: Unconfined
`],
    ['CronJob', `kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        metadata:
          annotations:
            container.apparmor.security.beta.kubernetes.io/job: unconfined
        spec:
          containers: [{name: job}]
`],
  ];

  const expectedCounts = { Pod: 3, Deployment: 2, StatefulSet: 1, DaemonSet: 1, Job: 1, CronJob: 1 };
  for (const [kind, text] of workloads) {
    const found = await apparmorFindings(t, text);
    assert.equal(found.length, expectedCounts[kind], kind);
    for (const f of found) {
      assert.equal(f.severity, 'error');
      assert.equal(f.cwe, 'CWE-250');
    }
  }
});

test('k8s/apparmor-profile-unconfined leaves RuntimeDefault, Localhost, and runtime/default clean', async (t) => {
  const clean = `kind: Pod
metadata:
  name: safe
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: runtime/default
    other.annotation/key: unconfined
spec:
  securityContext:
    appArmorProfile:
      type: RuntimeDefault
  containers:
  - name: app
    securityContext:
      appArmorProfile:
        type: Localhost
        localhostProfile: profiles/audit
`;
  assert.deepEqual(await apparmorFindings(t, clean), []);
  assert.deepEqual(await apparmorFindings(t, 'kind: Pod\nspec: {securityContext: {appArmorProfile: {type: Unconfined}}}\n', 'config/pod.yaml'), []);
});

test('k8s/apparmor-profile-unconfined follows merge keys to an annotation', async (t) => {
  const name = 'container.apparmor.security.beta.kubernetes.io/app';
  const merged = `kind: Pod
metadata:
  annotations:
    <<: &base
      ${name}: unconfined
    team: web
spec:
  containers: [{name: app}]
`;
  assert.deepEqual((await apparmorFindings(t, merged)).map((f) => f.line), [5]);
  const replaced = merged.replace('team: web', `${name}: runtime/default`);
  assert.deepEqual(await apparmorFindings(t, replaced), []);
  const first = `x-safe: &safe\n  ${name}: runtime/default\nx-open: &open\n  ${name}: unconfined\n`;
  const pod = (merges) => `${first}kind: Pod\nmetadata:\n  annotations:\n    <<: [${merges}]\nspec:\n  containers: [{name: app}]\n`;
  assert.deepEqual(await apparmorFindings(t, pod('*safe, *open')), []);
  assert.deepEqual((await apparmorFindings(t, pod('*open, *safe'))).map((f) => f.line), [4]);
});

test('k8s/apparmor-profile-unconfined leaves annotations alone that Kubernetes does not read', async (t) => {
  const text = `kind: Deployment
metadata:
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  template:
    spec:
      containers: [{name: app}]
`;
  assert.deepEqual(await apparmorFindings(t, text), []);
});

test('k8s/apparmor-profile-unconfined reads the annotations of every pod that shares a spec', async (t) => {
  const pod = (name, value) => `  - {kind: Pod, metadata: {annotations: {container.apparmor.security.beta.kubernetes.io/${name}: ${value}}}, spec: *spec}`;
  const text = ['x-spec: &spec {containers: []}', 'kind: List', 'items:', pod('a', 'runtime/default'), pod('b', 'unconfined'), pod('c', 'unconfined'), ''].join('\n');
  assert.deepEqual((await apparmorFindings(t, text)).map((f) => f.line), [5, 6]);
});

test('k8s/apparmor-profile-unconfined reads settings from many shared mappings once', async (t) => {
  // Every pod merges the same 800 mappings, and each of them has annotations of its own.
  const name = 'container.apparmor.security.beta.kubernetes.io';
  const base = Array.from({ length: 800 }, (_, i) => `  - &m${i} {annotations: {<<: *all, note: "${i}"}}`);
  const pods = Array.from({ length: 1000 }, (_, i) => `  - {kind: Pod, metadata: {<<: *merged, name: p${i}}, spec: {containers: []}}`);
  const text = [
    'x-all: &all', ...Array.from({ length: 1000 }, (_, i) => `  ${name}/c${i}: ${i === 999 ? 'unconfined' : 'runtime/default'}`),
    'x-base:', ...base, `x-merged: &merged {<<: [${base.map((_, i) => `*m${i}`).join(', ')}]}`,
    'kind: List', 'items:', ...pods,
    '  - {kind: Pod, spec: {securityContext: {appArmorProfile: {type: Unconfined}}}}', '',
  ].join('\n');
  const { findings, diagnostics } = await scanTree(t, { 'k8s/app.yaml': text });
  const lines = findings.filter((f) => f.ruleId === 'k8s/apparmor-profile-unconfined').map((f) => f.line);
  assert.deepEqual(lines, [1001, text.split('\n').length - 1]);
  assert.deepEqual(diagnostics.filter((d) => d.code === 'yaml-work-limit'), []);
});

test('k8s/apparmor-profile-unconfined reads many annotations in many pods to the end', async (t) => {
  const names = Array.from({ length: 3000 }, (_, i) => `container.apparmor.security.beta.kubernetes.io/c${i}`);
  const base = `x-base: &base\n${names.map((name) => `  ${name}: runtime/default\n`).join('')}kind: List\nitems:\n`;
  const pod = (annotations) => `- {kind: Pod, metadata: {annotations: ${annotations}}, spec: {containers: [{name: app}]}}\n`;
  const start = performance.now();
  const result = await scanTree(t, { 'k8s/app.yaml': base + pod('{<<: *base}').repeat(1000) + pod(`{"${names[0]}": unconfined}`) });
  assert.equal(result.findings.filter((f) => f.ruleId === 'k8s/apparmor-profile-unconfined').length, 1);
  assert.ok(performance.now() - start < 5000);
});

const WRITABLE_ROOT_RULE = 'k8s/writable-root-filesystem';

async function writableRootFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), WRITABLE_ROOT_RULE);
}

test('k8s/writable-root-filesystem flags every container list in every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    for (const container of ['containers', 'initContainers', 'ephemeralContainers']) {
      const indent = '  '.repeat(keys.length);
      const lines = [
        `kind: ${kind}`, ...keys.map((key, index) => `${'  '.repeat(index)}${key}:`),
        `${indent}${container}:`, `${indent}- name: app`, `${indent}  securityContext:`,
        `${indent}    readOnlyRootFilesystem: false # temporary`,
      ];
      const found = await writableRootFindings(t, `${lines.join('\n')}\n`);
      assert.deepEqual(found.map((f) => [f.line, f.column]), [[lines.length, indent.length + 5]], `${kind}/${container}`);
      assert.equal(found[0].severity, 'warning');
      assert.equal(found[0].cwe, 'CWE-732');
      assert.match(found[0].message, /readOnlyRootFilesystem: false/);
    }
  }
});

test('k8s/writable-root-filesystem reads flow, Lists, anchors, merge keys and CRLF', async (t) => {
  const flow = 'items: [{kind: Pod, spec: {containers: [{securityContext: {"readOnlyRootFilesystem": False}}]}}]';
  assert.deepEqual((await writableRootFindings(t, `kind: List\n${flow}\n`)).map((f) => [f.line, f.column]),
    [[2, flow.indexOf('"readOnly') + 1]]);
  const shared = [
    'kind: Pod', 'spec:', '  containers:', '  - securityContext: &shared', '      readOnlyRootFilesystem: false',
    '  - securityContext: *shared', '  - securityContext: {<<: *shared, readOnlyRootFilesystem: true}',
    '  - securityContext: {<<: *shared, runAsNonRoot: true}', '',
  ];
  for (const newline of ['\n', '\r\n']) {
    assert.deepEqual((await writableRootFindings(t, shared.join(newline))).map((f) => f.line), [5]);
  }
  const helm = pod(['      securityContext:', '        {{- if .Values.debug }}', '        readOnlyRootFilesystem: false', '        {{- end }}']);
  assert.equal((await writableRootFindings(t, helm, 'charts/app/templates/pod.yaml')).length, 1);
});

test('k8s/writable-root-filesystem leaves read-only, unset and unrelated settings clean', async (t) => {
  for (const value of ['true', '"false"', '!!str false', '{{ .Values.readOnly }}', '']) {
    assert.deepEqual(await writableRootFindings(t, pod([
      '      securityContext:', `        readOnlyRootFilesystem: ${value}`, '        # readOnlyRootFilesystem: false',
    ])), [], value);
  }
  assert.deepEqual(await writableRootFindings(t, pod(['      image: app:1.0.0'])), []);
  // The setting exists only on containers, not on the pod or beside the context.
  assert.deepEqual(await writableRootFindings(t, pod([
    '      readOnlyRootFilesystem: false', '      args:', '      - "readOnlyRootFilesystem: false"',
    '  securityContext:', '    readOnlyRootFilesystem: false',
  ])), []);
  const finding = pod(['      securityContext: {readOnlyRootFilesystem: false}']);
  assert.deepEqual(await writableRootFindings(t, finding.replace('kind: Pod', 'kind: ConfigMap')), []);
  assert.deepEqual(await writableRootFindings(t, finding, 'config/pod.yaml'), []);
  assert.equal((await writableRootFindings(t, Array(105).fill(finding).join('---\n'))).length, 100);
});

const HOST_PORT_RULE = 'k8s/host-port-exposed';

async function hostPortFindings(t, text, file = 'k8s/workload.yaml') {
  return byRule(await scanTree(t, { [file]: text }), HOST_PORT_RULE);
}

test('k8s/host-port-exposed flags every container list in every workload', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'ReplicaSet', 'Job', 'CronJob']) {
    const keys = kind === 'Pod' ? ['spec'] : kind === 'CronJob'
      ? ['spec', 'jobTemplate', 'spec', 'template', 'spec'] : ['spec', 'template', 'spec'];
    for (const container of ['containers', 'initContainers', 'ephemeralContainers']) {
      const indent = '  '.repeat(keys.length);
      const lines = [
        `kind: ${kind}`, ...keys.map((key, index) => `${'  '.repeat(index)}${key}:`),
        `${indent}${container}:`, `${indent}- name: app`, `${indent}  ports:`,
        `${indent}  - containerPort: 80`, `${indent}    hostPort: 8080 # temporary`,
      ];
      const found = await hostPortFindings(t, `${lines.join('\n')}\n`);
      assert.deepEqual(found.map((f) => [f.line, f.column]), [[lines.length, indent.length + 5]], `${kind}/${container}`);
      assert.equal(found[0].severity, 'warning');
      assert.equal(found[0].cwe, 'CWE-668');
      assert.match(found[0].message, /hostPort/);
    }
  }
});

test('k8s/host-port-exposed reads each port, flow, Lists, anchors, merge keys and CRLF', async (t) => {
  const flow = 'items: [{kind: Pod, spec: {containers: [{ports: [{hostPort: 80}, {containerPort: 1}, {"hostPort": 443}]}]}}]';
  assert.deepEqual((await hostPortFindings(t, `kind: List\n${flow}\n`)).map((f) => [f.line, f.column]),
    [[2, flow.indexOf('hostPort') + 1], [2, flow.indexOf('"hostPort"') + 1]]);
  const shared = [
    'kind: Pod', 'spec:', '  containers:', '  - ports: &ports', '    - &port', '      hostPort: 80',
    '  - ports: *ports', '  - ports:', '    - {<<: *port, hostPort: 0}', '    - {<<: *port, protocol: UDP}',
    '---', 'kind: Pod', 'spec:', '  containers:', '  - ports: [{hostPort: 81}]', '',
  ];
  for (const newline of ['\n', '\r\n']) {
    assert.deepEqual((await hostPortFindings(t, shared.join(newline))).map((f) => f.line), [6, 15]);
  }
  for (const value of ['+80', '0x50', '0o120', '0b1010000', '8_080', '80.0', '!!int "80"']) {
    assert.equal((await hostPortFindings(t, pod(['      ports:', `      - hostPort: ${value}`]))).length, 1, value);
  }
});

test('k8s/host-port-exposed leaves zero, unset and unrelated ports clean', async (t) => {
  for (const value of ['0', '0x0', '0.0', '-1', '"80"', '!!str 80', 'http', '{{ .Values.port }}', '']) {
    assert.deepEqual(await hostPortFindings(t, pod([
      '      ports:', '      - containerPort: 80', `        hostPort: ${value}`, '        # hostPort: 80',
    ])), [], value);
  }
  assert.deepEqual(await hostPortFindings(t, pod([
    '      hostPort: 80', '      args: ["hostPort: 80"]', '      ports: {hostPort: 80}',
    '      livenessProbe: {httpGet: {port: 80, hostPort: 80}}', '  ports:', '  - hostPort: 80',
  ])), []);
  const finding = pod(['      ports: [{hostPort: 80}]']);
  assert.deepEqual(await hostPortFindings(t, finding.replace('kind: Pod', 'kind: Service')), []);
  assert.deepEqual(await hostPortFindings(t, finding, 'config/pod.yaml'), []);
  assert.equal((await hostPortFindings(t, Array(105).fill(finding).join('---\n'))).length, 100);
});

test('Kubernetes merge lists take the first effective value for each key', async (t) => {
  const text = [
    'kind: Pod',
    'spec:',
    '  <<:',
    '    - <<: {hostNetwork: false}',
    '    - {hostNetwork: true, hostPID: true}',
    '---',
    'kind: Pod',
    'spec:',
    '  <<:',
    '    - {hostNetwork: true}',
    '    - {hostNetwork: false}',
  ].join('\r\n');
  assert.deepEqual(await hostPositions(t, text), [[5, 27], [10, 8]]);
});

test('nested annotation merges take precedence over later mappings', async (t) => {
  const name = 'container.apparmor.security.beta.kubernetes.io/app';
  const text = [
    'kind: Pod',
    'metadata:',
    '  annotations:',
    '    <<:',
    '      - <<: {' + name + ': runtime/default}',
    '      - {' + name + ': unconfined}',
    'spec: {containers: [{name: app}]}',
  ].join('\n');
  assert.deepEqual(await apparmorFindings(t, text), []);
});

test('the last of several merge keys wins in pod annotations', async (t) => {
  const name = 'container.apparmor.security.beta.kubernetes.io/app';
  const pod = (...profiles) =>
    ['kind: Pod', 'metadata:', '  annotations:', ...profiles.map((profile) => `    <<: ${profile}`), 'spec: {containers: [{name: app}]}'].join('\n');
  const open = `{${name}: unconfined}`;
  const closed = `{${name}: runtime/default}`;
  assert.equal((await apparmorFindings(t, pod(closed, open))).length, 1);
  assert.equal((await apparmorFindings(t, pod(`{<<: ${closed}}`, open))).length, 1);
  assert.deepEqual(await apparmorFindings(t, pod(open, closed)), []);
});

test('the last of several merge keys in one Kubernetes mapping wins', async (t) => {
  const pod = (first, second) => ['kind: Pod', 'spec:', `  <<: {hostNetwork: ${first}}`, `  <<: {hostNetwork: ${second}}`];
  const text = [...pod(false, true), '---', ...pod(true, false)].join('\n');
  assert.deepEqual(await hostPositions(t, text), [[4, 8]]);
});
