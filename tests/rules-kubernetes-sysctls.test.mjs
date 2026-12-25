import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'k8s/unsafe-sysctls';
const SAFE = [
  'kernel.shm_rmid_forced', 'net.ipv4.ip_local_port_range',
  'net.ipv4.tcp_syncookies', 'net.ipv4.ping_group_range',
  'net.ipv4.ip_unprivileged_port_start', 'net.ipv4.ip_local_reserved_ports',
  'net.ipv4.tcp_keepalive_time', 'net.ipv4.tcp_fin_timeout',
  'net.ipv4.tcp_keepalive_intvl', 'net.ipv4.tcp_keepalive_probes',
  'net.ipv4.tcp_rmem', 'net.ipv4.tcp_wmem',
  'net.ipv4.tcp_slow_start_after_idle', 'net.ipv4.tcp_notsent_lowat',
];
const pod = (names) => `kind: Pod\nspec:\n  securityContext:\n    sysctls:\n${names.map((name) => `    - name: ${name}\n      value: "1"`).join('\n')}\n`;
const findings = async (t, text, path = 'k8s/pod.yaml') => byRule(await scanTree(t, { [path]: text }), RULE);

test('unsafe sysctls report each name with useful positions and metadata', async (t) => {
  const result = await findings(t, pod(['kernel.shmmax', 'kernel.msgmax', 'net.core.somaxconn', 'vm.overcommit_memory']));
  assert.deepEqual(result.map((f) => [f.line, f.column]), [[5, 7], [7, 7], [9, 7], [11, 7]]);
  assert.equal(result[0].cwe, 'CWE-250');
  assert.equal(result[0].severity, 'error');
  assert.match(result[0].message, /kernel.shmmax.*Remove/);
});

test('unsafe sysctls check every workload through the real engine', async (t) => {
  for (const kind of ['Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob']) {
    const spec = { securityContext: { sysctls: [{ name: 'kernel.shmmax', value: '1' }] } };
    const outer = kind === 'Pod' ? spec : kind === 'CronJob'
      ? { jobTemplate: { spec: { template: { spec } } } } : { template: { spec } };
    const text = JSON.stringify({ kind, spec: outer });
    assert.equal((await findings(t, text)).length, 1, kind);
  }
});

test('unsafe sysctls accept all fourteen documented safe names and slash spellings', async (t) => {
  assert.deepEqual(await findings(t, pod([...SAFE, ...SAFE.map((name) => name.replaceAll('.', '/'))])), []);
  assert.deepEqual(await findings(t, 'kind: Pod\nspec: {securityContext: {}}\n'), []);
  assert.deepEqual(await findings(t, pod([])), []);
});

test('unsafe sysctls ignore disconnected settings, containers, unsupported kinds and strings', async (t) => {
  const text = `kind: Pod
metadata:
  annotations:
    example: 'securityContext: {sysctls: [{name: kernel.shmmax}]}'
unused: {securityContext: {sysctls: [{name: kernel.shmmax}]}}
spec:
  # securityContext: {sysctls: [{name: kernel.shmmax}]}
  containers:
  - name: app
    securityContext: {sysctls: [{name: kernel.shmmax}]}
  securityContext:
    sysctls: 'name: kernel.shmmax'
---
kind: ConfigMap
spec: {securityContext: {sysctls: [{name: kernel.shmmax}]}}
`;
  assert.deepEqual(await findings(t, text), []);
  assert.deepEqual(await findings(t, pod(['kernel.shmmax']), 'config/example.yaml'), []);
});

test('unsafe sysctls keep similar unsafe names and slash names outside the allowlist', async (t) => {
  assert.equal((await findings(t, pod(['net/ipv4/tcp_syncookies_extra', 'kernel/shmmax', 'NET.ipv4.tcp_syncookies', 'net.ipv4.tcp_syncookies.extra', 'net/ipv4.tcp_syncookies', 'net.ipv4/tcp_syncookies']))).length, 6);
});

test('unsafe sysctls follow flow maps, aliases, merges and typed lists once per source name', async (t) => {
  const text = `kind: List
items:
- kind: Pod
  defaults: &context
    sysctls: &sysctls
    - &entry {name: 'kernel.shmmax', value: '1'}
  spec:
    securityContext: {<<: *context}
- kind: PodList
  items:
  - spec: {securityContext: {sysctls: *sysctls}}
---
kind: Pod
spec: {securityContext: {sysctls: [{name: kernel.msgmax, value: '1'}]}}
`;
  const result = await findings(t, text);
  assert.equal(result.length, 2);
  assert.deepEqual(result.map((f) => f.line), [6, 14]);
});

test('unsafe sysctls handle block scalars and malformed non-scalar entries', async (t) => {
  const text = `kind: Pod
spec:
  securityContext:
    sysctls:
    - name: >-
        kernel.shmmax
      value: '1'
    - name: [kernel.msgmax]
    - name: {value: kernel.msgmax}
    - value: kernel.msgmax
    - kernel.msgmax
`;
  assert.equal((await findings(t, text)).length, 1);
});

test('unsafe sysctls cap findings deterministically and diagnose the cap', async (t) => {
  const text = pod(Array.from({ length: 105 }, (_, i) => `kernel.unsafe_${i}`));
  const result = await scanTree(t, { 'k8s/pod.yaml': text });
  const matching = byRule(result, RULE);
  assert.equal(matching.length, 100);
  assert.deepEqual(matching, await findings(t, text));
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

test('unsafe sysctls leave out a name that a Helm template fills in', async (t) => {
  const chart = (names) => findings(t, pod(names), 'charts/app/templates/pod.yaml');
  assert.deepEqual(await chart(['"{{ .Values.sysctl.name }}"', '{{ .Values.sysctl.name }}', 'net.ipv4.{{ .Values.key }}', '{{ .Values.group }}.shmmax', "'{{ $name }}'"]), []);
  assert.deepEqual((await chart(['"{{ .Values.sysctl.name }}"', 'kernel.shmmax'])).map((f) => f.line), [7]);
});
