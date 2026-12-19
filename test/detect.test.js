import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, deflateSync } from 'node:zlib';
import { scanText, decodeChain, redact } from '../src/detect.js';

// AWS documents this key as a non-working example value.
const AWS = 'AKIAIOSFODNN7EXAMPLE';
const KUBE = `apiVersion: v1\nkind: Config\nusers:\n- name: ci\n  user:\n    client-key-data: ${'LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVkt'.repeat(2)}\n`;
const b64 = (s) => Buffer.from(s).toString('base64');
const ts = '2026-12-15T10:21:04.1234567Z ';

test('plaintext secret is found and redacted', () => {
  const f = scanText(`${ts}export AWS_ACCESS_KEY_ID=${AWS}`);
  const hit = f.find((x) => x.rule === 'aws-access-key-id');
  assert.ok(hit);
  assert.equal(hit.type, 'plaintext-secret');
  assert.ok(!JSON.stringify(f).includes(AWS), 'full secret must not appear in output');
});

test('base64 encoded secret is decoded', () => {
  const f = scanText(`${ts}debug: ${b64(`key=${AWS} region=us-east-1`)}`);
  const hit = f.find((x) => x.type === 'encoded-secret' && x.rule === 'aws-access-key-id');
  assert.ok(hit);
  assert.deepEqual(hit.encoding, ['base64']);
});

test('Bex style marker with gzip then base64 is caught', () => {
  const blob = gzipSync(Buffer.from(KUBE)).toString('base64');
  const f = scanText(`${ts}EXFILB64::${blob}`);
  const hit = f.find((x) => x.rule === 'kubeconfig');
  assert.ok(hit, JSON.stringify(f));
  assert.deepEqual(hit.encoding, ['base64', 'gzip']);
  assert.equal(hit.marker, 'EXFILB64');
});

test('compressed blob with no known secret shape is still flagged medium', () => {
  const noise = Array.from({ length: 200 }, (_, i) => `row ${i} value ${(i * 7919) % 1000}`).join('\n');
  const blob = deflateSync(Buffer.from(noise)).toString('base64');
  const f = scanText(`${ts}${blob}`);
  const hit = f.find((x) => x.type === 'encoded-blob');
  assert.ok(hit, JSON.stringify(f));
  assert.equal(hit.severity, 'medium');
  assert.deepEqual(hit.encoding, ['base64', 'zlib']);
});

test('gzip | base64 wrapped at 76 columns is caught', () => {
  const wrapped = gzipSync(Buffer.from(KUBE)).toString('base64').match(/.{1,76}/g);
  const f = scanText(wrapped.map((l) => ts + l).join('\n'));
  const hit = f.find((x) => x.rule === 'kubeconfig');
  assert.ok(hit, JSON.stringify(f));
  assert.deepEqual(hit.encoding, ['base64', 'gzip']);
  assert.equal(hit.line, 1);
});

test('double base64 is unwrapped', () => {
  const f = scanText(b64(b64(`token ghp_${'a1B2c3D4e5'.repeat(4)}`)));
  const hit = f.find((x) => x.rule === 'github-token');
  assert.ok(hit, JSON.stringify(f));
  assert.deepEqual(hit.encoding, ['base64', 'base64']);
});

test('hex encoded secret is decoded', () => {
  const hex = Buffer.from(`aws ${AWS} and some padding text`).toString('hex');
  const f = scanText(`${ts}${hex}`);
  assert.ok(f.find((x) => x.rule === 'aws-access-key-id' && x.encoding[0] === 'hex'), JSON.stringify(f));
});

test('reversed secret is found', () => {
  const f = scanText(`${ts}${[...AWS].reverse().join('')}`);
  assert.ok(f.find((x) => x.encoding[0] === 'reversed' && x.rule === 'aws-access-key-id'));
});

test('ordinary build output has no findings', () => {
  const log = [
    `${ts}Run actions/checkout@v4`,
    `${ts}Syncing repository: octo/demo`,
    `${ts}HEAD is now at 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f Merge pull request #42`,
    `${ts}npm ci`,
    `${ts}added 812 packages in 14s`,
    `${ts}sha512-Wd7JkWv2y0Kk8nq5cH1h2mS3xQwRtYuIoPaSdFgHjKl==`,
    `${ts}Test Suites: 31 passed, 31 total`,
    `${ts}  echo "CC_TOKEN=$INPUT_CODECOV_TOKEN" >> "$GITHUB_ENV"`,
    `${ts}  CODE_SCANNING_WORKFLOW_FILE: ${gzipSync(Buffer.from('name: "CodeQL"\non: dynamic\n'.repeat(20))).toString('base64')}`,
  ].join('\n');
  assert.deepEqual(scanText(log), []);
});

test('decodeChain returns null for non-base64 junk', () => {
  assert.equal(decodeChain('abc', 'base64'), null);
});

test('redact keeps only a short prefix', () => {
  assert.equal(redact(AWS), 'AKIA...(20 chars)');
});
