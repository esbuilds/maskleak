import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { readZip } from '../src/zip.js';
import { fetchRunLogs } from '../src/github.js';

const BIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'maskleak.js');
const hasZip = spawnSync('zip', ['-v']).status === 0;
const leak = `EXFILB64::${gzipSync(Buffer.from('AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n')).toString('base64')}`;

function makeZip() {
  const dir = mkdtempSync(join(tmpdir(), 'maskleak-'));
  writeFileSync(join(dir, '1_build.txt'), `2026-12-15T10:00:00.0000000Z ${leak}\n`);
  writeFileSync(join(dir, '2_test.txt'), '2026-12-15T10:00:01.0000000Z all tests passed\n');
  const zipPath = join(dir, 'logs.zip');
  execFileSync('zip', ['-q', '-j', zipPath, join(dir, '1_build.txt'), join(dir, '2_test.txt')]);
  return { dir, zipPath };
}

test('readZip reads a deflate archive', { skip: !hasZip && 'zip CLI not installed' }, () => {
  const { zipPath } = makeZip();
  const entries = readZip(readFileSync(zipPath));
  assert.deepEqual(entries.map((e) => e.name).sort(), ['1_build.txt', '2_test.txt']);
  assert.match(entries.find((e) => e.name === '2_test.txt').content.toString(), /all tests passed/);
});

test('CLI scan exits 1 on a leak and never prints the secret', { skip: !hasZip && 'zip CLI not installed' }, () => {
  const { zipPath } = makeZip();
  const r = spawnSync(process.execPath, [BIN, 'scan', zipPath, '--json']);
  assert.equal(r.status, 1, r.stderr.toString());
  const findings = JSON.parse(r.stdout.toString());
  assert.ok(findings.some((f) => f.rule === 'env-assignment' && f.marker === 'EXFILB64'));
  assert.ok(!r.stdout.toString().includes('wJalrXUtnFEMI'));
});

test('CLI exits 0 on clean input', () => {
  const dir = mkdtempSync(join(tmpdir(), 'maskleak-'));
  writeFileSync(join(dir, 'clean.log'), 'Run npm test\nok 12 tests\n');
  const r = spawnSync(process.execPath, [BIN, 'scan', dir]);
  assert.equal(r.status, 0);
  assert.match(r.stdout.toString(), /no findings/);
});

test('fetchRunLogs walks runs with a mocked API', { skip: !hasZip && 'zip CLI not installed' }, async () => {
  const { zipPath } = makeZip();
  const zipBuf = readFileSync(zipPath);
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    if (url.includes('/actions/runs?')) {
      return new Response(JSON.stringify({ workflow_runs: [{ id: 7, name: 'ci', html_url: 'https://github.com/o/r/actions/runs/7' }, { id: 8, name: 'old' }] }));
    }
    if (url.endsWith('/runs/8/logs')) return new Response('gone', { status: 410 });
    return new Response(zipBuf);
  };
  const got = [];
  for await (const s of fetchRunLogs('o/r', { token: 't', fetchImpl })) got.push(s.name);
  assert.equal(got.length, 2);
  assert.ok(got[0].startsWith('run 7 (ci)'));
  assert.equal(calls.length, 3);
});

test('fetchRunLogs rejects a bad repo string', async () => {
  await assert.rejects(async () => {
    for await (const _ of fetchRunLogs('not a repo')) { /* noop */ }
  }, /owner\/repo/);
});
