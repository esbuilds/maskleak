#!/usr/bin/env node
import { readFileSync, statSync, readdirSync } from 'node:fs';
import { join, extname } from 'node:path';
import { scanText, SEVERITY_ORDER } from '../src/detect.js';
import { readZip } from '../src/zip.js';
import { fetchRunLogs } from '../src/github.js';

const HELP = `maskleak: find secrets in CI logs that masking missed

Usage:
  maskleak scan <file|dir|zip>...   Scan local log files, folders or log zips
  maskleak gh <owner/repo>          Download and scan recent GitHub Actions run logs

Options:
  --runs <n>          Runs to fetch in gh mode (default 10)
  --min-length <n>    Minimum blob length to flag (default 64)
  --fail-on <level>   Exit 1 at or above low|medium|high (default medium)
  --strict            Also flag high-entropy blobs that decode to binary
  --json              Print findings as JSON
  -h, --help          Show this help

gh mode reads a token from GITHUB_TOKEN or GH_TOKEN.
Output never prints full secret values.`;

function parseArgs(argv) {
  const out = { _: [], runs: 10, minLength: 64, failOn: 'medium', strict: false, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') out.help = true;
    else if (a === '--json') out.json = true;
    else if (a === '--strict') out.strict = true;
    else if (a === '--runs') out.runs = Number(argv[++i]);
    else if (a === '--min-length') out.minLength = Number(argv[++i]);
    else if (a === '--fail-on') out.failOn = argv[++i];
    else out._.push(a);
  }
  return out;
}

function* localSources(path) {
  const st = statSync(path);
  if (st.isDirectory()) {
    for (const name of readdirSync(path)) yield* localSources(join(path, name));
  } else if (extname(path) === '.zip') {
    for (const e of readZip(readFileSync(path))) yield { name: `${path}:${e.name}`, text: e.content.toString('utf8') };
  } else {
    yield { name: path, text: readFileSync(path, 'utf8') };
  }
}

function print(findings, json) {
  if (json) {
    process.stdout.write(JSON.stringify(findings, null, 2) + '\n');
    return;
  }
  if (!findings.length) {
    console.log('maskleak: no findings');
    return;
  }
  for (const f of findings) {
    const what = f.rule ? `${f.type} (${f.rule})` : f.type;
    const marker = f.marker ? ` marker=${f.marker}` : '';
    console.log(`[${f.severity}] ${f.source}:${f.line} ${what} via ${f.encoding.join(' > ')}${marker} ${f.preview}`);
  }
  console.log(`\nmaskleak: ${findings.length} finding(s). Treat any high finding as a leaked credential and rotate it.`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const [cmd, ...targets] = args._;
  if (args.help || !cmd) {
    console.log(HELP);
    return 0;
  }
  if (!SEVERITY_ORDER[args.failOn]) throw new Error(`--fail-on must be low, medium or high`);
  const opts = { minLength: args.minLength, strict: args.strict };
  const findings = [];

  if (cmd === 'scan') {
    if (!targets.length) throw new Error('scan needs at least one path');
    for (const t of targets) for (const s of localSources(t)) findings.push(...scanText(s.text, { ...opts, source: s.name }));
  } else if (cmd === 'gh') {
    if (targets.length !== 1) throw new Error('gh needs exactly one owner/repo');
    const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
    for await (const s of fetchRunLogs(targets[0], { token, runs: args.runs })) {
      findings.push(...scanText(s.text, { ...opts, source: s.name }));
    }
  } else {
    throw new Error(`Unknown command "${cmd}". Run maskleak --help`);
  }

  print(findings, args.json);
  const threshold = SEVERITY_ORDER[args.failOn];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold) ? 1 : 0;
}

main().then((code) => process.exit(code)).catch((err) => {
  console.error(`maskleak: ${err.message}`);
  process.exit(2);
});
