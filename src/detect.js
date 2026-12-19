import { gunzipSync, inflateSync } from 'node:zlib';
import { matchRules } from './rules.js';

const TIMESTAMP = /^\uFEFF?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?/;
const B64_RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const HEX_RUN = /\b(?:[0-9a-fA-F]{2}){32,}\b/g;
const MARKER = /\b([A-Z][A-Z0-9_]{2,})::(?=\S)/;
const B64_LINE = /^[A-Za-z0-9+/]{16,}={0,2}$/;
// CodeQL default setup prints its own workflow file gzipped on every run.
// ponytail: one hardcoded key; turn into an --allow list if more show up.
const BENIGN_BLOB = /\bCODE_SCANNING_WORKFLOW_FILE:/;

export const DEFAULTS = { minLength: 64, maxDepth: 3, strict: false };

export function entropy(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isPrintable(buf) {
  if (buf.length === 0) return false;
  let ok = 0;
  for (const b of buf) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) ok++;
  return ok / buf.length > 0.9;
}

function tryBase64(s) {
  const clean = s.replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length % 4 === 1) return null;
  const buf = Buffer.from(clean, 'base64');
  return buf.length >= 12 ? buf : null;
}

function tryDecompress(buf) {
  try {
    if (buf[0] === 0x1f && buf[1] === 0x8b) return { buf: gunzipSync(buf), step: 'gzip' };
    if (buf[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(buf[1])) return { buf: inflateSync(buf), step: 'zlib' };
  } catch {
    return null;
  }
  return null;
}

// Decode a candidate blob through up to maxDepth layers.
// Returns { chain, text } for the deepest printable layer, or null.
export function decodeChain(candidate, kind, maxDepth = DEFAULTS.maxDepth) {
  let buf = kind === 'hex' ? Buffer.from(candidate, 'hex') : tryBase64(candidate);
  if (!buf) return null;
  const chain = [kind];
  for (let depth = 0; depth < maxDepth; depth++) {
    const d = tryDecompress(buf);
    if (d) {
      buf = d.buf;
      chain.push(d.step);
      continue;
    }
    if (!isPrintable(buf)) return { chain, text: null, compressed: chain.length > 1 };
    const text = buf.toString('utf8');
    const inner = text.trim();
    if (/^[A-Za-z0-9+/=_-]{24,}$/.test(inner) && depth < maxDepth - 1) {
      const next = tryBase64(inner);
      if (next && (isPrintable(next) || tryDecompress(next))) {
        buf = next;
        chain.push('base64');
        continue;
      }
    }
    return { chain, text, compressed: chain.includes('gzip') || chain.includes('zlib') };
  }
  return isPrintable(buf) ? { chain, text: buf.toString('utf8') } : { chain, text: null };
}

export function redact(s) {
  if (s.length <= 8) return '*'.repeat(s.length);
  return `${s.slice(0, 4)}...(${s.length} chars)`;
}

function finding(base, extra) {
  return { ...base, ...extra };
}

// Scan one log text. Returns an array of findings. Secret values are never
// returned in full; `preview` is redacted.
export function scanText(text, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const source = o.source || '<input>';
  const findings = [];
  const lines = text.split(/\r?\n/).map((raw) => raw.replace(TIMESTAMP, ''));

  const checkCandidate = (s, kind, base, marker, benign) => {
    const decoded = decodeChain(s, kind, o.maxDepth);
    if (!decoded) return;
    if (decoded.text) {
      const hits = matchRules(decoded.text);
      for (const hit of hits) {
        findings.push(finding(base, { severity: 'high', type: 'encoded-secret', rule: hit.rule, encoding: decoded.chain, preview: redact(hit.sample), marker: marker?.[1] }));
      }
      if (hits.length || benign) return;
    }
    // No known secret shape inside. Flag large or compressed or marked blobs:
    // these are how Bex-style exfiltration hides data from masking.
    const longEnough = s.length >= o.minLength;
    const suspicious = decoded.compressed || marker || (longEnough && entropy(s) > 4.5 && (decoded.text || o.strict));
    if (suspicious && longEnough) {
      findings.push(finding(base, {
        severity: marker || decoded.compressed ? 'medium' : 'low',
        type: 'encoded-blob',
        encoding: decoded.chain,
        length: s.length,
        marker: marker?.[1],
        preview: redact(s),
      }));
    }
  };

  // `gzip | base64` wraps at 76 columns, so no single line decodes on its own.
  // Join runs of whole-line base64 and decode them as one blob.
  // ponytail: only joins whole lines; a wrapped blob behind a per-line prefix still gets per-line checks only.
  for (let i = 0; i < lines.length; ) {
    let j = i;
    while (j < lines.length && B64_LINE.test(lines[j].trim())) j++;
    if (j - i >= 2) checkCandidate(lines.slice(i, j).map((l) => l.trim()).join(''), 'base64', { source, line: i + 1 }, null);
    i = Math.max(j, i + 1);
  }

  lines.forEach((line, idx) => {
    const base = { source, line: idx + 1 };
    const marker = MARKER.exec(line);

    for (const hit of matchRules(line)) {
      findings.push(finding(base, { severity: 'high', type: 'plaintext-secret', rule: hit.rule, encoding: ['plain'], preview: redact(hit.sample) }));
    }

    const reversed = [...line].reverse().join('');
    for (const hit of matchRules(reversed)) {
      if (hit.rule === 'env-assignment') continue;
      findings.push(finding(base, { severity: 'high', type: 'encoded-secret', rule: hit.rule, encoding: ['reversed'], preview: redact(hit.sample) }));
    }

    const candidates = [];
    for (const m of line.matchAll(HEX_RUN)) candidates.push({ s: m[0], kind: 'hex' });
    for (const m of line.matchAll(B64_RUN)) {
      if (/^[0-9a-fA-F]+$/.test(m[0])) continue;
      candidates.push({ s: m[0], kind: 'base64' });
    }

    for (const { s, kind } of candidates) checkCandidate(s, kind, base, marker, BENIGN_BLOB.test(line));
  });

  return dedupe(findings);
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.source}:${f.line}:${f.type}:${f.rule || ''}:${f.encoding.join('>')}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export const SEVERITY_ORDER = { low: 1, medium: 2, high: 3 };
