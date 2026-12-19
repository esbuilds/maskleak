import { readZip } from './zip.js';

const API = 'https://api.github.com';

function headers(token) {
  const h = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'maskleak' };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
}

// Fetch the latest workflow runs for owner/repo and yield { name, text } per log file.
// Requires a token with actions:read for private repos. Public repo logs still need auth.
export async function* fetchRunLogs(repo, { token, runs = 10, fetchImpl = fetch } = {}) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new Error(`Expected owner/repo, got "${repo}"`);
  const listRes = await fetchImpl(`${API}/repos/${repo}/actions/runs?per_page=${runs}`, { headers: headers(token) });
  if (!listRes.ok) throw new Error(`List runs failed: HTTP ${listRes.status}`);
  const { workflow_runs: list = [] } = await listRes.json();
  for (const run of list) {
    let buf;
    // Big log zips sometimes drop mid-download; retry once.
    for (let attempt = 1; ; attempt++) {
      try {
        const res = await fetchImpl(`${API}/repos/${repo}/actions/runs/${run.id}/logs`, { headers: headers(token), redirect: 'follow' });
        if (res.status === 404 || res.status === 410) break; // logs expired or deleted
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        buf = Buffer.from(await res.arrayBuffer());
        break;
      } catch (err) {
        if (attempt === 2) throw new Error(`Logs for run ${run.id} failed: ${err.message}`);
      }
    }
    if (!buf) continue;
    for (const entry of readZip(buf)) {
      yield { name: `run ${run.id} (${run.name || 'workflow'}) ${entry.name}`, text: entry.content.toString('utf8'), url: run.html_url };
    }
  }
}
