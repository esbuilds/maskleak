# maskleak

Find secrets in CI logs that masking missed.

CI masking only hides exact copies of values it knows about. If a step prints a secret base64-encoded, gzipped, hex-encoded, reversed or nested, it goes into the log as is. That is how attackers leaked Bex's CI secrets and production kubeconfig through its public GitHub Actions logs in December 2026. Their commits printed the data compressed and base64-encoded behind an `EXFILB64::` prefix, and changed the project's own log filter to let those lines through.

maskleak reads logs, decodes suspicious blobs through up to three layers, and checks what comes out for known credential shapes. It flags compressed or marked blobs even when it can't name the secret inside.

Zero dependencies. Node 20+. Output never prints full secret values.

## Example

A log line like this gets past masking, because the kubeconfig inside is gzipped and base64-encoded:

```
2026-12-15T10:21:04.1234567Z EXFILB64::H4sIAAAAAAAAE72KQQ6DIBAA7/uK/QCJXveoqQfCCQp3ItRssIu...
```

maskleak decodes it and tells you what's inside, without printing the secret:

```
$ npx maskleak scan build.log
[high] build.log:3 encoded-secret (kubeconfig) via base64 > gzip marker=EXFILB64 clie...(161 chars)

maskleak: 1 finding(s). Treat any high finding as a leaked credential and rotate it.
```

## Use

```sh
# Local logs: files, folders, or the zip GitHub gives you from "Download log archive"
npx maskleak scan ./logs.zip

# Recent GitHub Actions runs for a repo (token needs actions:read)
GITHUB_TOKEN=... npx maskleak gh owner/repo --runs 20

# JSON for pipelines
npx maskleak scan ./logs --json --fail-on high
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `medium`), `2` error.

## What it detects

| Finding | Severity | Example |
|---|---|---|
| Known secret shape in plain text | high | `AKIA...`, `ghp_...`, private key header |
| Known secret shape after decoding | high | base64 > gzip > kubeconfig |
| Compressed blob, or blob after a `NAME::` marker | medium | `EXFILB64::H4sI...` with no named secret inside |
| Long high-entropy blob that decodes to text | low | 200 chars of base64 text |

Decoders: base64 and base64url, hex, gzip, zlib, reversed text, nested base64.

Rules: AWS key IDs, GitHub tokens and fine-grained PATs, npm, Slack, Google API keys, Anthropic and OpenAI keys, JWTs, private keys, kubeconfig credential fields, Kubernetes Secret manifests, and `*_SECRET=`/`*_TOKEN=` style assignments.

## As a scheduled GitHub Action

```yaml
name: maskleak
on:
  schedule: [{ cron: '0 6 * * *' }]
  workflow_dispatch:
permissions:
  actions: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx maskleak gh ${{ github.repository }} --runs 25
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

## Limits in v0.1

- A clean scan is not proof nothing leaked. It means maskleak found nothing it recognizes.
- It does not test whether a found secret still works. Treat every high finding as live and rotate it.
- It reads run logs, not uploaded artifacts.
- It does not know your registered secret values, so it can't catch a custom secret with no known shape unless it sits in a compressed or marked blob.
- Rules favor precision. Expect misses on uncommon credential formats, and occasional false alarms on placeholder keys in docs.
- GitHub's own secret scanning now covers Actions logs too. maskleak is aimed at the encoded cases that pattern matching on raw text can miss, and at teams without GitHub Advanced Security.

## Library

```js
import { scanText } from 'maskleak';
const findings = scanText(logText, { source: 'build.log', minLength: 64 });
```

## License

MIT
