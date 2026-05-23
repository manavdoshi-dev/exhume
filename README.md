# exhume

**Dig secrets out of git history — and show how long they've been exposed.**

Most secret scanners answer one question: *"is there a secret in this repo?"* They hand you a flat list of hits and move on. `exhume` answers the question that actually matters once a secret has leaked: **"how long has it been exposed, and is it still live?"**

It walks a repository's *entire* history and reconstructs each secret's **exposure window** — when it was introduced, who introduced it, whether it's still in HEAD, the commit that "removed" it, how many commits and branches carry it, and how many days it's been retrievable. Then, optionally, it checks whether each secret **still authenticates** against its provider.

> The uncomfortable truth `exhume` surfaces: **deleting a secret in a later commit does not remove it from history.** It's still in every clone, still fetchable, still valid until you *rotate* it. A scanner that only looks at HEAD tells you the secret is "gone." It isn't.

---

## Why it's different

Secret scanning is a crowded space (`gitleaks`, `trufflehog`, `detect-secrets`). Regex + entropy is table stakes. `exhume` competes on what happens *after* detection:

| Capability | What it means | Where it lives |
|---|---|---|
| **Exposure-window forensics** | Per-secret timeline: introduced → "removed" → still-in-history, with days-exposed and commit/branch spread. | [`internal/forensics`](internal/forensics/forensics.go) |
| **"Removed ≠ gone" detection** | Pinpoints the commit a dev *thought* fixed the leak, and flags that it's still clonable. | forensics, first-parent mainline walk |
| **Content-addressed blob dedup** | Git blobs are content-hashed, so a file identical across 1,000 commits is **scanned once**. Deep history stays cheap. | [`internal/gitwalk`](internal/gitwalk/gitwalk.go) |
| **Live verification** | Opt-in check of whether a secret still authenticates (GitHub / Stripe / Slack), turning "400 maybe-secrets" into "3 live ones". | [`internal/verify`](internal/verify/verify.go) |
| **Provenance** | Every finding names *who* introduced it and *who* "removed" it. | model + forensics |
| **Baseline suppression** | Acknowledge accepted findings by fingerprint so CI only flags what's new. | [`internal/baseline`](internal/baseline/baseline.go) |

The raw secret value is **never written to output, JSON, or baselines** — only a redacted preview (`AKIA…MPLE`) and a non-reversible fingerprint.

## Install

Requires Go 1.23+.

```sh
git clone https://github.com/manavdoshi-dev/exhume
cd exhume
go build -o exhume ./cmd/exhume
```

## Usage

### Scan a repository's history

```sh
exhume scan /path/to/repo      # defaults to "."
```

Real output against a repo where a token was committed, then "deleted":

```
scanned 3 commits, 3 unique blobs (4 tree references, dedup'd)

3 secret(s) found:

  [aws-access-key-id] aws · AWS Access Key ID
    value    : AKIA…MPLE  (entropy 3.7)
    intro    : 2026-03-24 by Alice Dev in config.yml (commit 7caa47034d)
    status   : STILL IN HEAD — live in the current tree
    exposure : 60 days · 3 commit(s) · branches: [main]

  [github-pat] github · GitHub Personal Access Token
    value    : ghp_…wxyz  (entropy 5.2)
    intro    : 2026-03-24 by Alice Dev in config.yml (commit 7caa47034d)
    status   : removed 2026-04-23 by Bob Fixer (commit b4eba071a9) — but STILL IN HISTORY, clonable
    exposure : 60 days · 1 commit(s)
```

Note the second finding: a developer "removed" it weeks ago, but it has been retrievable from history for **60 days** and counting.

### Verify which secrets are still live

```sh
exhume scan . --verify --only-live
```

`--verify` sends each secret to its provider's API over TLS (exactly as the provider's own SDK would) and reports `LIVE` / `not live`. `--only-live` shows just the confirmed-live ones.

### Use in CI

```sh
exhume scan . --baseline .exhume-baseline --fail-on-findings
```

Exits non-zero (code 2) if any non-suppressed secrets remain. Build a baseline from the fingerprints of findings you've triaged.

### JSON output

```sh
exhume scan . --json
```

### Custom rules

```sh
exhume scan . --rules my-rules.yaml
```

Rule packs are YAML, layered on top of the built-in defaults. Mark the value-bearing part of a pattern with a named group `(?P<secret>…)`; set an `entropy:` threshold and `keywords:` to cut false positives:

```yaml
rules:
  - id: internal-token
    description: Acme internal service token
    provider: ""
    regex: '(?i)acme_token["'']?\s*[:=]\s*["'']?(?P<secret>[A-Za-z0-9]{32})'
    entropy: 3.5
    keywords: ["acme"]
```

## How it works

```
git object store ─► walk every commit ─► per tree: (path, blobHash)
                                              │
                          content-addressed cache: scan each UNIQUE blob once
                                              │
                                   detect (regex rule packs + Shannon entropy)
                                              │
                  aggregate per secret  ─►  exposure window  ─►  [verify]  ─►  report
                  (introduced / last-seen / present-in-HEAD / removed-at /
                   commit count / branches / days exposed)
```

## Testing

```sh
go test ./...
```

The detection layer (entropy gate) has unit coverage; the forensics layer is validated end-to-end against a fixture repo with a planted-then-"deleted" secret.

## Roadmap

- **AWS verification** — currently we detect the access-key ID but can't verify without the paired secret key + SigV4 signing; pairing + verification is next.
- **Pre-commit / pre-receive hook mode** — shift-left blocking, not just auditing.
- **Branch-introduction attribution** — removal detection currently follows HEAD's first-parent mainline; extend to per-branch introduction points.
- **More providers + a larger default rule pack.**

## Disclaimer

For auditing repositories you own or are authorized to test. `--verify` transmits detected secrets to their providers' APIs; only use it where that is acceptable.

## License

MIT (see `LICENSE`).
