# Visiblaze secret scan

Finds credentials committed to your repository. **When you use this action, detection runs on your
runner and your source never reaches Visiblaze.**

That is a property of *this path*, and it is worth being precise about: Visiblaze also offers a
platform-side secret scan, which fetches a repository tarball and scans it in our infrastructure.
If you want the guarantee above, run this action and do not enable the platform-side scan for the
repository — the two are alternatives, not layers.

```yaml
permissions:
  contents: read
  id-token: write        # required — the scanner mints its own short-lived token

steps:
  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
  - uses: Visiblaze/visiblaze-secret-scan@<commit-sha>
    with:
      tenant: your-tenant-id
      api-url: https://<your-visiblaze-endpoint>/v1/code/secrets
```

## What leaves your runner

| Sent | Not sent |
|---|---|
| Rule id (e.g. `aws-secret-access-key`) | The credential |
| Severity | The file |
| File path and line number | The repository |
| A **redacted** fragment of the matching line | Anything from outside the scan path |

Masking is a property of the **line**, not of one finding: every secret detected anywhere on a
line is masked in every finding that reports that line. Two credentials on one line — an `.env`
file, a `docker-compose` argument, a shell `export` — cannot leak each other. The value is masked
before it is placed in any structure that is later serialised, logged or transmitted, not filtered
out afterwards.

We think this is the right default for credentials specifically. Central scanning means copying the
repository into our infrastructure, and for credentials the artefact being copied **is** the key —
so the same design that is merely a trade-off for static analysis is a poor one here. That is why
this path exists and why we would rather you used it.

**The limit, stated plainly.** What is masked is what the rules *detect*. A credential no rule
matches, sitting on the same line as one that does, would travel inside that fragment — a detection
gap, but with the same effect on you. So the fragment is also **bounded** to a short window around
the match rather than the whole line. If you find a credential type we do not detect, that is a bug
worth reporting.

You can check this claim without trusting us: `--dry-run` prints the exact envelope and uploads
nothing.

```yaml
  - uses: Visiblaze/visiblaze-secret-scan@<commit-sha>
    with:
      tenant: your-tenant-id
      api-url: https://<your-visiblaze-endpoint>/v1/code/secrets
      dry-run: 'true'
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `tenant` | *required* | Your Visiblaze tenant id. |
| `api-url` | release default, if any | The endpoint your Visiblaze console shows: the origin (`https://host`) or a full Visiblaze ingest URL; the action appends its route. Must be https and on the allowlist in `pins.env`. Required while the release has no default (`DEFAULT_API_ORIGIN` in `pins.env`). |
| `repo-key` | from context | `<provider>#<external_id>`. |
| `path` | `.` | Directory to scan. Must resolve inside the checkout. |
| `scope` | whole repo | Comma-separated paths this run covers. |
| `fail-on` | never | `critical`\|`high`\|`medium`\|`low`. Fails the step at or above this severity. |
| `fail-on-error` | `false` | Whether **our** failure fails **your** build. See below. |
| `dry-run` | `false` | Scan, print the envelope, upload nothing. |
| `sarif-output` | *(empty)* | Also write a SARIF 2.1.0 file at this workspace-relative path, for GitHub code scanning. |

Boolean inputs accept `true`/`false`, `yes`/`no`, `1`/`0`, `on`/`off`, in any case. Anything else
is refused and the step fails, rather than being guessed at.

## Outputs

| Output | Values | Notes |
|---|---|---|
| `status` | `complete` \| `failed` | Did the scan run. **Not comparable across Visiblaze actions** — see below |
| `delivery-status` | `sent` \| `dry-run` \| `failed` | The same answer in the vocabulary every Visiblaze action uses |
| `policy` | `pass` \| `fail` \| `not-applied` | The `fail-on` / `fail-on-new` verdict. Empty if the run reached no verdict |
| `findings` | count | Credential findings detected |
| `actionable` | count | Findings not downgraded as test code. The number a policy acts on |
| `files-read` | count | The coverage claim. A clean repository and an unscanned one both report zero findings |
| `lines-truncated` | count | Non-zero means part of the repository was not examined |

`policy` saves you parsing the exit code: `fail` is exactly the exit-2 case, `pass` means `fail-on`
or `fail-on-new` was set, evaluated and not met, `not-applied` means no threshold was given — or
`fail-on-new` was given and could not be evaluated because there was no trustworthy merge base, in
which case `blocking-skipped-reason` says why. A gate that could not run is never reported as a pass. It is **empty** when the scan
never reached a verdict — read `status` first, because an empty string is not a pass.

The job summary lists the findings: severity, kind, file and line, and whether each is new. The
credential itself is never shown. If the scanner crashes, or the scan finishes and Visiblaze cannot be
reached, the step says so and leaves `policy` empty; it is never reported as a policy failure.
`fail-on-error: true` makes both of these fail the job.

### One warning about `status`

The three Visiblaze actions do not agree on how to spell it, and **they never will**, because
workflows branch on today's values:

| Action | `status` on a successful run |
|---|---|
| `visiblaze-sast-scan` | `sent` |
| `visiblaze-sca-scan` | `sent` (or `partial`) |
| `visiblaze-secret-scan` | `complete` |

So `if: steps.x.outputs.status == 'sent'` is **silently false** for a secret scan that worked
perfectly. Use **`delivery-status`** in anything that runs across more than one of them — every
action answers it with `sent` | `dry-run` | `failed` (| `partial`). It also tells a dry run apart
from a real upload, which `complete` cannot.

`status` is not deprecated and is not going away. It is frozen.

## Show findings in GitHub code scanning

```yaml
    permissions:
      contents: read
      id-token: write
      security-events: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: Visiblaze/visiblaze-secret-scan@<commit-sha>
        with:
          tenant: your-tenant-id
          api-url: https://<your-visiblaze-ingest-endpoint>/v1/code/secrets
          sarif-output: visiblaze-secrets.sarif
      - uses: github/codeql-action/upload-sarif@9418214df1f2c4b8128c770156c409013b07d6b9 # v3.39.3
        if: always()
        with:
          sarif_file: visiblaze-secrets.sarif
          category: visiblaze-secrets
```

The file names the file, line and rule for each credential and **never the credential itself**,
not even redacted. Use the `visiblaze-secrets` category so this upload does not replace the SAST
one. Private repositories need GitHub Code Security enabled for code scanning to accept it.

## Two kinds of failure, kept separate

- **`fail-on`** is your result. Credentials at or above the bar exit **2**, and that happens
  regardless of `fail-on-error`.
- **`fail-on-error`** is our result. If the scan cannot run — our endpoint is down, the download
  fails — the default is to warn and pass. A credential scanner that breaks your pipeline because
  of an outage on our side has made your day worse and your repository no safer.

## What we execute on your runner

One binary, ours, from a release pinned by **digest** in
[`pins.env`](pins.env) — so the action SHA you pin determines the bytes that run. A re-tagged
release or a replaced artefact changes the digest and the job **fails**, without executing
anything.

The archive is also **signature-checked**: it is built and signed in CI by the Visiblaze release
workflow, and the action verifies its Sigstore signature against that workflow's pinned identity,
using a cosign that is itself pinned by digest. A digest recorded in error still cannot point at
bytes we never released. Verification reads Sigstore's trust root, so a self-hosted runner behind
a TLS-intercepting proxy must let `sigstore.dev` through unintercepted; the check is never skipped.

Note *fails*, not warns. Integrity failures ignore `fail-on-error` entirely: a tampered artefact,
an unverifiable pin, an `api-url` we do not permit, or a scan path outside your checkout all exit
non-zero however you configure the action. `fail-on-error` governs only **our** availability — a
download timeout or an ingest outage — because that is our problem and should not break your
build. A substituted binary is not our availability problem.

There is no third-party scanner. Credential detection is regular expressions over text;
implementing it ourselves means one scanner to trust, plus the cosign that verifies it.

## Permissions

`id-token: write` is required. The scanner mints a short-lived GitHub OIDC token whose audience is
bound to the credential ingest route — so nothing is stored in your repository secrets, there is
nothing to rotate, and a token minted here cannot be replayed against another Visiblaze endpoint.

## Pull requests from forks

GitHub issues no OIDC token to a workflow run for a pull request from a fork, whatever the
workflow's `permissions` say. On those runs the action still scans on the runner and still
enforces `fail-on` and `fail-on-new` (the step exits 2 on a committed credential), uploads nothing,
says so in a warning, and reports `delivery-status: failed`. It does not fail the job for the
missing upload, even with `fail-on-error: true`, because the contributor cannot grant the
permission. The findings reach Visiblaze when the change is merged and the branch run uploads them.

## When it finds something

Rotate the credential at its issuer **first**. Deleting the line does not revoke it, and anyone who
has cloned the repository — or can read its history — already has the value. Purging history is the
second step, not the first.
