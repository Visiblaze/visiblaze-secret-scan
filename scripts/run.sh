#!/usr/bin/env bash
# The secret-scan action's logic. action.yml runs this file, so the job log shows one line for
# it, not the whole script.
set -uo pipefail

# shellcheck disable=SC2034  # read by scripts/common.sh
VBZ_NAME=visiblaze-secret
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh" || {
  echo "::error::visiblaze-secret: scripts/common.sh is missing from the action"
  echo "status=failed" >> "$GITHUB_OUTPUT"; echo "delivery-status=failed" >> "$GITHUB_OUTPUT"; exit 1
}
# One pull-request annotation budget for every writer in this step (the scanner binaries read it),
# started empty on every run.
vbz_annotation_budget_reset secret

# ── Booleans, validated ──
#
# These were exact compares against lowercase `true` with no else-branch, so `dry-run: 'True'`
# -- a plausible YAML typo -- fell through to the REPORTING path and performed a real upload
# while the author believed nothing was sent. Anything not clearly true or false is refused
# rather than guessed.
# The helper is vbz_norm_bool in scripts/common.sh.
DRY_RUN="$(vbz_norm_bool dry-run "${IN_DRY_RUN}")"
FAIL_CLOSED="$(vbz_norm_bool fail-on-error "${IN_FAIL_ON_ERROR}")"
if [ "$DRY_RUN" = "invalid" ] || [ "$FAIL_CLOSED" = "invalid" ]; then
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  exit 1
fi

# Every failure path lands here. Default is to WARN and exit 0: a credential scanner that
# breaks a customer's pipeline because our endpoint is down has made their day worse and
# their repository no safer. fail-on-error: true opts into the stricter reading.
bail() {
  local level="$1"; shift
  vbz_endgroup
  vbz_operational "${level}" Visiblaze "visiblaze-secret: $*"
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  if [ "${FAIL_CLOSED}" = "true" ]; then exit 1; fi
  exit 0
}

# fatal() is for INTEGRITY failures, and it ignores fail-on-error.
#
# The README promised "a re-tagged release or a replaced artefact changes the digest and the
# job stops". It did not: a checksum mismatch went through bail(), which on the documented
# default (fail-on-error: false) prints an annotation and exits 0 — so a substituted binary
# produced a green check. The binary was indeed not executed, but "the job stops" was false.
#
# The distinction is availability vs integrity. Our endpoint being down is our problem and
# must not break your build. A tampered artefact, an unverifiable pin, an api-url we do not
# permit, or a scan path outside your checkout are all cases where continuing quietly is
# worse than failing — and none of them are transient.
fatal() {
  vbz_endgroup
  vbz_operational error Visiblaze "visiblaze-secret: $*"
  echo "status=failed" >> "$GITHUB_OUTPUT"
  echo "delivery-status=failed" >> "$GITHUB_OUTPUT"
  exit 1
}

verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    fatal "no sha256sum or shasum on this runner — cannot verify a download, so nothing will be executed"
  fi
  # Lowercased both sides: a digest pasted from a release page is often uppercase, and a
  # case mismatch must not read as tampering.
  if [ "$(printf '%s' "$actual" | tr 'A-Z' 'a-z')" != "$(printf '%s' "$expected" | tr 'A-Z' 'a-z')" ]; then
    fatal "checksum mismatch for $(basename "$file") — expected ${expected}, got ${actual}. Nothing was executed. Either the pin is stale or the artefact changed; do not 'fix' this by updating the digest without finding out which."
  fi
}

# ── Pins ────────────────────────────────────────────────────────────────────────
PINS="${ACTION_PATH}/pins.env"
[ -f "$PINS" ] || fatal "pins.env is missing from the action — refusing to download anything unpinned"
set -a
# shellcheck disable=SC1090
. "$PINS"
set +a

# Fails closed on an unpopulated pin. The sentinel is the committed default, so an action
# published before its pins were filled cannot run rather than running unverified.
for required in SCANNER_VERSION SCANNER_BASE_URL; do
  val="$(eval "printf '%s' \"\${${required}:-}\"")"
  case "$val" in
    ''|UNSET) fatal "${required} is unset in pins.env — this action will not run without a pinned release" ;;
  esac
done

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) bail error "unsupported runner architecture $(uname -m); Visiblaze publishes linux/amd64 and linux/arm64" ;;
esac
if [ "$(uname -s)" != "Linux" ]; then
  bail error "unsupported runner OS $(uname -s); Visiblaze publishes Linux builds only"
fi

case "$ARCH" in
  amd64) EXPECTED="${SCANNER_SHA256_LINUX_AMD64:-}" ;;
  arm64) EXPECTED="${SCANNER_SHA256_LINUX_ARM64:-}" ;;
esac
# Refused rather than falling back to the release's checksums.txt. A missing pin is the one
# condition under which a fallback would silently restore exactly the weakness this
# replaced, on a run that otherwise looks identical.
case "${EXPECTED}" in
  ''|UNSET) fatal "pins.env carries no scanner digest for ${ARCH} — refusing to run a scanner this action commit does not pin" ;;
esac

# ── The API origin ──────────────────────────────────────────────────────────────
#
# Checked here, in readable shell, rather than inside the binary: the guarantee that
# findings can only reach a Visiblaze endpoint is one a reviewer can verify by reading this
# file instead of taking a compiled artefact on trust.
# api-url may be the bare origin or any full Visiblaze route; this action appends its own route.
# Empty uses the release's default endpoint (DEFAULT_API_ORIGIN in pins.env). The allowlist
# governs where findings go, so, as in the other Visiblaze actions, a dry run (which sends
# nothing) is not held to it and needs no endpoint; an endpoint it is given must be https.
vbz_resolve_api "${IN_API:-}" "${DRY_RUN}" || fatal "${VBZ_API_ERROR}"

# ── The scan path must stay inside the checkout ─────────────────────────────────
#
# Otherwise `path: ../..` would walk the runner's filesystem — including other jobs'
# checkouts and the runner's own credentials — and report what it found there as this
# repository's leaked secrets.
TARGET="$(cd "${GH_WORKSPACE}" 2>/dev/null && cd "${IN_PATH}" 2>/dev/null && pwd -P)" || \
  fatal "path '${IN_PATH}' does not exist inside the checkout"
WSREAL="$(cd "${GH_WORKSPACE}" && pwd -P)"
case "$TARGET" in
  "$WSREAL"|"$WSREAL"/*) ;;
  *) fatal "path '${IN_PATH}' resolves outside the checkout (${TARGET}); refusing to scan it" ;;
esac

WORK="$(mktemp -d)"
# Composite actions have no post step, so the trap is the cleanup. On a self-hosted runner
# the checkout persists between jobs, and the merge-base worktree and the ref fetched for it
# would otherwise pile up there run after run.
cleanup() {
  # The step's one "N more findings" notice, for every writer (scanner and script), last.
  vbz_annotation_finish "the job summary"
  if [ -n "${BASE_WORKTREE:-}" ]; then
    git -C "${GH_WORKSPACE}" worktree remove --force "${BASE_WORKTREE}" >/dev/null 2>&1 || true
    git -C "${GH_WORKSPACE}" worktree prune >/dev/null 2>&1 || true
  fi
  if [ -n "${BASE_REF_FETCHED:-}" ]; then
    git -C "${GH_WORKSPACE}" update-ref -d refs/visiblaze/secretbase >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

SCANNER_TGZ="visiblaze-secret-scan_${SCANNER_VERSION}_linux_${ARCH}.tar.gz"
BASE="${SCANNER_BASE_URL%/}/${SCANNER_VERSION}"
vbz_group "download and verify the scanner"
echo "visiblaze-secret: fetching scanner ${SCANNER_VERSION} (${ARCH})"
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/${SCANNER_TGZ}" "${BASE}/${SCANNER_TGZ}"; then
  bail error "could not download ${SCANNER_TGZ} from ${BASE}"
fi
verify_sha256 "${WORK}/${SCANNER_TGZ}" "$EXPECTED"

# ── Provenance, on top of the digest ────────────────────────────────────────────
#
# The digest says these are the bytes this action commit names. The Sigstore signature says
# OUR release workflow built them, so a digest recorded in error still cannot point at bytes
# we never released. Always required: there is no pins.env switch that skips it. Every
# failure of the check itself is fatal; only a download that will not download is a bail().
#
# NETWORK: keyless verification reads Sigstore's trust root. A runner behind a
# TLS-intercepting proxy may be refused; the answer is to let sigstore.dev through
# unintercepted, never to skip this.
case "$ARCH" in
  amd64) COSIGN_URL="${COSIGN_URL_LINUX_AMD64:-}"; COSIGN_SHA="${COSIGN_SHA256_LINUX_AMD64:-}" ;;
  arm64) COSIGN_URL="${COSIGN_URL_LINUX_ARM64:-}"; COSIGN_SHA="${COSIGN_SHA256_LINUX_ARM64:-}" ;;
esac
for pair in "COSIGN_URL=${COSIGN_URL}" "COSIGN_SHA256=${COSIGN_SHA}" \
            "SCANNER_CERT_IDENTITY_REGEXP=${SCANNER_CERT_IDENTITY_REGEXP:-}" \
            "SCANNER_CERT_OIDC_ISSUER=${SCANNER_CERT_OIDC_ISSUER:-}"; do
  case "${pair#*=}" in
    ''|UNSET) fatal "${pair%%=*} is not pinned in pins.env. Signature verification cannot be skipped by leaving it blank." ;;
  esac
done
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/cosign" "${COSIGN_URL}"; then
  bail error "could not download cosign from ${COSIGN_URL} — the scanner's signature cannot be checked, so nothing will be executed"
fi
verify_sha256 "${WORK}/cosign" "${COSIGN_SHA}"
chmod +x "${WORK}/cosign"
if ! curl -fsSL --retry 3 --retry-connrefused -o "${WORK}/${SCANNER_TGZ}.sigstore.json" "${BASE}/${SCANNER_TGZ}.sigstore.json"; then
  bail error "could not download the signature bundle for ${SCANNER_TGZ} — refusing to run an unverified scanner"
fi
if ! "${WORK}/cosign" verify-blob \
      --bundle "${WORK}/${SCANNER_TGZ}.sigstore.json" \
      --certificate-identity-regexp "${SCANNER_CERT_IDENTITY_REGEXP}" \
      --certificate-oidc-issuer "${SCANNER_CERT_OIDC_ISSUER}" \
      "${WORK}/${SCANNER_TGZ}" >/dev/null 2>&1; then
  fatal "visiblaze-secret-scan signature verification FAILED: the digest matched but the archive was not signed by the Visiblaze release workflow (${SCANNER_CERT_IDENTITY_REGEXP}). Do not proceed by relaxing this check."
fi
echo "visiblaze-secret: scanner signature verified (Visiblaze release workflow)"

if ! tar -xzf "${WORK}/${SCANNER_TGZ}" -C "${WORK}"; then
  bail error "could not extract ${SCANNER_TGZ}"
fi
[ -f "${WORK}/visiblaze-secret-scan" ] || fatal "${SCANNER_TGZ} did not contain visiblaze-secret-scan"
chmod +x "${WORK}/visiblaze-secret-scan"
vbz_endgroup

# ── Arguments ───────────────────────────────────────────────────────────────────
vbz_warn_if_not_pr_head "${GH_WORKSPACE}" "${PR_HEAD_SHA:-}"
REPO_KEY="${IN_REPO_KEY}"
[ -n "$REPO_KEY" ] || REPO_KEY="github#${GH_REPO_ID}"

ARGS=(
  -dir "$TARGET"
  -repo-key "$REPO_KEY"
  -ref "$GH_REF_NAME"
  -commit "$GH_SHA"
  -tenant "$IN_TENANT"
  -producer runner
)
[ -n "${IN_SCOPE}" ] && ARGS+=(-scope "${IN_SCOPE}")
[ -n "${IN_FAIL_ON}" ] && ARGS+=(-fail-on "${IN_FAIL_ON}")
# Only the non-default value is passed: a scanner older than the flag rejects it.
[ "${IN_BLOCKING:-scanner}" = "visiblaze-check" ] && ARGS+=(-blocking visiblaze-check)
[ -n "${IN_FAIL_ON_NEW:-}" ] && ARGS+=(-fail-on-new "${IN_FAIL_ON_NEW:-}")
# A real output contract, not a declared one.
#
# `outputs.findings` was wired to steps.scan.outputs.findings and nothing ever wrote it, so
# it was permanently the empty string — and `if: steps.x.outputs.findings != '0'` reads an
# empty string as "not zero", i.e. a gate that fires always. The scanner writes the counts
# to a file precisely so this wrapper does not have to scrape its log.
SUMMARY="${WORK}/summary.env"
ARGS+=(-summary-file "$SUMMARY")
[ -n "${API_BASE}" ] && ARGS+=(-api "${API_BASE}/v1/code/secrets")
[ -n "${GH_EVENT:-}" ] && ARGS+=(-event "${GH_EVENT:-}")

# ── The merge base, on a pull request ────────────────────────────────────────────
#
# Without it the platform has nothing to compare against and reports "no baseline,
# nothing was compared" for every pull request — and every credential the branch
# ALREADY had reads as one this change introduced.
#
# Every failure below is NON-FATAL and lands in the same place: no baseline, so nothing is
# called new. A repository we cannot build a baseline for must not have its builds fail
# over our inability to build one.
#
# Feature-detected, because action.yml and pins.env move independently and the scanner
# rejects an unknown flag outright. An action newer than its pin would otherwise fail every
# pull request with "flag provided but not defined".
# Captured, then matched. NOT piped into `grep -q`.
#
# `grep -q` exits at the first match, the binary keeps writing usage lines, and it takes
# SIGPIPE — which `set -o pipefail` at the top of this script turns into a failed pipeline
# even though grep DID match. The baseline is then silently never requested, and the check
# reports "nothing was compared" on a run that should have had a baseline.
#
# Measured before the fix: 164 detections out of 200 identical invocations. Roughly one
# pull request in six, non-deterministically, with no error anywhere — found because it
# made a test flaky rather than because anything failed.
SUPPORTS_BASELINE=""
HELP_OUT="$("${WORK}/visiblaze-secret-scan" -h 2>&1 || true)"
case "$HELP_OUT" in
  *-base-dir*) SUPPORTS_BASELINE="yes" ;;
esac
# The findings themselves, for the job summary: the annotations stop at ten and send the reader there.
# The same release that writes the list also writes `verdict=` for exit 2 (see below).
SUPPORTS_LIST=""
FINDINGS_MD="${WORK}/findings.md"
case "$HELP_OUT" in
  *-findings-md*) SUPPORTS_LIST="yes"; ARGS+=(-findings-md "$FINDINGS_MD") ;;
esac

# Also in a dry run: the comparison is local and sends nothing.
if [ -n "${BASE_SHA:-}" ] && [ -n "${SUPPORTS_BASELINE}" ]; then
  BASE_WORKTREE="${WORK}/base"
  if git -C "${GH_WORKSPACE}" rev-parse --git-dir >/dev/null 2>&1; then
    # A pull-request checkout is shallow — actions/checkout defaults to fetch-depth 1 — and
    # a merge base cannot be computed from one commit on each side. Deepened here rather
    # than by asking you to change your checkout: a scanner that needs fetch-depth 0 to work
    # is one that silently does less for everyone who did not read that far.
    #
    # Each error is CAPTURED, not discarded, so the message below can say which of four
    # causes it was.
    GITERR=""
    BASE_REF_FETCHED="yes"
    if ! git -C "${GH_WORKSPACE}" fetch --no-tags --quiet --depth=200 \
           origin "+${BASE_SHA:-}:refs/visiblaze/secretbase" 2>"${WORK}/git.err"; then
      GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"
      # A server that will not serve an arbitrary SHA still serves the branch it is on.
      if git -C "${GH_WORKSPACE}" fetch --no-tags --quiet --depth=200 \
             origin "${BASE_REF:-}" 2>"${WORK}/git.err"; then
        GITERR=""
      else
        GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"
      fi
    fi
    # Deepen the HEAD side too, or the two histories still never meet.
    git -C "${GH_WORKSPACE}" fetch --no-tags --quiet --deepen=200 2>/dev/null || true

    # Merge-base the PULL REQUEST'S HEAD against the base tip, never the checked-out HEAD.
    #
    # On a pull_request event the workspace is at refs/pull/N/merge, and the base tip is
    # that merge commit's FIRST PARENT — so `merge-base HEAD "${BASE_SHA}"` returns
    # BASE_SHA itself. Not an error, just the wrong commit: the base branch TIP rather than
    # the fork point. That attributes to this pull request every credential that landed on
    # the base branch since it was cut, and stores the baseline under a sha the platform
    # never reads — it looks the base side up at GitHub's own merge base of
    # (base tip, pull request head).
    #
    # HEAD^2 is the pull request's head on a merge-ref checkout and needs no fetch, so it is
    # the fallback when the event payload is absent.
    MB_HEAD="${PR_HEAD_SHA:-}"
    [ -z "${MB_HEAD}" ] && MB_HEAD="$(git -C "${GH_WORKSPACE}" rev-parse --verify --quiet 'HEAD^2' 2>/dev/null || true)"
    [ -z "${MB_HEAD}" ] && MB_HEAD="HEAD"
    MERGE_BASE="$(git -C "${GH_WORKSPACE}" merge-base "${MB_HEAD}" "${BASE_SHA:-}" 2>"${WORK}/git.err" || true)"
    if [ -z "${MERGE_BASE}" ]; then
      # Weaker than a true merge base — it can call a credential new that was removed from
      # the base since this branch was cut — so it is a fallback, only reached when the
      # histories genuinely will not meet.
      MERGE_BASE="$(git -C "${GH_WORKSPACE}" rev-parse --verify --quiet 'HEAD^1' 2>/dev/null || true)"
      [ -n "${MERGE_BASE}" ] && echo "visiblaze-secret: no common history with the base; comparing against the merge commit's base parent instead"
    fi
    [ -z "${MERGE_BASE}" ] && [ -z "${GITERR}" ] && GITERR="$(tr -d '\r' < "${WORK}/git.err" | tail -1)"

    if [ -n "${MERGE_BASE}" ] \
       && git -C "${GH_WORKSPACE}" worktree add --detach --quiet "${BASE_WORKTREE}" "${MERGE_BASE}" 2>/dev/null; then
      # The baseline must be the SAME SUBTREE, or a monorepo job comparing its package
      # against the whole repository would call every credential outside its package "new".
      BASE_SCAN_DIR="${BASE_WORKTREE}${TARGET#${WSREAL}}"
      if [ -d "${BASE_SCAN_DIR}" ]; then
        echo "visiblaze-secret: comparing against merge base ${MERGE_BASE}"
        ARGS+=(-base-dir "${BASE_SCAN_DIR}" -base-sha "${MERGE_BASE}")
        [ -n "${BASE_REF:-}" ] && ARGS+=(-base-ref "${BASE_REF:-}")
        # Every commit of the pull request, not only its head: a credential committed and
        # removed again within it is still in the history and must be rotated.
        # Only with a scanner that knows the flag, so an older pinned scanner keeps working.
        case "$HELP_OUT" in
          *-history-head*)
            HIST_HEAD="$(git -C "${GH_WORKSPACE}" rev-parse --verify --quiet "${MB_HEAD}^{commit}" 2>/dev/null || true)"
            [ -n "${HIST_HEAD}" ] && ARGS+=(-history-head "${HIST_HEAD}")
            ;;
        esac
      else
        # The path did not exist on the base — a newly added subtree. Everything in it is
        # genuinely new, but saying so from an empty baseline is a guess dressed as a
        # measurement.
        echo "visiblaze-secret: '${IN_PATH}' does not exist at the merge base, so this is a new subtree; nothing will be called inherited"
      fi
    else
      echo "visiblaze-secret: could not resolve a merge base, so no credential can be shown to be new${GITERR:+ (git: ${GITERR})}"
    fi
  else
    echo "visiblaze-secret: no git history available, so no credential can be shown to be new"
  fi
fi
if [ "${DRY_RUN}" = "true" ]; then
  ARGS+=(-dry-run)
fi
# Feature-detected: a pinned scanner older than -sarif-out would reject the flag and fail the run.
if [ -n "${IN_SARIF_OUTPUT:-}" ]; then
  case "${IN_SARIF_OUTPUT}" in
    /*|*..*) fatal "sarif-output '${IN_SARIF_OUTPUT}' must be a relative path inside the workspace" ;;
  esac
  # The string check does not stop a symlink committed in the pull request: the directory is
  # resolved and must stay in the checkout, and a symlink at the file's own name is refused
  # here and again by the scanner, which never writes through one.
  SARIF_PARENT="$(dirname "${GH_WORKSPACE}/${IN_SARIF_OUTPUT}")"
  if [ -d "${SARIF_PARENT}" ]; then
    SARIF_PARENT_REAL="$(cd "${SARIF_PARENT}" && pwd -P)"
    case "${SARIF_PARENT_REAL}" in
      "${WSREAL}"|"${WSREAL}"/*) ;;
      *) fatal "sarif-output '${IN_SARIF_OUTPUT}' resolves to ${SARIF_PARENT_REAL}, outside the checkout — refusing to write there" ;;
    esac
  fi
  if [ -L "${GH_WORKSPACE}/${IN_SARIF_OUTPUT}" ]; then
    fatal "sarif-output '${IN_SARIF_OUTPUT}' is a symlink in the checkout — refusing to write through it"
  fi
  case "$HELP_OUT" in
    *-sarif-out*) ARGS+=(-sarif-out "${GH_WORKSPACE}/${IN_SARIF_OUTPUT}") ;;
    *) vbz_operational warning Visiblaze "visiblaze-secret: this scanner cannot write SARIF; re-pin to a newer scanner to use sarif-output" ;;
  esac
fi

# The scanner mints its own GitHub OIDC token, for an audience bound to the credential
# ingest route. Nothing is stored in your repository secrets, so there is nothing to
# rotate and nothing to leak. The job must grant `id-token: write`.
#
# No token at all is not always a mistake. GitHub gives a pull request from a FORK no OIDC
# token, whatever the workflow asks for, so for that event the scan still runs here and
# fail-on / fail-on-new are still enforced — the step can still go red on a committed key —
# and nothing is uploaded. Anywhere else a missing token is the missing permission, and it
# stays an error.
LOCAL_ONLY=""
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] && [ "${DRY_RUN}" != "true" ]; then
  if [ "${GH_EVENT:-}" = "pull_request" ] && [ -n "${PR_HEAD_REPO:-}" ] && [ "${PR_HEAD_REPO}" != "${GH_REPOSITORY:-}" ]; then
    LOCAL_ONLY="yes"
    vbz_operational warning Visiblaze "visiblaze-secret: this pull request comes from a fork (${PR_HEAD_REPO}), and GitHub issues no OIDC token to fork pull requests. Scanned on this runner and fail-on enforced; nothing was sent to Visiblaze."
    ARGS+=(-dry-run)
  else
    bail error "no OIDC token available — add 'permissions: { id-token: write }' to this job"
  fi
fi

set +e
"${WORK}/visiblaze-secret-scan" "${ARGS[@]}"
rc=$?
set -e

# Published whatever the exit code, including a policy failure and a failed upload: a
# consumer that only learns the counts on success cannot report on the runs that matter.
if [ -f "$SUMMARY" ]; then
  cat "$SUMMARY" >> "$GITHUB_OUTPUT"
  # The same numbers in the job summary, beside the annotations on the pull request.
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    sv() { grep "^${1}=" "$SUMMARY" | tail -1 | cut -d= -f2-; }
    {
      echo "### Visiblaze — credential scan"
      echo ""
      echo "| | |"
      echo "|---|---|"
      echo "| Findings | $(sv findings) |"
      echo "| Acting on (not test code, not excepted) | $(sv actionable) |"
      echo "| Excepted in .visiblaze/secrets-ignore.yml | $(sv ignored) |"
      if [ "$(sv classified)" = "true" ]; then
        echo "| New in this change / already on the base | $(sv new) / $(sv existing) |"
      fi
      echo "| Files read | $(sv files_read) |"
      if [ "$(sv lines_truncated)" != "" ] && [ "$(sv lines_truncated)" != "0" ]; then
        echo ""
        echo "> $(sv lines_truncated) line(s) were too long to scan whole, so part of the repository was not examined."
      fi
      if [ "$(sv files_unread)" != "" ] && [ "$(sv files_unread)" != "0" ]; then
        echo ""
        echo "> $(sv files_unread) file(s) were not checked (over the size limit, an archive, or not readable). The run log names them."
      fi
      if [ "$(sv folders_skipped)" != "" ] && [ "$(sv folders_skipped)" != "0" ]; then
        echo ""
        echo "> $(sv folders_skipped) folder(s) of installed packages or tool caches were not opened. The run log names them."
      fi
      if [ -s "$FINDINGS_MD" ]; then cat "$FINDINGS_MD"; fi
    } >> "$GITHUB_STEP_SUMMARY"
  fi
else
  # Explicitly zero-ish rather than absent, so a consumer never reads an empty string as a
  # number. status= tells them whether to trust it.
  # Every key a consumer may read, or `outputs.classified` is the empty string and
  # `if: steps.scan.outputs.classified != 'true'` silently reads as "not classified" for a
  # run that simply had no summary — the same empty-string-is-truthy trap the comment above
  # this block was written about.
  printf 'findings=\nactionable=\nignored=\nnew=\nexisting=\nclassified=false\n' >> "$GITHUB_OUTPUT"
fi

# DELIVERY is the `delivery-status` value for every path that got as far as running the
# scanner. `status` keeps saying `complete`, which is the value workflows branch on today
# and therefore cannot move; this is the same fact in the vocabulary visiblaze-sast uses,
# and it carries the dry-run/real distinction `complete` throws away.
#
# On exit 2 the scanner evaluates the policy even when the upload failed. It then writes
# `delivered=false` to the summary; a release that does not write it leaves `sent` meaning only
# that the upload was reached.
if [ "${DRY_RUN}" = "true" ]; then DELIVERY="dry-run"; else DELIVERY="sent"; fi
# A fork pull request was scanned and gated here, and delivered nothing.
if [ -n "${LOCAL_ONLY}" ]; then DELIVERY="failed"; fi
if [ -f "$SUMMARY" ] && grep -q '^delivered=false$' "$SUMMARY"; then DELIVERY="failed"; fi

# A Go program that dies in its runtime (out of memory) also exits with 2. That is no verdict on
# your code, and must not read as one: a release that writes the verdict down is asked for it.
if [ "$rc" -eq 2 ] && [ -n "${SUPPORTS_LIST}" ] && ! grep -qs '^verdict=policy-failed$' "$SUMMARY"; then
  bail error "the scanner stopped before it reached a result (exit 2, no verdict). This is a fault of the scanner, not a finding in your code — the run log has the details"
fi

# Exit 2 is the scanner's policy verdict. That is YOUR result and it is reported as-is,
# regardless of fail-on-error, which governs only whether OUR failures break your build.
if [ "$rc" -eq 2 ]; then
  echo "status=complete" >> "$GITHUB_OUTPUT"
  echo "delivery-status=${DELIVERY}" >> "$GITHUB_OUTPUT"
  echo "policy=fail" >> "$GITHUB_OUTPUT"
  # Exit 2 has three possible deciders: this step's `fail-on`, its `fail-on-new`, and your
  # organisation's pull-request policy, which the platform returns with the upload. The
  # message names the ones that could have fired. With neither input set only the
  # organisation's policy can have blocked; it was once reported as "at or above ." - an
  # empty threshold, blamed on the wrong decider, in the one line GitHub shows on the pull
  # request. The scanner's log above names the credentials and the rule that blocked.
  DECIDERS=""
  [ -n "${IN_FAIL_ON}" ] && DECIDERS="fail-on '${IN_FAIL_ON}'"
  [ -n "${IN_FAIL_ON_NEW:-}" ] && DECIDERS="${DECIDERS:+${DECIDERS} or }fail-on-new '${IN_FAIL_ON_NEW}'"
  ROTATE="Rotate them at the issuer, then purge them from history — deleting the line does not revoke the key."
  if [ -z "${DECIDERS}" ]; then
    vbz_verdict error Visiblaze "visiblaze-secret: this change introduced credentials your organisation's pull-request policy blocks on — the run log names them and the rule that blocked. ${ROTATE}"
  elif [ "${DRY_RUN}" = "true" ] || [ -n "${LOCAL_ONLY}" ]; then
    # Nothing was uploaded, so no organisation policy came back: the inputs decided.
    vbz_verdict error Visiblaze "visiblaze-secret: credentials met ${DECIDERS}. ${ROTATE}"
  else
    vbz_verdict error Visiblaze "visiblaze-secret: credentials met ${DECIDERS}, or your organisation's pull-request policy — the run log says which. ${ROTATE}"
  fi
  exit 2
fi
# Exit 3 is a wrong option: the gate you configured was never applied, and only a change to the
# workflow fixes it. That fails the job whatever fail-on-error says.
if [ "$rc" -eq 3 ]; then
  fatal "the scanner refused an option — the run log names it. Check fail-on and fail-on-new: use critical, high, medium or low"
fi
if [ "$rc" -eq 4 ]; then
  bail error "the scanner crashed, so the code was not checked. This is a fault of the scanner, not a finding in your code — the run log has the details"
fi
if [ "$rc" -eq 5 ]; then
  bail error "the scan finished, but its result was not delivered to Visiblaze, so the platform still shows the previous scan. The findings are in this job's log and summary"
fi
if [ "$rc" -ne 0 ]; then
  # No `policy` is written here, deliberately, and visiblaze-sast does the same: the scan
  # did not reach a verdict, so there is no verdict to report. An absent output reads as an
  # empty string, which is not `pass` — the description says to check `status` first.
  bail error "the scan did not complete (exit ${rc})"
fi
echo "status=complete" >> "$GITHUB_OUTPUT"
echo "delivery-status=${DELIVERY}" >> "$GITHUB_OUTPUT"
# rc 0 with a threshold set means the threshold was evaluated and not met. It cannot mean
# "the threshold was junk and was ignored": the scanner refuses an unrecognised -fail-on
# with exit 3, so `fail-on: severe` never reaches this line.
#
# fail-on-new is the same policy measured against the merge base, and it counts as applied
# only when the scanner could classify new versus existing. When it could not, the gate did
# not run - that is `not-applied`, with blocking-skipped-reason saying why - never `pass`.
SKIPPED_WHY=""
CLASSIFIED=""
if [ -f "$SUMMARY" ]; then
  # `|| true`: `set -e` is back in force here, and a key the summary does not carry is an
  # answer (empty), not a reason to abort the step.
  SKIPPED_WHY="$(grep '^blocking_skipped_reason=' "$SUMMARY" | tail -1 | cut -d= -f2- || true)"
  CLASSIFIED="$(grep '^classified=' "$SUMMARY" | tail -1 | cut -d= -f2- || true)"
fi
if [ -n "${IN_FAIL_ON}" ]; then
  echo "policy=pass" >> "$GITHUB_OUTPUT"
elif [ -n "${IN_FAIL_ON_NEW:-}" ] && [ "${CLASSIFIED}" = "true" ] && [ -z "${SKIPPED_WHY}" ]; then
  echo "policy=pass" >> "$GITHUB_OUTPUT"
else
  echo "policy=not-applied" >> "$GITHUB_OUTPUT"
fi

