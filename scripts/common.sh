# shellcheck shell=bash disable=SC2034,SC2154
# Shared helpers for the Visiblaze GitHub actions.
#
# This file is the single source. Each action carries an identical copy at scripts/common.sh,
# because a published action can only read files inside its own repository; a test fails when a
# copy differs from this file. Sourced by bash, never run on its own.
#
# Callers set VBZ_NAME (the log prefix, e.g. "visiblaze-sca") before sourcing.

# ── Log sections ──
# Folded groups keep the result at the top level of the log and the download / verify detail one
# click away. A failure closes the open group first (callers' fatal/bail call vbz_endgroup), so
# the error is never folded away.
VBZ_IN_GROUP=""
vbz_group() { vbz_endgroup; echo "::group::${VBZ_NAME:-visiblaze}: $*"; VBZ_IN_GROUP=1; }
vbz_endgroup() { if [ -n "${VBZ_IN_GROUP}" ]; then echo "::endgroup::"; VBZ_IN_GROUP=""; fi; }

# ── Booleans ──
# vbz_norm_bool <input name> <value>: prints true, false or invalid. Anything not clearly true or
# false is refused rather than guessed, so `dry-run: True` can never fall through to an upload.
vbz_norm_bool() {
  case "$(printf '%s' "$2" | tr 'A-Z' 'a-z')" in
    true|yes|1|on)     printf 'true'  ;;
    false|no|0|off|"") printf 'false' ;;
    *) vbz_operational error Visiblaze "${VBZ_NAME:-visiblaze}: ${1} must be true or false, got '${2}'" >&2
       printf 'invalid' ;;
  esac
}

# ── The Visiblaze endpoint ──
# vbz_api_base <api-url input> <default>: prints the base URL the action appends its own route to.
# The input may be the bare origin or a full route any Visiblaze action documents; a known route is
# removed, so a value copied from any of the actions works in all of them. Empty input uses the
# default; prints nothing when neither is set.
vbz_api_base() {
  local v="${1:-}"
  [ -n "$v" ] || v="${2:-}"
  while [ "${v%/}" != "$v" ]; do v="${v%/}"; done
  case "$v" in
    */v1/code/findings|*/v1/code/secrets|*/v1/code/malware|*/v1/code/sca/inventory|*/v1/code/sca/findings|\
    */v1/code/sca|*/v1/code/iac/findings|*/v1/iac-index/ingest|*/v1/code/rules)
      v="${v%/v1/*}" ;;
  esac
  printf '%s' "$v"
}

# vbz_check_url <url>: 0 when it is an https URL with no characters a URL cannot carry.
vbz_check_url() {
  case "${1:-}" in
    *[[:space:][:cntrl:]\"\'\`]*) return 1 ;;
    https://?*) return 0 ;;
    *) return 1 ;;
  esac
}

# vbz_origin <url>: scheme://host[:port].
vbz_origin() { printf '%s' "$1" | awk -F/ '{print $1"//"$3}'; }

# vbz_origin_allowed <origin> <space-separated allowlist>: 0 when the origin is listed.
vbz_origin_allowed() {
  local o
  for o in $2; do
    [ "$1" = "$o" ] && return 0
  done
  return 1
}

# vbz_resolve_api <api-url input> <dry-run: true|false>
#
# Sets API_BASE from the input, or from DEFAULT_API_ORIGIN in pins.env when the input is empty.
# Returns 1 with the reason in VBZ_API_ERROR when the run must stop. A real upload may only go to
# an origin listed in ALLOWED_API_ORIGINS (pins.env, fixed at the commit you pinned), because
# api-url is editable by anyone who can edit the workflow and the upload carries this job's
# token. A dry run sends nothing, so it needs no endpoint and is not held to the list; an
# endpoint it is given must still be https.
vbz_resolve_api() {
  VBZ_API_ERROR=""
  API_BASE="$(vbz_api_base "${1:-}" "${DEFAULT_API_ORIGIN:-}")"
  if [ -z "$API_BASE" ]; then
    [ "${2:-}" = "true" ] && return 0
    VBZ_API_ERROR="api-url is not set, and this action has no default Visiblaze endpoint. Set api-url to the endpoint your Visiblaze console shows."
    return 1
  fi
  if ! vbz_check_url "$API_BASE"; then
    VBZ_API_ERROR="api-url must be https, got '${1:-$API_BASE}'"
    return 1
  fi
  [ "${2:-}" = "true" ] && return 0
  if [ -z "${ALLOWED_API_ORIGINS:-}" ]; then
    VBZ_API_ERROR="pins.env set no allowed origins — the file is truncated, mis-sourced, or has an unquoted multi-value ALLOWED_API_ORIGINS. Refusing to send anything."
    return 1
  fi
  if ! vbz_origin_allowed "$(vbz_origin "$API_BASE")" "$ALLOWED_API_ORIGINS"; then
    VBZ_API_ERROR="api-url origin $(vbz_origin "$API_BASE") is not one this action permits — data may only be sent to a Visiblaze endpoint listed in pins.env"
    return 1
  fi
  return 0
}

# ── Which commit the findings are filed under ──
# vbz_warn_if_not_pr_head <checkout dir> <pull request head sha>
# On pull_request_target the default checkout is the BASE branch, while the actions file findings
# under the pull request's head commit, so a clean result would be recorded for code that was not
# scanned. Warns when that is the case; scanning the head needs an explicit checkout of it.
vbz_warn_if_not_pr_head() {
  [ "${GITHUB_EVENT_NAME:-}" = "pull_request_target" ] || return 0
  [ -n "${2:-}" ] || return 0
  local head
  head="$(git -C "$1" rev-parse HEAD 2>/dev/null || true)"
  if [ "$head" != "$2" ]; then
    vbz_operational warning Visiblaze "${VBZ_NAME:-visiblaze}: this pull_request_target run checked out ${head:-an unknown commit}, not the pull request's head ${2}. The results describe the checkout but are filed under the head. Check out the head commit before this step, or run on pull_request."
  fi
}

# ── Pull-request annotations ──
# GitHub keeps at most 10 annotations of each level per step and drops the rest without a word.
# Every writer in one step (this library and the scanner binaries) shares one budget file, named
# by VISIBLAZE_ANNOTATION_BUDGET, with the scanners' rules:
#   findings (vbz_annotate)            at most 7 per level; the rest are counted in "omitted", and
#                                      vbz_annotation_finish prints one "More findings" notice for
#                                      every writer of the step at its end (the 10th notice is kept
#                                      free for it);
#   run-status messages (vbz_operational) while errors < 8 and warnings/notices < 9, then one
#                                      "More messages" annotation per level, then the log only;
#   the step's verdict (vbz_verdict)   always printed: the 10th error is kept free for it.
# File: {"used":{"error":n,"warning":n,"notice":n},"overflow_noticed":bool,
#        "more_messages":{"error":bool,"warning":bool,"notice":bool},"omitted":n}

# vbz_annotation_budget_reset <action name>: names this step's budget file and starts it empty, so
# a reused (self-hosted) runner or an earlier step never leaves it spent. Call once, at the start.
vbz_annotation_budget_reset() {
  export VISIBLAZE_ANNOTATION_BUDGET="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/visiblaze-annotations-${1:-action}-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}.json"
  rm -f "${VISIBLAZE_ANNOTATION_BUDGET}"
}

# Budget state: VBZ_USED_<level>, VBZ_OVERFLOW, VBZ_MORE_<level>, VBZ_OMITTED.
_vbz_budget_load() {
  local f="${VISIBLAZE_ANNOTATION_BUDGET:-}" l v
  VBZ_OVERFLOW=false; VBZ_OMITTED=0
  for l in error warning notice; do printf -v "VBZ_USED_$l" 0; printf -v "VBZ_MORE_$l" false; done
  [ -n "$f" ] && [ -s "$f" ] || return 0
  for l in error warning notice; do
    v="$(sed -n 's/.*"used":{[^}]*"'"$l"'":\([0-9]*\).*/\1/p' "$f")"; printf -v "VBZ_USED_$l" '%s' "${v:-0}"
    grep -Eq '"more_messages":\{[^}]*"'"$l"'":true' "$f" && printf -v "VBZ_MORE_$l" true
  done
  grep -q '"overflow_noticed":true' "$f" && VBZ_OVERFLOW=true
  v="$(sed -n 's/.*"omitted":\([0-9]*\).*/\1/p' "$f")"; VBZ_OMITTED="${v:-0}"
  return 0
}
_vbz_budget_save() {
  local f="${VISIBLAZE_ANNOTATION_BUDGET:-}"
  [ -n "$f" ] || return 0
  printf '{"used":{"error":%d,"warning":%d,"notice":%d},"overflow_noticed":%s,"more_messages":{"error":%s,"warning":%s,"notice":%s},"omitted":%d}\n' \
    "$VBZ_USED_error" "$VBZ_USED_warning" "$VBZ_USED_notice" "$VBZ_OVERFLOW" \
    "$VBZ_MORE_error" "$VBZ_MORE_warning" "$VBZ_MORE_notice" "$VBZ_OMITTED" > "$f"
}
_vbz_level() { case "${1:-}" in error|warning) printf '%s' "$1" ;; *) printf notice ;; esac; }
# Workflow-command escaping, as scanreport.EscapeAnnotation / EscapeAnnotationProp do, after
# removing any user:password@ from URLs (an annotation is shown to everyone on the pull request).
_vbz_redact() { printf '%s' "$1" | sed -E 's#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@[:space:]]+@#\1***@#g'; }
_vbz_esc() { local s; s="$(_vbz_redact "$1")"; s="${s//%/%25}"; s="${s//$'\r'/%0D}"; printf '%s' "${s//$'\n'/%0A}"; }
_vbz_prop() { local s; s="$(_vbz_esc "$1")"; s="${s//:/%3A}"; printf '%s' "${s//,/%2C}"; }

# vbz_operational <level> <title> <message>: a message about the run itself (not a finding).
# Always written to the log (stderr); annotated while the level has room, then one "More messages"
# annotation for the level, then the log only.
vbz_operational() {
  local level title="${2:-Visiblaze}" msg="${3:-}" used more limit
  level="$(_vbz_level "$1")"
  echo "$(_vbz_redact "$msg")" >&2
  _vbz_budget_load
  used="VBZ_USED_$level"; more="VBZ_MORE_$level"
  limit=9; [ "$level" = error ] && limit=8
  if [ "${!used}" -lt "$limit" ]; then
    printf -v "$used" '%s' $(( ${!used} + 1 ))
    echo "::${level} title=$(_vbz_prop "$title")::$(_vbz_esc "$msg")"
  elif [ "${!more}" != true ]; then
    printf -v "$more" true
    printf -v "$used" '%s' $(( ${!used} + 1 ))
    echo "::${level} title=More messages::More Visiblaze messages for this step are in the job log."
  fi
  _vbz_budget_save
}

# vbz_verdict <level> <title> <message>: the step's outcome (the fail-on result). Always
# annotated, in the slot every other writer leaves free.
vbz_verdict() {
  local level used
  level="$(_vbz_level "$1")"
  _vbz_budget_load
  used="VBZ_USED_$level"
  printf -v "$used" '%s' $(( ${!used} + 1 ))
  echo "::${level} title=$(_vbz_prop "${2:-Visiblaze}")::$(_vbz_esc "${3:-}")"
  _vbz_budget_save
}

# The one "N more" notice for every finding any writer of the step held back.
_vbz_more_findings_msg() {
  printf '%d more finding(s) are not annotated on this pull request (GitHub shows at most 10 per level). The most severe are shown; see %s for all of them.' "$1" "${2:-the job summary}"
}

# vbz_annotate <file> <where the full list is>
#
# The file holds one finding per line, worst first, tab separated:
#   level (error|warning|notice)  path  line  title  message
# Prints the findings the step's budget allows (7 per level). The rest are added to the step's
# "omitted" count (said in the log) for vbz_annotation_finish to report once; with no budget file
# (outside our actions) the notice is printed at once instead. Prints nothing outside GitHub Actions.
vbz_annotate() {
  [ "${GITHUB_ACTIONS:-}" = "true" ] || return 0
  [ -s "$1" ] || return 0
  local f="${VISIBLAZE_ANNOTATION_BUDGET:-}" state held
  _vbz_budget_load
  state="$(awk -F '\t' \
      -v ue="$VBZ_USED_error" -v uw="$VBZ_USED_warning" -v un="$VBZ_USED_notice" '
    function esc(s) { gsub(/%/, "%25", s); gsub(/\r/, "%0D", s); gsub(/\n/, "%0A", s); return s }
    function prop(s) { s = esc(s); gsub(/:/, "%3A", s); gsub(/,/, "%2C", s); return s }
    BEGIN { used["error"] = ue + 0; used["warning"] = uw + 0; used["notice"] = un + 0 }
    {
      lvl = $1; if (lvl != "error" && lvl != "warning") lvl = "notice"
      if (used[lvl] >= 7) { omitted++; next }
      used[lvl]++
      line = ($3 ~ /^[0-9]+$/ && $3 > 0) ? $3 : 1
      if ($2 == "") printf "::%s title=%s::%s\n", lvl, prop($4), esc($5)
      else printf "::%s file=%s,line=%d,title=%s::%s\n", lvl, prop($2), line, prop($4), esc($5)
    }
    END { printf "STATE %d %d %d %d\n", used["error"], used["warning"], used["notice"], omitted + 0 }' "$1")"
  printf '%s\n' "$state" | grep -v '^STATE '
  read -r _ VBZ_USED_error VBZ_USED_warning VBZ_USED_notice held <<<"$(printf '%s\n' "$state" | grep '^STATE ' | tail -1)"
  [ "${held:-0}" -gt 0 ] || { [ -z "$f" ] || _vbz_budget_save; return 0; }
  echo "${VBZ_NAME:-visiblaze}: ${held} finding(s) are not annotated on this pull request; see ${2:-the job summary}." >&2
  if [ -z "$f" ]; then
    echo "::notice title=More findings::$(_vbz_esc "$(_vbz_more_findings_msg "$held" "${2:-}")")"
    return 0
  fi
  VBZ_OMITTED=$((VBZ_OMITTED + held))
  _vbz_budget_save
}

# vbz_annotation_finish [where the full list is]: the step's last word on annotations. Call it
# at the end of the step (from the EXIT trap, so an early exit runs it too). When any writer held
# findings back, prints the one "More findings" notice, in the notice slot every writer leaves free.
vbz_annotation_finish() {
  [ -n "${VISIBLAZE_ANNOTATION_BUDGET:-}" ] || return 0
  _vbz_budget_load
  [ "$VBZ_OMITTED" -gt 0 ] && [ "$VBZ_OVERFLOW" != true ] && [ "$VBZ_USED_notice" -lt 10 ] || return 0
  echo "::notice title=More findings::$(_vbz_esc "$(_vbz_more_findings_msg "$VBZ_OMITTED" "${1:-}")")"
  VBZ_OVERFLOW=true
  VBZ_USED_notice=$((VBZ_USED_notice + 1))
  _vbz_budget_save
}

# ── Uploads ──
# vbz_post <response file> <curl arguments...>
#
# One POST, retried when the cause is ours and passing: 429 (rate limited), 502, 503, 504, or no
# response at all. Each attempt gives up after 10 s without a connection or 120 s in all. A 429 waits what Retry-After asks (seconds), capped; anything else waits a short,
# growing delay. At most VBZ_POST_ATTEMPTS attempts (default 4), so a run never hangs on us. Every
# other status returns at once. Prints the final HTTP status, 000 when no response arrived; the
# response body is in the response file. Credentials belong in header or config files passed in the
# arguments, never on this command line.
vbz_post() {
  local resp="$1"; shift
  local attempt=1 max="${VBZ_POST_ATTEMPTS:-4}" code wait hdrs="${resp}.headers"
  while :; do
    : > "$hdrs"
    code="$(curl -sS --connect-timeout 10 --max-time "${VBZ_POST_MAX_TIME:-120}" \
      -o "$resp" -D "$hdrs" -w '%{http_code}' "$@" 2>"${resp}.err")" || true
    case "$code" in ''|*[!0-9]*) code=000 ;; esac
    case "$code" in
      429|502|503|504|000) ;;
      *) break ;;
    esac
    [ "$attempt" -lt "$max" ] || break
    wait="$(vbz_retry_wait "$hdrs" "$attempt")"
    if [ "$code" = "000" ]; then
      echo "${VBZ_NAME:-visiblaze}: no response from Visiblaze; trying again in ${wait}s (attempt $((attempt + 1)) of ${max})" >&2
    else
      echo "${VBZ_NAME:-visiblaze}: Visiblaze is busy (HTTP ${code}); trying again in ${wait}s (attempt $((attempt + 1)) of ${max})" >&2
    fi
    sleep "$wait"
    attempt=$((attempt + 1))
  done
  # With no answer at all, curl's own reason (DNS, TLS, timeout) is the only clue; say it.
  if [ "$code" = "000" ] && [ -s "${resp}.err" ]; then
    echo "${VBZ_NAME:-visiblaze}: no response from Visiblaze: $(tail -1 "${resp}.err")" >&2
  fi
  rm -f "$hdrs" "${resp}.err"
  printf '%s' "$code"
}

# vbz_retry_wait <response headers file> <attempt>: seconds to wait. Retry-After in seconds when
# the server sent one (leading zeros allowed), else 5 × attempt (also for an HTTP date or anything
# unreadable); capped at 30, plus up to 20% jitter so many jobs refused together do not all come
# back in the same second.
vbz_retry_wait() {
  local ra w
  ra="$(tr -d '\r' < "$1" 2>/dev/null | awk 'tolower($1) == "retry-after:" {print $2}' | tail -1)"
  case "$ra" in
    ''|*[!0-9]*) w=$((5 * $2)) ;;
    *) if [ "${#ra}" -gt 4 ]; then w=30; else w=$((10#$ra)); fi ;;
  esac
  [ "$w" -ge 1 ] 2>/dev/null || w=1
  [ "$w" -le 30 ] || w=30
  printf '%s' $((w + (RANDOM % (w / 5 + 1))))
}
