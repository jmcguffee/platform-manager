# shellcheck shell=bash
# Core helpers: config, findings, and running other programs.
#
# Written for bash 3.2 (the macOS default): no associative arrays, no mapfile,
# no ${var,,}. Structured data lives in JSON and goes through jq.

# shellcheck disable=SC2034  # used by the other modules
PMGR_VERSION="0.2.0"
# shellcheck disable=SC2034
PMGR_JQ="$PMGR_ROOT/lib/pmgr/jq"
SEVERITIES='["critical","error","warning","info"]'

die() {
  printf 'pmgr: %s\n' "$*" >&2
  exit 2
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required. Install it with: brew install ${2:-$1}"
}

# need_jq : jq 1.8 or later. Older jq (1.7, as some Linux distributions ship) rejects syntax pmgr uses,
# and would fail with confusing parse errors instead of this.
need_jq() {
  need jq jq
  local v
  v=$(jq --version 2>/dev/null | sed -E 's/^jq-//')
  case $v in
    1.[0-7] | 1.[0-7].* | 0.*) die "jq 1.8 or later is required; this is jq $v. Upgrade it with: brew upgrade jq" ;;
  esac
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

first_line() {
  # First non-empty line, trimmed and capped, for error details.
  printf '%s\n' "$1" | awk 'NF { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); print substr($0, 1, 300); exit }'
}

# --- temp space -----------------------------------------------------------

pmgr_tmp_init() {
  PMGR_TMP=$(mktemp -d "${TMPDIR:-/tmp}/pmgr.XXXXXX") || die "Can't create a temp directory"
  chmod 700 "$PMGR_TMP"
  # shellcheck disable=SC2064  # expand now, so the trap removes this exact directory
  trap "rm -rf '$PMGR_TMP'" EXIT
  export PMGR_TMP
}

# capture NAME CMD... : runs CMD with output in $PMGR_TMP/NAME.out and .err, returns its exit code.
# No shell is involved: arguments are passed as-is, so values from config or APIs can't inject.
capture() {
  local name=$1
  shift
  if ! command -v "$1" >/dev/null 2>&1; then
    : >"$PMGR_TMP/$name.out"
    printf '%s: command not found\n' "$1" >"$PMGR_TMP/$name.err"
    return 127
  fi
  "$@" >"$PMGR_TMP/$name.out" 2>"$PMGR_TMP/$name.err"
}

out() { cat "$PMGR_TMP/$1.out" 2>/dev/null; }
err() { cat "$PMGR_TMP/$1.err" 2>/dev/null; }

# --- config ---------------------------------------------------------------

# --- workspaces ------------------------------------------------------------
# One per contract: its own config, history, last report, tunnels and watch. Chosen by -w NAME, then
# $PMGR_WORKSPACE, then `pmgr workspace use NAME`; none means the default (config.yaml, as before).
PMGR_CONFIG_DIR="$HOME/.config/platform-manager"

pmgr_workspace() {
  local ws=${PMGR_WORKSPACE:-}
  [ -n "$ws" ] || ws=$(cat "$PMGR_CONFIG_DIR/current-workspace" 2>/dev/null)
  [ "$ws" = default ] && ws=""
  case $ws in *[!a-z0-9_-]*) die "Workspace names use lowercase letters, digits, - and _ ('$ws' doesn't)" ;; esac
  printf '%s' "$ws"
}

# pmgr_cache : this workspace's cache directory (history, last report, tunnels, watch state).
pmgr_cache() {
  local ws base="${XDG_CACHE_HOME:-$HOME/.cache}/platform-manager"
  ws=$(pmgr_workspace)
  if [ -n "$ws" ]; then printf '%s/workspaces/%s' "$base" "$ws"; else printf '%s' "$base"; fi
}

config_path() {
  local ws
  if [ -n "${PMGR_CONFIG:-}" ]; then printf '%s' "$PMGR_CONFIG"; return; fi
  ws=$(pmgr_workspace)
  if [ -n "$ws" ]; then printf '%s/workspaces/%s.yaml' "$PMGR_CONFIG_DIR" "$ws"; else printf '%s/config.yaml' "$PMGR_CONFIG_DIR"; fi
}

# Load the YAML config once as JSON into $PMGR_CONFIG_JSON and validate it.
config_load() {
  local path
  path=$(config_path)
  [ -f "$path" ] || die "No config at $path. Run 'pmgr init' to create one."
  PMGR_CONFIG_JSON=$(yq -o=json '.' "$path" 2>&1) || die "$path: $PMGR_CONFIG_JSON"
  [ -n "$PMGR_CONFIG_JSON" ] && [ "$PMGR_CONFIG_JSON" != "null" ] || PMGR_CONFIG_JSON='{}'
  local problem
  problem=$(jq -r '
    def keys_ok($allowed; $where): (keys - $allowed) as $bad
      | if ($bad | length) > 0 then "\($where): unknown keys \($bad | join(", "))" else empty end;
    [
      (.clusters // [] | to_entries[] | .key as $i | .value
        | keys_ok(["name","context","aws_profile","environment","expected_role","pim_group","region","eks_cluster","argocd_namespace","argocd_service","argocd_port",
                   "argocd_secret","argocd_secret_key","argocd_secret_profile","argocd_username"];
                  "clusters[\($i)]"),
          (if (.name // "") == "" or (.context // "") == "" or (.aws_profile // "") == ""
           then "clusters[\($i)]: name, context and aws_profile are required" else empty end)),
      (.github.repos // [] | to_entries[] | .key as $i | .value
        | keys_ok(["name","kind","path"]; "github.repos[\($i)]"),
          (if ((.kind // "other") | IN("terraform","gitops","app","other")) | not
           then "github.repos[\($i)]: kind must be terraform, gitops, app or other" else empty end)),
      (if ([.clusters // [] | .[].name] | length) != ([.clusters // [] | .[].name] | unique | length)
       then "Cluster names must be unique" else empty end),
      (if (.aws.refresh_command // ["aws"]) | (type != "array" or length == 0 or any(type != "string"))
       then "aws.refresh_command must be a list of strings" else empty end),
      (if (.access.gated_environments // []) | (type != "array" or any(type != "string"))
       then "access.gated_environments must be a list of environments, e.g. [prd]" else empty end),
      (if (.access.ticket_url // "") | type != "string"
       then "access.ticket_url must be a URL" else empty end),
      (if (.aws.regions // []) | (type != "array" or any(type != "string"))
       then "aws.regions must be a list of regions, e.g. [us-east-1, us-west-2]" else empty end),
      (.utilization.regions // {} | to_entries[] | select((.value | type) as $t | ($t != "string" and $t != "array"))
       | "utilization.regions.\(.key) must be a region or a list of regions")
    ] | first // empty' <<<"$PMGR_CONFIG_JSON")
  [ -z "$problem" ] || die "Config error in $path: $problem"
  export PMGR_CONFIG_JSON
}

# cfg JQ_FILTER : read a value from the loaded config.
cfg() { jq -r "$1" <<<"$PMGR_CONFIG_JSON"; }

pim_url() {
  jq -r 'if (.pim | has("activation_url")) then .pim.activation_url // ""
         else "https://portal.azure.com/#view/Microsoft_Azure_PIMCommon/ActivationMenuBlade/~/aadgroup" end' \
    <<<"$PMGR_CONFIG_JSON"
}

# --- environments ---------------------------------------------------------
# Each cluster and account belongs to an environment (dev, uat, prd, ...). Some environments' roles
# need a ticket to activate, so an inactive session there is the normal state, not a fault: pmgr
# reports it as "not activated" and treats the lower environments as the baseline.

# with_env JSON_ARRAY : each entry (cluster or account) plus env (lowercase, or null) and gated.
# env: the entry's own `environment`, then security.account_environments for its profile, then a
# whole-word environment in its name, profile or context. Aliases are folded (prod and production
# are prd; stage and staging are stg) so one environment is one group.
with_env() {
  jq -c --argjson cfg "$PMGR_CONFIG_JSON" '
    def low: (. // "") | tostring | ascii_downcase;
    def canon: low | {prod: "prd", production: "prd", stage: "stg", staging: "stg"}[.] // .;
    def from_name: low
      | (capture("(^|[-_./:])(?<e>prd|prod|production|uat|rc|stg|stage|staging|dev|qa|test|sandbox)([-_./:]|$)") // {}).e;
    ([($cfg.access.gated_environments // ["prd"])[] | canon]) as $gated
    | map(. + {env: ((.environment // $cfg.security.account_environments[.aws_profile // ""]
                      // (.name | from_name) // (.aws_profile | from_name) // (.context | from_name))
                     | if . == null or . == "" then null else canon end)}
          | .env as $e | . + {gated: ($e != null and ($gated | index($e)) != null)})' <<<"$1"
}

# --- findings -------------------------------------------------------------

# finding CHECK SEVERITY AREA RESOURCE MESSAGE [FIX] [LINK] [EVIDENCE_JSON] : one finding as a JSON line.
finding() {
  jq -cn --arg check "$1" --arg severity "$2" --arg area "$3" --arg resource "$4" --arg message "$5" \
    --arg fix "${6:-}" --arg link "${7:-}" --argjson evidence "${8:-"{}"}" \
    '{check: $check, severity: $severity, area: $area, resource: $resource, message: $message,
      fix: $fix, link: $link, evidence: $evidence}'
}

# Sort findings (a JSON array) most severe first, then by area and resource.
sort_findings() {
  jq --argjson order "$SEVERITIES" 'sort_by((.severity as $s | $order | index($s)), .area, .resource)'
}

# --- sources and metrics --------------------------------------------------
# A source row says what pmgr tried to read and what happened, so "nothing shows up" always
# has an explanation on screen. A metric row is one measured thing (a workflow, a database, a
# cluster) for the detailed tables.

# source_row TYPE NAME OK DETAIL [FIX] [EXTRA_JSON]
source_row() {
  jq -cn --arg type "$1" --arg name "$2" --argjson ok "$3" --arg detail "$4" --arg fix "${5:-}" \
    --argjson extra "${6:-"{}"}" '{type: $type, name: $name, ok: $ok, detail: $detail, fix: $fix} + $extra' \
    >>"$PMGR_TMP/sources.jsonl"
}

# metric_rows : append JSON lines from stdin to the metrics file.
metric_rows() { cat >>"$PMGR_TMP/metrics.jsonl"; }
