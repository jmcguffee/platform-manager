# shellcheck shell=bash
# One report (JSON) and its renderings: terminal text, Markdown, and the HTML dashboard.
#
# Senses write to $PMGR_TMP: findings.jsonl (one finding per line), usage.jsonl
# ({repo, usage}), unseen.txt (one line per thing we couldn't read), and the
# clusters.json / accounts.json status files from access_sweep.

report_build() {
  local findings usage unseen
  findings=$(cat "$PMGR_TMP/findings.jsonl" 2>/dev/null | jq -cs . | sort_findings)
  findings=$(printf '%s' "$findings" | auth_collapse | sort_findings)
  usage=$(cat "$PMGR_TMP/usage.jsonl" 2>/dev/null | jq -cs 'map({(.repo): .usage}) | add // {}')
  unseen=$(jq -R . "$PMGR_TMP/unseen.txt" 2>/dev/null | jq -cs .)
  local sources metrics
  sources=$(cat "$PMGR_TMP/sources.jsonl" 2>/dev/null | jq -cs .)
  metrics=$(cat "$PMGR_TMP/metrics.jsonl" 2>/dev/null | jq -cs .)
  jq -n --argjson findings "$findings" --argjson usage "$usage" --argjson unseen "${unseen:-[]}" \
    --argjson sources "${sources:-[]}" --argjson metrics "${metrics:-[]}" \
    --argjson config "$PMGR_CONFIG_JSON" --arg pim "$(pim_url)" --arg areas "${PMGR_AREAS:-}" --arg workspace "$(pmgr_workspace)" \
    --slurpfile clusters "$PMGR_TMP/clusters.json" --slurpfile accounts "$PMGR_TMP/accounts.json" '
    # The session state to show: "gated" when a ticket-gated environment simply isn'"'"'t activated.
    def aws_state: if (.gated // false) and (.auth.state == "expired" or .auth.state == "no_access") then "gated" else .auth.state end;
    ($clusters[0] + $accounts[0]) as $targets
    # A finding'"'"'s environment from the cluster or account its resource starts with.
    | def env_of($r): ($r | split("/")[0] | split(":")[0]) as $who
        | [$targets[] | select(.name == $who or .aws_profile == $who) | .env | select(. != null)] | first;
    def env_rank: ["sandbox","dev","test","qa","rc","stg","stage","staging","uat","prd","prod","production"] as $o
        | ($o | index(.)) // 50;
    # ok: every cluster reachable and session live; gated: not activated, by design; broken: anything else.
    def environments:
      [$targets[] | . + {aws: aws_state} | .env //= "unassigned"] | group_by(.env)
      | map(. as $g | {env: $g[0].env, gated: ($g | any(.gated // false)),
             targets: [$g[] | .name] | unique,
             ok: [$g[] | select((.aws == "ok" or .aws == "expiring") and ((has("context") | not) or .kubernetes == "ok")) | .name] | unique,
             not_activated: [$g[] | select(.aws == "gated") | .name] | unique}
          | . + {broken: (.targets - .ok - .not_activated)}
          | . + {status: (if (.broken | length) > 0 then "broken" elif (.not_activated | length) > 0 and (.ok | length) == 0 then "not_activated"
                          elif (.not_activated | length) > 0 then "partial" else "ok" end)})
      | sort_by(.gated, (.env | env_rank), .env)
      | map(. as $e | . + {findings: ([$findings[] | select((.env // env_of(.resource)) == $e.env) | .severity]
                                       | group_by(.) | map({(.[0]): length}) | add // {})});
    {
      generated_at: (now | todateiso8601),
      areas: ($areas | split(" ") | map(select(. != ""))),
      workspace: $workspace,
      settings: {
        lookback_days: ($config.github.lookback_days // 14),
        utilization_days: ($config.utilization.lookback_days // 14),
        ci_usd_per_minute: ($config.cost.actions_usd_per_minute // 0.008),
        oncall_people: [($config.datadog.people // [])[] | ascii_downcase],
        oncall_days: ($config.datadog.oncall_days // 7),
        github_org: ($config.github.org // ""),
        pim_url: $pim,
        repos: [$config.github.repos // [] | .[] | {name, kind: (.kind // "other")}]
      },
      clusters: [$clusters[0][] | {name, context, current, env, gated: (.gated // false), aws: aws_state, arn: .auth.arn,
                 kubernetes, expires_at: .auth.expires_at}],
      accounts: [$accounts[0][] | {name, profile: .aws_profile, env, gated: (.gated // false), aws: aws_state, arn: .auth.arn,
                 account: .auth.account}],
      # One row per environment, lower environments first and gated ones last, so a healthy dev and uat
      # read as the baseline and an un-ticketed prd reads as "not activated", not "broken".
      environments: environments,
      # A stable short id per finding (a djb2 hash of check and resource), for Diagnose. Findings about
      # a cluster or account carry its environment.
      findings: [$findings[] | . + {env: (.env // env_of(.resource))}
                 | . + {id: ("f" + ((.check + "|" + .resource) | reduce explode[] as $c (5381; (. * 33 + $c) % 4294967296) | tostring))}],
      usage_minutes: $usage,
      unseen: $unseen,
      metrics: $metrics,
      # Clusters and accounts first, from the access results, then what each sense recorded.
      sources: (
        [$clusters[0][] | {type: "cluster", name, ok: (.kubernetes == "ok"),
           env, gated: (aws_state == "gated"),
           detail: (if .kubernetes == "skipped" and aws_state == "gated" then "Not checked: \(.env) roles need a ticket to activate"
                    else ({ok: "Reachable", gone: .detail, not_active: .detail, skipped: "Not checked: the AWS session for \(.aws_profile) is \(.auth.state | gsub("_"; " "))"}[.kubernetes]
                    // "Kubernetes: \(.kubernetes | gsub("_"; " ")). \(.detail)") end),
           fix: "", context}]
        + [($clusters[0][], $accounts[0][]) | select(.auth.state != "ok" and .auth.state != "expiring") | {type: "account", name: .aws_profile,
           ok: false, env, gated: (aws_state == "gated"),
           detail: (if aws_state == "gated" then "Not activated: \(.env) roles need a ticket to activate"
                    else "AWS session is \(.auth.state | gsub("_"; " ")): \(.auth.detail)" end),
           fix: "Run pmgr login \(.name)"}]
        | unique_by([.type, .name])) + $sources
    }'
}

# report_exit REPORT : 1 when anything is error or critical, else 0.
report_exit() {
  jq -e '[.findings[] | select(.severity == "error" or .severity == "critical")] | length == 0' <<<"$1" >/dev/null
}

report_text() {
  local color=0 all=${2:-0}
  [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && color=1
  jq -r --argjson color "$color" --argjson all "$all" '
    def c($code; $s): if $color == 1 then "\u001b[\($code)m\($s)\u001b[0m" else $s end;
    def pad($n): . + (" " * ([$n - length, 0] | max));
    def session: if .aws == "ok" then "ok" elif .aws == "gated" then "not activated (ticket)" else (.aws | gsub("_"; " ")) end;
    def env_line:
      ((.findings.critical // 0) + (.findings.error // 0)) as $bad
      | if .status == "ok" then c("32"; "ok") + " (\(.ok | length) of \(.targets | length) reachable)"
        elif .status == "not_activated" then c("2"; "not activated: needs a ticket, so not checked (\(.not_activated | join(", ")))")
        elif .status == "partial" then c("33"; "partly checked") + ": \(.not_activated | join(", ")) not activated (needs a ticket)"
        else c("31"; "access broken") + ": \(.broken | join(", "))" end
      + (if $bad > 0 then ", " + c("31"; "\($bad) error(s)") else "" end)
      + (if (.findings.warning // 0) > 0 then ", \(.findings.warning) warning(s)" else "" end);
    {critical: "35", error: "31", warning: "33", info: "36"} as $colors
    | {critical: "CRIT", error: "ERR ", warning: "WARN", info: "INFO"} as $labels
    | {auth: "Access", cluster: "Clusters", workload: "Workloads", apps: "Apps", traffic: "Load balancing", lifecycle: "Lifecycle", edge: "Edge (WAF, CloudFront, ALB, ACM)", data: "Data stores", identity: "Identity (IAM)", compute: "Compute and network", utilization: "Utilization", oncall: "On-call", security: "Security", argo: "Argo CD", pipeline: "Pipelines", workflow: "Workflow gaps"} as $titles
    | ([.environments[]?.env] | map(select(. != null))) as $env_order
    | def env_pos: (.env // "unassigned") as $e | ($env_order | index($e)) // 99;
    ([.clusters[] | [env_pos, (if .current then "*" else "" end), (.env // "-"), .name, session,
          (if .kubernetes == "skipped" then "-" else (.kubernetes | gsub("_"; " ")) end), .context]]
       + [.accounts[] | [env_pos, "", (.env // "-"), .name, session, "-", "(account \(if .account == "" then .profile else .account end))"]]
       | sort_by(.[0]) | map(.[1:])) as $rows
    | (if $all == 1 then .findings else [.findings[] | select(.severity != "info")] end) as $shown
    | ((.findings | length) - ($shown | length)) as $hidden
    | (if ($rows | length) > 0 then
        ([["", "ENV", "NAME", "AWS SESSION", "KUBERNETES", "CONTEXT"]] + $rows) as $t
        | [range(0; 6) as $i | [$t[][$i] | length] | max] as $w
        | ($t[] | [range(0; 6) as $i | .[$i] | pad($w[$i])] | join("  ") | sub(" +$"; "")), ""
       else empty end),
      (if ([.environments[]?] | length) > 1 or ([.environments[]? | select(.status != "ok")] | length) > 0 then
         c("1"; "By environment"),
         (.environments[] | "  \(.env | pad(12)) " + env_line), ""
       else empty end),
      (if .changes then .changes as $ch
         | c("1"; "Since the last run: \($ch.new | length) new, \($ch.fixed | length) fixed\(if ($ch.unchecked | length) > 0 then ", \($ch.unchecked | length) not checked" else "" end)") + c("2"; "  (pmgr changes lists them)"), ""
       else empty end),
      ([.changes.new[]?.id]) as $new_ids |
      (if ($shown | length) == 0 then
         (if (.unseen | length) > 0 then c("33"; "No problems in what pmgr could check, but some things weren'"'"'t checked (listed below).")
          else c("32"; if $hidden > 0 then "No warnings or errors." else "No problems found." end) end)
       else empty end),
      ($shown | group_by(.area) | sort_by(.[0].area as $a | ["auth","oncall","security","identity","edge","data","compute","cluster","workload","apps","traffic","lifecycle","utilization","argo","pipeline","workflow"] | index($a))[]
        | c("1"; $titles[.[0].area] // .[0].area),
          (.[] | "  \(c($colors[.severity]; $labels[.severity])) \(if (.id as $i | $new_ids | index($i)) != null then c("1"; "NEW ") else "" end)\(if .env then "[\(.env)] " else "" end)\(.resource): \(.message)",
                 (if .fix != "" then "       fix: \(.fix)" else empty end),
                 (.where[]? | "       code: \(.repo)/\(.path):\(.line)"),
                 (if .link != "" then "       \(c("4"; .link))" else empty end))),
      (if (.usage_minutes | length) > 0 then
         c("1"; "\nWhere CI time goes (approximate minutes)"),
         (.usage_minutes | to_entries[] | select(.value | length > 0) | "  \(.key): " + ([.value | to_entries | sort_by(-.value)[:3][]
           | "\(.key) \(.value | round)"] | join(", ")))
       else empty end),
      (if $hidden > 0 then c("2"; "\n\($hidden) info-level finding(s) hidden. Use --all to show them.") else empty end),
      (if (.unseen | length) > 0 then c("2"; "\nCouldn'"'"'t read (no findings reported for these): " + (.unseen | join("; ")))
       else empty end)
  ' <<<"$1"
}

report_md() {
  jq -r '
    {auth: "Access", cluster: "Clusters", workload: "Workloads", apps: "Apps", traffic: "Load balancing", lifecycle: "Lifecycle", edge: "Edge (WAF, CloudFront, ALB, ACM)", data: "Data stores", identity: "Identity (IAM)", compute: "Compute and network", utilization: "Utilization", oncall: "On-call", security: "Security", argo: "Argo CD", pipeline: "Pipelines", workflow: "Workflow gaps"} as $titles
    | (.findings | group_by(.severity) | map({(.[0].severity): length}) | add // {}) as $n
    | "# Platform report, \(.generated_at | fromdateiso8601 | strftime("%B %-d, %Y %H:%M")) UTC", "",
      ([["critical","error","warning","info"][] as $s | "**\($n[$s] // 0)** \($s)"] | join(", ")),
      (if ((.clusters | length) + (.accounts | length)) > 0 then
        "", "## Access", "", "| | Environment | Name | AWS session | Kubernetes |", "|---|---|---|---|---|",
        ([.environments[]?.env]) as $order | def pos: ((.env // "unassigned") as $e | $order | index($e)) // 99;
        (.clusters | sort_by(pos)[] | "| \(if .current then "*" else "" end) | \(.env // "-") | \(.name) | \(if .aws == "gated" then "not activated (needs a ticket)" else .aws | gsub("_"; " ") end) | \(.kubernetes | gsub("_"; " ")) |"),
        (.accounts | sort_by(pos)[] | "| | \(.env // "-") | \(.name) | \(if .aws == "gated" then "not activated (needs a ticket)" else .aws | gsub("_"; " ") end) | - |")
       else empty end),
      (if ([.environments[]?] | length) > 0 then
        "", "## By environment", "", "| Environment | Status | Reachable | Not activated | Broken | Errors | Warnings |", "|---|---|---|---|---|---|---|",
        (.environments[] | "| \(.env)\(if .gated then " (ticket)" else "" end) | \({ok: "ok", not_activated: "not activated", partial: "partly checked", broken: "access broken"}[.status]) | \(.ok | length)/\(.targets | length) | \(.not_activated | join(", ")) | \(.broken | join(", ")) | \((.findings.critical // 0) + (.findings.error // 0)) | \(.findings.warning // 0) |")
       else empty end),
      (.findings | group_by(.area) | sort_by(.[0].area as $a | ["auth","oncall","security","identity","edge","data","compute","cluster","workload","apps","traffic","lifecycle","utilization","argo","pipeline","workflow"] | index($a))[]
        | "", "## \($titles[.[0].area] // .[0].area)", "",
          (.[] | "- **\(.severity)** \(if .env then "[\(.env)] " else "" end)`\(.resource)`: \(.message)"
                 + (if .fix != "" then "  \n  Fix: \(.fix)" else "" end)
                 + (if .link != "" then "  \n  \(.link)" else "" end))),
      (if (.usage_minutes | length) > 0 then
        "", "## Where CI time goes", "", "| Repo | Workflow | Minutes |", "|---|---|---|",
        (.usage_minutes | to_entries[] | .key as $r | .value | to_entries | sort_by(-.value)[:5][]
          | "| \($r) | \(.key) | \(.value | round) |")
       else empty end),
      (if (.unseen | length) > 0 then "", "## Not checked", "", (.unseen[] | "- \(.)") else empty end)
  ' <<<"$1"
}

# report_html REPORT [live] : the dashboard as one self-contained file with the report embedded.
# "live" is for `pmgr ui`'s server: the page may then call back to it (and only it) to sync.
report_html() {
  local ui="$PMGR_ROOT/share/pmgr/ui" data="$PMGR_TMP/report-embed.json" live=0
  [ "${2:-}" = live ] && live=1
  # Keep the JSON from closing the <script> element it sits in.
  jq -c . <<<"$1" | sed 's#</#<\\/#g' >"$data"
  awk -v css="$ui/app.css" -v js="$ui/app.js" -v data="$data" -v live="$live" \
    -v csp_from="default-src 'none';" -v csp_to="default-src 'none'; connect-src 'self';" '
    /<link rel="stylesheet" href="app.css">/ {
      print "<style>"; while ((getline line < css) > 0) print line; print "</style>"; next
    }
    /Content-Security-Policy/ && live == 1 { sub(csp_from, csp_to) }
    /<script src="app.js" defer><\/script>/ {
      if (live == 1) print "<script id=\"pmgr-live\" type=\"application/json\">true</script>"
      printf "<script id=\"pmgr-data\" type=\"application/json\">"
      while ((getline line < data) > 0) print line
      print "</script>"
      print "<script>"; while ((getline line < js) > 0) print line; print "</script>"; next
    }
    { print }' "$ui/index.html"
}
