# shellcheck shell=bash
# Over- and under-utilization: RDS, Redshift, ElastiCache and MSK from CloudWatch, and EKS from
# requests, capacity and metrics-server. Read-only: describe/list calls and GetMetricData.

# The accounts to check: every profile with a working session, once per AWS account.
# util_skipped : note each account no sweep could read because its AWS session isn't working.
# Not seeing isn't the same as nothing there, so the report says what wasn't checked.
util_skipped() {
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    grep -qxF "$line" "$PMGR_TMP/unseen.txt" 2>/dev/null || printf '%s\n' "$line" >>"$PMGR_TMP/unseen.txt"
  done < <(jq -rs '[.[0][], .[1][] | {profile: .aws_profile, state: (.auth.state // "unknown"), env, gated: (.gated // false)}]
      | map(select(.state != "ok" and .state != "expiring")) | unique_by(.profile)[]
      | (if .gated and (.state == "expired" or .state == "no_access") then "\(.env) role not activated (needs a ticket)" else null end) as $gated
      | ($gated // {expired: "AWS session expired", no_access: "no access", no_profile: "no such AWS profile", network: "AWS unreachable",
          no_cli: "no AWS CLI", wrong_role: "wrong role"}[.state] // "AWS session not working (\(.state))") as $why
      | "\(.profile): \($why), so its accounts weren'"'"'t checked for utilization or security"' \
      "$PMGR_TMP/clusters.json" "$PMGR_TMP/accounts.json" 2>/dev/null)
}

util_accounts() {
  jq -sc '[.[0][] | {label: .name, profile: .aws_profile, account: .auth.account, state: .auth.state}]
          + [.[1][] | {label: .name, profile: .aws_profile, account: .auth.account, state: .auth.state}]
          | map(select(.state == "ok" or .state == "expiring"))
          | unique_by(.account) | map({label: .profile, profile, account})' \
    "$PMGR_TMP/clusters.json" "$PMGR_TMP/accounts.json"
}

# util_regions PROFILE ACCOUNT : the regions to check in that account, one per line.
#   utilization.regions[PROFILE] (one region or a list) > aws.regions (every account) >
#   the profile's own region plus every region a configured cluster in that account runs in.
util_regions() {
  local profile=$1 account=${2:-} r
  r=$(jq -r --arg p "$profile" '(.utilization.regions[$p] // .aws.regions // []) | if type == "string" then . else .[] end' <<<"$PMGR_CONFIG_JSON")
  if [ -z "$r" ]; then
    r=$(aws_setting "$profile" region)
    if [ -n "$account" ] && [ -f "$PMGR_TMP/clusters.json" ]; then
      r=$(printf '%s\n' "$r"; jq -r --arg a "$account" '.[] | select(.auth.account == $a)
        | .region // (.context | select(startswith("arn:aws") and (split(":") | length) >= 6) | split(":")[3]) // empty' "$PMGR_TMP/clusters.json")
    fi
  fi
  r=$(printf '%s\n' "$r" | grep -E '^[a-z]{2}(-gov)?-[a-z]+-[0-9]+$' | awk '!seen[$0]++')
  printf '%s\n' "${r:-us-east-1}"
}
util_region() { util_regions "$1" | head -n 1; }

# util_account_sweep LABEL PROFILE ACCOUNT : every region of one account.
util_account_sweep() {
  local region
  while IFS= read -r region; do
    util_region_sweep "$1" "$2" "$region"
  done < <(util_regions "$2" "${3:-}")
}

# util_describe KEY PROFILE REGION ARGS... : one describe call into $dir/KEY.json, "null" if unreadable.
util_describe() {
  local key=$1 profile=$2 region=$3
  shift 3
  if capture "util-$key-$profile" aws "$@" --profile "$profile" --region "$region" --output json \
    --cli-connect-timeout 5 --cli-read-timeout 30; then
    cp "$PMGR_TMP/util-$key-$profile.out" "$UTIL_DIR/$key.json"
  else
    printf 'null' >"$UTIL_DIR/$key.json"
  fi
}

# util_account_sweep LABEL PROFILE : findings for one account's managed data services.
util_region_sweep() {
  local label=$1 profile=$2 region=$3 days
  days=$(cfg '.utilization.lookback_days // 14')
  UTIL_DIR="$PMGR_TMP/util/$(safe_key "$profile-$region")"
  mkdir -p "$UTIL_DIR"

  util_describe rds "$profile" "$region" rds describe-db-instances &
  util_describe redshift "$profile" "$region" redshift describe-clusters &
  util_describe cache "$profile" "$region" elasticache describe-cache-clusters &
  util_describe kafka "$profile" "$region" kafka list-clusters-v2 &
  wait

  # MSK needs broker IDs for its per-broker metrics.
  local msk="[]" arn name
  if [ "$(cat "$UTIL_DIR/kafka.json")" != null ]; then
    local itype
    while IFS=$'\t' read -r arn name itype; do
      [ -n "$arn" ] || continue
      if capture "util-msk-nodes" aws kafka list-nodes --cluster-arn "$arn" --profile "$profile" --region "$region" --output json; then
        msk=$(jq -c --arg n "$name" --argjson have "$msk" \
          --arg t "$itype" '$have + [{ClusterName: $n, instanceType: $t, brokers: [.NodeInfoList[]? | .BrokerNodeInfo.BrokerId | select(. != null) | floor]}]' \
          "$PMGR_TMP/util-msk-nodes.out")
      fi
    done < <(jq -r '.ClusterInfoList[]? | select(.ClusterType == "PROVISIONED") | [.ClusterArn, .ClusterName, (.Provisioned.BrokerNodeGroupInfo.InstanceType // "")] | @tsv' "$UTIL_DIR/kafka.json")
  fi

  local missing="" svc
  for svc in rds redshift cache kafka; do [ "$(cat "$UTIL_DIR/$svc.json")" = null ] && missing="$missing $svc"; done
  [ -z "$missing" ] || printf "%s (%s): couldn't list%s\n" "$label" "$region" "$(printf '%s' "$missing" |
    sed 's/ rds/ RDS,/; s/ redshift/ Redshift,/; s/ cache/ ElastiCache,/; s/ kafka/ MSK,/; s/,$//')" >>"$PMGR_TMP/unseen.txt"

  local resources queries
  resources=$(jq -n --slurpfile rds "$UTIL_DIR/rds.json" --slurpfile redshift "$UTIL_DIR/redshift.json" \
    --slurpfile cache "$UTIL_DIR/cache.json" --argjson msk "$msk" \
    '{rds: $rds[0], redshift: $redshift[0], cache: $cache[0], msk: $msk}')
  queries=$(jq -c -f "$PMGR_JQ/utilization_queries.jq" <<<"$resources")
  [ "$(jq length <<<"$queries")" -gt 0 ] || return 0

  # GetMetricData returns at most 100,800 points per call, so size the batches to the window.
  local per_call start end total i=0 results="[]" token
  per_call=$((100800 / (days * 24)))
  [ "$per_call" -gt 500 ] && per_call=500
  total=$(jq length <<<"$queries")
  end=$(jq -rn --arg now "${PMGR_NOW:-}" '(if $now == "" then now else ($now | tonumber) end) | floor | todateiso8601')
  start=$(jq -rn --arg e "$end" --argjson d "$days" '$e | fromdateiso8601 - ($d * 86400) | todateiso8601')
  while [ "$i" -lt "$total" ]; do
    jq -c --argjson i "$i" --argjson n "$per_call" '.[$i:$i + $n] | map(.query)' <<<"$queries" >"$UTIL_DIR/q-$i.json"
    token=""
    while :; do
      local args=(cloudwatch get-metric-data --metric-data-queries "file://$UTIL_DIR/q-$i.json"
        --start-time "$start" --end-time "$end" --profile "$profile" --region "$region" --output json)
      [ -n "$token" ] && args+=(--next-token "$token")
      if ! capture "util-cw-$i" aws "${args[@]}"; then
        printf "%s (%s): couldn't read CloudWatch metrics\n" "$label" "$region" >>"$PMGR_TMP/unseen.txt"
        return 0
      fi
      results=$(jq -c --argjson have "$results" '$have + (.MetricDataResults // [])' "$PMGR_TMP/util-cw-$i.out")
      token=$(jq -r '.NextToken // ""' "$PMGR_TMP/util-cw-$i.out")
      [ -n "$token" ] || break
    done
    i=$((i + per_call))
  done
  # Pages of one query come back as separate results with the same Id: join them.
  results=$(jq -c 'group_by(.Id) | map({Id: .[0].Id, Timestamps: (map(.Timestamps // []) | add),
                                         Values: (map(.Values // []) | add)})' <<<"$results")

  local rows prices
  rows=$(jq -cn --argjson resources "$resources" --argjson queries "$queries" --argjson results "$results" \
    --argjson days "$days" --arg label "$label" --arg region "$region" --argjson t "$(util_thresholds)" \
    '{resources: $resources, queries: $queries, results: $results, days: $days, t: $t, label: $label, region: $region}' |
    jq -c -f "$PMGR_JQ/utilization.jq" | jq -cs .)
  util_account_source "$label" "$region" "$rows"
  # Price every resource, and the size each oversized one would move to.
  prices=$(jq -c '(map(select(has("kind")))) as $m
      | ($m[] | .price),
        (.[] | select(has("check") and .down != null) | . as $f
         | ($m[] | select(.kind == $f.svc and .name == $f.target) | .price + {type: $f.down}))' <<<"$rows" |
    PRICE_PROFILE=$profile price_rows)
  jq -c --argjson prices "${prices:-"{}"}" -f "$PMGR_JQ/cost_apply.jq" <<<"$rows" >"$UTIL_DIR/priced.jsonl"
  jq -c 'select(has("kind"))' "$UTIL_DIR/priced.jsonl" | metric_rows
  jq -c 'select(has("check"))' "$UTIL_DIR/priced.jsonl"
}

# util_account_source LABEL REGION ROWS : what was found in an account, for the Sources view.
util_account_source() {
  local summary
  summary=$(jq -r 'map(select(has("kind"))) | group_by(.kind) | map("\(length) \({rds: "RDS", redshift: "Redshift", elasticache: "ElastiCache", msk: "MSK"}[.[0].kind])") | join(", ")' <<<"$3")
  source_row account "$1" true "Checked ${summary:-no RDS, Redshift, ElastiCache or MSK} in $2 over $(cfg '.utilization.lookback_days // 14') days"
}

util_thresholds() {
  cfg '{cpu_low: (.utilization.cpu_low // 10), cpu_low_peak: (.utilization.cpu_low_peak // 30),
        cpu_high: (.utilization.cpu_high // 80), msk_cpu_high: (.utilization.msk_cpu_high // 60),
        storage_low: (.utilization.storage_free_low // 15), disk_high: (.utilization.disk_high // 80),
        memory_high: (.utilization.memory_high // 80)} | tojson'
}

# util_eks CLUSTER_JSON : EKS capacity findings, reusing the workload sense's collected lists.
util_eks() {
  local c=$1 name ctx profile dir
  name=$(jq -r .name <<<"$c") ctx=$(jq -r .context <<<"$c") profile=$(jq -r .aws_profile <<<"$c")
  dir="$PMGR_TMP/workloads/$(safe_key "$name")"
  [ -f "$dir/pods.json" ] || workloads_collect "$c" "$dir"
  local m kind
  for m in pods nodes; do
    kind="${m%s}metrics"
    if capture "eksm-$(safe_key "$name")-$m" env AWS_PROFILE="$profile" kubectl --context "$ctx" --request-timeout=20s \
      get --raw "/apis/metrics.k8s.io/v1beta1/$m" && jq -e 'has("items")' "$PMGR_TMP/eksm-$(safe_key "$name")-$m.out" >/dev/null 2>&1; then
      cp "$PMGR_TMP/eksm-$(safe_key "$name")-$m.out" "$dir/$kind.json"
    else
      printf 'null' >"$dir/$kind.json"
    fi
  done
  [ "$(cat "$dir/podmetrics.json")" != null ] ||
    printf "%s: usage (metrics-server isn't installed or readable), so only requests were checked\n" "$name" >>"$PMGR_TMP/unseen.txt"
  jq -cn --slurpfile pods "$dir/pods.json" --slurpfile nodes "$dir/nodes.json" \
    --slurpfile pm "$dir/podmetrics.json" --slurpfile nm "$dir/nodemetrics.json" \
    '{pods: $pods[0], nodes: $nodes[0], podmetrics: $pm[0], nodemetrics: $nm[0]}' |
    jq -c --arg cluster "$name" --arg region "$(jq -r '(.region // "") as $r | if $r != "" then $r elif (.context | startswith("arn:aws:eks:")) then (.context | split(":")[3]) else "" end' <<<"$c")" \
      --argjson ignore "$(cfg '.workloads.ignore_namespaces // [] | tojson')" -f "$PMGR_JQ/eks_utilization.jq" |
    jq -cs . >"$dir/eks-rows.json"
  local prices
  prices=$(jq -c '.[] | select(.kind == "eks") | .node_types[] | select(.spot | not) | {svc: "ec2", region, type}' "$dir/eks-rows.json" |
    PRICE_PROFILE=$profile price_rows)
  jq -c --argjson prices "${prices:-"{}"}" -f "$PMGR_JQ/eks_cost.jq" "$dir/eks-rows.json" >"$dir/eks-priced.jsonl"
  jq -c 'select(.kind == "eks")' "$dir/eks-priced.jsonl" | metric_rows
  jq -c 'select(has("check"))' "$dir/eks-priced.jsonl"
}

# utilization_sweep : every account and every reachable cluster.
utilization_sweep() {
  local a c
  util_skipped
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    util_account_sweep "$(jq -r .label <<<"$a")" "$(jq -r .profile <<<"$a")" "$(jq -r .account <<<"$a")"
  done < <(util_accounts | jq -c '.[]')
  while IFS= read -r c; do
    [ -n "$c" ] || continue
    [ "$(jq -r .kubernetes <<<"$c")" = ok ] && util_eks "$c"
  done < <(jq -c '.[]' "$PMGR_TMP/clusters.json")
  return 0
}
