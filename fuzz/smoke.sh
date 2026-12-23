#!/usr/bin/env bash
# 60 second smoke of every target and build variant, from the seeds and dictionaries, on the CPUs in
# SMOKE_CPUS (default 0,1: the plain build runs on the first, the ASan build on the second, concurrently).
# Output: $FZ/smoke/results.tsv (one row per target and variant), crash files under
# $FZ/smoke/<variant>/<target>/crashes. A crash does not stop the run, but the script exits with 1 if a target
# was missing, returned an error or left a crash file, and with 2 if a named target does not exist. Crash files
# of an earlier run are moved to $FZ/smoke/<variant>/<target>.crashes-<time>.*.
#   FZ=/work/fuzz-scopex SMOKE_SECONDS=60 SMOKE_CPUS=0,1 bash fuzz/smoke.sh [target...]
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FZ="${FZ:-/work/fuzz-scopex}"
secs="${SMOKE_SECONDS:-60}"
cpus="${SMOKE_CPUS:-0,1}"
cpu_a="${cpus%%,*}"; cpu_b="${cpus##*,}"
out="$FZ/smoke"; mkdir -p "$out"
results="$out/results.tsv"
printf 'variant\ttarget\texec_per_s\tcov\tft\tcorpus\tcrash_files\tnote\n' > "$results"

rows=()
while IFS=$'\t' read -r t _ maxlen tmo rss; do
  [[ -n "$t" && "$t" != \#* ]] || continue
  if (( $# > 0 )); then [[ " $* " == *" $t "* ]] || continue; fi
  rows+=("$t"$'\t'"$maxlen"$'\t'"$tmo"$'\t'"$rss")
done < "$here/campaign.tsv"
for wanted in "$@"; do
  known=
  for row in ${rows[@]+"${rows[@]}"}; do [[ "${row%%$'\t'*}" != "$wanted" ]] || known=1; done
  [[ -n "$known" ]] || { echo "no target named $wanted in $here/campaign.tsv" >&2; exit 2; }
done
(( ${#rows[@]} > 0 )) || { echo "no targets in $here/campaign.tsv" >&2; exit 2; }

run() {   # <suffix> <variant label> <cpu> <target> <maxlen> <timeout> <rss>
  local suffix="$1" variant="$2" cpu="$3" t="$4" maxlen="$5" tmo="$6" rss="$7"
  local d="$out/$variant/$t" aside
  if [[ -n "$(find "$d/crashes" -type f 2>/dev/null | head -n 1)" ]]; then
    aside="$(mktemp -d "$d.crashes-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")" && mv "$d/crashes" "$aside/" || return
    echo "moved earlier crash files of $t ($variant) to $aside" >&2
  fi
  rm -rf "$d"; mkdir -p "$d/corpus" "$d/crashes"
  local dict=(); [[ -s "$here/dicts/$t.dict" ]] && dict=(-dict="$here/dicts/$t.dict")
  TMPDIR="$d" taskset -c "$cpu" "$FZ/bin/$t$suffix" "$d/corpus" "$here/seeds/$t" \
    -max_total_time="$secs" -timeout="$tmo" -rss_limit_mb="$rss" -max_len="$maxlen" \
    -print_final_stats=1 -artifact_prefix="$d/crashes/" ${dict[@]+"${dict[@]}"} > "$d/log" 2>&1
  local rc=$?
  local line execs cov ft corp crashes
  line="$(grep -E '^#[0-9]+[[:space:]]+(DONE|pulse|NEW|REDUCE|INITED)' "$d/log" | tail -n 1)"
  cov="$(sed -n 's/.*cov: \([0-9]*\).*/\1/p' <<< "$line")"
  ft="$(sed -n 's/.* ft: \([0-9]*\).*/\1/p' <<< "$line")"
  corp="$(sed -n 's/.* corp: \([0-9]*\).*/\1/p' <<< "$line")"
  execs="$(sed -n 's/^stat::average_exec_per_sec: *//p' "$d/log" | tail -n 1)"
  [[ -n "$execs" && "$execs" != 0 ]] || execs="$(sed -n 's/.*exec\/s: \([0-9]*\).*/\1/p' <<< "$line")"
  crashes="$(find "$d/crashes" -type f | wc -l | tr -d ' ')"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\trc=%s\n' "$variant" "$t" "${execs:-?}" "${cov:-?}" "${ft:-?}" "${corp:-?}" "$crashes" "$rc" >> "$results"
}

for row in "${rows[@]}"; do
  IFS=$'\t' read -r t maxlen tmo rss <<< "$row"
  run "" plain "$cpu_a" "$t" "$maxlen" "$tmo" "$rss" &
  run .asan asan "$cpu_b" "$t" "$maxlen" "$tmo" "$rss" &
  wait
done
column -t -s $'\t' "$results" || cat "$results"

# Each target has to give one clean row for each variant.
clean="$(awk -F '\t' 'NR > 1 && $7 == "0" && $8 == "rc=0"' "$results" | wc -l)"
if (( clean != 2 * ${#rows[@]} )); then
  echo "smoke failed: a target is missing, returned an error or left a crash file; see $results" >&2
  exit 1
fi
