#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Keep developer or service credentials and endpoint overrides out of the fixture.
while IFS= read -r variable; do
    if [[ "$variable" == SCOPEXD_* ]]; then
        unset "$variable"
    fi
done < <(compgen -e)

cd -- "$(dirname -- "$0")/.."
work="$(mktemp -d "${TMPDIR:-/tmp}/scopexd-e2e.XXXXXXXX")"
daemon_pid=
fixture_pid=
calendar_pid=
witness_pid=
cleanup() {
    for pid in "$calendar_pid" "$witness_pid"; do
        if [[ -n "$pid" ]]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [[ -n "$daemon_pid" ]]; then
        kill -TERM "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    if [[ -n "$fixture_pid" ]]; then
        kill -TERM "$fixture_pid" 2>/dev/null || true
        wait "$fixture_pid" 2>/dev/null || true
    fi
    rm -f -- "$work"/{scopexd,scopex,fixture,fixture.log,server.log,config.json,provider.json,state.sqlite,state.sqlite-shm,state.sqlite-wal,state.sqlite.scopexd-lease,state.sqlite.scopexd-lease-journal,state.sqlite.head,headers,body,alice.jar,amir.jar,log.key,log.pub,tester.key,tester.pub,alice.key,alice.pub,amir.key,amir.pub,grant.json,readback.json,bundle.json,alice.sig,amir.sig,nonce.json,proof.json,signup-nonce.json,signup.json,alice-options.json,alice-enrolment.json,amir-options.json,amir-enrolment.json,token,old.note,new.note,consistency.json,intent.json,revoke.json,witness,witness.seed,witness.pub,witness.sqlite,witness.sqlite-shm,witness.sqlite-wal,witness.log,calendar.json,calendar.log,anchor.progress}
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'printf "Scopex server workflow failed at line %s.\n" "$LINENO" >&2' ERR
trap 'exit 1' INT TERM

for cmd in go curl jq; do
    command -v "$cmd" >/dev/null || { printf 'Missing test tool %s\n' "$cmd" >&2; exit 1; }
done

CGO_ENABLED=0 go build -o "$work/scopex" ./cmd/scopex
CGO_ENABLED=0 go build -o "$work/scopexd" ./cmd/scopexd
CGO_ENABLED=0 go build -o "$work/witness" ./cmd/scopex-witness
CGO_ENABLED=0 go test -c -o "$work/fixture" ./internal/server
cli="$work/scopex"
origin=scopex-e2e
"$cli" keygen log --origin "$origin" --private "$work/log.key" --public "$work/log.pub" >/dev/null
"$cli" keygen tester --private "$work/tester.key" --public "$work/tester.pub" >/dev/null
for signer in alice amir; do
    "$cli" keygen signer --private "$work/$signer.key" --public "$work/$signer.pub" >/dev/null
done

SCOPEX_FIXTURE_ACTION=serve SCOPEX_FIXTURE_OUTPUT="$work/provider.json" \
    "$work/fixture" -test.run '^TestCurlFixture$' -test.timeout=3m >"$work/fixture.log" 2>&1 &
fixture_pid=$!
for ((attempt=0; attempt<100; attempt++)); do
    if jq -e '.issuer | startswith("http://127.0.0.1:")' "$work/provider.json" >/dev/null 2>&1; then
        break
    fi
    kill -0 "$fixture_pid" 2>/dev/null || { printf '%s\n' 'OIDC fixture exited early' >&2; exit 1; }
    sleep 0.05
done
jq -e '.issuer | startswith("http://127.0.0.1:")' "$work/provider.json" >/dev/null

# Anchoring: the in-repo witness and a loopback calendar whose proofs stay pending.
SCOPEX_FIXTURE_ACTION=calendar SCOPEX_FIXTURE_OUTPUT="$work/calendar.json" \
    "$work/fixture" -test.run '^TestCurlFixture$' -test.timeout=3m >"$work/calendar.log" 2>&1 &
calendar_pid=$!
"$work/witness" keygen --name witness.e2e.test --algorithm ed25519 --seed-file "$work/witness.seed" >"$work/witness.pub"
"$work/witness" --seed-file "$work/witness.seed" --algorithm ed25519 --name witness.e2e.test --listen 127.0.0.1:0 \
    --state "$work/witness.sqlite" --init-state --log-public-key "$(cat "$work/log.pub")" 2>"$work/witness.log" &
witness_pid=$!
witness_address=
for ((attempt=0; attempt<100; attempt++)); do
    witness_address="$(sed -n 's/^witness listening on //p' "$work/witness.log" 2>/dev/null || true)"
    if [[ "$witness_address" == 127.0.0.1:* ]] && jq -e .url "$work/calendar.json" >/dev/null 2>&1; then
        break
    fi
    sleep 0.05
done
[[ "$witness_address" == 127.0.0.1:* ]]
calendar_url="$(jq -er .url "$work/calendar.json")"
jq -n --arg path "$work/state.sqlite" --arg origin "$origin" --arg key "$work/log.key" --slurpfile provider "$work/provider.json" \
    --arg witness "http://$witness_address" --arg wkey "$(cat "$work/witness.pub")" --arg calendar "$calendar_url" \
    --arg progress "$work/anchor.progress" '
    {listen:"127.0.0.1:0",public_origin:"http://localhost",database:$path,log_origin:$origin,log_key_file:$key,
     allow_test_oidc:true,ip_per_minute:500,account_per_minute:500,providers:{fake:$provider[0],removed:$provider[0]},
     anchoring:{witnesses:[{url:$witness,key:$wkey}],witness_quorum:1,calendars:[$calendar],
                bitcoin_explorer:$calendar,interval_seconds:1,progress_file:$progress}}' >"$work/config.json"

# start_daemon <SCOPEXD_PROVIDERS value> [flags]
start_daemon() {
    local providers="$1" code
    shift
    : >"$work/server.log" # A restart must not read the previous address.
    SCOPEXD_PROVIDERS="$providers" "$work/scopexd" -config "$work/config.json" "$@" >"$work/server.log" 2>&1 &
    daemon_pid=$!
    address=
    for ((attempt=0; attempt<100; attempt++)); do
        address="$(jq -Rr 'fromjson? | select(.msg == "scopexd listening") | .address' "$work/server.log")"
        [[ "$address" == 127.0.0.1:* ]] && break
        kill -0 "$daemon_pid" 2>/dev/null || { printf '%s\n' 'scopexd exited early' >&2; exit 1; }
        sleep 0.05
    done
    [[ "$address" == 127.0.0.1:* ]]
    # curl honours Secure cookies for localhost. Route the localhost test origin to
    # the ephemeral listener without changing either the cookie origin or DNS.
    http=(curl --silent --show-error --noproxy '*' --max-time 8 --connect-to "localhost:80:$address")
    # Nothing is signed until the witness has answered.
    for ((attempt=0; attempt<200; attempt++)); do
        code="$("${http[@]}" -o /dev/null -w '%{http_code}' http://localhost/readyz || true)"
        [[ "$code" == 200 ]] && return
        sleep 0.1
    done
    printf 'scopexd was not ready after %s attempts, last HTTP %s\n' "$attempt" "$code" >&2
    exit 1
}
stop_daemon() {
    kill -TERM "$daemon_pid"
    wait "$daemon_pid"
    daemon_pid=
    grep -q '"msg":"scopexd shut down"' "$work/server.log"
}
# Only the first start may create the log.
start_daemon "$(jq -c '{fake:.}' "$work/provider.json")" -init-log

request() {
    local expected="$1" label="$2" url="$3" code
    shift 3
    code="$("${http[@]}" -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@" "$url")"
    if [[ "$code" != "$expected" ]]; then
        printf '%s returned HTTP %s, expected %s\n' "$label" "$code" "$expected" >&2
        exit 1
    fi
}
location() {
    awk 'tolower($1)=="location:" {sub(/\r$/, "", $2); print $2}' "$work/headers"
}
acall() {
    local code="$1" label="$2" signer="$3" path="$4" csrf="$5"
    shift 5
    request "$code" "$label" "http://localhost$path" -b "$work/$signer.jar" \
        -H "X-CSRF-Token: $csrf" -H 'Origin: http://localhost' "$@"
}
tcall() {
    local code="$1" label="$2" path="$3"
    shift 3
    request "$code" "$label" "http://localhost$path" -H "Authorization: Bearer $tester_token" "$@"
}
json=(-H 'Content-Type: application/json')
request 200 readiness http://localhost/readyz
request 200 login-page http://localhost/login
# The variable replaces the file's providers, so its extra entry is gone.
request 200 providers http://localhost/v1/providers
jq -e '.==["fake"]' "$work/body" >/dev/null
# The page's policy must allow its style sheet, which wraps the grant text.
request 200 passkeys-page http://localhost/passkeys
grep -qF 'href="/passkeys.css"' "$work/body"
grep -qF "; style-src 'self'" "$work/headers"
request 200 passkeys-style http://localhost/passkeys.css
for signer in alice amir; do
    request 302 login http://localhost/v1/login/fake -c "$work/$signer.jar"
    authorize="$(location)"
    [[ "$authorize" == http://127.0.0.1:*/authorize\?* ]]
    request 302 provider "${authorize}&user=$signer"
    callback="$(location)"
    [[ "$callback" == http://localhost/v1/login/fake/callback\?* ]]
    request 401 unbound-callback "$callback"
    request 303 callback "$callback" -b "$work/$signer.jar" -c "$work/$signer.jar"
    if [[ "$signer" == alice ]]; then
        # The first sign-in of an organisation publishes nothing until a person confirms it.
        [[ "$(location)" == /login/register ]]
        request 200 registration http://localhost/v1/login/registration -b "$work/alice.jar"
        jq -e '.idp_admin and .domains==["one.example.test"]' "$work/body" >/dev/null
        registration_csrf="$(jq -er .csrf_token "$work/body")"
        request 204 register http://localhost/v1/login/registration -X POST -b "$work/alice.jar" -c "$work/alice.jar" \
            -H "X-CSRF-Token: $registration_csrf" -H 'Origin: http://localhost'
    fi
    grep -qi '^set-cookie: __Host-scopex_session=.*; HttpOnly; Secure; SameSite=Lax' "$work/headers"
    request 401 replay-callback "$callback" -b "$work/$signer.jar"
    request 200 session http://localhost/v1/session -b "$work/$signer.jar"
    csrf="$(jq -er .csrf_token "$work/body")"
    org="$(jq -er .org_id "$work/body")"
    # The holder of the key signs the server's challenge before the key is public.
    acall 200 key-options "$signer" /v1/org/keys/ed25519/options "$csrf" -X POST
    cp "$work/body" "$work/$signer-options.json"
    "$cli" key prove --key "$work/$signer.key" --options "$work/$signer-options.json" --org "$org" \
        --origin http://localhost --out "$work/$signer-enrolment.json" >/dev/null
    acall 201 add-key "$signer" /v1/org/keys/ed25519 "$csrf" "${json[@]}" --data-binary "@$work/$signer-enrolment.json"
    key_id="$(jq -er '.key_id | select(startswith("key-"))' "$work/body")"
    jq -e '.assurance == "idp-admin" and .alg == "ed25519"' "$work/body" >/dev/null
    if [[ "$signer" == alice ]]; then
        alice_csrf="$csrf"
        alice_key="$key_id"
        org_id="$org"
    else
        amir_csrf="$csrf"
        amir_key="$key_id"
        [[ "$org_id" == "$org" ]]
    fi
done

acall 204 policy alice /v1/org/policy "$alice_csrf" -X PUT "${json[@]}" --data-binary '{"minimum_signers":2}'
request 200 domain http://localhost/v1/orgs/one.example.test
jq -e --arg org "$org_id" '.entry.org_id==$org and .entry.evidence_digest and (.entry | has("identity_evidence") | not)' "$work/body" >/dev/null
grep -qi '^cache-control: public,' "$work/headers"
request 200 signup-nonce http://localhost/v1/testers/nonce
cp "$work/body" "$work/signup-nonce.json"
"$cli" tester signup-request --key "$work/tester.key" --nonce "$work/signup-nonce.json" --origin http://localhost \
    --name 'Synthetic Tester' --out "$work/signup.json" >/dev/null
request 201 tester http://localhost/v1/testers "${json[@]}" --data-binary "@$work/signup.json"
tester_token="$(jq -er .token "$work/body")"
tcall 403 uninvited-draft /v1/tester/drafts "${json[@]}" --data-binary "{\"org_id\":\"$org_id\",\"targets\":[],\"exclusions\":[],\"not_before\":\"2026-01-01T00:00:00Z\",\"not_after\":\"2026-01-02T00:00:00Z\",\"activities\":[\"recon\"],\"constraints\":{\"flags\":[]},\"contact\":\"\",\"notes\":\"\"}"
acall 201 invitation alice /v1/org/testers/invitations "$alice_csrf" -X POST
invitation="$(jq -er .invitation_code "$work/body")"
tcall 200 redeem-invitation /v1/tester/invitations "${json[@]}" --data-binary \
    "$(jq -n --arg code "$invitation" '{invitation_code:$code}')"
jq -e --arg org "$org_id" '.org_id==$org' "$work/body" >/dev/null
start="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
if [[ "$(uname -s)" == Darwin ]]; then
    end="$(date -u -v+1d '+%Y-%m-%dT%H:%M:%SZ')"
else
    end="$(date -u -d '+1 day' '+%Y-%m-%dT%H:%M:%SZ')"
fi
draft="$(jq -n --arg org "$org_id" --arg start "$start" --arg end "$end" '
    {org_id:$org,targets:[{type:"domain",domain:"portal.one.example.test"}],exclusions:[],
     not_before:$start,not_after:$end,activities:["recon"],constraints:{flags:[]},
     contact:"private@example.test",notes:"synthetic private note"}')"
tcall 201 draft /v1/tester/drafts "${json[@]}" --data-binary "$draft"
cp "$work/body" "$work/grant.json"
grant_id="$(jq -er .grant_id "$work/grant.json")"
request 401 private-grant "http://localhost/v1/grants/$grant_id"
acall 200 pending alice /v1/org/drafts "$alice_csrf"
jq -e --arg id "$grant_id" '.drafts | any(.grant_id==$id and .minimum_signers==2)' "$work/body" >/dev/null
tcall 200 canonical-readback "/v1/grants/$grant_id"
cp "$work/body" "$work/readback.json"
cmp "$work/grant.json" "$work/readback.json"

"$cli" grant sign --grant "$work/grant.json" --key "$work/alice.key" --key-id "$alice_key" --out "$work/alice.sig" >/dev/null
"$cli" grant sign --grant "$work/grant.json" --key "$work/amir.key" --key-id "$amir_key" --out "$work/amir.sig" >/dev/null
request 200 old-checkpoint http://localhost/v1/log/checkpoints/latest
jq -rj .checkpoint "$work/body" >"$work/old.note"
before="$(jq -er .size "$work/body")"
sign_path="/v1/org/drafts/$grant_id/sign"
acall 202 first-signature alice "$sign_path" "$alice_csrf" "${json[@]}" --data-binary \
    "$(jq -n --slurpfile sig "$work/alice.sig" '{signature:$sig[0]}')"
jq -e '.status=="pending" and .signatures_received==1' "$work/body" >/dev/null
acall 200 second-signature amir "$sign_path" "$amir_csrf" "${json[@]}" --data-binary \
    "$(jq -n --slurpfile sig "$work/amir.sig" '{signature:$sig[0]}')"
cp "$work/body" "$work/bundle.json"
jq -e '(.signatures | length)==2 and (has("identity_evidence") | not)' "$work/bundle.json" >/dev/null
target=portal.one.example.test
"$cli" --json bundle verify --bundle "$work/bundle.json" --log-public-key "$work/log.pub" \
    --origin "$origin" --target "$target" --server-url "http://$address" | jq -e '.status=="valid"' >/dev/null

request 200 current-checkpoint http://localhost/v1/log/checkpoints/latest
jq -rj .checkpoint "$work/body" >"$work/new.note"
after="$(jq -er .size "$work/body")"
[[ "$after" == "$((before + 1))" ]]
request 200 historical-checkpoint "http://localhost/v1/log/checkpoints/$before"
jq -rj .checkpoint "$work/body" | cmp "$work/old.note" -
request 200 consistency "http://localhost/v1/log/proofs/consistency?from=$before&to=$after"
cp "$work/body" "$work/consistency.json"
"$cli" --json log verify-consistency --old "$work/old.note" --new "$work/new.note" \
    --proof "$work/consistency.json" --log-public-key "$work/log.pub" --origin "$origin" | jq -e '.status=="valid"' >/dev/null
index="$(jq -er .grant_entry.proof.index "$work/bundle.json")"
request 200 issue-entry "http://localhost/v1/log/entries/$index"
jq -e '.type=="grant.issue" and (keys | sort)==["grant_digest","issued_at","org_id","signer_key_ids","type"]' "$work/body" >/dev/null
request 200 inclusion "http://localhost/v1/log/proofs/inclusion?index=$index&size=$after"
jq -e --argjson index "$index" '.index==$index and (.hashes|length)>0' "$work/body" >/dev/null
request 200 monitor "http://localhost/v1/log/orgs/$org_id/entries?cursor=0&limit=1"
jq -e '(.entries|length)==1 and .has_more and .next_cursor==1' "$work/body" >/dev/null

# Witness cosignature on the issuance checkpoint, carried by served bundles.
for ((attempt=0; attempt<100; attempt++)); do
    request 200 anchoring "http://localhost/v1/log/checkpoints/$after/anchoring"
    jq -e '(.cosignatures | length) > 0' "$work/body" >/dev/null && break
    sleep 0.1
done
jq -e '(.cosignatures | length) > 0' "$work/body" >/dev/null
tcall 200 anchored-bundle "/v1/grants/$grant_id/bundle"
jq -e '(.cosignatures | length) > 0' "$work/body" >/dev/null
for ((attempt=0; attempt<100; attempt++)); do
    code="$("${http[@]}" -o "$work/body" -w '%{http_code}' http://localhost/v1/log/checkpoints/timestamped)"
    [[ "$code" == 200 ]] && break
    sleep 0.1
done
if [[ "$code" != 200 ]]; then
    printf 'No timestamped checkpoint after %s attempts, last HTTP %s\n' "$attempt" "$code" >&2
    exit 1
fi
jq -e 'has("timestamp_proof")' "$work/body" >/dev/null

request 200 tester-nonce http://localhost/v1/verify/nonce
cp "$work/body" "$work/nonce.json"
"$cli" tester prove --key "$work/tester.key" --nonce "$work/nonce.json" --audience http://localhost \
    --grant "$work/grant.json" --target "$target" --out "$work/proof.json" >/dev/null
bound="$(printf '{"bundle":%s,"tester_proof":%s,"target":%s}' \
    "$(cat "$work/bundle.json")" "$(cat "$work/proof.json")" "$(jq -n --arg v "$target" '$v')")"
request 200 online-verification http://localhost/v1/verify "${json[@]}" --data-binary "$bound"
jq -e '.status=="valid" and .tester_bound' "$work/body" >/dev/null
request 200 replay-proof http://localhost/v1/verify "${json[@]}" --data-binary "$bound"
jq -e '.status=="invalid" and (.reason_codes | index("tester_proof_invalid"))' "$work/body" >/dev/null

# The same steps with the tester commands.
(umask 077; printf '%s\n' "$tester_token" >"$work/token")
"$cli" --json tester status --server "http://$address" --token-file "$work/token" --grant-id "$grant_id" | jq -e '.status=="issued"' >/dev/null

tcall 201 presenter "/v1/grants/$grant_id/presenters" -X POST
presenter_token="$(jq -er .token "$work/body")"
present="$(jq -n --arg g "$grant_id" --arg p "$presenter_token" --arg target "$target" \
    '{grant_id:$g,presenter_token:$p,target:$target}')"
request 200 presenter-verification http://localhost/v1/verify "${json[@]}" --data-binary "$present"
jq -e '.status=="valid" and (has("untrusted_text") | not)' "$work/body" >/dev/null

revoke="/v1/org/grants/$grant_id/revoke"
acall 200 revoke-intent alice "$revoke/options" "$alice_csrf" "${json[@]}" --data-binary \
    "$(jq -n --arg key "$alice_key" '{key_id:$key}')"
cp "$work/body" "$work/intent.json"
"$cli" grant sign-revocation --grant "$work/grant.json" --key "$work/alice.key" --key-id "$alice_key" \
    --options "$work/intent.json" --out "$work/revoke.json" >/dev/null
acall 200 revoke-grant alice "$revoke" "$alice_csrf" "${json[@]}" --data-binary "@$work/revoke.json"
jq -e '.v==2 and (.revocations | any(.entry.type=="grant.revoke"))' "$work/body" >/dev/null
request 200 online-revoked http://localhost/v1/verify "${json[@]}" --data-binary "$present"
jq -e '.status=="revoked" and (.reason_codes | index("grant_revoked"))' "$work/body" >/dev/null
# Convert padded standard base64 to unpadded base64url for the digest route.
digest="$(jq -er '.grant_entry.entry.grant_digest | gsub("\\+";"-") | gsub("/";"_") | rtrimstr("=")' "$work/bundle.json")"
request 400 unsigned-revocation "http://localhost/v1/log/orgs/$org_id/grants/$digest/revocation"
request 200 signed-revocation "http://localhost/v1/log/orgs/$org_id/grants/$digest/revocation?from=$after"
jq -e '.v==2 and (.revocations | any(.entry.type=="grant.revoke")) and (.checkpoint | startswith("scopex-e2e\n"))' "$work/body" >/dev/null
acall 200 revoke-key alice "/v1/org/keys/$alice_key/revoke" "$alice_csrf" -X POST
jq -e '.entry.type=="key.revoke" and (.proof.hashes|length)>0 and (.checkpoint|startswith("scopex-e2e\n"))' "$work/body" >/dev/null
request 200 signed-key-revocation "http://localhost/v1/log/orgs/$org_id/keys/$alice_key/revocation?from=$after&grant=$digest"
jq -e '.revocations | any(.entry.type=="key.revoke")' "$work/body" >/dev/null

stop_daemon

# A verifier clock behind the log still applies a proved, later grant revocation.
verdict="$("$cli" --json bundle verify --bundle "$work/bundle.json" --log-public-key "$work/log.pub" \
    --origin "$origin" --target "$target" --db "$work/state.sqlite" --log-key "$work/log.key" \
    --at "$(jq -er .issued_at "$work/grant.json")" || true)"
jq -e '.status=="revoked" and (.reason_codes | index("grant_revoked"))' <<<"$verdict" >/dev/null

# An empty variable removes every provider in the file.
start_daemon ''
request 200 no-providers http://localhost/v1/providers
jq -e '.==[]' "$work/body" >/dev/null
stop_daemon
printf '%s\n' 'Scopex server workflow passed.'
