#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
work="$(mktemp -d "${TMPDIR:-/tmp}/scopex-e2e.XXXXXXXX")"
cleanup() {
    rm -f -- "$work"/{scopex,state.sqlite,state.sqlite-shm,state.sqlite-wal,state.sqlite.scopexd-lease,state.sqlite.scopexd-lease-journal,state.sqlite.head,signer.key,signer.pub,tester.key,tester.pub,log.key,log.pub,evidence,grant.json,draft-copy.json,signature.json,bundle.json,tampered.json,refreshed.json,old.note,new.note,consistency.json,inclusion.json,entry.json,revocation.json,forged.json,member-grant.json,member-signature.json,member-bundle.json}
    rm -rf -- "$work/demo"
    rmdir -- "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go build -o "$work/scopex" ./cmd/scopex
scopex="$work/scopex"
db="$work/state.sqlite"

expect_json() {
    local want_code="$1" want_status="$2" required="$3" actual=0 output
    shift 3
    output="$("$scopex" --json "$@")" || actual=$?
    if [[ "$actual" != "$want_code" || "$output" != *"\"status\":\"$want_status\""* || "$output" != *"$required"* ]]; then
        printf 'Expected status %s, exit %s and field %s; got exit %s and %s\n' \
            "$want_status" "$want_code" "$required" "$actual" "$output" >&2
        exit 1
    fi
}

expect_usage_error() {
    local actual=0 output
    output="$("$scopex" "$@" 2>/dev/null)" || actual=$?
    if [[ "$actual" != 2 || -n "$output" ]]; then
        printf 'Expected exit 2 and no output; got exit %s and %s\n' "$actual" "$output" >&2
        exit 1
    fi
}

for kind in signer tester log; do
    "$scopex" keygen "$kind" --private "$work/$kind.key" --public "$work/$kind.pub" > /dev/null
    if [[ "$(uname -s)" == Darwin ]]; then
        mode="$(stat -f '%Lp' "$work/$kind.key")"
    else
        mode="$(stat -c '%a' "$work/$kind.key")"
    fi
    [[ "$mode" == 600 ]]
done

printf '%s\n' 'synthetic organisation identity evidence' > "$work/evidence"
"$scopex" org add --create --db "$db" --org demo --domains EXAMPLE.TEST. --evidence "$work/evidence" > /dev/null
"$scopex" key add --db "$db" --org demo --key-id key-1 --public "$work/signer.pub" --assurance idp-admin > /dev/null
"$scopex" log checkpoint --db "$db" --log-key "$work/log.key" --out "$work/old.note" > /dev/null

start="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
if [[ "$(uname -s)" == Darwin ]]; then
    end="$(date -u -v+2d '+%Y-%m-%dT%H:%M:%SZ')"
else
    end="$(date -u -d '+2 days' '+%Y-%m-%dT%H:%M:%SZ')"
fi
created="$("$scopex" --json grant new --org demo --domains example.test --tester-name 'Example Tester' \
    --tester-key "$work/tester.pub" --target '*.example.test' --target '192.0.2.0/24' \
    --exclude 'https://skip.example.test/private' --not-before "$start" --not-after "$end" \
    --activities recon --constraints no-dos --contact 'soc@example.test' --notes 'demonstration record' \
    --out "$work/grant.json")"
[[ "$created" =~ \"grant_id\":\"([A-Z2-7]{26})\" ]]
grant_id="${BASH_REMATCH[1]}"
copied="$("$scopex" --json grant new --in "$work/grant.json" --out "$work/draft-copy.json")"
[[ "$created" != "$copied" ]]

"$scopex" grant sign --grant "$work/grant.json" --key "$work/signer.key" --key-id key-1 --out "$work/signature.json" > /dev/null
issue=(grant issue --db "$db" --grant "$work/grant.json" --signature "$work/signature.json" --log-key "$work/log.key")
# A signature by another key must not reach the log, which cannot forget it.
"$scopex" grant sign --grant "$work/grant.json" --key "$work/tester.key" --key-id key-1 --out "$work/forged.json" > /dev/null
expect_usage_error grant issue --db "$db" --grant "$work/grant.json" --signature "$work/forged.json" --log-key "$work/log.key" \
    --out "$work/bundle.json"
[[ ! -e "$work/bundle.json" ]]
"$scopex" "${issue[@]}" --out "$work/bundle.json" > /dev/null
[[ "$(<"$work/bundle.json")" != *'"identity_evidence"'* ]]

verify=(bundle verify --bundle "$work/bundle.json" --log-public-key "$work/log.pub")
# Plain valid needs a revocation check, here from the log's own database and key.
live=("${verify[@]}" --db "$db" --log-key "$work/log.key")
expect_json 1 valid-with-warnings '"revocation_unchecked"' "${verify[@]}" --target 'ok.example.test'
expect_json 0 valid '"tester_bound":true' "${live[@]}" --target 'https://OK.example.test.:443/api' --tester-key "$work/tester.key"
expect_json 1 valid-with-warnings '"target_basis_asserted"' "${verify[@]}" --target '192.0.2.255'
expect_json 0 valid '"identity_basis":"operator-attested"' "${live[@]}" --target 'ok.example.test'
expect_json 1 valid-with-warnings '"identity_operator_attested"' "${verify[@]}" --target 'ok.example.test' \
    --require-independent-identity
expect_json 0 valid '"activities":["recon"]' "${live[@]}" --target 'ok.example.test' --activity recon
expect_json 1 activity-not-authorised '"activity_not_listed"' "${verify[@]}" --target 'ok.example.test' --activity dos
expect_json 1 tester-unbound '"tester_proof_required"' "${verify[@]}" --target 'ok.example.test' --require-tester
expect_json 1 target-not-in-scope '"target_unmatched"' "${verify[@]}" --target 'example.test'
expect_json 1 target-not-in-scope '"target_unmatched"' "${verify[@]}" --target 'deep.ok.example.test'
expect_json 1 target-not-in-scope '"target_excluded"' "${verify[@]}" --target 'https://skip.example.test/private/item'
expect_json 0 valid '"matched":true' "${live[@]}" --target 'https://skip.example.test/privateers'
expect_json 1 expired '"window_ended"' "${verify[@]}" --target 'ok.example.test' --at "$end"
expect_json 1 invalid '"tester_proof_invalid"' "${verify[@]}" --target 'ok.example.test' --tester-key "$work/signer.key"

expect_json 0 valid '"matched":true' "${live[@]}" --target 'ok.example.test' --origin scopex-local
expect_usage_error "${verify[@]}" --target 'ok.example.test' --origin other.example.test
expect_usage_error bundle verify --bundle "$work/bundle.json" --log-public-key "$work/signer.pub" --target 'ok.example.test'
expect_usage_error "${verify[@]}"
expect_usage_error "${verify[@]}" --target 'ok.example.test' --activity ''

sed 's/demonstration record/tampered record/' "$work/bundle.json" > "$work/tampered.json"
expect_json 1 invalid '"signature_invalid"' bundle verify --bundle "$work/tampered.json" --log-public-key "$work/log.pub" --target 'ok.example.test'

expect_json 1 valid-with-warnings '"revocation_unverified"' "${verify[@]}" --target 'ok.example.test' --db "$db"
expect_json 0 valid '"tester_bound":false' "${verify[@]}" --target 'ok.example.test' --db "$db" --log-key "$work/log.key"
expect_json 0 valid '"tester_bound":false' "${verify[@]}" --target 'ok.example.test' --db "$db" --log-key "$work/log.key" \
    --max-checkpoint-age 1ns
expect_json 1 unverifiable '"checkpoint_stale"' "${verify[@]}" --target 'ok.example.test' --max-checkpoint-age 1ns
"$scopex" grant sign-revocation --grant "$work/grant.json" --key "$work/signer.key" --key-id key-1 \
    --out "$work/revocation.json" > /dev/null
"$scopex" grant revoke --db "$db" --grant-id "$grant_id" --signature "$work/revocation.json" > /dev/null
expect_json 1 revoked '"grant_revoked"' "${verify[@]}" --target 'ok.example.test' --db "$db"
# The signed answer needs a checkpoint that covers the revocation.
expect_usage_error "${live[@]}" --target 'ok.example.test'
"$scopex" log checkpoint --db "$db" --log-key "$work/log.key" --out "$work/new.note" > /dev/null
expect_json 1 revoked '"grant_revoked"' "${live[@]}" --target 'ok.example.test'
expect_json 1 valid-with-warnings '"revocation_unchecked"' "${verify[@]}" --target 'ok.example.test'

"$scopex" log prove --db "$db" --from 2 --to 4 --out "$work/consistency.json" > /dev/null
"$scopex" log prove --db "$db" --index 2 --to 4 --out "$work/inclusion.json" --entry-out "$work/entry.json" > /dev/null
expect_json 0 valid '' log verify-inclusion --checkpoint "$work/new.note" --entry "$work/entry.json" \
    --proof "$work/inclusion.json" --log-public-key "$work/log.pub"
consistency=(log verify-consistency --proof "$work/consistency.json" --log-public-key "$work/log.pub")
expect_json 0 valid '' "${consistency[@]}" --old "$work/old.note" --new "$work/new.note"
expect_usage_error "${consistency[@]}" --old "$work/new.note" --new "$work/old.note"
expect_usage_error "${consistency[@]}" --old "$work/old.note" --new "$work/new.note" --origin other.example.test

"$scopex" key revoke --db "$db" --org demo --key-id key-1 > /dev/null
reused="$("$scopex" --json "${issue[@]}" --out "$work/refreshed.json")"
[[ "$reused" == *'"index":2'* ]]
expect_json 1 valid-with-warnings '"key_revoked_after_issuance"' bundle verify --bundle "$work/refreshed.json" \
    --log-public-key "$work/log.pub" --target 'ok.example.test'

# A key enrolled at the default assurance can give a warning at best.
"$scopex" key add --db "$db" --org demo --key-id key-2 --public "$work/tester.pub" > /dev/null
"$scopex" grant new --org demo --domains example.test --tester-name 'Example Tester' \
    --tester-key "$work/tester.pub" --target '*.example.test' --not-before "$start" --not-after "$end" \
    --activities recon --contact 'soc@example.test' --out "$work/member-grant.json" > /dev/null
"$scopex" grant sign --grant "$work/member-grant.json" --key "$work/tester.key" --key-id key-2 \
    --out "$work/member-signature.json" > /dev/null
"$scopex" grant issue --db "$db" --grant "$work/member-grant.json" --signature "$work/member-signature.json" \
    --log-key "$work/log.key" --out "$work/member-bundle.json" > /dev/null
expect_json 1 valid-with-warnings '"signer_member_assurance"' bundle verify --bundle "$work/member-bundle.json" \
    --log-public-key "$work/log.pub" --target 'ok.example.test'

"$scopex" log checkpoint --db "$db" --log-key "$work/log.key" > /dev/null
expect_json 0 valid '' log audit --db "$db" --log-key "$work/log.key"

# The demonstration answers its three questions as it says.
"$scopex" --json demo --out "$work/demo" > /dev/null
demo() {
    (cd "$work/demo" && "$scopex" --json pdf verify authorisations/demonstration-letter.pdf --target "$1" --activity "$2" \
        --log-public-key private/demonstration-log.pub --db private/demonstration-log.sqlite \
        --log-key private/demonstration-log.key 2>/dev/null) || true
}
[[ "$(demo https://app.example.test/login vuln-scan)" == *'"status":"valid"'* ]]
[[ "$(demo https://payroll.example.test/ vuln-scan)" == *'"status":"target-not-in-scope"'* ]]
[[ "$(demo https://app.example.test/login exploit)" == *'"status":"activity-not-authorised"'* ]]

printf '%s\n' 'Scopex local workflow passed.'
