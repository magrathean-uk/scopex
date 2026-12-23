# Quick start

The shortest way to try Scopex is `scopex demo --out sample`. It makes synthetic keys, a small log, a grant for `example.test`, its letter and a configuration for an AI agent, and prints three checks with the answer to expect.

This page makes the same step by step on one machine. In real use the signer, the tester and the operator each hold their own key and never the others'.

## Install

```sh
go install github.com/magrathean-uk/scopex/cmd/...@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

## Make a log, an organisation and a grant

```sh
mkdir -m 700 scopex-try && cd scopex-try && mkdir grants
scopex keygen signer --private signer.key --public signer.pub
scopex keygen tester --private tester.key --public tester.pub
scopex keygen log --private log.key --public log.pub
echo 'synthetic evidence' > evidence.txt
scopex org add --create --org example-org --domains example.test --evidence evidence.txt
scopex key add --org example-org --key-id signer-1 --public signer.pub --assurance idp-admin
```

The log is the file `scopex.sqlite`. The notes about a missing checkpoint are normal here, because `grant issue` signs one. Now draft the grant. It lasts seven days.

```sh
start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
end="$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+7d +%Y-%m-%dT%H:%M:%SZ)"
grant_id="$(scopex grant new --org example-org --domains example.test \
  --tester-name 'Example Tester' --tester-key tester.pub \
  --target '*.example.test' --exclude payroll.example.test --activities recon,vuln-scan --constraints no-dos \
  --not-before "$start" --not-after "$end" --contact soc@example.test --out grant.json)"
```

The signer reads what `grant sign` prints before it signs. `grant issue` puts the grant into the log and writes the bundle, which the letter then carries.

```sh
scopex grant sign --grant grant.json --key signer.key --key-id signer-1 --out signature.json
scopex grant issue --grant grant.json --signature signature.json --log-key log.key --out grants/bundle.json
scopex pdf build --bundle grants/bundle.json --log-public-key log.pub --out grants/letter.pdf
```

## Verify it

```sh
scopex bundle verify --bundle grants/bundle.json --log-public-key log.pub --db scopex.sqlite --log-key log.key \
  --target https://app.example.test/login --activity vuln-scan
```

This prints `valid`. The reason codes on standard error name what was not checked. The excluded host prints `target-not-in-scope`:

```sh
scopex bundle verify --bundle grants/bundle.json --log-public-key log.pub --db scopex.sqlite --log-key log.key \
  --target https://payroll.example.test/ --activity vuln-scan
```

The exit status is 0 for `valid` only.

### Why an offline check is never plain valid

Nobody can see from the file alone whether the grant was revoked. Without a source for that, the best result is `valid-with-warnings` with `revocation_unchecked`:

```sh
scopex pdf verify grants/letter.pdf --log-public-key log.pub --target https://app.example.test/login --activity vuln-scan
```

There are two sources. The operator of a log uses `--db` and `--log-key`, as above. Everybody else asks the server that keeps the log with `--server-url https://scopex.example.test`. Its answer is signed and checked with the log key.

## Let an AI agent check it

This writes the configuration block for an MCP client. The agent can read the folder `grants` and no key.

```sh
cat > mcp.json <<END
{
  "mcpServers": {
    "scopex-try": {
      "command": "$(command -v scopex-mcp)",
      "args": ["--root", "$PWD/grants", "--log-public-key", "$PWD/log.pub", "--accept-unchecked-revocation"]
    }
  }
}
END
```

Copy the block into the configuration of the client. Then ask the agent to call `check_target` with the path `letter.pdf`, the target `https://app.example.test/login` and the activity `vuln-scan`. The answer has `in_scope: true`. With `https://payroll.example.test/` it is `false`. The sample works for 24 hours: after that the checkpoint in the letter is too old for a check that asks nobody.

`--accept-unchecked-revocation` is there because this log has no server. A revoked grant passes with it until it ends, so leave it out for real grants and give `--server-url` and `--tester-key`. [MCP.md](MCP.md) has the rule that an agent follows.

## Revoke it

The signer signs the revocation with their own copy of the grant. The operator logs it and signs a new checkpoint.

```sh
scopex grant sign-revocation --grant grant.json --key signer.key --key-id signer-1 --out revocation.json
scopex grant revoke --grant-id "$grant_id" --signature revocation.json
scopex log checkpoint --log-key log.key --out revoked.note
```

Repeat the first command under [Verify it](#verify-it): it now prints `revoked`. The offline check of the letter still prints `valid-with-warnings`, because it asks nobody.

## Your next step

**Organisation.** Sign in at `/login` on the server, confirm the registration, and register a passkey at `/passkeys`. There you invite a tester, review and sign drafts, and revoke grants: see [Browser pages](API.md#browser-pages). Have somebody run `scopex monitor follow` for your domain: see [Run a monitor](ANCHORING.md#run-a-monitor).

**Tester.** Run `scopex tester signup`, `join`, `draft`, `status` and `letter` in this order: see [Tester commands](API.md#tester-commands). Whoever gets the letter can check it on the page `/verify` of the server, or with `scopex pdf verify` and a log key from another source.

**Operator.** Start with [Running scopexd](API.md#running-scopexd) and the examples in `deploy/`. Then set up [witnesses and timestamps](ANCHORING.md) and the [backup](OPERATIONS.md#make-a-backup), and read the [known limitations](LIMITATIONS.md).
