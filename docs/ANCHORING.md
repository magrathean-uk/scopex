# Anchoring and monitoring the Scopex log

Obtain the log origin and its signed-note verifier key independently of the API or bundle being checked. Keep the original log-signed note bytes when copying a checkpoint. Its cosignatures and OpenTimestamps proof travel separately in the checkpoint or bundle extras.

## What each check establishes

| Check | Evidence | Limits |
| --- | --- | --- |
| Witness cosignature | A configured witness checked the log signature and confirmed that this root extends the history it already accepted for the origin. The witness signs the size, root and its own timestamp. | A new witness starts from the empty tree. Protection against split views depends on stable witness state and a quorum policy whose possible quorums overlap in an honest witness. |
| Bitcoin timestamp | The detached OpenTimestamps proof links the SHA-256 digest of the original signed note to the Merkle root in the supplied Bitcoin header. | A pending proof is a calendar receipt. A verified proof establishes a commitment by the time of block inclusion. Header time is approximate, and the verifier supplies the intended chain and confirmation depth. |
| Monitor | A signed checkpoint extends the monitor's saved checkpoint. The first run has nothing to compare with and accepts the checkpoint on trust. Every scanned public leaf has a valid inclusion proof at that size, and matching events are delivered. | A single monitor knows only the view it receives. An operator can keep serving a stale, internally consistent view. Independently operated witnesses and monitors allow readers to compare views. |

Continue to verify the grant and signature policy, target, window and current revocation status with Scopex's grant verifier. Anchoring provides evidence about a public checkpoint. The digest submitted to a calendar contains no grant contents.

## Run an independent witness

Generate a witness-specific seed in a private directory. The key generator prints the public C2SP verifier key. Share that line with log operators and verifiers.

```sh
scopex-witness keygen --name witness.example/scopex --seed-file witness.seed

scopex-witness --name witness.example/scopex --seed-file witness.seed \
  --state witness.sqlite --listen 127.0.0.1:8188 \
  --log-public-key "$(cat scopex-log.pub)" --init-state
```

Give `--init-state` on the first start only. It creates the state file and pins the witness key in it, and it refuses a file that already holds an identity. Leave the flag out of every later start, including the service definition. Without it, the witness refuses a state file that holds no pinned identity.

If the state file is missing on a start without the flag, the witness does not start. A witness with a new state has forgotten what it signed and could cosign a fork. If the key has cosigned before, restore the state, or change to a new identity key as described below.

After the line with the listen address, the witness prints `witness verifier key` and the key it runs with. Compare it with the key you distributed. Another `--name` or `--algorithm` gives another key from the same seed.

Use ML-DSA-44 by default. For an Ed25519 witness, pass `--algorithm ed25519` to both commands. `--log-public-key` is repeatable for Scopex Ed25519 log keys. Keep the seed and state under the witness operator's custody. The state records the last tree per origin and is committed before any cosignature response. If the last served state cannot be recovered, initialise a fresh state with a new witness identity key and distribute its verifier key.

Expose the HTTP listener through your own HTTPS ingress when serving remote clients. The submission prefix supports `POST /add-checkpoint` and the monitoring prefix supports `GET /<lowercase-SHA256-of-origin>/checkpoint`. The latter returns the most recent signed and cosigned checkpoint for that origin. The supported protocols are the [C2SP witness protocol](https://c2sp.org/tlog-witness) and [C2SP checkpoint cosignatures](https://c2sp.org/tlog-cosignature).

A log operator can attach evidence from one or more witnesses to a published checkpoint in its local database. Omit `--size` to use the latest checkpoint. The client negotiates the old size with each witness and obtains its consistency proof from the local log.

```sh
scopex anchor witness --db scopex.sqlite --require 2 \
  --witness "https://witness-one.example/=$(cat witness-one.pub)" \
  --witness "https://witness-two.example/=$(cat witness-two.pub)"
```

The threshold counts distinct configured witness identities and key material. With `W` configured witnesses and at most `F` dishonest, choosing `N` so that `2N - W > F` gives any two accepted quorums at least one honest witness in common.

## Timestamp checkpoints

`anchor timestamp` submits the SHA-256 digest of the exact signed checkpoint and stores the detached `.ots` proof as a checkpoint extra. Run it again to look up the pending commitments and store a verified upgrade. It reports `pending` only while a calendar still has the commitment waiting. If one calendar fails while another is still waiting, it also prints that failure on standard error. If every calendar or the explorer fails, it prints the errors and exits with status 2. The stored proof stays as it is for the next attempt. The explorer must be an Esplora-compatible Bitcoin API the operator trusts for height-to-header mapping.

```sh
scopex anchor timestamp --db scopex.sqlite \
  --explorer https://bitcoin-explorer.example/api
```

Add `--follow` for continuous operation. The default submission endpoints are the Alice and Bob public OpenTimestamps calendars. Override them with repeatable `--calendar` flags. When a submission endpoint returns a pending attestation under a distinct calendar URL, allow that exact URL with `--calendar-alias`. The client uses configured destinations, refuses redirects and verifies an upgraded path against the selected Bitcoin header before persisting it. An explorer is optional for offline verification with a local header.

The background integration is `anchor.RunAnchorer(ctx, logStore, clock, config)`. Give each running anchorer its own progress path and use one anchorer per log. It retains its in-flight signed checkpoint across restarts and backs off while a calendar is unavailable or pending. A superseding signed note at the same size starts a fresh job when the old note is no longer addressable by size. Timestamp and witness updates preserve the other evidence already attached to the note. Server operators can use `anchor.AttachCosignatures` after checkpoint publication and outside the log write transaction. The server chooses whether to run either integration.

## Run a monitor

```sh
scopex monitor follow --server https://scopex.example \
  --domain example.org --log-public-key "$(cat scopex-log.pub)" \
  --state example-org-monitor.json
```

Select what to watch with `--domain`, which is repeatable, with `--org-id`, or with both. With `--org-id` alone, the monitor takes the domains from the first registration of that ID.

The monitor reports every `org.register` leaf with a domain that equals a watched domain, is a parent of it or lies under it, whatever its organisation ID. Names are normalised and compared by whole labels, so `notexample.org` does not match `example.org`. From that leaf on, the monitor also follows the keys and grants of the organisation it found. The expected first registration of the ID given with `--org-id` is not reported. A later registration of the same ID is, and so is a first one that relates to none of the `--domain` names given with it, or to one that another organisation has already registered.

A registration is a conflict if it relates to a watched domain that another organisation has already registered, if it repeats the ID of an organisation that is already followed, or, with `--org-id`, if it is any reported registration. The monitor delivers it as an event, names the leaf and the organisation ID on standard error and goes on with both organisations. The first registration in the log is not necessarily the genuine one, so check each reported ID.

With `--org-id` alone, the domains are known only once the registration has been read. The monitor then reads the leaves before it a second time, so that it also finds a related organisation that registered earlier. Its events come after later ones in the output.

The monitor reads every public index up to the signed size, including leaves for other organisations, so a filtered feed cannot quietly omit an event. Expect two public reads per new leaf. Use `--once` to check the latest checkpoint and exit, or set `--interval` to adjust the default one-minute polling interval.

After the first complete pass, the monitor prints one line on standard error with the verified size, the checkpoint time and the organisations found, or `no registration found for this selector`. Read it after a change of the selector: a misspelt domain or ID is only visible there. An old checkpoint time can mean that the server keeps serving an old view.

| Exit status | Meaning |
| --- | --- |
| 0 | The check passed, or a continuous run was interrupted. |
| 1 | `INCONSISTENT LOG`, or, with `--once`, this run delivered a conflicting registration, even if it then failed for another reason. |
| 2 | The check could not be made or finished: wrong usage, an unreachable server, an HTTP status or an answer that the monitor cannot use, except for a consistency proof, or a failed delivery. |
| 3 | With `--once`: the check passed, but the log has no registration for the selector. |

The monitor prints each verified `key.add`, `key.revoke`, `grant.issue` and `grant.revoke`, and each reported `org.register`. The line of a registration has its domains, separated by commas, in place of the key or digest, and `-` in place of the time. Use `--json` for one JSON object per event or `--webhook` to POST those objects instead. A webhook retry uses the same `Idempotency-Key` for the same log origin and leaf index. Delivery can repeat if the process stops after delivery and before persisting the cursor. While the webhook is unavailable, the monitor prints `webhook temporarily unavailable` with the leaf index of the waiting event and tries again. Later events wait behind it. Grant events carry the grant digest only. A signed-in member of the organisation can look up the grant ID, which revocation needs, with `GET /v1/org/grants?digest=<digest>`.

Give each monitor its own persistent state file. It atomically records the signed checkpoint and scan position and checks continuity on restart. Without a saved checkpoint, it accepts the first signed checkpoint on trust and prints its size and root on standard error. If you see that line on a later run, the state file was lost or `--state` points elsewhere, and an earlier view is no longer compared. Compare the root with another monitor or witness.

A state file from an earlier version is converted and keeps its checkpoint. The monitor then reads the log once more from the start to find registrations that the earlier version did not report. It does not repeat the key and grant events of the organisation it already followed. To change the selector, use a new state file.

The monitor exits with `INCONSISTENT LOG` if a signed checkpoint rolls back or does not extend the saved one, or if a purported leaf fails inclusion. For a checkpoint, it first writes both signed checkpoints and any consistency proof to a new file, named after the state file with `.conflict.json` added. The message gives that file, both sizes and both roots. Two checkpoints signed by the same key that cannot belong to one log are the proof that its operator changed history, so keep the file and compare it with other monitors and witnesses. A server that briefly returns an older checkpoint also counts as a rollback. A refused or unusable consistency proof counts as `INCONSISTENT LOG` too, because nothing then links the new checkpoint to the saved one. The message holds the new checkpoint, no file is written, and the next run tries again. While the file is there, every run refuses to continue. The state still holds the earlier checkpoint. Move the file away when you have dealt with it.

## Verify an anchored bundle offline

1. Obtain the expected log verifier key and each trusted witness's public verifier key through an independent channel. Select the required witness count.
2. For a Bitcoin check, obtain the 80-byte consensus-serialised header at the attested height from a chain view you independently trust. Save the full header as 160 hexadecimal characters in a file. Use the Bitcoin chain and confirmation depth required by your policy.
3. Run the offline check with the bundle and evidence you pinned. The command checks the log signature, the witness quorum if configured, and the path to the supplied header if configured. It reports each of these checks by name, as verified or `not checked`. It uses the signed note's SHA-256 digest as the detached proof input.
4. Use `scopex bundle verify` for the grant and its inclusion proofs.

```sh
scopex anchor verify --bundle grant-bundle.json \
  --log-public-key "$(cat scopex-log.pub)" \
  --require 2 --witness-key "$(cat witness-one.pub)" \
  --witness-key "$(cat witness-two.pub)" \
  --header bitcoin-header.hex --height "$bitcoin_height"
```

The result also gives the checkpoint time, which the log operator chose, and the delay from it to the Bitcoin block. An operator who rewrites the log can date the new checkpoints in the past, but cannot get a past block for them. A delay of some hours is normal, because calendars collect many digests before each Bitcoin transaction. A delay of days or months means that the checkpoint was not provably there at the time it claims. The cause can be a late timestamp or backdating, and the proof alone does not tell which. Set `--max-delay`, for example to `24h`, to fail when the delay is longer. A block more than two hours earlier than the checkpoint is always refused, because Bitcoin tolerates block times that differ from real time by up to about that much.

Use `--db` in place of `--bundle` for a checkpoint already in your log store. A verifier that deliberately uses an online header source can pass `--explorer` in place of `--header` and `--height`. The Esplora adapter checks that the returned header hashes to the explorer's block identifier. Offline timestamp verification never uses a calendar.

The Go parser accepts detached SHA-256 v1 OpenTimestamps proofs. It evaluates the operations in each path in order and uses only Bitcoin attestations to establish a block commitment. Published historical proofs at heights 129405 and 358391 exercise the legacy RIPEMD-160 operation. The test fixtures come from the [OpenTimestamps examples at commit f3a9e92](https://github.com/opentimestamps/opentimestamps-client/tree/f3a9e92e4dcb89ed93396d71ec808b3290a438c4/examples), with headers independently located by height in [Blockstream's Bitcoin API](https://blockstream.info/api/block-height/358391) and [mempool.space](https://mempool.space/api/block-height/358391).
