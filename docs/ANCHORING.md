# Anchoring and monitoring the Scopex log

Obtain the log origin and its signed-note verifier key independently of the API or bundle being checked. Keep the original log-signed note bytes when copying a checkpoint. Its cosignatures and OpenTimestamps proof travel separately in the checkpoint or bundle extras.

## What each check establishes

| Check | Evidence | Limits |
| --- | --- | --- |
| Witness cosignature | A configured witness checked the log signature and confirmed that this root extends the history it already accepted for the origin. The witness signs the size, the root and its own timestamp. An ML-DSA-44 cosignature does not cover the time that the log wrote into the checkpoint: the log can sign the same tree again with a later time and attach the old cosignatures. Judge the age of a tree by the witness time, which `scopex anchor verify` prints. | A new witness starts from the empty tree. Protection against split views depends on stable witness state and a quorum policy whose possible quorums overlap in an honest witness. |
| Bitcoin timestamp | The detached OpenTimestamps proof links the SHA-256 digest of the original signed note to the Merkle root in the supplied Bitcoin header. | A pending proof is a calendar receipt. A verified proof establishes a commitment by the time of block inclusion. Header time is approximate. With a local header, the verifier supplies the intended chain and confirmation depth. With an explorer, Scopex checks the proof of work and asks for six confirmations, but the current height and the choice of chain are the explorer's word. |
| Monitor | A signed checkpoint extends the monitor's saved checkpoint. The first run has nothing to compare with and accepts the checkpoint on trust. Every scanned public leaf has a valid inclusion proof at that size, and matching events are delivered. | A single monitor knows only the view it receives. An operator can keep serving a stale, internally consistent view. With `--witness-key`, the monitor also requires that independent witnesses cosigned the history it sees. Without it, a history shown only to this monitor goes unnoticed until someone compares checkpoints. |

Continue to verify the grant and signature policy, target, window and current revocation status with Scopex's grant verifier. Anchoring provides evidence about a public checkpoint. The digest submitted to a calendar contains no grant contents.

## Run an independent witness

Generate a witness-specific seed in a private directory. The key generator prints the public C2SP verifier key. Share that line with log operators and verifiers.

```sh
scopex-witness keygen --name witness.example.test/scopex --seed-file witness.seed

scopex-witness --name witness.example.test/scopex --seed-file witness.seed \
  --state witness.sqlite --listen 127.0.0.1:8188 \
  --log-public-key "$(cat scopex-log.pub)" --init-state
```

Give `--init-state` on the first start only. It creates the state file and pins the witness key in it, and it refuses a file that already holds an identity. Leave the flag out of every later start, including the service definition. Without it, the witness refuses a state file that holds no pinned identity.

If the state file is missing on a start without the flag, the witness does not start. A witness with a new state has forgotten what it signed and could cosign a fork. If the key has cosigned before, restore the state, or change to a new identity key as described below.

After the line with the listen address, the witness prints `witness verifier key` and the key it runs with. Compare it with the key you distributed. Another `--name` or `--algorithm` gives another key from the same seed.

Use ML-DSA-44 by default. For an Ed25519 witness, pass `--algorithm ed25519` to both commands. `--log-public-key` is repeatable for Scopex Ed25519 log keys. Keep the seed and state under the witness operator's custody. The state records the last tree per origin and is committed before any cosignature response. If the last served state cannot be recovered, initialise a fresh state with a new witness identity key and distribute its verifier key.

The state file carries an application ID and a format version. The witness refuses any other SQLite file, such as the log database, and a version that it does not know. It marks a state file from before these marks at the next start.

The witness logs each checkpoint that it refuses as inconsistent, and each storage failure, on standard error with the origin, both sizes, the cause and the submitted checkpoint with the log's signature. `FORKED LOG` means that the log signed two histories: two different trees of the same size, or a larger tree that does not contain the witnessed one. The witness keeps the first such pair per origin and serves it as JSON at `GET /<lowercase-SHA256-of-origin>/fork`: `accepted` and `conflicting` are the signed checkpoints, and `proof` lists the hashes of the consistency proof that leads from another tree of the accepted size to the conflicting one. It is empty if both have the same size. Both checkpoints carry the log's signature, so anyone can check them. Publish them. Any other wrong consistency proof is logged as such and proves nothing by itself.

If the witnessed size is a power of two, a proof does not name the old root, so the witness cannot tell a larger fork from a wrong proof. Then keep the checkpoint from the log line and ask the log operator for a valid proof between the two. If there is none, the log has forked.

Expose the HTTP listener through your own HTTPS ingress when serving remote clients. Limit the request rate of `POST /add-checkpoint` at the ingress. The protocol has no caller authentication and checkpoints are public, so anyone can submit one. For one minute the witness answers a repeated submission with the cosignature it already made, without signing or writing. The submission prefix supports `POST /add-checkpoint` and the monitoring prefix supports `GET /<lowercase-SHA256-of-origin>/checkpoint`. The latter returns the most recent signed and cosigned checkpoint for that origin. The supported protocols are the [C2SP witness protocol](https://c2sp.org/tlog-witness) and [C2SP checkpoint cosignatures](https://c2sp.org/tlog-cosignature).

A log operator can attach evidence from one or more witnesses to a published checkpoint in its local database. Omit `--size` to use the latest checkpoint. The client negotiates the old size with each witness and obtains its consistency proof from the local log.

```sh
scopex anchor witness --db scopex.sqlite --require 2 \
  --witness "https://witness-one.example.test/=$(cat witness-one.pub)" \
  --witness "https://witness-two.example.test/=$(cat witness-two.pub)"
```

A witness that fails is reported on standard error by its position in the list, also when the others meet the quorum. `witness quorum not met` means that too few witnesses cosigned; the cosignatures that did arrive are stored all the same. `could not save the witness cosignatures` means that the database refused them, whatever the quorum: run the command again. `scopexd` tries again by itself and logs `witness cosignatures not saved`. `the witness has already seen a larger tree` means that this witness cosigned a larger tree of the log than the one you submitted. If your log has no checkpoint that large, its database was rolled back: stop the log and find out why. `scopexd` signs nothing more when a configured witness proves this with its newest checkpoint. [OPERATIONS.md](OPERATIONS.md) says how to restore the log, and what to do if you cannot.

The threshold counts distinct configured witness identities and key material. With `W` configured witnesses and at most `F` dishonest, choosing `N` so that `2N - W > F` gives any two accepted quorums at least one honest witness in common.

## Timestamp checkpoints

`anchor timestamp` submits the SHA-256 digest of the exact signed checkpoint and stores the detached `.ots` proof as a checkpoint extra. Run it again to look up the pending commitments and store a verified upgrade. It reports `pending` only while a calendar still has the commitment waiting or its Bitcoin block has too few confirmations. If one calendar fails while another accepts the digest or is still waiting, it also prints that failure on standard error; a failed submission names the calendar by its position in the list. If every calendar or the explorer fails, it prints the errors and exits with status 2. The stored proof stays as it is for the next attempt. The explorer must be an Esplora-compatible Bitcoin API the operator trusts for height-to-header mapping.

A Bitcoin block counts only with six confirmations. Until then the proof stays `pending`. Set another number with `--confirmations`. If no configured calendar can complete a stored proof, for example because its calendar was removed from the configuration, the command submits the digest again at once and keeps the earlier commitments that can still complete. It also submits again 24 hours after the last submission. After seven days it reports the checkpoint and goes on with the latest one.

A path to a Bitcoin block that was verified and stored is kept when a later run cannot confirm it, for example because the explorer is down, shows another block or a higher `--confirmations` is set. A new submission or confirmation is added beside it. Such a run reports `pending` or an error, never a confirmation: `Bitcoin timestamp proof verified and stored` means that a path was verified in that run. `scopex anchor verify` checks the stored paths against fresh headers and accepts the first match within its lookup limit. There are two limits. A newly confirmed path replaces the earlier ones if they do not fit into one proof with it, or if they name so many blocks that a reader, who looks up at most 16, would not get to the new one. If the kept paths leave no room for new pending commitments, the new submission fails with an error and the stored proof stays as it is.

```sh
scopex anchor timestamp --db scopex.sqlite \
  --explorer https://bitcoin-explorer.example.test/api
```

Add `--follow` for continuous operation. The default submission endpoints are the Alice and Bob public OpenTimestamps calendars. Override them with repeatable `--calendar` flags. When a submission endpoint returns a pending attestation under a distinct calendar URL, allow that exact URL with `--calendar-alias`. The client uses configured destinations and refuses redirects. Each calendar gets the same small share of a proof, so one bad calendar cannot block the others. The stored proof holds only pending commitments of configured calendars and paths that were verified against a Bitcoin header before they were stored. An explorer is optional for offline verification with a local header.

The background integration is `anchor.RunAnchorer(ctx, logStore, clock, config)`. Give each running anchorer its own progress path and use one anchorer per log. It retains its in-flight signed checkpoint across restarts and backs off while a calendar is unavailable or pending. A superseding signed note at the same size starts a fresh job when the old note is no longer addressable by size. Timestamp and witness updates preserve the other evidence already attached to the note. A damaged progress file is reported once and replaced, because the proofs are in the database. A progress file that cannot be read stops timestamping, and the error names it. If the proof is stored but the progress file cannot be cleared, the anchorer says so and tries again until it succeeds. After a completed checkpoint it makes no request until there is a new one. Server operators can use `anchor.AttachCosignatures` after checkpoint publication and outside the log write transaction, and `anchor.AttachMissingCosignatures` to ask only the witnesses that have not cosigned yet. Their error is `anchor.ErrWitnessQuorum` for a missed quorum and holds an `anchor.SaveError` if the cosignatures could not be stored. The server chooses whether to run either integration.

## Run a monitor

```sh
scopex monitor follow --server https://scopex.example.test \
  --domain example.test --log-public-key "$(cat scopex-log.pub)" \
  --witness-key "$(cat witness-one.pub)" \
  --state example-monitor.json
```

Select what to watch with `--domain`, which is repeatable, with `--org-id`, or with both. With `--org-id` alone, the monitor takes the domains from the first registration of that ID.

The monitor reports every `org.register` leaf with a domain that equals a watched domain, is a parent of it or lies under it, whatever its organisation ID. Names are normalised and compared by whole labels, so `notexample.test` does not match `example.test`. From that leaf on, the monitor also follows the keys and grants of the organisation it found. The expected first registration of the ID given with `--org-id` is not reported. A later registration of the same ID is, and so is a first one that relates to none of the `--domain` names given with it, or to one that another organisation has already registered.

A registration is a conflict if it relates to a watched domain that another organisation has already registered, if it repeats the ID of an organisation that is already followed, or, with `--org-id`, if it is any reported registration. The monitor delivers it as an event, names the leaf and the organisation ID on standard error and goes on with both organisations. The first registration in the log is not necessarily the genuine one, so check each reported ID.

With `--org-id` alone, the domains are known only once the registration has been read. The monitor then reads the leaves before it a second time, so that it also finds a related organisation that registered earlier. Its events come after later ones in the output.

Give the monitor the keys of witnesses you trust with `--witness-key`, which is repeatable, and set `--witness-quorum` if fewer than all of them are enough. Cosignatures arrive after a checkpoint is published, so the monitor reads the checkpoint's evidence again for `--witness-grace` (15 minutes by default). A checkpoint counts as covered when it, or a later one that extends it, has the quorum. If none has it by then, the monitor reports `WITNESS QUORUM MISSING` with the checkpoint. A witness may only be down, but it is also what a server looks like that shows this monitor a history of its own, so compare the checkpoint with the witnesses. A continuous run reports it once and goes on; a run with `--once` ends with status 1. Without a witness key, the monitor says at start that witnesses are not checked.

The monitor also marks events that should not be in an honest log: a conflicting registration, a grant revocation whose signature does not verify or whose key the log does not hold, and a second `grant.issue` for the same grant. It names them on standard error. To check revocations signed with a passkey, give the relying party with `--rp-id` and `--allowed-origin`. Without them, such a revocation is reported as unchecked. The monitor remembers the latest 200,000 grants and 4,096 keys of the organisations it follows. Beyond that number of keys, it drops the oldest key of the organisation that has the most. The one given with `--org-id` loses keys only if no other has any. A revocation is reported as unchecked if its key may be among those dropped.

The monitor reads every public index up to the signed size, including leaves for other organisations, so a filtered feed cannot quietly omit an event. It asks for up to 256 leaves at a time and checks them against the signed root. From a server without that route it reads single leaves, with two requests for each. When the server limits the request rate, the monitor waits as long as `Retry-After` says, at most two minutes, and continues in the same run. If a check is still running after 30 minutes, the monitor says so on standard error, raises the alarm `log_unavailable` once and goes on. That can also happen in the first run on a long log. During a long first run it prints its position on standard error. Use `--once` to check the latest checkpoint and exit, or set `--interval` to adjust the default one-minute polling interval.

After the first complete pass, the monitor prints one line on standard error with the verified size, the checkpoint time and the organisations found, or `no registration found for this selector`. Read it after a change of the selector: a misspelt domain or ID is only visible there. An old checkpoint time can mean that the server keeps serving an old view.

| Exit status | Meaning |
| --- | --- |
| 0 | The check passed, or a continuous run was interrupted. |
| 1 | `INCONSISTENT LOG` or `EVIDENCE WITHHELD`. With `--once` also `WITNESS QUORUM MISSING`, or this run delivered a suspicious event, even if it then failed for another reason. |
| 2 | The check could not be made or finished: wrong usage, a state file that cannot be used, or with `--once` an unreachable server, an HTTP status or an answer that the monitor cannot use, or a failed delivery. A continuous run goes on after these temporary faults. It ends with 2 on an unusable answer only before it has accepted a first checkpoint, because that points to a wrong address or key. It also ends with 2 if the webhook refuses an event with a final status such as 404. |
| 3 | With `--once`: the check passed, but the log has no registration for the selector. |

`EVIDENCE WITHHELD` means that the server serves a signed checkpoint but keeps refusing a leaf or proof that this checkpoint commits to. The monitor reports it when five requests for the same evidence failed, the server then answered for its checkpoint and a sixth request failed too, or when three checks in a row ended at the same place. The message names the leaf or the tree sizes and the last complete check. A server that is down altogether, or a proxy that answers for it with a status such as 404, is reported as a temporary fault, and a continuous run goes on.

The monitor prints each verified `key.add`, `key.revoke`, `grant.issue` and `grant.revoke`, and each reported `org.register`. The line of a registration has its domains, separated by commas, in place of the key or digest, and `-` in place of the time. Each line ends with the time of the first checkpoint seen by this monitor that covers the entry: the entry was in the log by then. The time before it is the one recorded in the entry. For `grant.issue` that is when the text of the grant was fixed, which can be up to 14 days before the last signature and the publication.

Use `--json` for one JSON object per event, or `--webhook` to POST those objects instead. If the webhook URL holds a secret, put it into a file that only its owner can read and use `--webhook-file`, because other users of the computer can see the command line. Each object has a `kind`:

| `kind` | Fields |
| --- | --- |
| `entry` | `origin`, `index`, `entry` (the log entry) and `covered_by` (`size` and `time` of the first checkpoint seen that covers it). `problems` lists why the event is suspicious: `conflicting_registration`, `revocation_signature_invalid`, `revocation_key_unknown` or `grant_issued_again`. `signature_unchecked` is true for a revocation that was not checked: one signed with a passkey when no relying party is given, or one whose key the monitor may have dropped. |
| `alarm` | `origin`, `alarm`, `message`, `time` and `verified_size` (the size of the last complete check). `alarm` is `inconsistent_log`, `evidence_withheld`, `witness_quorum_missing`, `log_unavailable` (no complete check for 30 minutes), `check_failed` (the same, but the server gives unusable answers, or at once if that ends the command) or `monitor_stopped`. It is sent only to a webhook, once until its cause is over. While the webhook is down, a continuous run keeps the alarm and tries again after each check. Before a failure ends the command, the monitor tries for about four minutes to deliver the alarm. An alarm that is still waiting when the process stops is lost. |
| `heartbeat` | `origin`, `time`, `verified_size`, `checkpoint_time` and, once a witness quorum was verified, `witnessed_size`. It is sent after a complete check, at most once in the time given with `--heartbeat`. |

Set `--heartbeat` and alert when it stays away, because a stopped monitor otherwise looks like a quiet log. A webhook retry uses the same `Idempotency-Key` for the same log origin and leaf index. An event with problems has a key of its own.

Delivery can repeat if the process stops after delivery and before persisting the cursor. While the webhook is unavailable, the monitor prints `webhook temporarily unavailable` with the leaf index of the waiting event and tries again. Later events wait behind it. Grant events carry the grant digest only. A signed-in member of the organisation can look up the grant ID, which revocation needs, with `GET /v1/org/grants?digest=<digest>`.

Give each monitor its own persistent state file. Without `--state`, the name is `scopex-monitor-ID.json` in the current folder, where ID depends on the log key, the selector and the webhook, so that runs with different purposes do not share progress. A run locks its state with a second file, `.lock` added to the name, and a second run on the same state is refused. The lock ends with the process, also after a crash; the file stays. Earlier versions used `scopex-monitor.json` for every run. If that file is there and `--state` is not given, the monitor stops: pass `--state scopex-monitor.json` to continue from its checkpoint, or move the file away.

The monitor atomically records the signed checkpoint and scan position in the state file and checks continuity on restart. Without a saved checkpoint, it accepts the first signed checkpoint on trust and prints its size and root on standard error. If you see that line on a later run, the state file was lost or `--state` points elsewhere, and an earlier view is no longer compared. Compare the root with another monitor or witness.

A state file from an earlier version is converted and keeps its checkpoint. The monitor then reads the log once more from the start to record what the earlier version did not: the keys and grants of the organisations it follows and, for the oldest format, their registrations. It does not repeat events that were already delivered, except those that it now finds suspicious. To change the selector, use a new state file.

The monitor exits with `INCONSISTENT LOG` if a signed checkpoint rolls back or does not extend the saved one, or if a purported leaf fails inclusion. For a checkpoint, it first writes both signed checkpoints and any consistency proof to a new file, named after the state file with `.conflict.json` added. The message gives that file, both sizes and both roots. Two checkpoints signed by the same key that cannot belong to one log are the proof that its operator changed history, so keep the file and compare it with other monitors and witnesses. A server that briefly returns an older checkpoint also counts as a rollback. A consistency proof that is unusable, or refused with a final status such as 404, counts as `INCONSISTENT LOG` too when three checks in a row end there, because nothing then links the new checkpoint to the saved one. The message holds the new checkpoint, no file is written, and the next run tries again. While the file is there, every run refuses to continue. The state still holds the earlier checkpoint. Move the file away when you have dealt with it.

## Verify an anchored bundle offline

1. Obtain the expected log verifier key and each trusted witness's public verifier key through an independent channel. Select the required witness count.
2. For a Bitcoin check, obtain the 80-byte consensus-serialised header at the attested height from a chain view you independently trust. Save the full header as 160 hexadecimal characters in a file. Use the Bitcoin chain and confirmation depth required by your policy.
3. Run the offline check with the bundle and evidence you pinned. The command checks the log signature, the witness quorum if configured, and the path to the supplied header if configured. It reports each of these checks by name, as verified or `not checked`. It uses the signed note's SHA-256 digest as the detached proof input.
4. Use `scopex bundle verify` for the grant and its inclusion proofs. It checks the witness quorum too if you give it the same `--witness-key` flags.

```sh
scopex anchor verify --bundle grant-bundle.json \
  --log-public-key "$(cat scopex-log.pub)" \
  --require 2 --witness-key "$(cat witness-one.pub)" \
  --witness-key "$(cat witness-two.pub)" \
  --header bitcoin-header.hex --height "$bitcoin_height"
```

The result also gives the checkpoint time, which the log operator chose, and the delay from it to the Bitcoin block. An operator who rewrites the log can date the new checkpoints in the past, but cannot get a past block for them. A delay of some hours is normal, because calendars collect many digests before each Bitcoin transaction. A delay of days or months means that the checkpoint was not provably there at the time it claims. The cause can be a late timestamp or backdating, and the proof alone does not tell which. Set `--max-delay`, for example to `24h`, to fail when the delay is longer. A block more than two hours earlier than the checkpoint is always refused, because Bitcoin tolerates block times that differ from real time by up to about that much.

With witness keys, the result gives the time of each cosignature and the time of the quorum: the latest time for which enough witnesses cosigned then or later. These are the witnesses' own clocks. Set `--max-witness-age`, for example to `24h`, to fail when the quorum is older.

| Exit status | Meaning |
| --- | --- |
| 0 | Every configured check passed. |
| 1 | The evidence was read and a check failed: `invalid`, or `pending` if Bitcoin has not confirmed the timestamp yet. The result gives the reason and names each check. |
| 2 | The check could not run: wrong usage, an unreadable file, an unreachable explorer, or a header for another block than the proof names. The reason is on standard error. |

Use `--db` in place of `--bundle` for a checkpoint already in your log store. A verifier that deliberately uses an online header source can pass `--explorer` in place of `--header` and `--height`. Scopex checks the proof of work of the returned header and, for blocks from height 800,000 or a block time of August 2023 on, a minimum difficulty, so that an invented block costs real work. It also requires six confirmations by the explorer's current height, or the number given with `--confirmations`. Offline timestamp verification never uses a calendar.

The Go parser accepts detached SHA-256 v1 OpenTimestamps proofs. It evaluates the operations in each path in order and uses only Bitcoin attestations to establish a block commitment. Published historical proofs at heights 129405 and 358391 exercise the legacy RIPEMD-160 operation. The test fixtures come from the [OpenTimestamps examples at commit f3a9e92](https://github.com/opentimestamps/opentimestamps-client/tree/f3a9e92e4dcb89ed93396d71ec808b3290a438c4/examples), with headers independently located by height in [Blockstream's Bitcoin API](https://blockstream.info/api/block-height/358391) and [mempool.space](https://mempool.space/api/block-height/358391).
