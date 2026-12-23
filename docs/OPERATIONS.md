# Operating procedures

For the operator of a `scopexd` server. [API.md](API.md) describes how to run it. Stop scopexd before you change its database, make a backup first, and never edit the tables of the public log (`leaves`, `hashes`, `checkpoints`, `organisations`, `organisation_domains`, `signer_keys`, `grants`): the service would refuse to start, or witnesses and monitors would report a forged log.

`scopex log audit --db FILE --log-key FILE` compares the whole database with its newest signed checkpoint. It changes nothing and can run while scopexd does. Run it after a restore and on a schedule. It prints `valid` with exit status 0, or `invalid` with exit status 1 and the reason on standard error. Exit status 2 means that the audit could not run. It checks every entry, tree hash, saved checkpoint and table row of the log. It does not notice identity evidence or older checkpoints that were deleted, and it does not check witness cosignatures, timestamps, or the accounts, drafts and settings of scopexd.

The examples use the paths of the systemd unit in `deploy/`: the database is `/var/lib/scopexd/scopexd.sqlite` and the log key `/etc/scopexd/log.key`. Run them as root or as the user of scopexd. The container image holds no `sqlite3`, so run the commands on the host, on the volume.

## What a backup can and cannot do

The log signs each head once, and others keep what it signed. A backup that is older than the last published entry therefore cannot take over: the log would sign other entries at positions it has already published, and "not revoked" for grants whose revocation is missing. Such a backup is good for looking things up only. To survive the loss of a disk without a new log you need the newest state, so keep the state folder on storage that is mirrored, and make backups as well.

| Keep | Why |
|---|---|
| The database | The public log and all private tables. It holds sign-in addresses, grants and drafts, so encrypt the backup. |
| `<database>.head`, on its own | The record of the last published head. Copy it to another machine often, for example every minute: it is one small file, and only the newest one can show that a restored database is too old. |
| The log key | Without it the log cannot go on. Keep it apart from the database: whoever has it can sign another history. |
| The login key (`login_key_file`), if you use one | Without it only the sign-ins in progress are lost. |
| The configuration and the client secrets of the providers | To start the same service again. |
| `<database>.anchor-progress`, or your `progress_file` | Optional. It holds the timestamp job in progress. The proofs themselves are in the database. |

The files that end in `-wal`, `-shm`, `.scopexd-lease` and `.scopexd-lease-journal` are not part of a backup. scopexd makes them again.

## Make a backup

Do not copy the database file while scopexd runs: the newest entries are still in the `-wal` file. This makes a complete copy of one moment while scopexd goes on. It needs `sqlite3` 3.27 or newer and free space of about the size of the database, and it refuses a file name that exists.

```sh
umask 077
state=/var/lib/scopexd
backup="scopexd-$(date -u +%Y%m%dT%H%M%SZ).sqlite"
sqlite3 -readonly "$state/scopexd.sqlite" "VACUUM INTO '$backup'"
scopex log audit --db "$backup" --log-key /etc/scopexd/log.key
```

Keep the backup only if the audit prints `valid`. Copy the record separately:

```sh
cp -p "$state/scopexd.sqlite.head" /path/to/another/machine/
```

## Restore a database

1. Stop scopexd. If the old database can still be read, it is newer than every backup: move the database, `-wal`, `-shm` and `.head` together to the new disk, go to step 4 and leave the backup alone.
2. Move the old files to another folder. Leave no `-wal` or `-shm` file behind: SQLite would apply it to the restored database and damage it. Do not delete them, they may hold the newest entries.

   ```sh
   mkdir -m 700 /root/scopexd-old
   mv /var/lib/scopexd/scopexd.sqlite* /root/scopexd-old/
   ```

3. Put the backup in place, with the owner of the state folder and closed to everybody else. scopexd refuses a database that its group or others can open.

   ```sh
   cp "$backup" /var/lib/scopexd/scopexd.sqlite
   chmod 600 /var/lib/scopexd/scopexd.sqlite
   chown --reference=/var/lib/scopexd/. /var/lib/scopexd/scopexd.sqlite
   ```

   Add the newest `.head` file that you can find: from the old folder, or else the last copy on another machine. Give it the same owner and mode. Never take one that was saved together with this backup. An old record agrees with an old database, so it would hide what you need to know. If there is no newer one, leave it out and rely on step 5.
4. Run `scopex log audit --db /var/lib/scopexd/scopexd.sqlite --log-key /etc/scopexd/log.key`. It has to print `valid`. It also compares the database with the `.head` file, if there is one.
5. Compare the head with someone who does not depend on your disk, before you start scopexd, as in [the next section](#compare-the-restored-head).
6. If the backup has the newest log but was made before the last private change, the private tables are older: a blocked member, an ended session or a revoked token works again. End all sessions and tokens with the statements below, and after the start ask the administrators to check their blocks, allow-lists, invitations and signer policy. Testers get their account back when they sign up again with the same key.

   ```sql
   DELETE FROM server_sessions;
   DELETE FROM server_tokens;
   ```

7. Start scopexd without `-init-log`. Look for `the stored log matches its signed head` in its log and for `{"ok":true}` from `GET /readyz`. With witnesses configured, `/readyz` answers `503` until each has answered, for at most 20 seconds.

### Compare the restored head

Print the newest checkpoint of the restored database. The second line is the number of entries and the third the root.

```sh
sqlite3 -readonly /var/lib/scopexd/scopexd.sqlite \
  "SELECT rtrim(signed, char(10)) FROM checkpoints ORDER BY size DESC, serial DESC LIMIT 1" > restored.note
```

Get the newest checkpoint that others have seen. A witness serves it under the SHA-256 of the log origin. A monitor has it in its state file. Take the largest you can get.

```sh
origin=scopex.example.test
curl -fsS "https://witness.example.test/$(printf %s "$origin" | sha256sum | cut -d' ' -f1)/checkpoint" > known.note
jq -rj .checkpoint example-monitor.json > known.note   # or this, from a monitor
```

- The known one has more entries: the database is too old. Do not start it.
- Both have the same number: the roots must be equal.
- The known one has fewer entries: prove that the restored log extends it. Put the two numbers in place of 41 and 57. Anything but `valid` means that this is not the same log.

```sh
scopex log prove --db /var/lib/scopexd/scopexd.sqlite --from 41 --to 57 --out proof.json
scopex log verify-consistency --old known.note --new restored.note --proof proof.json --log-public-key log.pub
```

### What scopexd says when the database is too old

| Message | Meaning |
|---|---|
| `the stored log is older than the last recorded head, or is another log: it has 3 entries and 4 were published; restore the newest database` | The `.head` file is newer than the database. scopexd does not start, and `scopex log audit` prints `invalid`. |
| `a witness has cosigned a larger tree than this log has: nothing is signed any more` | The `.head` file did not help, but a witness remembers more. scopexd runs, `/readyz` answers `503`, and requests that need a signature get `503 log_behind_witness`. |
| `a witness has cosigned another history of this log: nothing is signed any more` | scopexd was started on an older copy and added entries before the witness answered. The log's key has signed two histories. `/readyz` and the requests answer as above. Stop scopexd, keep the database, and go on with the next section. |
| `not every witness has answered since the start: signing begins all the same` | A witness did not answer within 20 seconds. After a restore, stop scopexd until the witness answers. |
| `the stored log does not match its newest signed checkpoint` | The database was changed or damaged. This is not an old copy. Run the audit and find the cause. |

Do not remove the `.head` file or the witness to get past the first two. Look for a newer copy. If there is none, the log has ended.

## The newest log is lost, or its key is known to others

An old log is never continued under the same key. After a loss it would sign a second history, which monitors and witnesses report as a forged log. If somebody else has the key, nobody can tell their checkpoints from yours. In both cases the old log ends and a new one with another origin and another key begins. Nothing can be moved over: a version 2 grant names its log, and organisations, keys and accounts belong to the old one.

1. Stop scopexd and leave it stopped. Keep the old database and its files as a record, apart from the new ones. Do not use the old log key again.
2. Find the last known checkpoint: the largest that your database, your witnesses and the monitors have. Publish it as the final one, at a place that does not depend on this server.
3. Make the new key and choose an origin that was never used, for example with a number:

   ```sh
   scopex keygen log --origin scopex.example.test/2 --private log-2.key --public log-2.pub
   ```

4. In the configuration set `log_origin` and `log_key_file` to the new ones, and `database` to a new file in a new folder. If you set `progress_file`, choose a new one. The public address can stay. scopexd refuses to begin a log beside the `.head` file of another one.
5. Give the new public key to the operators of your witnesses. Until a witness knows it, scopexd logs `witness did not cosign`.
6. Start scopexd once with `-init-log`, and without it from then on.
7. Organisations sign in, confirm their registration and enrol their keys again. Testers sign up again and need a new invitation. Every grant is drafted, signed and issued again.

Say what happened, when, and which checkpoint is final, and tell each party what to do. Send the new public key by the way that you used for the first one, not only from the server itself.

| Party | What to announce |
|---|---|
| Everybody | The old origin with its public key, the final checkpoint as a file with its number of entries and root, and the new origin with its public key. A checkpoint of the old origin with more entries, or with another root, is not yours. |
| Verifiers and agents | Replace the log key and `--origin` with the new ones. After a leaked key do it at once, because its holder can make grants that verify. No server answers for the old log any more, so an old grant gives `valid-with-warnings` with `revocation_unverified` or `revocation_unchecked` at best, and `check_target` denies it unless its operator accepts unchecked revocations. |
| Monitors | Start a new run with the new key and a new state file. Keep the old state file: it holds the last checkpoint that the monitor saw. Compare it with the final one, and report it if it is larger. |
| Witnesses | Add the new key with another `--log-public-key` and keep the state file. After a loss the witness can go on serving the final checkpoint of the old origin. After a leaked key, save that checkpoint and any `/fork` evidence, then remove the old key, so that its holder gets no more cosignatures. The witness then no longer serves the old origin. |
| Organisations and testers | Which grants have ended, and that they have to register, sign up and issue again. A test that is running stops until its new grant verifies. |

## A domain is registered for the wrong organisation or provider

The log entry is permanent, and the software cannot release or transfer a domain yet. A second entry for the same domain is refused.

1. Ask the person who claims the domain to publish a TXT record with a value that you choose at `_scopex.<domain>`, and check it with a resolver you trust. Do nothing for a claim without this proof.
2. If the present organisation can still sign in, ask its administrator to revoke its running grants and then all its keys, because a revocation needs a key that is still valid.
3. Tell the owner that the domain stays bound to the old entry on this server. They need a server with another log until a release entry exists.
4. Keep a note of the request, the proof and the date.

## A domain has a new owner

With Google Workspace the organisation ID follows the domain, so the new owner signs in to the old organisation. An administrator of the new owner has to act at once, which with Google needs the provider setting `google_admin`: enrol a key of their own, list the members with `GET /v1/org/members`, end the access of every former member with `POST /v1/org/members/{principal}/sessions/end`, revoke their keys, discard open drafts and revoke grants that are still running. Tell the new owner before they sign in that the old entry and the old grant digests stay in the public log.

With Microsoft Entra the new owner has another tenant and is refused. Follow the section above on a wrong registration.

## The organisation changes its identity provider

The organisation ID depends on the provider, so accounts of the new provider are refused for the domain. Before the change, the organisation revokes the grants that must not continue. Then follow [the section on a wrong registration](#a-domain-is-registered-for-the-wrong-organisation-or-provider).

## Every administrator is blocked

Check the identity of the person as in [the section on a wrong registration](#a-domain-is-registered-for-the-wrong-organisation-or-provider). Stop scopexd and run this with the member's values:

```sql
UPDATE server_members SET blocked=0 WHERE org='<org id>' AND principal='<principal>';
```

## A tester has lost control of an account

The tester signs up again with the same key. That gives back the same account and ends all its earlier tokens. If the private key itself is lost or stolen, ask each organisation to remove the key from its allow-list, and let the tester sign up with a new key. To end the tokens yourself, stop scopexd and run:

```sql
DELETE FROM server_tokens WHERE tester='<tester id>';
```

## Personal data

The database holds the sign-in address of members in `server_members.label`. To erase one, stop scopexd and set the label to an empty text. The next sign-in of that member stores it again. Earlier backups still contain it. Backups made by versions that stored ID tokens contain those as well: delete them when you no longer need them.

## Sign-in fails for everyone

Look for `sign-in failed` in the log. `client_rejected` means that the client ID, the secret or a scope is wrong, often an expired secret. `provider_unavailable` means that the provider or the network does not answer. `token_invalid` for every account points to a wrong clock on the server. `account_not_eligible` with the step `domain` or `domain_verification` for every Entra account points to missing claims in the Entra app.
