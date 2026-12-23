# Operating procedures

For the operator of a `scopexd` server. [API.md](API.md) describes how to run it. Stop scopexd before you change its database, make a backup first, and never edit the tables of the public log (`leaves`, `hashes`, `checkpoints`, `organisations`, `organisation_domains`, `signer_keys`, `grants`): the service would refuse to start, or witnesses and monitors would report a forged log.

## A domain is registered for the wrong organisation or provider

The log entry is permanent, and the software cannot release or transfer a domain yet. A second entry for the same domain is refused.

1. Ask the person who claims the domain to publish a TXT record with a value that you choose at `_scopex.<domain>`, and check it with a resolver you trust. Do nothing for a claim without this proof.
2. If the present organisation can still sign in, ask its administrator to revoke its running grants and then all its keys, because a revocation needs a key that is still valid.
3. Tell the owner that the domain stays bound to the old entry on this server. They need a server with another log until a release entry exists.
4. Keep a note of the request, the proof and the date.

## A domain has a new owner

With Google Workspace the organisation ID follows the domain, so the new owner signs in to the old organisation. An administrator of the new owner has to act at once, which with Google needs the provider setting `google_admin`: enrol a key of their own, list the members with `GET /v1/org/members`, end the access of every former member with `POST /v1/org/members/{principal}/sessions/end`, revoke their keys, discard open drafts and revoke grants that are still running. Tell the new owner before they sign in that the old entry and the old grant digests stay in the public log.

With Microsoft Entra the new owner has another tenant and is refused. Follow the section above.

## The organisation changes its identity provider

The organisation ID depends on the provider, so accounts of the new provider are refused for the domain. Before the change, the organisation revokes the grants that must not continue. Then follow the first section.

## Every administrator is blocked

Check the identity of the person as in the first section. Stop scopexd and run this with the member's values:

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
