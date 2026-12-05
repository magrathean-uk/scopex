"use strict";

const byID = (id) => document.getElementById(id);
const status = (message) => { byID("status").textContent = message; };
const decode = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const encode = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

async function request(path, csrf, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
    body: JSON.stringify(body)
  });
  if (!response.ok) {
    const problem = await response.json();
    throw new Error(problem.error || "request_failed");
  }
  return response;
}

async function showProviders() {
  const providers = await (await request("/v1/providers")).json();
  for (const name of providers) {
    const row = document.createElement("li");
    const link = document.createElement("a");
    link.href = "/v1/login/" + encodeURIComponent(name);
    link.textContent = name;
    row.append(link);
    byID("providers").append(row);
  }
  if (providers.length === 0) status("No identity provider is configured.");
}

async function passkeys() {
  if (!window.PublicKeyCredential || !window.crypto.subtle) {
    status("This browser cannot use passkeys on this origin.");
    return;
  }
  const session = await (await request("/v1/session")).json();
  const csrf = session.csrf_token;
  let reviewed;
  let revocation;
  let busy = false;

  async function refreshKeys() {
    const keys = await (await request("/v1/org/keys")).json();
    byID("key").replaceChildren();
    for (const key of keys) {
      if (key.alg !== "webauthn" || key.revoked) continue;
      const option = document.createElement("option");
      option.value = key.key_id;
      option.textContent = key.key_id;
      byID("key").append(option);
    }
  }

  function controls() {
    const canSign = Boolean(reviewed && byID("key").value);
    byID("register").disabled = busy;
    byID("review").disabled = busy;
    byID("sign").disabled = busy || !canSign;
    byID("prepare-revoke").disabled = busy || !canSign;
    byID("revoke").disabled = busy || !revocation;
  }

  function onClick(id, action) {
    byID(id).addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      controls();
      try {
        await action();
      } catch (error) {
        status(error.message);
      } finally {
        busy = false;
        controls();
      }
    });
  }

  onClick("register", async () => {
    const options = await (await request("/v1/org/keys/webauthn/options", csrf, {})).json();
    const credential = await navigator.credentials.create({publicKey: {
      challenge: decode(options.challenge), timeout: options.timeout_ms,
      rp: {id: options.rp_id, name: "Scopex"},
      user: {id: decode(options.user_handle), name: options.user_name, displayName: "Scopex signer"},
      pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -8}],
      authenticatorSelection: {userVerification: "required"},
      attestation: "none"
    }});
    const data = {
      ceremony_id: options.ceremony_id,
      credential_id: encode(credential.rawId),
      attestation_object: encode(credential.response.attestationObject),
      client_data_json: encode(credential.response.clientDataJSON)
    };
    const domain = byID("dns-domain").value.trim();
    if (domain) data.dns_domain = domain;
    await request("/v1/org/keys/webauthn", csrf, data);
    await refreshKeys();
    status("Passkey registered.");
  });

  function describe(selector) {
    if (selector.type === "domain") return selector.domain;
    if (selector.type === "url") return selector.scheme + "://" + selector.host + (selector.port ? ":" + selector.port : "") + (selector.path_prefix || "/");
    if (selector.type === "cidr") return selector.cidr;
    return [selector.type, selector.provider, selector.account_id, selector.store, selector.bundle_id].filter(Boolean).join(" ");
  }

  // Every target the organisation has not proved is flagged in plain words
  // before the signer can approve the grant.
  function showTargets(g) {
    const list = byID("targets");
    list.replaceChildren();
    let asserted = false;
    for (const target of g.targets || []) {
      const item = document.createElement("li");
      if (target.basis === "asserted") {
        asserted = true;
        const label = document.createElement("strong");
        label.textContent = "ASSERTED, NOT YOUR DOMAIN: ";
        item.append(label);
      }
      item.append(describe(target));
      list.append(item);
    }
    for (const exclusion of g.exclusions || []) {
      const item = document.createElement("li");
      item.textContent = "Excluded: " + describe(exclusion);
      list.append(item);
    }
    byID("asserted-warning").hidden = !asserted;
    byID("tester-text").hidden = !(g.contact || g.notes);
  }

  function clearTargets() {
    byID("targets").replaceChildren();
    byID("asserted-warning").hidden = true;
    byID("tester-text").hidden = true;
  }

  byID("grant-id").addEventListener("input", () => {
    reviewed = undefined;
    revocation = undefined;
    clearTargets();
    byID("grant").textContent = "";
    controls();
  });
  byID("key").addEventListener("change", () => {
    revocation = undefined;
    controls();
  });

  onClick("review", async () => {
    reviewed = undefined;
    revocation = undefined;
    clearTargets();
    byID("grant").textContent = "";
    const id = byID("grant-id").value.trim();
    if (!/^[A-Z2-7]{26}$/.test(id)) throw new Error("Enter a grant ID.");
    const canonical = await (await request("/v1/grants/" + id)).text();
    if (byID("grant-id").value.trim() !== id) return;
    reviewed = {id, canonical};
    showTargets(JSON.parse(canonical));
    byID("grant").textContent = canonical;
    status("Review the exact grant before signing.");
  });

  async function assertion(path, key, options) {
    const credential = await navigator.credentials.get({publicKey: {
      challenge: decode(options.challenge), rpId: options.rp_id, timeout: options.timeout_ms,
      allowCredentials: [{type: "public-key", id: decode(options.credential_id)}],
      userVerification: "required"
    }});
    return request(path, csrf, {
      ceremony_id: options.ceremony_id,
      credential_id: encode(credential.rawId),
      signature: {
        key_id: key,
        alg: "webauthn",
        sig: encode(credential.response.signature),
        authenticator_data: encode(credential.response.authenticatorData),
        client_data_json: encode(credential.response.clientDataJSON)
      }
    });
  }

  onClick("sign", async () => {
    const {id, canonical} = reviewed;
    const key = byID("key").value;
    const path = "/v1/org/drafts/" + id + "/sign";
    const options = await (await request(path + "/options", csrf, {key_id: key})).json();
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
    if (encode(digest) !== options.challenge) throw new Error("The grant changed. Review it again.");
    const result = await assertion(path, key, options);
    status(result.status === 202 ? "Signed. Another signer is required." : "Grant issued.");
  });

  onClick("prepare-revoke", async () => {
    revocation = undefined;
    const id = reviewed.id;
    const key = byID("key").value;
    const path = "/v1/org/grants/" + id + "/revoke";
    const options = await (await request(path + "/options", csrf, {key_id: key})).json();
    if (!reviewed || reviewed.id !== id || byID("key").value !== key) return;
    revocation = {path, key, options};
    status("Revocation prepared for " + options.revoked_at + ". Sign to revoke this grant.");
  });

  onClick("revoke", async () => {
    const {path, key, options} = revocation;
    revocation = undefined;
    await assertion(path, key, options);
    status("Grant revoked.");
  });

  await refreshKeys();
  controls();
}

if (byID("providers")) showProviders().catch((error) => status(error.message));
if (byID("passkeys")) passkeys().catch((error) => status(error.message));
