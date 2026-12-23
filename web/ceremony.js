"use strict";

const byID = (id) => document.getElementById(id);
const say = (id, message) => { byID(id).textContent = message; };
const decode = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const encode = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

// Plain next steps for the error codes the server returns.
const advice = {
  session_required: "You are not signed in, or your session has ended. Use \u201cSign in again\u201d, then retry.",
  csrf: "The page's security token is no longer valid. Reload the page and try again.",
  login_failed: "Sign-in did not complete. Go back to the sign-in page and try again.",
  tester_token_required: "This action needs a tester token that was not supplied.",
  forbidden: "Your account is not allowed to do this.",
  admin_role_required: "This key needs an administrator account. Ask an administrator of your organisation to sign, or have the role restored and sign in again.",
  company_domain_required: "Your organisation is still on its initial provider domain. Verify a domain of your own with the provider, then sign in again.",
  dns_unavailable: "The server could not look up your DNS record. Try again shortly.",
  recent_sign_in_required: "Your sign-in is too old for this. Use \u201cSign in again\u201d, then retry within 15 minutes.",
  account_blocked: "An administrator of your organisation has blocked your account. Ask them to lift the block.",
  not_found: "Nothing was found for that request. Check the grant ID and try again.",
  conflict: "The grant is not in a state that allows this (for example it was already signed or revoked, or it changed). Review the grant again.",
  invalid_request: "The server did not accept the request. Check the details and try again.",
  invalid_json: "The server did not accept the request. Reload the page and try again.",
  expected_json: "The server did not accept the request. Reload the page and try again.",
  unexpected_body: "The server did not accept the request. Reload the page and try again.",
  invalid_url: "The server did not accept the request. Reload the page and try again.",
  request_too_large: "The request was too large for the server.",
  rate_limited: "Too many requests. Wait a minute, then try again.",
  quota_exceeded: "A usage limit has been reached. Try again later or contact the administrator.",
  busy: "The server is busy. Try again shortly.",
  not_ready: "The server is not ready yet. Try again shortly.",
  internal_error: "The server hit an internal error. Try again shortly."
};

class RequestError extends Error {
  constructor(message, code, httpStatus, network) {
    super(message);
    this.code = code;
    this.httpStatus = httpStatus;
    this.network = Boolean(network);
  }
}

// Makes every invisible, direction-changing and control character and every
// space but the ordinary one visible. The
// result is for display only and must never be hashed or signed.
const visible = (text) => text.replace(/(?! )[\p{Cf}\p{Z}\p{Cc}\p{Default_Ignorable_Code_Point}]/gu,
  (character) => "\\u{" + character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0") + "}");

// Quotes free text as JSON does, so that its end is always clear.
const quoted = (text) => visible(JSON.stringify(text));

// Activities and constraints in words. An unknown value is shown as it is.
const words = new Map([
  ["recon", "reconnaissance"],
  ["vuln-scan", "vulnerability scanning"],
  ["exploit", "exploitation"],
  ["social-engineering", "social engineering"],
  ["physical", "physical testing"],
  ["dos", "denial of service"],
  ["credential-attacks", "credential attacks"],
  ["post-exploitation", "post-exploitation"],
  ["no-dos", "no denial of service"],
  ["no-data-exfil", "no data exfiltration"]
]);
const inWords = (value) => words.get(value) || visible(value);

// A null body sends a POST request without content.
async function request(path, csrf, body) {
  let response;
  try {
    response = await fetch(path, body === undefined ? {} : {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
      body: body === null ? undefined : JSON.stringify(body)
    });
  } catch (error) {
    throw new RequestError("Could not reach the server. Check your connection and try again.", undefined, 0, true);
  }
  if (!response.ok) {
    let code;
    try { code = (await response.json()).error; } catch (ignored) { code = undefined; }
    const text = advice[code] || "The server refused the request.";
    throw new RequestError(code ? text + " (" + code + ")" : text, code, response.status, false);
  }
  return response;
}

// Sends the final request of a ceremony. If the server may have acted but we
// cannot tell, the outcome is reported as unknown with a way to check.
async function submit(path, csrf, body, howToCheck) {
  try {
    return await request(path, csrf, body);
  } catch (error) {
    if (error instanceof RequestError && (error.network || error.httpStatus >= 500)) {
      throw new Error("The result is unknown: the request was sent, but no clear answer came back. " + howToCheck);
    }
    throw error;
  }
}

// Turns any failure into a message with a next step. `nothing` says what did
// not happen when the user dismisses the passkey prompt.
function explain(error, nothing) {
  if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) {
    return "The passkey prompt was closed or timed out. " + nothing + " Try again.";
  }
  if (error && error.name === "InvalidStateError") {
    return "This passkey is already registered. Use a different passkey.";
  }
  if (error && error.name === "NotSupportedError") {
    return "This authenticator offers no signature type that Scopex accepts (ES256 or EdDSA). Use another passkey or security key.";
  }
  if (error && error.name === "SecurityError") {
    return "The browser refused the passkey request for this site address. Check you are on the correct address.";
  }
  return (error && error.message) || "Something went wrong. Try again.";
}

async function showProviders() {
  say("status", "Loading sign-in options...");
  let providers;
  try {
    providers = await (await request("/v1/providers")).json();
  } catch (error) {
    say("status", "Could not load sign-in options. Reload to try again.");
    return;
  }
  byID("providers").replaceChildren();
  for (const name of providers) {
    const row = document.createElement("li");
    const link = document.createElement("a");
    link.href = "/v1/login/" + encodeURIComponent(name);
    link.textContent = name;
    row.append(link);
    byID("providers").append(row);
  }
  say("status", providers.length === 0 ? "No sign-in option is configured." : "");
}

async function passkeys() {
  const unavailable = (message) => {
    say("register-status", message);
    say("review-status", message);
  };
  const supported = Boolean(window.PublicKeyCredential && window.crypto.subtle);
  let csrf;
  try {
    const session = await (await request("/v1/session")).json();
    csrf = session.csrf_token;
    say("signed-in-as", "Signed in for organisation " + session.org_id + ".");
  } catch (error) {
    unavailable(error.code === "session_required"
      ? "You are not signed in. Use “Sign in again”, then return to this page."
      : "Could not start a passkey session. Reload the page, or use “Sign in again”.");
    return;
  }
  let reviewed;
  let revocation;
  let busy = false;
  // Bumped whenever the review area is reset. An action whose generation no
  // longer matches finished after the user moved on.
  let generation = 0;

  function controls() {
    const canSign = Boolean(reviewed && byID("key").value);
    byID("sign-out").disabled = busy;
    byID("register").disabled = busy || !supported;
    byID("review").disabled = busy || !supported;
    byID("sign").disabled = busy || !canSign;
    byID("prepare-revoke").disabled = busy || !canSign;
    byID("revoke").disabled = busy || !revocation;
  }

  function placeholder(text) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = text;
    return option;
  }

  // The one place the review area is cleared: lists, warnings, exact text,
  // review message and any prepared revocation. keepGrant retains the reviewed
  // grant (used when only the selected passkey changes).
  function resetReview(message, keepGrant) {
    generation++;
    revocation = undefined;
    if (!keepGrant) {
      reviewed = undefined;
      for (const id of ["targets", "exclusions", "tester", "terms"]) byID(id).replaceChildren();
      byID("asserted-warning").hidden = true;
      byID("fingerprint").textContent = "";
      byID("grant").textContent = "";
      byID("grant-box").hidden = true;
    }
    say("review-status", message || "");
    say("sign-status", "");
    say("revoke-status", "");
    controls();
  }

  // Starts a review-area action and remembers which grant and generation it
  // belongs to.
  function begin(id) {
    return {id, generation};
  }

  // Shows a result beside its action (slot). If the user has moved on, it is
  // labelled as earlier and kept apart from the current messages.
  function report(token, message, slot) {
    if (token.generation === generation) {
      say(slot, message);
      say("earlier-status", "");
    } else {
      say("earlier-status", "Earlier action on grant " + token.id + ": " + message);
    }
  }

  async function refreshKeys() {
    const select = byID("key");
    const previous = select.value;
    select.disabled = true;
    select.replaceChildren(placeholder("Loading passkeys..."));
    controls();
    let keys;
    try {
      keys = await (await request("/v1/org/keys")).json();
    } catch (error) {
      select.replaceChildren(placeholder("Passkeys unavailable"));
      controls();
      throw error;
    }
    select.replaceChildren();
    for (const key of keys) {
      if (key.alg !== "webauthn" || key.revoked) continue;
      const option = document.createElement("option");
      option.value = key.key_id;
      // Long IDs are shortened in the middle so the list stays narrow; the
      // value stays the full ID and the title shows it.
      option.textContent = key.key_id.length > 40 ? key.key_id.slice(0, 22) + "\u2026" + key.key_id.slice(-14) : key.key_id;
      option.title = key.key_id;
      select.append(option);
    }
    if (select.options.length === 0) {
      select.replaceChildren(placeholder("No passkey registered yet"));
      select.disabled = true;
    } else {
      select.disabled = false;
      if (previous && [...select.options].some((option) => option.value === previous)) {
        select.value = previous;
      } else if (previous) {
        select.insertBefore(placeholder("Choose a passkey"), select.firstChild);
        select.value = "";
        resetReview(reviewed ? "Review the exact grant below before signing." : "", true);
        say("sign-status", "The passkey you selected is no longer available. Choose a passkey; any prepared revocation was dropped.");
      }
    }
    controls();
  }

  function onClick(id, label, slot, action) {
    const button = byID(id);
    const original = button.textContent;
    button.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      button.textContent = label;
      controls();
      const context = {token: undefined, nothing: "Nothing was changed.", say: (message) => {
        if (context.token) report(context.token, message, slot); else say(slot, message);
      }};
      try {
        await action(context);
      } catch (error) {
        context.say(explain(error, context.nothing));
      } finally {
        busy = false;
        button.textContent = original;
        controls();
      }
    });
  }

  onClick("sign-out", "Signing out...", "sign-out-status", async (context) => {
    context.nothing = "You are still signed in.";
    say("sign-out-status", "");
    try {
      await submit("/v1/logout", csrf, null, "Reload the page to check whether you are still signed in.");
    } catch (error) {
      // A session that has already ended is signed out too.
      if (error.code !== "session_required") throw error;
    }
    resetReview("");
    byID("grant-id").value = "";
    byID("key").replaceChildren();
    for (const part of byID("passkeys").children) part.hidden = part.id !== "signed-out";
    byID("signed-out-heading").focus();
  });

  if (!supported) {
    unavailable("This browser cannot use passkeys on this origin.");
    controls();
    return;
  }

  onClick("register", "Registering passkey...", "register-status", async (context) => {
    context.nothing = "No passkey was registered.";
    say("register-status", "Registering passkey...");
    const options = await (await request("/v1/org/keys/webauthn/options", csrf, {})).json();
    say("register-status", "Waiting for passkey to register...");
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
    say("register-status", "Saving passkey...");
    await submit("/v1/org/keys/webauthn", csrf, data, "Reload the page and check the passkey list before trying again.");
    try {
      await refreshKeys();
      say("register-status", "Passkey registered.");
    } catch (error) {
      say("register-status", "Passkey registered, but the passkey list could not be refreshed. Reload the page.");
    }
  });

  // Percent-encodes the same path characters as the PDF letter does. An
  // existing "%" is kept.
  const encodePath = (path) => path.replace(/[^A-Za-z0-9\-._~$&+,\/:;=@%]/gu,
    (character) => Array.from(new TextEncoder().encode(character), (byte) => "%" + byte.toString(16).toUpperCase().padStart(2, "0")).join(""));

  function describe(selector) {
    if (selector.type === "domain") return visible(selector.domain);
    if (selector.type === "url") {
      const host = selector.host.includes(":") ? "[" + selector.host + "]" : selector.host;
      return visible(selector.scheme + "://" + host + (selector.port ? ":" + selector.port : "") + encodePath(selector.path_prefix || "/"));
    }
    if (selector.type === "cidr") return visible(selector.cidr);
    return visible([selector.type, selector.provider, selector.account_id, selector.store, selector.bundle_id].filter(Boolean).join(" "));
  }

  function addLines(id, lines) {
    for (const line of lines) {
      const item = document.createElement("li");
      item.textContent = line;
      byID(id).append(item);
    }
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
        label.textContent = "Asserted: ";
        item.append(label);
      }
      item.append(describe(target));
      list.append(item);
    }
    byID("asserted-warning").hidden = !asserted;
    const exclusions = (g.exclusions || []).map(describe);
    addLines("exclusions", exclusions.length === 0 ? ["None"] : exclusions);
  }

  // The fingerprint has the form in which an organisation allows a tester's
  // key: padded base64 of the SHA-256 digest of the public key.
  // It stands apart from and before the free text, which can imitate it.
  function showTester(g, fingerprint) {
    byID("fingerprint").textContent = fingerprint;
    addLines("tester", [
      "Name (chosen by the tester, not checked): " + quoted(g.tester.name),
      "Contact (not checked): " + quoted(g.contact),
      "Notes (not checked): " + (g.notes ? quoted(g.notes) : "none")
    ]);
  }

  function showTerms(g) {
    const utc = (instant) => visible(instant.replace("T", " ").replace(/Z$/, " UTC"));
    const hours = g.constraints.business_hours;
    const constraints = (g.constraints.flags || []).filter((flag) => flag !== "business-hours-only").map(inWords);
    const lines = [
      "From: " + utc(g.not_before) + " (inclusive)",
      "Until: " + utc(g.not_after) + " (exclusive)",
      "Activities: " + g.activities.map(inWords).join(", "),
      "Constraints: " + (constraints.length ? constraints.join(", ") : hours ? "business hours only" : "none")
    ];
    if (hours) {
      lines.push("Business hours only: " + visible(hours.start + " to " + hours.end + " (" + hours.timezone + ")") + ", every day, including weekends");
    }
    addLines("terms", lines);
  }

  byID("grant-id").addEventListener("input", () => resetReview(""));
  byID("key").addEventListener("change", () => {
    const hadPreparation = Boolean(revocation);
    resetReview(reviewed ? "Review the exact grant below before signing." : "", true);
    if (hadPreparation) say("revoke-status", "Passkey changed. The prepared revocation was dropped; prepare it again for this passkey.");
  });

  onClick("review", "Loading grant...", "review-status", async (context) => {
    resetReview("");
    say("earlier-status", "");
    const id = byID("grant-id").value.trim();
    if (id === "") throw new Error("Enter a grant ID.");
    if (!/^[A-Z2-7]{26}$/.test(id)) throw new Error("A grant ID is 26 characters, A-Z and 2-7.");
    const token = begin(id);
    context.token = token;
    say("review-status", "Loading grant " + id + "...");
    const canonical = await (await request("/v1/grants/" + id)).text();
    const g = JSON.parse(canonical);
    const fingerprint = encode(await crypto.subtle.digest("SHA-256", decode(g.tester.public_key)));
    if (token.generation !== generation) {
      report(token, "the grant finished loading after you changed the ID, so it was not shown. Review it again if you still need it.", "review-status");
      return;
    }
    showTargets(g);
    showTester(g, fingerprint);
    showTerms(g);
    // Only the copy on the page is escaped. "canonical" stays the server's
    // text, because signing hashes it and compares it with the challenge.
    const displayText = visible(canonical);
    byID("grant").textContent = displayText;
    byID("grant-box").hidden = false;
    reviewed = {id, canonical};
    say("review-status", "Review the exact grant below before signing.");
  });

  async function assertion(path, key, options, howToCheck) {
    const credential = await navigator.credentials.get({publicKey: {
      challenge: decode(options.challenge), rpId: options.rp_id, timeout: options.timeout_ms,
      allowCredentials: [{type: "public-key", id: decode(options.credential_id)}],
      userVerification: "required"
    }});
    return submit(path, csrf, {
      ceremony_id: options.ceremony_id,
      credential_id: encode(credential.rawId),
      signature: {
        key_id: key,
        alg: "webauthn",
        sig: encode(credential.response.signature),
        authenticator_data: encode(credential.response.authenticatorData),
        client_data_json: encode(credential.response.clientDataJSON)
      }
    }, howToCheck);
  }

  // The challenge covers the purpose and the digest of the reviewed text, so a
  // challenge for another grant or for a revocation never matches.
  async function grantChallenge(canonical) {
    const purpose = new TextEncoder().encode("scopex grant v2\u0000");
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
    const message = new Uint8Array(purpose.length + digest.length);
    message.set(purpose);
    message.set(digest, purpose.length);
    return encode(await crypto.subtle.digest("SHA-256", message));
  }

  onClick("sign", "Signing...", "sign-status", async (context) => {
    context.nothing = "Nothing was signed.";
    const {id, canonical} = reviewed;
    const token = begin(id);
    context.token = token;
    const key = byID("key").value;
    const path = "/v1/org/drafts/" + id + "/sign";
    say("sign-status", "Preparing signature for grant " + id + "...");
    const options = await (await request(path + "/options", csrf, {key_id: key})).json();
    if (await grantChallenge(canonical) !== options.challenge) {
      if (token.generation === generation) {
        resetReview("The grant changed since you reviewed it, so nothing was signed. Review it again.");
      } else {
        report(token, "the grant changed since it was reviewed, so nothing was signed.", "sign-status");
      }
      return;
    }
    if (token.generation === generation) say("sign-status", "Waiting for passkey to sign grant " + id + "...");
    const result = await assertion(path, key, options, "Review the grant again to check whether it was signed.");
    report(token, result.status === 202
      ? "Partly signed: your signature is recorded, but another signer is still required before the grant is issued."
      : "Grant issued.", "sign-status");
  });

  onClick("prepare-revoke", "Preparing revocation...", "revoke-status", async (context) => {
    context.nothing = "Nothing was revoked.";
    revocation = undefined;
    const id = reviewed.id;
    const token = begin(id);
    context.token = token;
    const key = byID("key").value;
    const path = "/v1/org/grants/" + id + "/revoke";
    say("revoke-status", "Preparing revocation of grant " + id + "...");
    const options = await (await request(path + "/options", csrf, {key_id: key})).json();
    if (token.generation !== generation) {
      report(token, "the revocation was prepared but you have since changed the grant or passkey, so it was discarded. Nothing was revoked.", "revoke-status");
      return;
    }
    revocation = {id, path, key, options};
    say("revoke-status", "Revocation prepared. Time of revocation: " + options.revoked_at + ". Next step: select “Sign revocation”.");
  });

  onClick("revoke", "Signing revocation...", "revoke-status", async (context) => {
    context.nothing = "Nothing was revoked.";
    const {id, path, key, options} = revocation;
    const token = begin(id);
    context.token = token;
    revocation = undefined;
    say("revoke-status", "Waiting for passkey to sign the revocation of grant " + id + "...");
    await assertion(path, key, options, "Review the grant again to check whether it was revoked.");
    report(token, "Grant revoked.", "revoke-status");
  });

  try {
    await refreshKeys();
  } catch (error) {
    say("register-status", "");
    say("review-status", "Could not load your passkeys. Reload the page to try again.");
  }
  controls();
}

if (byID("providers")) showProviders();
if (byID("passkeys")) passkeys();
