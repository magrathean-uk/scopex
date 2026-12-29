"use strict";

const byID = (id) => document.getElementById(id);
const say = (id, message) => { byID(id).textContent = message; };
const decode = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const encode = (bytes) => btoa(Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join(""));

// Plain next steps for the error codes the server returns.
const advice = {
  session_required: "You are not signed in, or your session has ended. Use \u201cSign in again\u201d, then retry.",
  csrf: "The page's security token is no longer valid. Reload the page and try again.",
  forbidden: "Your account is not allowed to do this.",
  admin_role_required: "This key needs an administrator account. Ask an administrator of your organisation to sign, or have the role restored and sign in again.",
  recent_sign_in_required: "Your sign-in is too old for this. Use \u201cSign in again\u201d, then retry within 15 minutes.",
  account_blocked: "An administrator of your organisation has blocked your account. Ask them to lift the block.",
  signer_key_required: "This needs a key of your own that is enrolled and not revoked. Register a passkey, then try again.",
  not_found: "Nothing was found for that request. Check the grant ID and try again.",
  conflict: "The grant is not in a state that allows this (for example it was already signed or revoked, its window has ended, or it changed). Review the grant again.",
  key_newer_than_draft: "This key was registered after the draft was made, so it cannot sign it. Choose an older key, or ask for a new draft of this grant.",
  ceremony_expired: "The request to your passkey has expired or was replaced by a newer one, so nothing was changed. Start again.",
  assertion_not_publishable: "Your passkey or browser adds data that the public log does not accept, so the signature was not used. Try another passkey or browser.",
  invalid_request: "The server did not accept the request. Check the details and try again.",
  invalid_json: "The server did not accept the request. Reload the page and try again.",
  expected_json: "The server did not accept the request. Reload the page and try again.",
  unexpected_body: "The server did not accept the request. Reload the page and try again.",
  invalid_url: "The server did not accept the request. Reload the page and try again.",
  request_too_large: "The request was too large for the server.",
  request_timeout: "The request reached the server too slowly, so it was not used. Check your connection and try again.",
  rate_limited: "Too many requests. Wait a minute, then try again.",
  quota_exceeded: "A usage limit has been reached. Try again later or contact the administrator.",
  busy: "The server is busy. Try again shortly.",
  log_behind_witness: "The server has stopped all changes, because its log is behind the copy that a witness has seen. Tell the operator of this server.",
  waiting_for_witnesses: "The server has just started and waits for its witnesses. Try again in half a minute.",
  log_damaged: "The server has stopped all changes, because its log does not match what it has signed. Tell the operator of this server.",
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

// The server may or may not have acted on a final request.
class UnknownResult extends Error {}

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

const utc = (instant) => visible(instant.replace("T", " ").replace(/Z$/, " UTC"));

// The clock time of business hours, which apply on every day.
const dailyHours = (hours) => "Business hours only: " + visible(hours.start + " to " + hours.end + " (" + hours.timezone + ")") + ", every day, including weekends";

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

// A null body sends a request without content. A text is sent as it is.
// Without "no-store" a browser may hold a repeated GET back until the first one
// is answered, and a new load would wait for the late answer it replaces.
async function request(path, csrf, body, method = "POST") {
  let response;
  try {
    response = await fetch(path, body === undefined ? {cache: "no-store"} : {
      method,
      headers: {"Content-Type": "application/json", ...(csrf ? {"X-CSRF-Token": csrf} : {})},
      body: body === null ? undefined : typeof body === "string" ? body : JSON.stringify(body)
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

// The server answers these before it changes anything.
const refusedBefore = ["busy", "dns_unavailable", "log_behind_witness", "log_damaged", "waiting_for_witnesses"];

// Sends the final request of a ceremony. If the server may have acted but we
// cannot tell, the outcome is reported as unknown with a way to check.
async function submit(path, csrf, body, howToCheck, method) {
  try {
    return await request(path, csrf, body, method);
  } catch (error) {
    if (error instanceof RequestError && !refusedBefore.includes(error.code) && (error.network || error.httpStatus >= 500)) {
      throw new UnknownResult("The result is unknown: the request was sent, but no clear answer came back. " + howToCheck);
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
    return "This device or security key already holds a registered passkey of your account. Use that one, or register another device.";
  }
  if (error && error.name === "NotSupportedError") {
    return "This authenticator offers no signature type that Scopex accepts (ES256). Use another passkey or security key.";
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
  let organisation;
  let administrator;
  try {
    const session = await (await request("/v1/session")).json();
    csrf = session.csrf_token;
    organisation = session.org_id;
    administrator = session.idp_admin === true;
    say("signed-in-as", "Signed in for organisation " + session.org_id + ".");
  } catch (error) {
    unavailable(error.code === "session_required"
      ? "You are not signed in. Use “Sign in again”, then return to this page."
      : "Could not start a passkey session. Reload the page, or use “Sign in again”.");
    return;
  }
  let reviewed;
  let revocation;
  let revocationTimer;
  let policy;
  let keys = new Map();
  let busy = false;
  // Bumped whenever the review area is reset. An action whose generation no
  // longer matches finished after the user moved on.
  let generation = 0;
  // Counts the loads of each list. An answer that arrives after a newer load
  // began, or after the sign-out, is dropped: it would bring back an old state.
  const loads = {keys: 0, drafts: 0, policy: 0};
  const startLoad = (list) => {
    const load = ++loads[list];
    return () => load !== loads[list];
  };

  // RFC 3339 times in UTC, with a fraction of any length, in a form that
  // compares as text. Date would drop everything below a millisecond.
  function comparable(instant) {
    const [seconds, fraction = ""] = instant.replace(/Z$/, "").split(".");
    return seconds + "." + fraction.padEnd(9, "0");
  }

  // The verifier refuses a key that was enrolled after the draft was made.
  function newerThanDraft() {
    const key = keys.get(byID("key").value);
    return Boolean(reviewed && key && key.added_at && comparable(key.added_at) > comparable(reviewed.issuedAt));
  }

  function controls() {
    const ready = Boolean(reviewed && byID("key").value);
    // Without a known state the server decides.
    const status = reviewed && reviewed.state && reviewed.state.status;
    const signable = !status || status === "pending";
    const tooNew = signable && newerThanDraft();
    const note = tooNew ? advice.key_newer_than_draft : "";
    if (byID("key-status").textContent !== note) say("key-status", note);
    byID("sign-out").disabled = busy;
    byID("policy-two").disabled = busy || !policy || (policy.minimum_signers === 2 && !policy.pending);
    byID("policy-one").disabled = busy || !policy || policy.minimum_signers === 1;
    byID("invite").disabled = busy;
    byID("refresh-drafts").disabled = busy || !supported;
    byID("register").disabled = busy || !supported;
    byID("review").disabled = busy || !supported;
    byID("sign").disabled = busy || !ready || !signable || tooNew;
    byID("prepare-revoke").disabled = busy || !ready || status === "revoked";
    byID("revoke").disabled = busy || !revocation;
    for (const item of byID("drafts").children) item.children[0].disabled = busy;
  }

  // The server keeps a prepared revocation for a few minutes only. After that
  // the passkey would sign something that the server no longer accepts.
  function setRevocation(prepared) {
    clearTimeout(revocationTimer);
    revocation = prepared;
    if (prepared) revocationTimer = setTimeout(expireRevocation, prepared.deadline - Date.now());
  }

  function expireRevocation() {
    setRevocation(undefined);
    say("revoke-status", "The prepared revocation has expired and was dropped. The grant was not revoked. Prepare it again, then sign it.");
    controls();
  }

  // What the server says about the reviewed grant, in words.
  function stateText(state) {
    if (!state) return "State unknown: the server did not say whether this grant is signed or revoked. Review it again.";
    switch (state.status) {
      case "pending":
        return "State: waiting for signatures, " + Number(state.signatures_received) + " of " + Number(state.minimum_signers) + " received. " +
          (state.approved_by_me ? "Yours is recorded." : "Yours is not recorded.");
      case "issued":
        return "State: issued. The grant is signed and in the public log.";
      case "revoked":
        return "State: revoked" + (state.revoked_at ? " on " + utc(state.revoked_at) : "") + ".";
      case "expired":
        return state.issued_at
          ? "State: expired. The grant was issued, and its window has ended."
          : "State: expired. The grant was never issued, and nobody can sign it any more. Ask for a new draft.";
      default:
        return "State: " + visible(String(state.status)) + ".";
    }
  }

  function showState() {
    say("grant-state", reviewed ? stateText(reviewed.state) : "");
    const issued = Boolean(reviewed && reviewed.state && reviewed.state.status === "issued");
    const link = byID("bundle-link");
    if (issued) {
      link.href = "/v1/grants/" + reviewed.id + "/bundle";
      link.download = "scopex-" + reviewed.id + ".json";
    } else {
      link.removeAttribute("href");
    }
    byID("bundle-box").hidden = !issued;
  }

  async function fetchState(id) {
    try {
      return await (await request("/v1/grants/" + id + "/state")).json();
    } catch (error) {
      return undefined;
    }
  }

  // Asks for the state of the token's grant and shows it if that grant is
  // still the one under review.
  async function refreshState(token) {
    const state = await fetchState(token.id);
    if (reviewed && reviewed.id === token.id) {
      reviewed.state = state;
      showState();
      controls();
    }
    return state;
  }

  // After a final request without a clear answer: says what the server knows.
  // missing(state) is the next step if the action is not recorded.
  async function settle(token, slot, error, missing) {
    if (!(error instanceof UnknownResult)) throw error;
    const state = await refreshState(token);
    if (!state) throw error;
    report(token, ["No clear answer came back, so this page asked for the state of the grant.", stateText(state), missing(state)]
      .filter(Boolean).join(" "), slot);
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
    setRevocation(undefined);
    if (!keepGrant) {
      reviewed = undefined;
      showState();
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
    const overtaken = startLoad("keys");
    const select = byID("key");
    const previous = select.value;
    select.disabled = true;
    select.replaceChildren(placeholder("Loading passkeys..."));
    controls();
    let listed;
    try {
      listed = await (await request("/v1/org/keys")).json();
    } catch (error) {
      if (overtaken()) return;
      select.replaceChildren(placeholder("Passkeys unavailable"));
      controls();
      throw error;
    }
    if (overtaken()) return;
    select.replaceChildren();
    keys = new Map();
    for (const key of listed) {
      if (key.alg !== "webauthn" || key.revoked) continue;
      keys.set(key.key_id, key);
      const option = document.createElement("option");
      option.value = key.key_id;
      // Long IDs are shortened in the middle so the list stays narrow; the
      // value stays the full ID and the title shows it.
      option.textContent = key.key_id.length > 40 ? key.key_id.slice(0, 22) + "\u2026" + key.key_id.slice(-14) : key.key_id;
      if (key.storage) option.textContent += ", " + visible(key.storage);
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
        // The state says why the server found the grant in the wrong one.
        if (context.token && error.code === "conflict") await refreshState(context.token);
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
    for (const list of Object.keys(loads)) startLoad(list);
    resetReview("");
    byID("grant-id").value = "";
    for (const id of ["key", "drafts", "policy"]) byID(id).replaceChildren();
    byID("invitation-code").textContent = "";
    for (const part of byID("passkeys").children) part.hidden = part.id !== "signed-out";
    byID("signed-out-heading").focus();
  });

  // Every member sees the rule and who changed it. Only an administrator gets
  // the buttons.
  async function refreshPolicy() {
    const overtaken = startLoad("policy");
    policy = undefined;
    byID("policy").replaceChildren();
    let loaded;
    try {
      loaded = await (await request("/v1/org/policy")).json();
    } catch (error) {
      if (overtaken()) return;
      say("policy-status", "Could not load the signer policy. " + explain(error, ""));
      controls();
      return;
    }
    if (overtaken()) return;
    policy = loaded;
    const signers = (count) => count === 1 ? "one signer" : "two signers";
    const lines = ["Each grant needs " + signers(policy.minimum_signers) + "."];
    if (policy.pending) {
      lines.push("Open request: " + visible(policy.pending.requested_by) + " asked on " + utc(policy.pending.requested_at) +
        " for " + signers(policy.pending.minimum_signers) + ". It takes effect only if a second administrator with an enrolled key confirms it before " +
        utc(policy.pending.expires_at) + ".");
    }
    if (policy.last_change) {
      lines.push("Last change: " + signers(policy.last_change.minimum_signers) + " on " + utc(policy.last_change.at) + " by " + visible(policy.last_change.by) +
        (policy.last_change.confirmed_by ? ", confirmed by " + visible(policy.last_change.confirmed_by) : "") + ".");
    }
    addLines("policy", lines);
    controls();
  }

  // A higher number of signers also applies to the pending drafts, so the list
  // and the grant under review are asked for again with the policy. A grant that
  // is issued, revoked or expired stays as shown, because a lost answer would
  // replace its known state and hide its bundle.
  async function refreshSigners() {
    const affected = reviewed && (!reviewed.state || reviewed.state.status === "pending");
    await Promise.all([
      refreshPolicy(),
      supported && refreshDrafts(),
      affected && refreshState({id: reviewed.id})
    ]);
  }

  async function setPolicy(signers, context) {
    context.nothing = "The policy was not changed.";
    say("policy-status", "Saving the signer policy...");
    let response;
    try {
      response = await submit("/v1/org/policy", csrf, {minimum_signers: signers}, "Reload the page to see the policy as the server has it.", "PUT");
    } catch (error) {
      if (error instanceof UnknownResult) await refreshSigners();
      throw error;
    }
    await refreshSigners();
    say("policy-status", (response.status === 202
      ? "Requested. Nothing changes until a second administrator confirms it on this page."
      : "Saved.") + (policy ? "" : " The policy could not be loaded again. Reload the page to see it."));
  }

  byID("policy-actions").hidden = !administrator;
  onClick("policy-two", "Saving...", "policy-status", (context) => setPolicy(2, context));
  onClick("policy-one", "Saving...", "policy-status", (context) => setPolicy(1, context));

  onClick("invite", "Creating invitation...", "invite-status", async (context) => {
    context.nothing = "No invitation was created.";
    byID("invitation-code").textContent = "";
    say("invite-status", "Creating an invitation...");
    let invitation;
    try {
      invitation = await (await submit("/v1/org/testers/invitations", csrf, null,
        "If an invitation was created, nobody has seen its code. Create another one.")).json();
    } catch (error) {
      if (error.code === "forbidden") throw new Error(advice.signer_key_required);
      throw error;
    }
    byID("invitation-code").textContent = invitation.invitation_code;
    say("invite-status", "This code is shown only now. Send it to the tester in a private message. It works once, until " + utc(invitation.expires_at) + ".");
  });

  if (!supported) {
    unavailable("This browser cannot use passkeys on this origin.");
    await refreshPolicy();
    return;
  }

  // Fills the grant ID only. The person still loads and reads the grant.
  function chooseDraft(id) {
    byID("grant-id").value = id;
    resetReview("Grant ID filled in. Next step: select \u201cReview grant\u201d.");
    byID("review").focus();
  }

  async function refreshDrafts() {
    const overtaken = startLoad("drafts");
    say("drafts-status", "Loading pending drafts...");
    const drafts = [];
    try {
      let cursor = 0;
      let more = true;
      // The server limits how many drafts an organisation holds. The bound only
      // stops a listing that never ends.
      for (let page = 0; more && page < 20 && !overtaken(); page++) {
        const listed = await (await request("/v1/org/drafts?cursor=" + Number(cursor) + "&limit=100")).json();
        drafts.push(...listed.drafts);
        cursor = listed.next_cursor;
        more = listed.has_more;
      }
    } catch (error) {
      if (overtaken()) return;
      byID("drafts").replaceChildren();
      say("drafts-status", "Could not load the pending drafts. " + explain(error, ""));
      return;
    }
    if (overtaken()) return;
    byID("drafts").replaceChildren();
    for (const draft of drafts) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.textContent = visible(draft.grant_id);
      button.addEventListener("click", () => chooseDraft(draft.grant_id));
      item.append(button, " ends " + utc(draft.not_after) + ", needs " + (draft.minimum_signers === 1 ? "one signature" : Number(draft.minimum_signers) + " signatures"));
      byID("drafts").append(item);
    }
    controls();
    say("drafts-status", drafts.length === 0 ? "No draft is waiting for a signature." : "");
  }

  onClick("refresh-drafts", "Refreshing...", "drafts-status", refreshDrafts);

  onClick("register", "Registering passkey...", "register-status", async (context) => {
    context.nothing = "No passkey was registered.";
    say("register-status", "Registering passkey...");
    // The server refuses a sign-in that is too old here, before the
    // authenticator stores a passkey that could not be enrolled.
    const options = await (await request("/v1/org/keys/webauthn/options", csrf, {})).json();
    say("register-status", "Waiting for passkey to register...");
    const credential = await navigator.credentials.create({publicKey: {
      challenge: decode(options.challenge), timeout: options.timeout_ms,
      rp: {id: options.rp_id, name: "Scopex"},
      user: {id: decode(options.user_handle), name: options.user_name, displayName: "Scopex signer"},
      // The server takes an EdDSA passkey only with a proof of its key, which
      // attestation "none" does not carry.
      pubKeyCredParams: [{type: "public-key", alg: -7}],
      // Without this list a second registration on the same device replaces the
      // passkey that is already enrolled.
      excludeCredentials: (options.exclude_credentials || []).map((id) => ({type: "public-key", id: decode(id)})),
      authenticatorSelection: {userVerification: "required"},
      attestation: "none"
    }});
    const data = {
      ceremony_id: options.ceremony_id,
      credential_id: encode(credential.rawId),
      attestation_object: encode(credential.response.attestationObject),
      client_data_json: encode(credential.response.clientDataJSON)
    };
    say("register-status", "Saving passkey...");
    const response = await submit("/v1/org/keys/webauthn", csrf, data, "Reload the page and check the passkey list before trying again.");
    const saved = await response.json().catch(() => ({}));
    try {
      await refreshKeys();
      say("register-status", "Passkey registered" + (saved.storage ? " (" + visible(saved.storage) + ")" : "") +
        ". It can sign only drafts that are made from now on. For a draft that is already waiting, use an older key or ask for a new draft.");
    } catch (error) {
      say("register-status", "Passkey registered, but the passkey list could not be refreshed. Reload the page.");
    }
  });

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
    const hours = g.constraints.business_hours;
    const constraints = (g.constraints.flags || []).filter((flag) => flag !== "business-hours-only").map(inWords);
    const lines = [
      "From: " + utc(g.not_before) + " (inclusive)",
      "Until: " + utc(g.not_after) + " (exclusive)",
      "Activities: " + g.activities.map(inWords).join(", "),
      "Constraints: " + (constraints.length ? constraints.join(", ") : hours ? "business hours only" : "none")
    ];
    if (hours) lines.push(dailyHours(hours));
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
    const state = await fetchState(id);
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
    reviewed = {id, canonical, issuedAt: g.issued_at, state};
    showState();
    say("review-status", "Review the exact grant below before signing.");
  });

  async function assertion(path, key, options, timeout, howToCheck) {
    const credential = await navigator.credentials.get({publicKey: {
      challenge: decode(options.challenge), rpId: options.rp_id, timeout,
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

  const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

  // The challenge covers the purpose and the digest of the text, so a challenge
  // for one purpose or text never matches another.
  async function challengeFor(purpose, text) {
    const prefix = new TextEncoder().encode(purpose + "\u0000");
    const digest = await sha256(new TextEncoder().encode(text));
    const message = new Uint8Array(prefix.length + digest.length);
    message.set(prefix);
    message.set(digest, prefix.length);
    return encode(await sha256(message));
  }

  const grantChallenge = (canonical) => challengeFor("scopex grant v2", canonical);

  // The members stand in the order of the canonical form.
  const revocationChallenge = async (canonical, at) => challengeFor("scopex grant revocation v2", JSON.stringify({
    grant_digest: encode(await sha256(new TextEncoder().encode(canonical))),
    org_id: organisation,
    revoked_at: at,
    type: "grant.revoke"
  }));

  onClick("sign", "Signing...", "sign-status", async (context) => {
    context.nothing = "Nothing was signed.";
    const {id, canonical} = reviewed;
    const token = begin(id);
    context.token = token;
    const key = byID("key").value;
    const path = "/v1/org/drafts/" + id + "/sign";
    say("sign-status", "Preparing signature for grant " + id + "...");
    const options = await (await request(path + "/options", csrf, {key_id: key})).json();
    const expected = await grantChallenge(canonical);
    // The passkey prompt must not open for a grant that the page no longer shows.
    if (token.generation !== generation) {
      report(token, "the signature was prepared but you have since changed the grant or passkey, so nothing was signed.", "sign-status");
      return;
    }
    if (expected !== options.challenge) {
      resetReview("The grant changed since you reviewed it, so nothing was signed. Review it again.");
      return;
    }
    say("sign-status", "Waiting for passkey to sign grant " + id + "...");
    try {
      const result = await assertion(path, key, options, options.timeout_ms, "When the connection is back, select \u201cReview grant\u201d: the review shows whether the grant was signed.");
      report(token, result.status === 202
        ? "Partly signed: your signature is recorded, but another signer is still required before the grant is issued."
        : "Grant issued. The review of this grant has the download link for its bundle.", "sign-status");
      await refreshState(token);
    } catch (error) {
      await settle(token, "sign-status", error, (state) => state.status === "pending" && !state.approved_by_me
        ? "Wait a minute, then review the grant again. If your signature is still missing, sign again."
        : "");
    }
    await refreshDrafts();
  });

  onClick("prepare-revoke", "Preparing revocation...", "revoke-status", async (context) => {
    context.nothing = "Nothing was revoked.";
    setRevocation(undefined);
    const {id, canonical} = reviewed;
    const token = begin(id);
    context.token = token;
    const key = byID("key").value;
    const path = "/v1/org/grants/" + id + "/revoke";
    say("revoke-status", "Preparing revocation of grant " + id + "...");
    const started = Date.now();
    let options;
    try {
      options = await (await request(path + "/options", csrf, {key_id: key})).json();
    } catch (error) {
      if (error.code !== "not_found") throw error;
      const state = await refreshState(token);
      if (!state || state.status !== "pending") throw error;
      throw new Error("This grant is not issued, so there is nothing to revoke.");
    }
    const expected = await revocationChallenge(canonical, options.revoked_at);
    if (token.generation !== generation) {
      report(token, "the revocation was prepared but you have since changed the grant or passkey, so it was discarded. Nothing was revoked.", "revoke-status");
      return;
    }
    if (expected !== options.challenge) {
      throw new Error("The server asked for a signature over something other than the revocation of the grant you reviewed, so nothing was revoked. " +
        "Review the grant again. If this comes back, tell the operator of this server.");
    }
    setRevocation({id, path, key, options, deadline: started + options.timeout_ms});
    say("revoke-status", "Revocation prepared. Time of revocation: " + utc(options.revoked_at) + ". Next step: select “Sign revocation” within " +
      Math.floor(options.timeout_ms / 60000) + " minutes.");
  });

  onClick("revoke", "Signing revocation...", "revoke-status", async (context) => {
    context.nothing = "Nothing was revoked.";
    const {id, path, key, options, deadline} = revocation;
    const token = begin(id);
    context.token = token;
    // A computer that slept fires its timers late.
    const left = deadline - Date.now();
    if (left <= 0) {
      expireRevocation();
      return;
    }
    setRevocation(undefined);
    context.nothing = "Nothing was revoked, and the revocation has to be prepared again.";
    say("revoke-status", "Waiting for passkey to sign the revocation of grant " + id + "...");
    try {
      await assertion(path, key, options, left, "When the connection is back, select \u201cReview grant\u201d: the review shows whether the grant was revoked.");
      report(token, "Grant revoked.", "revoke-status");
      await refreshState(token);
    } catch (error) {
      await settle(token, "revoke-status", error, (state) => state.status === "revoked"
        ? ""
        : "The revocation is not recorded. Prepare it again and sign it again; a repeat does no harm.");
    }
  });

  await Promise.all([
    refreshKeys().catch(() => {
      // A review that began in the meantime keeps its own message.
      say(generation === 0 ? "review-status" : "sign-status", "Could not load your passkeys. Reload the page to try again.");
    }),
    refreshDrafts(),
    refreshPolicy()
  ]);
  controls();
}

if (byID("providers")) showProviders();
if (byID("passkeys")) passkeys();
