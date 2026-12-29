"use strict";

// Helpers of the pages. A page that uses them loads this file before its own script.

const byID = (id) => document.getElementById(id);
const say = (id, message) => { byID(id).textContent = message; };
const decode = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

// Reads the bytes in blocks: one string for each byte of a PDF would take many
// times its size, and a call with all bytes would exceed the argument limit.
function encode(bytes) {
  const all = new Uint8Array(bytes);
  let text = "";
  for (let start = 0; start < all.length; start += 8192) text += String.fromCharCode.apply(null, all.subarray(start, start + 8192));
  return btoa(text);
}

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
// A fresh GET must be able to finish while an earlier request is still pending.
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
