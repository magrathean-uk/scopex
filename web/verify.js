"use strict";

// Uses the helpers of ceremony.js, which the page loads first.
Object.assign(advice, {
  invalid_request: "The server could not read the file or the target. Check that the file is an unchanged Scopex letter or bundle and that the target is one host name, IP address or URL.",
  invalid_json: "The server could not read this bundle file. Ask for it again.",
  request_too_large: "The file is too large for this server. Check it with the scopex program on your own computer.",
  busy: "The server is busy, so nothing was checked. Try again shortly."
});

// The verdict format this page was written for. Another version can carry a
// meaning that this page does not know, so it is never shown as valid.
const verdictVersion = 4;

const statusWords = new Map(Object.entries({
  "valid": "Valid. The grant covers this target now.",
  "valid-with-warnings": "Valid, but with warnings. The signatures hold and the grant covers this target now, but the weaknesses below are open. Do not rely on it until you have settled each of them.",
  "invalid": "Not valid. This file proves no permission.",
  "expired": "Not valid now. The window of this grant has ended.",
  "not-yet-valid": "Not valid now. The window has not started, or it is outside the permitted hours.",
  "revoked": "Revoked. The organisation has withdrawn this grant.",
  "target-not-in-scope": "Not permitted. The grant does not cover this target.",
  "target-partially-excluded": "Not permitted as asked. Part of this target is excluded.",
  "activity-not-authorised": "Not permitted. The grant does not allow this activity.",
  "tester-unbound": "Not permitted. The tester has not proved who they are.",
  "unverifiable": "Not decided. A check that is needed could not be made, so this file proves no permission."
}));

const reasonWords = new Map(Object.entries({
  schema_invalid: "The file is malformed or was changed.",
  policy_invalid: "The server's settings or its clock do not allow a check.",
  signature_invalid: "A signature does not verify.",
  log_trust_missing: "The server has no log to check against.",
  checkpoint_invalid: "The grant is not from the log of this server. It may be from another server, or forged.",
  log_origin_mismatch: "The grant names the log of another server. Check it there.",
  witness_unchecked: "Not checked: whether independent witnesses have seen the same log.",
  witness_quorum_unmet: "Too few independent witnesses have confirmed the log.",
  log_proof_invalid: "An entry is not proved to be in the public log.",
  log_binding_invalid: "The log entries do not belong to this grant, its organisation or its signers.",
  identity_evidence_invalid: "The evidence for the organisation's identity does not match the log.",
  identity_evidence_unverified: "Not checked: the original sign-in evidence of the organisation.",
  key_not_yet_enrolled: "A signer's key was registered only after the grant was made.",
  identity_lookup_failed: "A DNS lookup for the signers' keys failed.",
  domain_control_unverified: "DNS did not confirm that the organisation controls the domain, or was not asked.",
  key_not_in_dns: "The organisation publishes its signing keys in DNS, and a key that signed this grant is not among them.",
  key_revoked_at_issuance: "A signer's key was already revoked when the grant was issued.",
  key_revoked_after_issuance: "A signer's key was revoked after the grant was issued.",
  identity_operator_attested: "Only the operator of this server vouches for the identity of the organisation.",
  signer_count_insufficient: "Too few people signed.",
  signer_assurance_insufficient: "The signers have too little proof of their authority.",
  signer_member_assurance: "A signer is a member of the organisation, but is not proved to be an administrator.",
  revocation_unchecked: "Not checked: whether the grant has been revoked.",
  revocation_unverified: "Whether the grant has been revoked could not be proved.",
  revocation_lookup_failed: "The question whether the grant has been revoked got no answer.",
  revocation_signature_unverified: "The signature on the revocation could not be verified. The grant still counts as revoked.",
  grant_revoked: "The grant has been revoked.",
  window_not_started: "The window has not started yet.",
  window_ended: "The window has ended.",
  timezone_unknown: "The server does not know the time zone of the permitted hours.",
  outside_business_hours: "It is outside the permitted hours of the day.",
  target_invalid: "The target is malformed or can be read in more than one way. Enter one host name, IP address or URL.",
  mixed_script_hostname: "The host name mixes letters of different scripts, which can imitate another name.",
  target_excluded: "The grant excludes this target.",
  target_unmatched: "No target of the grant covers this one.",
  target_basis_asserted: "The organisation has not proved that this target belongs to it. The signer only said so.",
  target_partially_excluded: "The grant excludes a part of this target. The excluded parts are listed below.",
  exclusion_below_target: "Some paths below this URL are excluded. They are listed below.",
  activity_unchecked: "Not checked: which activity is allowed. The answer covers the target only.",
  activity_invalid: "The activity is not one that Scopex knows.",
  activity_not_listed: "The grant does not list this activity.",
  activity_forbidden_by_constraint: "A constraint of the grant forbids this activity.",
  checkpoint_from_future: "The log entry is dated in the future.",
  checkpoint_stale: "The proof from the log is too old.",
  tester_proof_invalid: "The proof of the tester's identity is wrong.",
  tester_proof_required: "A proof of the tester's identity is required and missing.",
  tester_unbound: "Not checked: whether the person who shows you this file is the tester that it names. Anyone who has the file can show it."
}));

// Reads the file and builds the request. The bundle goes out exactly as it is
// in the file, because writing it again would hide a duplicate field.
async function verificationRequest(file, target, activity) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const rest = ',"target":' + JSON.stringify(target) + (activity ? ',"activity":' + JSON.stringify(activity) : "") + "}";
  const start = String.fromCharCode(...bytes.subarray(0, 1024));
  if (start.includes("%PDF-")) return {body: '{"pdf":"' + encode(bytes) + '"' + rest};
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(bytes);
    const bundle = JSON.parse(text);
    if (bundle && typeof bundle === "object" && !Array.isArray(bundle)) return {body: '{"bundle":' + text + rest, grant: bundle.grant};
  } catch (ignored) {
    // Neither format: the message below says what to do.
  }
  throw new Error("This file is neither a PDF nor a Scopex bundle. Choose the letter or the bundle file that you were given.");
}

function showVerdict(verdict, asked, grant) {
  const known = verdict.v === verdictVersion && statusWords.has(verdict.status) &&
    Array.isArray(verdict.reason_codes) && verdict.reason_codes.every((code) => reasonWords.has(code));
  const covered = verdict.status === "valid" || verdict.status === "valid-with-warnings";
  say("verdict", known
    ? statusWords.get(verdict.status) + (covered && !verdict.activity ? " No activity was checked, so this is no permission for a particular kind of test." : "")
    : "Not decided. The server gave an answer that this page does not know, so do not rely on this file. Reload the page and try again.");
  addLines("asked", asked);
  addLines("reasons", (verdict.reason_codes || []).map((code) => (reasonWords.get(code) || "Unknown reason.") + " (" + visible(String(code)) + ")"));

  // The server gives an identity basis only once the signatures and the log
  // entries hold. Before that nothing in the file is worth showing.
  const authenticated = known && Boolean(verdict.identity_basis);
  byID("signed-box").hidden = !authenticated;
  byID("unchecked-box").hidden = !authenticated || !verdict.untrusted_text;
  if (!authenticated) return;
  const constraints = verdict.constraints || {};
  const flags = (constraints.flags || []).filter((flag) => flag !== "business-hours-only").map(inWords);
  addLines("signed", [
    ...(grant
      ? ["From: " + utc(grant.not_before) + " (inclusive)", "Until: " + utc(grant.not_after) + " (exclusive)"]
      : ["Window: the result above says whether it is open now. For its dates, take the bundle out of the letter with \u201cscopex pdf extract\u201d and check that file here."]),
    ...(constraints.business_hours ? [dailyHours(constraints.business_hours)] : []),
    "Activities: " + (verdict.activities || []).map(inWords).join(", "),
    "Constraints: " + (flags.length ? flags.join(", ") : constraints.business_hours ? "business hours only" : "none"),
    ...(verdict.excluded_selectors || []).map((selector) => "Excluded: " + describe(selector))
  ]);
  const text = verdict.untrusted_text;
  if (text) {
    addLines("unchecked", [
      "Name of the tester: " + quoted(text.tester_name),
      "Contact: " + quoted(text.contact),
      "Notes: " + (text.notes ? quoted(text.notes) : "none")
    ]);
  }
}

function verification() {
  // Bumped on every change of the form, so that a late answer never stands
  // beside another question.
  let generation = 0;

  function clear() {
    generation++;
    say("check-status", "");
    byID("result").hidden = true;
    say("verdict", "");
    for (const id of ["asked", "reasons", "signed", "unchecked"]) byID(id).replaceChildren();
  }

  byID("file").addEventListener("change", clear);
  byID("target").addEventListener("input", clear);
  byID("activity").addEventListener("change", clear);

  const button = byID("check");
  button.disabled = false;
  button.addEventListener("click", async () => {
    clear();
    const current = generation;
    const file = byID("file").files[0];
    const target = byID("target").value.trim();
    const activity = byID("activity").value;
    if (!file) return say("check-status", "Choose the PDF letter or the bundle file first.");
    if (!target) return say("check-status", "Enter the target that is being tested.");
    button.disabled = true;
    say("check-status", "Checking...");
    try {
      const {body, grant} = await verificationRequest(file, target, activity);
      const verdict = await (await request("/v1/verify", undefined, body)).json();
      if (current !== generation) return;
      showVerdict(verdict, [
        "File: " + quoted(file.name),
        "Target: " + visible(target),
        "Activity: " + (activity ? inWords(activity) : "not checked"),
        "Checked at: " + utc(new Date().toISOString())
      ], grant);
      byID("result").hidden = false;
      say("check-status", "Checked. The result is below.");
    } catch (error) {
      if (current === generation) say("check-status", explain(error, ""));
    } finally {
      button.disabled = false;
    }
  });
}

verification();
