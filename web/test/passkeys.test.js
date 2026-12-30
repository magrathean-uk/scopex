"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {createHash} = require("node:crypto");
const {load} = require("./page.js");

const id = "A".repeat(26);
const keyID = "key-one";
const sha256 = (...parts) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
};
const base64 = (value) => Buffer.from(value).toString("base64");

const proved = {basis: "org-domain", type: "domain", domain: "*.example.test", port: 0};
const asserted = {basis: "asserted", type: "cidr", cidr: "192.0.2.0/24", port: 0};
const grantText = (change = {}) => JSON.stringify({
  activities: ["recon"], constraints: {flags: ["no-dos"]}, contact: "soc@example.test", exclusions: [],
  grant_id: id, issued_at: "2026-12-05T11:30:00.5Z", not_after: "2026-12-12T12:00:00Z", not_before: "2026-12-05T12:00:00Z",
  notes: "", targets: [proved, asserted], tester: {name: "Tester \u202egnp", public_key: base64(Buffer.alloc(32, 7))}, v: 2,
  ...change
});
const challenge = (text) => base64(sha256("scopex grant v2\0", sha256(text)));
const revokedAt = "2026-12-06T12:00:00.123456789Z";
const revocationChallenge = (text, org = "org") => base64(sha256("scopex grant revocation v2\0",
  sha256(`{"grant_digest":"${base64(sha256(text))}","org_id":"${org}","revoked_at":"${revokedAt}","type":"grant.revoke"}`)));

const credential = {
  rawId: Buffer.from("credential"),
  response: {
    signature: Buffer.from("signature"), authenticatorData: Buffer.from("data"),
    clientDataJSON: Buffer.from("client"), attestationObject: Buffer.from("attestation")
  }
};
const options = (extra) => [200, {
  ceremony_id: "ceremony", challenge: base64("challenge"), rp_id: "example.test",
  credential_id: base64("credential"), timeout_ms: 300000, ...extra
}];
const pending = {status: "pending", signatures_received: 0, minimum_signers: 2, approved_by_me: false};
const passkey = {key_id: keyID, alg: "webauthn", revoked: false, added_at: "2026-12-01T08:00:00Z", storage: "synced"};

const grantPath = "/v1/grants/" + id;
const signPath = "/v1/org/drafts/" + id + "/sign";
const revokePath = "/v1/org/grants/" + id + "/revoke";

function open(change = {}, browser) {
  return load("passkeys.html", {
    "GET /v1/session": [200, {org_id: "org", csrf_token: "csrf", idp_admin: true, minimum_signers: 2}],
    "GET /v1/org/keys": [200, [passkey]],
    "GET /v1/org/drafts": [200, {drafts: [{grant_id: id, not_after: "2026-12-12T12:00:00Z", minimum_signers: 2}], next_cursor: 1, has_more: false}],
    "GET /v1/org/policy": [200, {minimum_signers: 2, pending: null, last_change: null}],
    ["GET " + grantPath]: [200, grantText()],
    ["GET " + grantPath + "/state"]: [200, pending],
    ["POST " + signPath + "/options"]: options({challenge: challenge(grantText())}),
    ["POST " + signPath]: [202, {status: "pending", signatures_received: 1, minimum_signers: 2}],
    ["POST " + revokePath + "/options"]: options({revoked_at: revokedAt, challenge: revocationChallenge(grantText())}),
    ["POST " + revokePath]: [200, {}],
    ...change
  }, credential, browser);
}

async function review(change) {
  const page = await open(change);
  await page.enter("grant-id", id);
  await page.click("review");
  return page;
}

test("the passkey signs the challenge of the reviewed text", async () => {
  const page = await review();
  await page.click("sign");
  assert.equal(page.prompts.length, 1);
  assert.equal(base64(page.prompts[0].challenge), challenge(grantText()));
  assert.equal(page.prompts[0].userVerification, "required");
  const [sent] = page.sent("POST", signPath);
  assert.equal(sent.headers["X-CSRF-Token"], "csrf");
  assert.equal(JSON.parse(sent.body).signature.key_id, keyID);
  assert.match(page.text("sign-status"), /^Partly signed/);
});

test("a challenge for anything but the reviewed text never reaches the passkey", async (t) => {
  const digest = sha256(grantText());
  for (const [name, wrong] of Object.entries({
    "another grant": challenge(grantText({targets: [asserted]})),
    "the bare digest": base64(digest),
    "a revocation": revocationChallenge(grantText())
  })) {
    await t.test(name, async () => {
      const page = await review({["POST " + signPath + "/options"]: options({challenge: wrong})});
      await page.click("sign");
      assert.equal(page.prompts.length, 0);
      assert.equal(page.sent("POST", signPath).length, 0);
      assert.match(page.text("review-status"), /nothing was signed/);
      assert.ok(page.element("sign").disabled);
    });
  }
});

test("another draft chosen while the signature is prepared stops it", async () => {
  let release;
  const page = await review({
    ["POST " + signPath + "/options"]: () => new Promise((resolve) => { release = () => resolve(options({challenge: challenge(grantText())})); })
  });
  const signing = page.click("sign");
  while (!release) await new Promise((resolve) => setImmediate(resolve));
  assert.ok(page.element("drafts").children[0].children[0].disabled);
  await page.enter("grant-id", "B".repeat(26));
  release();
  await signing;
  assert.equal(page.prompts.length, 0);
  assert.equal(page.sent("POST", signPath).length, 0);
  assert.match(page.text("earlier-status"), new RegExp("grant " + id + ".*nothing was signed"));
  assert.equal(page.element("drafts").children[0].children[0].disabled, false);
});

test("a challenge for anything but the revocation of the reviewed grant never reaches the passkey", async (t) => {
  // The value that tlog.RevocationDigest and sig.PurposeRevocation give.
  assert.equal(revocationChallenge("synthetic grant"), "Bu+kr+1yvB2PzBzM43l16ZeUJ3EcM9vRr6DpxI8tqi4=");
  for (const [name, wrong] of Object.entries({
    "the approval of a grant": {challenge: challenge(grantText())},
    "another grant": {challenge: revocationChallenge(grantText({targets: [asserted]}))},
    "another organisation": {challenge: revocationChallenge(grantText(), "other")},
    "another time": {revoked_at: "2026-12-06T12:00:00Z"}
  })) {
    await t.test(name, async () => {
      const page = await review({
        ["POST " + revokePath + "/options"]: options({revoked_at: revokedAt, challenge: revocationChallenge(grantText()), ...wrong})
      });
      await page.click("prepare-revoke");
      assert.ok(page.element("revoke").disabled);
      assert.match(page.text("revoke-status"), /nothing was revoked/);
    });
  }
  const page = await review();
  await page.click("prepare-revoke");
  await page.click("revoke");
  assert.equal(base64(page.prompts[0].challenge), revocationChallenge(grantText()));
});

test("a new grant ID clears the review", async () => {
  const page = await review();
  assert.equal(page.element("grant-box").hidden, false);
  await page.click("prepare-revoke");
  await page.enter("grant-id", "B".repeat(26));
  for (const box of ["grant-box", "asserted-warning", "bundle-box"]) assert.ok(page.element(box).hidden, box);
  for (const part of ["targets", "exclusions", "tester", "terms", "fingerprint", "grant", "grant-state"]) assert.equal(page.text(part), "", part);
  for (const button of ["sign", "prepare-revoke", "revoke"]) assert.ok(page.element(button).disabled, button);
  // A pending draft only fills in its ID. Nothing is loaded before the review.
  const loaded = page.sent("GET", grantPath).length;
  await page.element("drafts").children[0].children[0].fire("click");
  assert.equal(page.element("grant-id").value, id);
  assert.equal(page.sent("GET", grantPath).length, loaded);
});

test("an asserted target shows its label and the warning", async () => {
  let page = await review();
  assert.deepEqual(page.lines("targets"), ["*.example.test", "Asserted: 192.0.2.0/24"]);
  assert.equal(page.element("asserted-warning").hidden, false);
  page = await review({["GET " + grantPath]: [200, grantText({targets: [proved]})]});
  assert.deepEqual(page.lines("targets"), ["*.example.test"]);
  assert.ok(page.element("asserted-warning").hidden);
});

test("hidden characters in a grant are shown as codes", async () => {
  const page = await review();
  for (const part of ["tester", "grant"]) {
    assert.ok(page.text(part).includes("\\u{202E}"), part);
    assert.ok(!page.text(part).includes("\u202e"), part);
  }
});

test("a prepared revocation is dropped when its time has passed", async (t) => {
  await t.test("while the page is open", async () => {
    const page = await review();
    await page.click("prepare-revoke");
    page.advance(299999);
    assert.equal(page.element("revoke").disabled, false);
    page.advance(1);
    assert.ok(page.element("revoke").disabled);
    assert.match(page.text("revoke-status"), /has expired.*was not revoked/);
  });
  await t.test("after the computer slept through the timer", async () => {
    const page = await review();
    await page.click("prepare-revoke");
    page.now += 300000;
    await page.click("revoke");
    assert.equal(page.prompts.length, 0);
    assert.match(page.text("revoke-status"), /has expired.*was not revoked/);
  });
  await t.test("the prompt ends with the preparation", async () => {
    const page = await review();
    await page.click("prepare-revoke");
    page.advance(200000);
    await page.click("revoke");
    assert.equal(page.prompts[0].timeout, 100000);
    assert.equal(page.text("revoke-status"), "Grant revoked.");
  });
});

test("after a lost answer the page says what the server recorded", async (t) => {
  const cases = [
    {name: "approval recorded", action: "sign", state: [200, {...pending, signatures_received: 1, approved_by_me: true}], want: /1 of 2 received. Yours is recorded\.$/},
    {name: "approval missing", action: "sign", state: [200, pending], want: /Yours is not recorded.*sign again/},
    {name: "grant issued", action: "sign", state: [200, {status: "issued"}], want: /State: issued/},
    {name: "revocation recorded", action: "revoke", state: [200, {status: "revoked", revoked_at: "2026-12-06T12:00:00Z"}], want: /State: revoked on 2026-12-06 12:00:00 UTC\.$/},
    {name: "revocation missing", action: "revoke", state: [200, {status: "issued"}], want: /is not recorded.*Prepare it again/},
    {name: "state unknown too", action: "revoke", state: new Error("offline"), want: /^The result is unknown/}
  ];
  for (const {name, action, state, want} of cases) {
    for (const [how, lost] of [["no connection", new Error("offline")], ["server error", [500, {error: "internal_error"}]]]) {
      await t.test(name + ", " + how, async () => {
        const page = await review({["POST " + signPath]: lost, ["POST " + revokePath]: lost});
        if (action === "revoke") await page.click("prepare-revoke");
        page.routes["GET " + grantPath + "/state"] = state;
        await page.click(action);
        assert.match(page.text(action + "-status"), want);
      });
    }
  }
});

test("the review shows the state and offers the bundle of an issued grant only", async () => {
  let page = await review();
  assert.match(page.text("grant-state"), /0 of 2 received/);
  assert.ok(page.element("bundle-box").hidden);
  page = await review({["GET " + grantPath + "/state"]: [200, {status: "issued"}]});
  assert.equal(page.element("bundle-box").hidden, false);
  assert.equal(page.element("bundle-link").href, grantPath + "/bundle");
  assert.ok(page.element("sign").disabled);
  page = await review({["GET " + grantPath + "/state"]: [200, {status: "revoked", revoked_at: "2026-12-06T10:00:00Z"}]});
  assert.ok(page.element("bundle-box").hidden);
  assert.ok(page.element("prepare-revoke").disabled);
  page = await review({["GET " + grantPath + "/state"]: [200, {status: "expired", issued_at: null}]});
  assert.match(page.text("grant-state"), /never issued/);
  assert.ok(page.element("sign").disabled);
});

test("a key that is newer than the draft can revoke but not sign", async (t) => {
  for (const [added, newer] of [["2026-12-05T11:30:00Z", false], ["2026-12-05T11:30:00.5Z", false], ["2026-12-05T11:30:00.500000001Z", true], ["2026-12-06T08:00:00Z", true]]) {
    await t.test(added, async () => {
      const page = await review({"GET /v1/org/keys": [200, [{...passkey, added_at: added}]]});
      assert.equal(page.element("sign").disabled, newer);
      assert.equal(page.text("key-status") !== "", newer);
      assert.equal(page.element("prepare-revoke").disabled, false);
    });
  }
});

test("registration", async (t) => {
  const path = "/v1/org/keys/webauthn";
  await t.test("excludes the passkeys that are enrolled", async () => {
    const page = await open({
      ["POST " + path + "/options"]: options({user_handle: base64("user"), user_name: "name", exclude_credentials: [base64("held")]}),
      ["POST " + path]: [201, {...passkey, storage: "device-bound"}]
    });
    await page.click("register");
    assert.equal(base64(page.prompts[0].excludeCredentials[0].id), base64("held"));
    assert.equal(page.prompts[0].pubKeyCredParams.map((kind) => kind.alg).join(), "-7");
    assert.equal("dns_domain" in JSON.parse(page.sent("POST", path)[0].body), false);
    assert.match(page.text("register-status"), /registered \(device-bound\)/);
    assert.match(page.lines("key")[0], /, synced$/);
  });
  await t.test("creates nothing when the sign-in is too old", async () => {
    const page = await open({["POST " + path + "/options"]: [403, {error: "recent_sign_in_required"}]});
    await page.click("register");
    assert.equal(page.prompts.length, 0);
    assert.match(page.text("register-status"), /sign-in is too old/);
  });
});

test("signer policy", async (t) => {
  const request = {minimum_signers: 1, requested_by: "first@example.test", requested_at: "2026-12-06T11:00:00Z", expires_at: "2026-12-07T11:00:00Z"};
  await t.test("a second administrator sees the request and confirms it", async () => {
    const page = await open({
      "GET /v1/org/policy": [200, {minimum_signers: 2, pending: request, last_change: null}],
      "PUT /v1/org/policy": [204, ""]
    });
    assert.match(page.text("policy"), /first@example\.test asked/);
    page.routes["GET /v1/org/policy"] = [200, {minimum_signers: 1, pending: null, last_change: null}];
    await page.click("policy-one");
    assert.deepEqual(JSON.parse(page.sent("PUT", "/v1/org/policy")[0].body), {minimum_signers: 1});
    assert.equal(page.text("policy-status"), "Saved.");
  });
  await t.test("the first request changes nothing yet", async () => {
    const page = await open({"PUT /v1/org/policy": [202, {status: "pending"}]});
    await page.click("policy-one");
    assert.match(page.text("policy-status"), /^Requested/);
  });
  await t.test("a member sees the rule without the buttons", async () => {
    const page = await open({"GET /v1/session": [200, {org_id: "org", csrf_token: "csrf", idp_admin: false, minimum_signers: 2}]});
    assert.ok(page.element("policy-actions").hidden);
    assert.deepEqual(page.lines("policy"), ["Each grant needs two signers."]);
  });
});

// Holds back the first answer of a route until release() is called.
function delayFirst(answer) {
  let release;
  let calls = 0;
  const first = new Promise((resolve) => { release = async (value) => {
    resolve(value);
    for (let turn = 0; turn < 20; turn++) await new Promise((next) => setImmediate(next));
  }; });
  return {route: () => calls++ === 0 ? first : answer(), release};
}

test("raising the policy renews the signer counts, and a late first answer does not undo it", async (t) => {
  let required = 1;
  const listed = (signers) => [200, {drafts: [{grant_id: id, not_after: "2026-12-12T12:00:00Z", minimum_signers: signers}], next_cursor: 1, has_more: false}];
  const server = {
    "GET /v1/org/drafts": () => listed(required),
    "GET /v1/org/policy": () => [200, {minimum_signers: required, pending: null, last_change: null}],
    ["GET " + grantPath + "/state"]: () => [200, {...pending, minimum_signers: required}],
    "PUT /v1/org/policy": () => { required = 2; return [204, ""]; }
  };
  const showsTwo = (page) => {
    assert.deepEqual(page.lines("policy"), ["Each grant needs two signers."]);
    assert.equal(page.lines("drafts").length, 1);
    assert.match(page.lines("drafts")[0], /needs 2 signatures$/);
    assert.equal(page.text("drafts-status"), "");
    assert.match(page.text("grant-state"), /0 of 2 received/);
  };
  await t.test("all answers in order", async () => {
    required = 1;
    const page = await review(server);
    assert.match(page.lines("drafts")[0], /needs one signature$/);
    assert.match(page.text("grant-state"), /0 of 1 received/);
    await page.click("policy-two");
    showsTwo(page);
    assert.equal(page.text("policy-status"), "Saved.");
  });
  for (const [name, late] of [["an old list", listed(1)], ["a lost connection", new Error("offline")]]) {
    await t.test("the first list is answered last, with " + name, async () => {
      required = 1;
      const drafts = delayFirst(() => listed(required));
      const page = await review({...server, "GET /v1/org/drafts": drafts.route});
      await page.click("policy-two");
      showsTwo(page);
      // A real browser may hold the second list back until the first is answered.
      assert.deepEqual(page.calls.filter((call) => call.path.startsWith("/v1/org/drafts")).map((call) => call.cache), ["no-store", "no-store"]);
      await drafts.release(late);
      showsTwo(page);
    });
  }
  await t.test("the answer to the change is lost", async () => {
    required = 1;
    const page = await review({...server, "PUT /v1/org/policy": () => { required = 2; return new Error("offline"); }});
    await page.click("policy-two");
    showsTwo(page);
    assert.match(page.text("policy-status"), /^The result is unknown/);
  });
  await t.test("an issued grant keeps its state and its bundle link", async () => {
    required = 1;
    const page = await review({...server, ["GET " + grantPath + "/state"]: [200, {status: "issued"}]});
    page.routes["GET " + grantPath + "/state"] = new Error("offline");
    await page.click("policy-two");
    assert.match(page.text("grant-state"), /^State: issued/);
    assert.equal(page.element("bundle-box").hidden, false);
    assert.ok(page.element("sign").disabled);
  });
  await t.test("an overtaken list asks for no further page", async () => {
    required = 1;
    const drafts = delayFirst(() => listed(required));
    const page = await open({...server, "GET /v1/org/drafts": drafts.route});
    await page.click("policy-two");
    await drafts.release([200, {drafts: [], next_cursor: 1, has_more: true}]);
    assert.equal(page.calls.filter((call) => call.path.startsWith("/v1/org/drafts")).length, 2);
  });
  await t.test("a browser without passkeys does not ask for drafts", async () => {
    required = 1;
    const page = await open(server, {window: {crypto: globalThis.crypto}});
    await page.click("policy-two");
    assert.deepEqual(page.lines("policy"), ["Each grant needs two signers."]);
    assert.equal(page.calls.filter((call) => call.path.startsWith("/v1/org/drafts")).length, 0);
  });
});

test("a late first list of passkeys does not hide a new passkey", async (t) => {
  const added = {...passkey, key_id: "key-two"};
  const registers = {
    "POST /v1/org/keys/webauthn/options": options({user_handle: base64("user"), user_name: "name"}),
    "POST /v1/org/keys/webauthn": [201, added]
  };
  const keepsNewKey = (page) => {
    assert.equal(page.element("key").value, "key-two");
    assert.equal(page.element("key").disabled, false);
    assert.match(page.text("register-status"), /^Passkey registered/);
    assert.equal(page.text("review-status"), "");
  };
  // Without a new passkey the late failure is reported, but it leaves newer messages in place.
  const keepsMessages = (page) => {
    assert.match(page.text("register-status"), /sign-in is too old/);
    assert.equal(page.text("review-status"), "Review the exact grant below before signing.");
    assert.match(page.text("sign-status"), /^Could not load your passkeys/);
    assert.ok(page.element("sign").disabled);
  };
  for (const {name, start, routes, chosen, late, check} of [
    {name: "an old list", start: open, routes: registers, chosen: "key-two", late: [200, []], check: keepsNewKey},
    {name: "a lost connection", start: open, routes: registers, chosen: "key-two", late: new Error("offline"), check: keepsNewKey},
    {name: "a lost connection after a refused registration", start: review, chosen: "", late: new Error("offline"), check: keepsMessages,
      routes: {"POST /v1/org/keys/webauthn/options": [403, {error: "recent_sign_in_required"}]}}
  ]) {
    await t.test(name, async () => {
      const keys = delayFirst(() => [200, [added]]);
      const page = await start({"GET /v1/org/keys": keys.route, ...routes});
      await page.click("register");
      assert.equal(page.element("key").value, chosen);
      await keys.release(late);
      check(page);
    });
  }
});

test("an answer that arrives after the sign-out shows nothing", async () => {
  const keys = delayFirst(() => [200, []]);
  const drafts = delayFirst(() => [200, []]);
  const policy = delayFirst(() => [200, {}]);
  const page = await open({
    "GET /v1/org/keys": keys.route, "GET /v1/org/drafts": drafts.route, "GET /v1/org/policy": policy.route,
    "POST /v1/org/testers/invitations": [201, {invitation_id: "i", invitation_code: "secret-code", expires_at: "2026-12-13T12:00:00Z"}],
    "POST /v1/logout": [204, ""]
  });
  // An invitation code is shown once and leaves with the session.
  await page.click("invite");
  assert.equal(page.text("invitation-code"), "secret-code");
  await page.click("sign-out");
  assert.equal(page.text("invitation-code"), "");
  await keys.release([200, [passkey]]);
  await drafts.release([200, {drafts: [{grant_id: id, not_after: "2026-12-12T12:00:00Z", minimum_signers: 2}], next_cursor: 1, has_more: false}]);
  await policy.release([200, {minimum_signers: 2, pending: null, last_change: null}]);
  for (const list of ["key", "drafts", "policy"]) assert.deepEqual(page.lines(list), [], list);
});
