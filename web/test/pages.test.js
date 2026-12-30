"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {load} = require("./page.js");

test("the sign-in page links every provider", async () => {
  let page = await load("login.html", {"GET /v1/providers": [200, ["example", "a/b"]]});
  assert.deepEqual(page.element("providers").children.map((row) => row.children[0].href), ["/v1/login/example", "/v1/login/a%2Fb"]);
  assert.deepEqual(page.lines("providers"), ["example", "a/b"]);
  assert.equal(page.text("status"), "");
  assert.deepEqual(page.calls.map((call) => call.path), ["/v1/providers"]);

  page = await load("login.html", {"GET /v1/providers": [200, []]});
  assert.equal(page.text("status"), "No sign-in option is configured.");
  for (const failure of [[503, {error: "busy"}], new Error("no connection"), [200, "<html>"]]) {
    page = await load("login.html", {"GET /v1/providers": failure});
    assert.match(page.text("status"), /^Could not load sign-in options/);
  }
});

test("the registration page shows what is registered and sends it", async () => {
  const page = await load("register.html", {
    "GET /v1/login/registration": [200, {
      provider: "example", domains: ["one.example.test"], idp_admin: false, csrf_token: "csrf",
      dns_records: [{name: "_scopex.one.example.test", value: "proof"}]
    }],
    "POST /v1/login/registration": [403, {error: "registration_requires_admin"}]
  });
  assert.equal(page.element("register-org-box").hidden, false);
  assert.deepEqual(page.lines("register-org-domains"), ["one.example.test"]);
  assert.deepEqual(page.lines("register-org-records"), ["_scopex.one.example.test TXT proof"]);
  await page.click("register-org");
  assert.equal(page.sent("POST", "/v1/login/registration")[0].headers["X-CSRF-Token"], "csrf");
  assert.match(page.text("register-org-status"), /^A DNS record is missing or different/);
});
