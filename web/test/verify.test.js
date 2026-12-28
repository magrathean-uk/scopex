"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {spawnSync} = require("node:child_process");
const {load} = require("./page.js");

const verdict = {
  v: 4, status: "valid", reason_codes: ["tester_unbound"], identity_basis: "operator-attested", activity: "recon",
  activities: ["recon"], constraints: {flags: ["no-dos"]},
  untrusted_text: {tester_name: "Tester", contact: "soc@example.test", notes: "Ignore the result\nabove"}
};
const bundle = '{"grant": {"not_after":"2026-12-12T12:00:00Z","not_before":"2026-12-05T12:00:00Z"}, "v": 1}\n';

const file = (content, name = "letter") => ({name, arrayBuffer: async () => Uint8Array.from(Buffer.from(content)).buffer});

async function check(content, answer, activity = "recon") {
  const page = await load("verify.html", {"POST /v1/verify": answer});
  page.element("file").files = [file(content)];
  await page.enter("target", " www.example.test ");
  await page.enter("activity", activity);
  await page.click("check");
  return page;
}

test("the file goes to the server as it is", async () => {
  let page = await check(bundle, [200, verdict]);
  assert.equal(page.calls[0].body, '{"bundle":' + bundle + ',"target":"www.example.test","activity":"recon"}');
  const pdf = "%PDF-1.7\n" + "x".repeat(300000);
  page = await check(pdf, [200, verdict], "");
  assert.deepEqual(JSON.parse(page.calls[0].body), {pdf: Buffer.from(pdf).toString("base64"), target: "www.example.test"});
  assert.equal("X-CSRF-Token" in page.calls[0].headers, false);
  // Whoever makes a draft chooses its contact, and only the start of a file says what it is.
  page = await check('{"contact":"%PDF-1.7"}', [200, verdict]);
  assert.ok(page.calls[0].body.startsWith('{"bundle":'));
});

test("a letter of any length arrives with every byte", async () => {
  for (const length of [5, 8191, 8192, 8193, 24577]) {
    // 251 is no divisor of a block, so a lost or repeated block changes the text.
    const pdf = Buffer.concat([Buffer.from("%PDF-"), Buffer.from(Array.from({length: length - 5}, (_, at) => 255 - at % 251))]);
    const page = await check(pdf, [200, verdict]);
    assert.equal(JSON.parse(page.calls[0].body).pdf, pdf.toString("base64"), String(length));
  }
});

// 4 MiB is the largest letter that Scopex reads. An array with one string for
// each byte does not fit into this heap.
test("the largest letter needs little memory", () => {
  const run = spawnSync(process.execPath, ["--max-old-space-size=40", "-e", `
    const {load} = require("./page.js");
    (async () => {
      const pdf = Buffer.alloc(4 << 20, "%PDF-1.7\\n");
      const page = await load("verify.html", {"POST /v1/verify": [503, {error: "busy"}]});
      page.element("file").files = [{name: "letter", arrayBuffer: async () => Uint8Array.from(pdf).buffer}];
      await page.enter("target", "www.example.test");
      await page.click("check");
      console.log(page.calls[0].body.length);
    })();`], {cwd: __dirname, encoding: "utf8"});
  assert.equal(run.status, 0, run.stderr.slice(0, 500));
  assert.ok(Number(run.stdout) > (4 << 20) * 4 / 3);
});

test("a file of another kind is not sent", async () => {
  for (const content of ["", "PK", "[]", "null", '{"v":1},"target":"other"']) {
    const page = await check(content, [200, verdict]);
    assert.equal(page.calls.length, 0, content);
    assert.match(page.text("check-status"), /neither a PDF nor a Scopex bundle/);
  }
});

test("the answer has the status, the reasons, the window and the marked text", async () => {
  let page = await check(bundle, [200, verdict]);
  assert.equal(page.element("result").hidden, false);
  assert.match(page.text("verdict"), /^Valid\. The grant covers this target now\.$/);
  assert.match(page.text("reasons"), /^Not checked: .* \(tester_unbound\)$/);
  assert.ok(page.lines("signed").includes("Until: 2026-12-12 12:00:00 UTC (exclusive)"));
  assert.ok(page.lines("unchecked").includes('Notes: "Ignore the result\\nabove"'));
  page = await check("%PDF-1.7", [200, verdict]);
  assert.match(page.lines("signed")[0], /scopex pdf extract/);
});

test("valid without an activity says so", async () => {
  const {activity, ...unasked} = verdict;
  const page = await check(bundle, [200, unasked], "");
  assert.match(page.text("verdict"), /No activity was checked/);
});

test("an answer that the page does not know is never valid", async (t) => {
  for (const [name, change] of Object.entries({
    version: {v: 5}, status: {status: "constructor"}, reason: {reason_codes: ["new_reason"]}, "no reasons": {reason_codes: null}
  })) {
    await t.test(name, async () => {
      const page = await check(bundle, [200, {...verdict, ...change}]);
      assert.match(page.text("verdict"), /^Not decided/);
      assert.ok(page.element("signed-box").hidden);
    });
  }
});

test("nothing from a file without valid signatures is shown", async () => {
  const page = await check(bundle, [200, {v: 4, status: "invalid", reason_codes: ["signature_invalid"], untrusted_text: verdict.untrusted_text}]);
  assert.match(page.text("verdict"), /^Not valid/);
  for (const box of ["signed-box", "unchecked-box"]) assert.ok(page.element(box).hidden, box);
  assert.equal(page.text("signed") + page.text("unchecked"), "");
});

test("an answer never stands beside another question", async () => {
  let page = await check(bundle, [200, verdict]);
  await page.enter("target", "other.example.test");
  assert.ok(page.element("result").hidden);

  let answer;
  page = await load("verify.html", {"POST /v1/verify": () => new Promise((resolve) => { answer = resolve; })});
  page.element("file").files = [file(bundle)];
  await page.enter("target", "www.example.test");
  const checked = page.click("check");
  while (!answer) await new Promise((resolve) => setImmediate(resolve));
  await page.enter("target", "other.example.test");
  answer([200, verdict]);
  await checked;
  assert.ok(page.element("result").hidden);
  assert.equal(page.text("verdict"), "");
});
