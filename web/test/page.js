"use strict";

// Loads a real page with its real scripts into a small fake browser, so that
// the tests need no package and no browser. It knows only what the pages use.

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {webcrypto} = require("node:crypto");

const read = (name) => fs.readFileSync(path.join(__dirname, "..", name), "utf8");

class Element {
  constructor(tag) {
    this.tag = tag;
    this.attributes = {};
    this.childNodes = [];
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.files = [];
  }

  get children() { return this.childNodes.filter((node) => node instanceof Element); }
  get options() { return this.children; }
  get firstChild() { return this.childNodes[0] || null; }
  get id() { return this.attributes.id || ""; }
  get href() { return this.attributes.href || ""; }
  set href(value) { this.attributes.href = value; }

  get textContent() { return this.childNodes.map((node) => node instanceof Element ? node.textContent : node).join(""); }
  set textContent(value) { this.childNodes = value === "" ? [] : [String(value)]; }

  get value() {
    if (this.tag === "option") return this.ownValue ?? this.attributes.value ?? this.textContent;
    if (this.tag !== "select") return this.ownValue ?? "";
    const chosen = this.options.find((option) => option.value === this.ownValue) || this.options[0];
    return chosen ? chosen.value : "";
  }
  set value(value) { this.ownValue = value; }

  append(...nodes) { this.childNodes.push(...nodes.map((node) => node instanceof Element ? node : String(node))); }
  insertBefore(node, before) { this.childNodes.splice(Math.max(0, this.childNodes.indexOf(before)), 0, node); }
  replaceChildren(...nodes) {
    this.childNodes = [];
    this.ownValue = undefined;
    this.append(...nodes);
  }
  removeAttribute(name) { delete this.attributes[name]; }
  focus() {}
  addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); }
  async fire(type) { for (const listener of this.listeners[type] || []) await listener(); }

  * all() {
    for (const child of this.children) {
      yield child;
      yield* child.all();
    }
  }
}

function parse(html) {
  const root = new Element("#document");
  const open = [root];
  for (const [text, end, tag, attributes] of html.replace(/<!doctype[^>]*>/i, "").matchAll(/<(\/?)([a-z0-9]+)([^>]*)>|[^<]+/g)) {
    const parent = open[open.length - 1];
    if (!tag) {
      parent.append(text);
    } else if (end) {
      open.pop();
    } else {
      const element = new Element(tag);
      for (const [, name, value = ""] of attributes.matchAll(/([a-z-]+)(?:="([^"]*)")?/g)) element.attributes[name] = value;
      element.hidden = "hidden" in element.attributes;
      element.disabled = "disabled" in element.attributes;
      parent.append(element);
      if (!["meta", "link", "input"].includes(tag)) open.push(element);
    }
  }
  return root;
}

const idle = async () => { for (let turn = 0; turn < 50; turn++) await new Promise((resolve) => setImmediate(resolve)); };

// routes maps "METHOD /path" to [status, body], to an Error for a lost
// connection, or to a function of the request body that returns one of them.
// credential is what every passkey prompt returns. browser replaces parts of the
// browser, such as window.
async function load(name, routes, credential, browser = {}) {
  const root = parse(read(name));
  const page = {routes, calls: [], prompts: [], now: Date.parse("2026-12-06T12:00:00Z"), timers: new Map()};
  const elements = new Map([...root.all()].filter((element) => element.id).map((element) => [element.id, element]));

  const prompt = (kind) => async ({publicKey}) => {
    page.prompts.push({kind, ...publicKey});
    return credential;
  };
  const crypto = webcrypto;
  let timerID = 0;
  class PageDate extends Date {
    constructor(...values) { super(...(values.length ? values : [page.now])); }
    static now() { return page.now; }
  }
  const context = vm.createContext({
    atob, btoa, crypto, TextDecoder, TextEncoder, Date: PageDate,
    document: {getElementById: (id) => elements.get(id) || null, createElement: (tag) => new Element(tag)},
    window: {PublicKeyCredential: class {}, crypto},
    navigator: {credentials: {create: prompt("create"), get: prompt("get")}},
    setTimeout: (action, delay) => { page.timers.set(++timerID, {at: page.now + delay, action}); return timerID; },
    clearTimeout: (id) => { page.timers.delete(id); },
    fetch: async (address, {method = "GET", headers = {}, body, cache} = {}) => {
      page.calls.push({method, path: address, headers, body, cache});
      let answer = page.routes[method + " " + address.split("?")[0]] ?? [404, {error: "not_found"}];
      if (typeof answer === "function") answer = await answer(body);
      if (answer instanceof Error) throw answer;
      const [status, content] = answer;
      const text = typeof content === "string" ? content : JSON.stringify(content);
      return {ok: status < 300, status, text: async () => text, json: async () => JSON.parse(text)};
    },
    ...browser
  });

  page.element = (id) => {
    const element = elements.get(id);
    if (!element) throw new Error("the page has no element " + id);
    return element;
  };
  page.text = (id) => page.element(id).textContent;
  page.lines = (id) => page.element(id).children.map((child) => child.textContent);
  page.click = async (id) => {
    if (page.element(id).disabled) throw new Error(id + " is disabled");
    await page.element(id).fire("click");
  };
  page.enter = async (id, value) => {
    page.element(id).value = value;
    await page.element(id).fire("input");
    await page.element(id).fire("change");
  };
  page.sent = (method, address) => page.calls.filter((call) => call.method === method && call.path === address);
  page.advance = (milliseconds) => {
    page.now += milliseconds;
    for (const [id, timer] of [...page.timers]) {
      if (timer.at > page.now) continue;
      page.timers.delete(id);
      timer.action();
    }
  };

  for (const element of root.all()) {
    if (element.tag !== "script") continue;
    const file = element.attributes.src.slice(1);
    const source = file === "ceremony.js" ? read("shared.js") + "\n" + read(file) : read(file);
    vm.runInContext(source, context, {filename: element.attributes.src});
  }
  await idle();
  return page;
}

module.exports = {load};
