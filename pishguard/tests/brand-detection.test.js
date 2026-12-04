"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function createElement(tagName) {
  const listeners = new Map();
  return {
    tagName,
    children: [],
    className: "",
    classList: { add() {}, remove() {}, contains() { return false; } },
    style: { setProperty() {} },
    attributes: {},
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    textContent: "",
    addEventListener(name, callback) { listeners.set(name, callback); },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    setAttribute(name, value) { this.attributes[name] = value; },
    getAttribute(name) { return this.attributes[name] || null; },
    querySelector(selector) {
      if (!this.nested) this.nested = new Map();
      if (!this.nested.has(selector)) this.nested.set(selector, createElement("span"));
      return this.nested.get(selector);
    },
    focus() {},
    scrollIntoView() {},
    remove() {}
  };
}

function loadApplication() {
  const elements = new Map();
  const document = {
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, createElement("element"));
      return elements.get(selector);
    },
    createElement: createElement
  };
  const window = { location: { href: "file:///phishguard/index.html" }, scrollTo() {} };
  const context = {
    document,
    window,
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    navigator: {},
    performance: { now() { return 0; } },
    requestAnimationFrame() {},
    setTimeout,
    clearTimeout,
    URL,
    console
  };
  const source = fs.readFileSync(path.join(__dirname, "..", "script.js"), "utf8");
  vm.runInNewContext(source, context, { filename: "script.js", timeout: 5000 });
  return window.PHISHGUARD;
}

const engine = loadApplication();

function analyze(value) {
  const parsed = engine.validateURL(value);
  assert.equal(parsed.valid, true, `${value} should parse`);
  return engine.analyzeURL(parsed.url, value);
}

test("catalog contains 60 brands and at least ten rule categories each", () => {
  assert.equal(engine.brandDatabase.length, 60);
  assert.ok(engine.brandDatabase.every((brand) => brand.officialDomain && brand.category && brand.aliases.length));
  assert.ok(engine.brandDatabase.every((brand) => brand.patterns.length >= 10));
  assert.ok(engine.brandDatabase.every((brand) => brand.patterns.every((rule) => rule.id && rule.example)));
  assert.ok(engine.brandDatabase.reduce((total, brand) => total + brand.patterns.length, 0) >= 600);
  assert.ok(engine.brandDatabase.every((brand) => {
    const cases = engine.syntheticCases(brand);
    return cases.length >= 10 && cases.every((value) => value.includes(".test"));
  }));
  assert.equal(engine.brandDatabase.reduce((total, brand) => total + engine.syntheticCases(brand).length, 0), 720);
});

test("recognizes official roots and legitimate brand subdomains", () => {
  for (const brand of engine.brandDatabase) {
    for (const domain of brand.legitimateDomains) {
      const report = analyze(`https://account.${domain}/`);
      assert.equal(report.brandAnalysis.official, true, `${brand.name}: ${domain}`);
      assert.equal(report.brandAnalysis.detected, false, `${brand.name}: ${domain}`);
    }
  }
  for (const address of ["https://paypal.com/", "https://accounts.google.com/", "https://login.microsoftonline.com/"]) {
    const report = analyze(address);
    assert.equal(report.brandAnalysis.official, true, address);
    assert.equal(report.brandAnalysis.detected, false, address);
  }
});

test("maps each primary brand alias to the correct protected brand", () => {
  for (const brand of engine.brandDatabase) {
    const alias = brand.aliases.find((value) => value.length >= 4);
    assert.ok(engine.getBrandSimilarity(alias), `${brand.name} alias ${alias} should exist in the matcher`);
    const report = analyze(`https://${alias}.example.test/`);
    assert.ok(report.brandAnalysis.brand, `${brand.name} alias ${alias} should be detected`);
    assert.equal(report.brandAnalysis.brand.name, brand.name, `${alias} should map to ${brand.name}`);
  }
});

test("detects transposition, substitution, omission, and repeated-character variants", () => {
  for (const address of ["https://payapl.test/", "https://paypa1.test/", "https://paypa.test/", "https://paypall.test/"]) {
    const report = analyze(address);
    assert.equal(report.brandAnalysis.detected, true, address);
    assert.equal(report.brandAnalysis.brand.name, "PayPal", address);
    assert.ok(report.brandAnalysis.weight >= 15, address);
    assert.ok(report.brandAnalysis.similarity >= 80 && report.brandAnalysis.similarity < 100, address);
  }
  assert.equal(engine.damerauLevenshtein("payapl", "paypal"), 1);
});

test("detects Unicode and Punycode homograph candidates", () => {
  for (const address of ["https://рaypal.test/", "https://xn--pple-43d.test/"]) {
    const report = analyze(address);
    assert.equal(report.brandAnalysis.detected, true, address);
    assert.ok(report.brandAnalysis.patterns.includes("Unicode / Punycode homograph"), address);
  }
});

test("distinguishes deceptive subdomains from official registrable domains", () => {
  const report = analyze("https://paypal.example.com/login");
  assert.equal(report.brandAnalysis.detected, true);
  assert.equal(report.brandAnalysis.rootDomain, "example.com");
  assert.match(report.brandAnalysis.boundary, /does not prove that the brand owns it/i);
});

test("does not mistake path text or unrelated embedded brand text for ownership", () => {
  const pathOnly = analyze("https://example.test/paypal/login");
  assert.equal(pathOnly.brandAnalysis.detected, false);
  assert.ok(pathOnly.brandAnalysis.patterns.includes("Brand mention in URL path (context only)"));

  const unrelated = analyze("https://mygoogleproject.test/");
  assert.equal(unrelated.brandAnalysis.detected, false);
  assert.equal(unrelated.brandAnalysis.weight || 0, 0);
});

test("combines independent brand and credential indicators while capping score", () => {
  const report = analyze("https://paypa1-secure-login.test/login/verify");
  assert.equal(report.brandAnalysis.detected, true);
  assert.ok(report.brandAnalysis.patterns.includes("Brand plus login / credential path"));
  assert.ok(report.score <= 100);
  assert.ok(report.brandAnalysis.weight <= 55);
});

test("bounds excessive input before similarity work", () => {
  assert.equal(engine.validateURL(`https://${"a".repeat(17000)}.test/`).valid, false);
  assert.equal(engine.getBrandSimilarity("a".repeat(10000)), null);
});
