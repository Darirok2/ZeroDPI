const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");

function popup(stored = {}) {
  const elements = {};
  const ctx = {
    URL, AbortController, setTimeout, clearTimeout,
    document: {
      addEventListener() {},
      getElementById(id) {
        return elements[id] ??= { value: "", addEventListener(_, cb) { this.click = cb; } };
      },
    },
    chrome: {
      storage: { local: { get: async () => stored, set: async v => Object.assign(stored, v) } },
      tabs: { query: async () => [{ url: ctx.tab }] },
    },
    fetch: async (_, init) => {
      assert.equal(init.redirect, "error");
      assert.equal(init.credentials, "omit");
      return { ok: true, json: async () => ({ running: true }) };
    },
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "browser/popup.js"), "utf8"), ctx);
  return { ctx, elements };
}

test("invalid addresses never silently reroute a token", async () => {
  for (const bridgeUrl of ["", "http://example.org", "http://user@127.0.0.1", "http://127.0.0.1/path", "http://127.0.0.1:0"]) {
    const { ctx } = popup({ bridgeUrl, bearerToken: "a".repeat(64) });
    await assert.rejects(ctx.bridgeFetch("/status"), /адрес/);
  }
});

test("domain controls exclude IP literals", async () => {
  const { ctx } = popup();
  for (const url of ["https://[::1]", "http://127.1", "file:///test"]) {
    ctx.tab = url;
    assert.equal(await ctx.resolveActiveDomain(), null);
  }
  ctx.tab = "https://Example.org./";
  assert.equal(await ctx.resolveActiveDomain(), "example.org");
});

test("saved token stays out of DOM and cannot migrate to a different port", async () => {
  const stored = { bearerToken: "a".repeat(64), bridgeUrl: "http://127.0.0.1:18499" };
  const { ctx, elements } = popup(stored);
  await ctx.init();
  assert.equal(elements["bearer-token"].value, "");
  elements["bridge-url"].value = "http://127.0.0.1:19000";
  await elements["btn-save-settings"].click();
  assert.equal(stored.bridgeUrl, "http://127.0.0.1:18499");
  elements["bearer-token"].value = "b".repeat(64);
  await elements["btn-save-settings"].click();
  assert.equal(stored.bearerToken, "b".repeat(64));
  assert.equal(elements["bearer-token"].value, "");
});
