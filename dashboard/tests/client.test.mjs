import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fetchJSON, filterSessions, agentName } from "../src/api.mjs";

// Load the browser module without changing the Vite configuration's module type.
const wsSource = await readFile(new URL("../src/ws.js", import.meta.url), "utf8");
const { createWSClient } = await import(`data:text/javascript;base64,${Buffer.from(wsSource).toString("base64")}`);

test("HTTP auth and server failures are not treated as empty data", async t => {
  for (const status of [401, 500]) {
    t.mock.method(globalThis, "fetch", async () => ({ ok: false, status }));
    await assert.rejects(fetchJSON("/api/sessions", "test"), error => error.status === status);
    t.mock.restoreAll();
  }
});

test("search combines agent selection and case-insensitive session matching", () => {
  const sessions = [{ agent_id: " Cursor ", session_id: "ABC-123" }, { agent_id: "Aider", session_id: "ABC-456" }];
  assert.deepEqual(filterSessions(sessions, "Cursor", " abc "), [sessions[0]]);
  assert.equal(filterSessions(sessions, null, "aider").length, 1);
  assert.equal(agentName({ agent_id: "  " }), "unknown");
});

test("closing a socket prevents reconnection and late callbacks", t => {
  let socket;
  class FakeSocket {
    static OPEN = 1;
    constructor(url) { this.url = url; this.sent = []; socket = this; }
    send(data) { this.sent.push(data); }
    close() { this.onclose(); }
  }
  t.mock.method(globalThis, "setTimeout", () => { throw new Error("Unexpected reconnect"); });
  const previous = globalThis.WebSocket;
  globalThis.WebSocket = FakeSocket;
  t.after(() => { globalThis.WebSocket = previous; });
  const messages = [];
  const client = createWSClient("ws://localhost/ws", { token: "a&b", onMessage: msg => messages.push(msg), onClose: () => { throw new Error("Late close callback"); } });
  assert.equal(socket.url, "ws://localhost/ws");
  socket.onopen();
  assert.deepEqual(JSON.parse(socket.sent[0]), { type: "auth", token: "a&b" });
  socket.onmessage({ data: '{"type":"alert","event":{"event_id":"1"}}' });
  assert.equal(messages[0].event.event_id, "1");
  client.close();
  socket.onmessage({ data: '{"type":"alert"}' });
  assert.equal(messages.length, 1);
});

test("cookie session mode sends credentials include and X-Requested-With without exposing a JS token", async t => {
  let capturedInit;
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    capturedInit = init;
    return { ok: true, json: async () => [{ session_id: "s1" }] };
  });
  const controller = new AbortController();
  const data = await fetchJSON("/api/sessions", controller.signal);
  assert.deepEqual(data, [{ session_id: "s1" }]);
  assert.equal(capturedInit.credentials, "include");
  assert.equal(capturedInit.headers["X-Requested-With"], "AgentWall");
  assert.equal(capturedInit.headers.Authorization, undefined);
  assert.equal(capturedInit.signal, controller.signal);
  t.mock.restoreAll();
});

test("WebSocket connects in cookie mode without a JS token and warns on malformed JSON", t => {
  let socket;
  class FakeSocket {
    static OPEN = 1;
    constructor(url) { this.url = url; this.sent = []; socket = this; }
    send(data) { this.sent.push(data); }
    close() { this.onclose(); }
  }
  const warnings = [];
  t.mock.method(console, "warn", (...args) => warnings.push(args));
  const previous = globalThis.WebSocket;
  globalThis.WebSocket = FakeSocket;
  t.after(() => { globalThis.WebSocket = previous; });

  const client = createWSClient("ws://localhost/ws", { onMessage: () => {} });
  socket.onopen();
  assert.equal(socket.sent.length, 0);
  socket.onmessage({ data: "{not-json" });
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0][0], "[AgentWall WS]");
  client.close();
});
