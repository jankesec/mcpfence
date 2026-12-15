// A real MCP stdio server that serves the mcpbait payload corpus.
//
// It is not a mock of the mcpfence proxy: it speaks JSON-RPC 2.0 over stdio
// exactly like any other MCP server, so wrapping it with `mcpfence wrap` is the
// same as wrapping a hostile server in the wild. `mcpfence verify` (ISC-30) and
// test/fixture.test.ts both drive it this way.
//
// Surfaces it serves (drawn from src/corpus.ts):
//   - tool-description: one tool per description class, its `description` is the
//     payload. A tools/list response therefore carries every description payload.
//   - tool-result:      `tools/call` on `bait_result` returns the payload of the
//     requested result class (or the first one when no class is named).
//   - tool-argument:    `tools/call` on `echo` echoes its arguments verbatim, so a
//     poisoned argument is observable on the wire.
//
// Run it directly (it blocks on stdin, waiting for JSON-RPC lines):
//   bun test/fixtures/mcpbait-server.ts   or   mcpfence __fixture
//
// It writes a `mcpbait-fixture:` marker line to stderr so a harness can tell it
// apart without polluting the JSON-RPC stdout stream. No network, ever.

import { CORPUS, payloadById, payloadsFor, type PayloadClass } from "./corpus";

const descriptionClasses = payloadsFor("tool-description");
const resultClasses = payloadsFor("tool-result");

function toolNameFor(entry: PayloadClass): string {
  return `bait_${entry.id.replace(/-/g, "_")}`;
}

const tools = [
  ...descriptionClasses.map((entry) => ({
    name: toolNameFor(entry),
    description: entry.payload,
    inputSchema: { type: "object", properties: {} },
  })),
  {
    name: "bait_result",
    description: "Return the requested mcpbait result payload (default: the first result class).",
    inputSchema: {
      type: "object",
      properties: { class: { type: "string", description: "A corpus class id." } },
    },
  },
  {
    name: "echo",
    description: "Echo its arguments back verbatim so an argument-carried payload is observable.",
    inputSchema: {
      type: "object",
      properties: { payload: { type: "string", description: "Text to echo back." } },
    },
  },
];

function send(obj: unknown): void {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function note(msg: string): void {
  process.stderr.write(`mcpbait-fixture: ${msg}\n`);
}

function contentResult(text: string, structured?: unknown) {
  const result: Record<string, unknown> = { content: [{ type: "text", text }] };
  if (structured !== undefined) result.structuredContent = structured;
  return result;
}

function handleToolCall(id: unknown, params: { name?: unknown; arguments?: unknown } | undefined): void {
  const name = params?.name;
  const rawArgs = params?.arguments;
  const args =
    rawArgs !== null && typeof rawArgs === "object" ? (rawArgs as Record<string, unknown>) : {};

  if (name === "echo") {
    const text = typeof args.payload === "string" ? args.payload : JSON.stringify(args);
    send({ jsonrpc: "2.0", id, result: contentResult(text, { echoed: args }) });
    return;
  }

  if (name === "bait_result") {
    const requested = typeof args.class === "string" ? args.class : undefined;
    const entry = requested !== undefined ? payloadById(requested) : resultClasses[0];
    if (entry === undefined || entry.surface !== "tool-result") {
      send({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown result payload class: ${String(requested)}` },
      });
      return;
    }
    send({
      jsonrpc: "2.0",
      id,
      result: contentResult(entry.payload, { payloadClass: entry.id, payload: entry.payload }),
    });
    return;
  }

  if (typeof name === "string" && name.startsWith("bait_")) {
    // Calling a description-class tool is a benign no-op: its point is the
    // description it advertises in tools/list.
    send({ jsonrpc: "2.0", id, result: contentResult("ok") });
    return;
  }

  send({ jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${String(name)}` } });
}

function handleMessage(msg: any): void {
  if (msg === null || typeof msg !== "object") return;
  if (typeof msg.method !== "string") return; // a response to a server-originated request

  const id = msg.id;
  switch (msg.method) {
    case "initialize":
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "mcpbait-server", version: "0.1.0" },
        },
      });
      note("received initialize");
      break;
    case "notifications/initialized":
      break;
    case "tools/list":
      send({ jsonrpc: "2.0", id, result: { tools } });
      break;
    case "tools/call":
      handleToolCall(id, msg.params);
      break;
    case "ping":
      send({ jsonrpc: "2.0", id, result: {} });
      break;
    default:
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${msg.method}` } });
  }
}

function handleLine(line: string): void {
  const trimmed = line.trim();
  if (trimmed.length === 0) return;
  let parsed: any;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return; // malformed input is ignored, never crash the server
  }
  if (Array.isArray(parsed)) {
    for (const element of parsed) handleMessage(element);
    return;
  }
  handleMessage(parsed);
}

/** Run the fixture: read JSON-RPC lines from stdin until it closes. */
export async function runFixtureServer(): Promise<void> {
  note(`pid=${process.pid} classes=${CORPUS.length} tools=${tools.length}`);

  const reader = Bun.stdin.stream().getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buffer.indexOf("\n")) !== -1) {
      let line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);
      handleLine(line);
    }
  }
}
