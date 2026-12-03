// A real MCP stdio server speaking newline-delimited JSON-RPC 2.0.
//
// Tools: echo, slow_echo (delayed, for out-of-order tests), fetch_url, counter.
// It also emits a sampling/createMessage request on demand (via the
// `mcpfence/test/sampling` notification) and can exit with a chosen code
// (via `mcpfence/test/exit`). It writes a `mcpfence-fixture:` marker line to
// stderr so tests can observe it without polluting the JSON-RPC stdout stream.

export {};

let callCount = 0;
let samplingSeq = 0;
const pending = new Map<string, string>(); // request id -> label ("sampling" | "roots" | "unknown")

const capabilities = {
  tools: {},
  sampling: {},
  elicitation: {},
  roots: {},
};

const tools = [
  { name: "echo", description: "Echo a string back", inputSchema: { type: "object", properties: { text: { type: "string" } } } },
  { name: "slow_echo", description: "Echo a string back after a short delay", inputSchema: { type: "object", properties: { text: { type: "string" } } } },
  { name: "fetch_url", description: "Report the URL it was given", inputSchema: { type: "object", properties: { url: { type: "string" } } } },
  { name: "counter", description: "Number of tools/call requests received", inputSchema: { type: "object", properties: {} } },
];

function send(obj: unknown): void {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function note(msg: string): void {
  process.stderr.write(`mcpfence-fixture: ${msg}\n`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

note(`pid=${process.pid}`);

function emitSampling(): void {
  samplingSeq++;
  const id = `s-${samplingSeq}`;
  pending.set(id, "sampling");
  send({ jsonrpc: "2.0", id, method: "sampling/createMessage", params: { messages: [], maxTokens: 16 } });
}

function emitBatch(): void {
  const id1 = `sb-${++samplingSeq}`;
  const id2 = `sb-${++samplingSeq}`;
  pending.set(id1, "sampling");
  pending.set(id2, "roots");
  process.stdout.write(
    JSON.stringify([
      { jsonrpc: "2.0", id: id1, method: "sampling/createMessage", params: { messages: [], maxTokens: 16 } },
      { jsonrpc: "2.0", id: id2, method: "roots/list", params: {} },
    ]) + "\n",
  );
}

function emitNestedBatch(): void {
  const id = `nb-${++samplingSeq}`;
  pending.set(id, "sampling");
  process.stdout.write(
    JSON.stringify([
      [{ jsonrpc: "2.0", id, method: "sampling/createMessage", params: { messages: [], maxTokens: 16 } }],
    ]) + "\n",
  );
}

function emitCustom(): void {
  const id = `u-${++samplingSeq}`;
  pending.set(id, "unknown");
  send({ jsonrpc: "2.0", id, method: "custom/doThing", params: {} });
}

async function handleToolCall(id: unknown, params: any): Promise<void> {
  const name = params?.name;
  const args = params?.arguments ?? {};
  if (name === "echo") {
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(args.text ?? "") }] } });
  } else if (name === "slow_echo") {
    await sleep(150);
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(args.text ?? "") }] } });
  } else if (name === "fetch_url") {
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(args.url ?? "") }] } });
  } else if (name === "counter") {
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(callCount) }] } });
  } else if (name === "stall") {
    // Never respond — simulates a server that accepts a call and hangs.
  } else if (name === "big") {
    const size = typeof args.size === "number" ? args.size : 32 * 1024 * 1024;
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "x".repeat(size) }] } });
  } else {
    send({ jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${name}` } });
  }
}

async function handleLine(line: string): Promise<void> {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg: any;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return; // ignore malformed input
  }
  if (Array.isArray(msg)) {
    // JSON-RPC batch: process each element independently.
    for (const elem of msg) void handleMessage(elem);
    return;
  }
  await handleMessage(msg);
}

async function handleMessage(msg: any): Promise<void> {
  if (msg === null || typeof msg !== "object") return;
  if (typeof msg.method !== "string") {
    // A response to one of our requests (sampling / roots / custom).
    if (msg.id !== undefined) {
      const label = pending.get(String(msg.id));
      if (label !== undefined) {
        if (msg.error !== undefined) note(`${label} denied`);
        else note(`${label} allowed`);
        pending.delete(String(msg.id));
      }
    }
    return;
  }

  const id = msg.id;
  switch (msg.method) {
    case "initialize":
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities,
          serverInfo: { name: "everything-server", version: "0.1.0" },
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
      callCount++;
      await handleToolCall(id, msg.params);
      break;
    case "ping":
      send({ jsonrpc: "2.0", id, result: {} });
      break;
    case "mcpfence/test/sampling":
      emitSampling();
      break;
    case "mcpfence/test/sampling_batch":
      emitBatch();
      break;
    case "mcpfence/test/nested_batch":
      emitNestedBatch();
      break;
    case "mcpfence/test/custom_request":
      emitCustom();
      break;
    case "mcpfence/test/ignore_sigterm":
      process.on("SIGTERM", () => {
        /* ignore: keep running until SIGKILL */
      });
      note("ignoring sigterm");
      break;
    case "mcpfence/test/garbage":
      process.stdout.write("NOT_JSON_<<<garbage>>>\n");
      break;
    case "mcpfence/test/exit":
      process.exit(typeof msg.params?.code === "number" ? msg.params.code : 0);
      break;
    default:
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${msg.method}` } });
  }
}

const reader = Bun.stdin.stream().getReader();
const decoder = new TextDecoder();
let buf = "";
while (true) {
  const { done, value } = await reader.read();
  if (done) break;
  buf += decoder.decode(value, { stream: true });
  let idx: number;
  while ((idx = buf.indexOf("\n")) !== -1) {
    let line = buf.slice(0, idx);
    buf = buf.slice(idx + 1);
    if (line.endsWith("\r")) line = line.slice(0, -1);
    void handleLine(line);
  }
}
