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
let pendingSampling: { id: string } | null = null;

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
  pendingSampling = { id };
  send({ jsonrpc: "2.0", id, method: "sampling/createMessage", params: { messages: [], maxTokens: 16 } });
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
  if (msg === null || typeof msg !== "object") return;
  if (typeof msg.method !== "string") {
    // A response to one of our requests (e.g. sampling).
    if (pendingSampling && msg.id !== undefined && msg.id === pendingSampling.id) {
      if (msg.error !== undefined) note("sampling denied");
      else note("sampling allowed");
      pendingSampling = null;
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
