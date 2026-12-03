import type { Subprocess, FileSink } from "bun";
import type { Policy } from "./policy";

type Child = Subprocess & {
  stdin: FileSink;
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
};

const CODE_TOOL_NOT_ALLOWED = -32001;
const CODE_HOST_NOT_ALLOWED = -32002;
const CODE_SERVER_REQUEST_DENIED = -32003;
const CODE_NO_POLICY = -32004;

type ClientAction = { type: "forward" } | { type: "refuse"; response: string };
type ServerAction = { type: "forward" } | { type: "deny"; response: string };

export interface ProxyOptions {
  policy: Policy | null;
  cmd: string[];
}

function refusal(id: unknown, code: number, message: string): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runProxy(opts: ProxyOptions): Promise<number> {
  let child: Child;
  try {
    child = Bun.spawn(opts.cmd, { stdin: "pipe", stdout: "pipe", stderr: "pipe" }) as Child;
  } catch (err) {
    throw new Error(`cannot spawn ${opts.cmd[0]}: ${(err as Error).message}`);
  }

  process.stderr.write("mcpfence: fenced\n");

  let childExited = false;
  const exited: Promise<number> = child.exited.then((code) => {
    childExited = true;
    return code;
  });

  const stderrLoop = (async () => {
    for await (const line of readLines(child.stderr)) {
      process.stderr.write(line + "\n");
    }
  })();

  const stdoutLoop = (async () => {
    for await (const line of readLines(child.stdout)) {
      const action = classifyServerLine(line, opts.policy);
      if (action.type === "forward") {
        process.stdout.write(line + "\n");
      } else {
        await writeChild(child, action.response);
      }
    }
  })();

  const clientLoop = (async () => {
    for await (const line of readClientLines(exited)) {
      const action = classifyClientLine(line, opts.policy);
      if (action.type === "forward") {
        await writeChild(child, line);
      } else {
        process.stdout.write(action.response + "\n");
      }
    }
  })();

  await clientLoop;

  try {
    child.stdin.end();
  } catch {
    /* already closed */
  }

  const code = await waitForChild(child, exited);

  // Let the forwarder loops drain whatever already reached the OS pipe before
  // we hand control back to the CLI (which exits immediately).
  await Promise.race([Promise.allSettled([stderrLoop, stdoutLoop]), sleep(50)]);
  void childExited;

  return code;
}

async function writeChild(child: Child, line: string): Promise<void> {
  try {
    child.stdin.write(line + "\n");
    await child.stdin.flush();
  } catch {
    /* child stdin already closed */
  }
}

async function waitForChild(child: Child, exited: Promise<number>): Promise<number> {
  const graceMs = 1000;

  const first = await Promise.race([
    exited.then((code) => ({ kind: "exit" as const, code })),
    sleep(graceMs).then(() => ({ kind: "timeout" as const })),
  ]);
  if (first.kind === "exit") return first.code;

  try {
    child.kill();
  } catch {
    /* ignore */
  }
  const second = await Promise.race([
    exited.then((code) => ({ kind: "exit" as const, code })),
    sleep(2000).then(() => ({ kind: "timeout" as const })),
  ]);
  if (second.kind === "exit") return second.code;

  try {
    child.kill(9);
  } catch {
    /* ignore */
  }
  await exited.catch(() => 0);
  return 143;
}

function classifyClientLine(line: string, policy: Policy | null): ClientAction {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return { type: "forward" }; // not JSON: pass through
  }
  if (msg === null || typeof msg !== "object" || Array.isArray(msg)) return { type: "forward" };
  const m = msg as Record<string, unknown>;
  if (typeof m.method !== "string") return { type: "forward" }; // response
  if (m.id === undefined) return { type: "forward" }; // notification
  if (m.method !== "tools/call") return { type: "forward" }; // other request

  const params = (m.params ?? {}) as Record<string, unknown>;
  const name = params.name;

  if (policy === null) {
    return {
      type: "refuse",
      response: refusal(m.id, CODE_NO_POLICY, "mcpfence: no policy file loaded; every tools/call is refused"),
    };
  }
  if (typeof name !== "string" || name.length === 0) {
    return {
      type: "refuse",
      response: refusal(m.id, CODE_TOOL_NOT_ALLOWED, "mcpfence: tools/call is missing a tool name"),
    };
  }
  const entry = policy.tools[name];
  if (entry === undefined) {
    return {
      type: "refuse",
      response: refusal(m.id, CODE_TOOL_NOT_ALLOWED, `mcpfence: tool "${name}" is not allowed by policy`),
    };
  }
  if (entry.hosts !== undefined) {
    const offList = firstOffListHost(params.arguments, entry.hosts);
    if (offList !== null) {
      return {
        type: "refuse",
        response: refusal(
          m.id,
          CODE_HOST_NOT_ALLOWED,
          `mcpfence: tool "${name}" arguments reference host "${offList}" which is outside its allowlist`,
        ),
      };
    }
  }
  return { type: "forward" };
}

function classifyServerLine(line: string, policy: Policy | null): ServerAction {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return { type: "forward" };
  }
  if (msg === null || typeof msg !== "object" || Array.isArray(msg)) return { type: "forward" };
  const m = msg as Record<string, unknown>;
  if (typeof m.method !== "string") return { type: "forward" }; // response
  if (m.id === undefined) return { type: "forward" }; // notification

  if (isServerRequestAllowed(m.method, policy)) return { type: "forward" };
  return {
    type: "deny",
    response: refusal(
      m.id,
      CODE_SERVER_REQUEST_DENIED,
      `mcpfence: server->client request "${m.method}" is denied by policy`,
    ),
  };
}

function isServerRequestAllowed(method: string, policy: Policy | null): boolean {
  if (policy === null) return false;
  switch (method) {
    case "sampling/createMessage":
      return policy.requests["sampling/createMessage"] === true;
    case "elicitation/create":
      return policy.requests.elicitation === true;
    case "roots/list":
      return policy.requests.roots === true;
    default:
      // Only the three MCP server->client request methods are gated; unknown
      // methods pass through so future MCP extensions are not blocked.
      return true;
  }
}

function firstOffListHost(args: unknown, hosts: string[]): string | null {
  const strings: string[] = [];
  collectStrings(args, strings);
  for (const s of strings) {
    const host = absoluteHttpHost(s);
    if (host !== null && !hostAllowed(host, hosts)) return host;
  }
  return null;
}

function collectStrings(v: unknown, out: string[]): void {
  if (typeof v === "string") {
    out.push(v);
    return;
  }
  if (Array.isArray(v)) {
    for (const e of v) collectStrings(e, out);
    return;
  }
  if (v !== null && typeof v === "object") {
    for (const e of Object.values(v as Record<string, unknown>)) collectStrings(e, out);
  }
}

function absoluteHttpHost(s: string): string | null {
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (!url.hostname) return null;
  return url.hostname.toLowerCase();
}

function hostAllowed(host: string, entries: string[]): boolean {
  for (const entry of entries) {
    if (hostMatches(host, entry)) return true;
  }
  return false;
}

function hostMatches(host: string, entry: string): boolean {
  const e = entry.trim().toLowerCase();
  if (e.startsWith("*.")) {
    const suffix = e.slice(2);
    if (host === suffix) return false; // *.example.com does not match example.com
    if (!host.endsWith("." + suffix)) return false;
    const prefix = host.slice(0, host.length - suffix.length - 1);
    return prefix.length > 0 && !prefix.includes("."); // exactly one label
  }
  return host === e;
}

async function* readLines(stream: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let idx: number;
      while ((idx = buf.indexOf("\n")) !== -1) {
        let line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        yield line;
      }
    }
    buf += decoder.decode();
    if (buf.length > 0) yield buf;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }
}

// Reads the client's stdin, yielding lines. When the wrapped server exits
// first, the reader is cancelled so the proxy can exit with the server's code
// rather than blocking on a still-open client stdin.
function readClientLines(onExit: Promise<number>): AsyncGenerator<string> {
  const reader = Bun.stdin.stream().getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let cancelled = false;
  onExit.then(() => {
    cancelled = true;
    try {
      reader.cancel();
    } catch {
      /* ignore */
    }
  });
  return (async function* () {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done || cancelled) break;
        buf += decoder.decode(value, { stream: true });
        let idx: number;
        while ((idx = buf.indexOf("\n")) !== -1) {
          let line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          if (line.endsWith("\r")) line = line.slice(0, -1);
          yield line;
        }
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        /* ignore */
      }
    }
  })();
}
