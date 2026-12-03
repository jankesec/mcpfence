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

// The result of classifying one inbound line: which lines to write onward to
// the wrapped server (toChild) and which to write back to the client
// (toClient). For a client->server line, refusals are responses to the client;
// for a server->client line, denials are responses to the server.
interface LineAction {
  toChild: string[];
  toClient: string[];
}

type ClientElemAction =
  | { kind: "forward" }
  | { kind: "refuse"; response: string }
  | { kind: "drop" }; // id-less tools/call: refuse without responding

type ServerElemAction = { kind: "forward" } | { kind: "deny"; response: string };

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

  // Stop the wrapped server when the proxy itself is signalled, so no orphan
  // survives a SIGINT/SIGTERM to the proxy.
  const onSignal = (): void => {
    try {
      child.kill();
    } catch {
      /* already gone */
    }
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  const stderrLoop = (async () => {
    for await (const line of readLines(child.stderr)) {
      process.stderr.write(line + "\n");
    }
  })();

  const stdoutLoop = (async () => {
    for await (const line of readLines(child.stdout)) {
      const action = classifyServerLine(line, opts.policy);
      for (const l of action.toClient) process.stdout.write(l + "\n");
      for (const l of action.toChild) await writeChild(child, l);
    }
  })();

  const clientLoop = (async () => {
    for await (const line of readClientLines(exited)) {
      const action = classifyClientLine(line, opts.policy);
      for (const l of action.toChild) await writeChild(child, l);
      for (const l of action.toClient) process.stdout.write(l + "\n");
    }
  })();

  await clientLoop;

  try {
    child.stdin.end();
  } catch {
    /* already closed */
  }

  const code = await waitForChild(child, exited);

  // Drain both forwarder loops to completion. The child has already exited, so
  // its stdout/stderr pipes are closed and these loops terminate on their own;
  // awaiting them (rather than racing a fixed sleep) guarantees a large final
  // result is fully forwarded before we hand control back to the CLI.
  await Promise.allSettled([stderrLoop, stdoutLoop]);

  process.removeListener("SIGINT", onSignal);
  process.removeListener("SIGTERM", onSignal);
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

function classifyClientLine(line: string, policy: Policy | null): LineAction {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return { toChild: [line], toClient: [] }; // not JSON: pass through
  }

  if (Array.isArray(msg)) {
    // JSON-RPC batch: apply policy per element, forward only allowed elements,
    // refuse each refused element with its own id.
    const allowed: unknown[] = [];
    const responses: string[] = [];
    for (const elem of msg) {
      const action = classifyClientElem(elem, policy);
      if (action.kind === "refuse") responses.push(action.response);
      else if (action.kind === "forward") allowed.push(elem);
      // "drop": neither forwarded nor answered
    }
    const toChild = allowed.length === msg.length ? [line] : allowed.length === 0 ? [] : [JSON.stringify(allowed)];
    return { toChild, toClient: responses };
  }

  const action = classifyClientElem(msg, policy);
  if (action.kind === "refuse") return { toChild: [], toClient: [action.response] };
  if (action.kind === "drop") return { toChild: [], toClient: [] };
  return { toChild: [line], toClient: [] };
}

function classifyClientElem(elem: unknown, policy: Policy | null): ClientElemAction {
  if (elem === null || typeof elem !== "object" || Array.isArray(elem)) return { kind: "forward" };
  const m = elem as Record<string, unknown>;
  if (typeof m.method !== "string") return { kind: "forward" }; // response
  if (m.id === undefined) {
    // Notification. An id-less tools/call is refused (no response is possible).
    if (m.method === "tools/call") return { kind: "drop" };
    return { kind: "forward" };
  }
  if (m.method !== "tools/call") return { kind: "forward" };

  const params = (m.params ?? {}) as Record<string, unknown>;
  const name = params.name;

  if (policy === null) {
    return {
      kind: "refuse",
      response: refusal(m.id, CODE_NO_POLICY, "mcpfence: no policy file loaded; every tools/call is refused"),
    };
  }
  if (typeof name !== "string" || name.length === 0) {
    return {
      kind: "refuse",
      response: refusal(m.id, CODE_TOOL_NOT_ALLOWED, "mcpfence: tools/call is missing a tool name"),
    };
  }
  const entry = policy.tools[name];
  if (entry === undefined) {
    return {
      kind: "refuse",
      response: refusal(m.id, CODE_TOOL_NOT_ALLOWED, `mcpfence: tool "${name}" is not allowed by policy`),
    };
  }

  if (entry.hosts === undefined) {
    // Deny by default: a tool without a hosts allowlist must not receive any
    // URL-shaped argument.
    const shaped = firstUrlShapedHost(params.arguments);
    if (shaped !== null) {
      return {
        kind: "refuse",
        response: refusal(
          m.id,
          CODE_HOST_NOT_ALLOWED,
          `mcpfence: tool "${name}" has no hosts allowlist but an argument references host "${shaped}"`,
        ),
      };
    }
    return { kind: "forward" };
  }

  const offList = firstOffListHost(params.arguments, entry.hosts);
  if (offList !== null) {
    return {
      kind: "refuse",
      response: refusal(
        m.id,
        CODE_HOST_NOT_ALLOWED,
        `mcpfence: tool "${name}" arguments reference host "${offList}" which is outside its allowlist`,
      ),
    };
  }
  return { kind: "forward" };
}

function classifyServerLine(line: string, policy: Policy | null): LineAction {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return { toChild: [], toClient: [line] }; // not JSON: pass through
  }

  if (Array.isArray(msg)) {
    const allowed: unknown[] = [];
    const denials: string[] = [];
    for (const elem of msg) {
      const action = classifyServerElem(elem, policy);
      if (action.kind === "deny") denials.push(action.response);
      else allowed.push(elem);
    }
    const toClient = allowed.length === msg.length ? [line] : allowed.length === 0 ? [] : [JSON.stringify(allowed)];
    return { toChild: denials, toClient };
  }

  const action = classifyServerElem(msg, policy);
  if (action.kind === "deny") return { toChild: [action.response], toClient: [] };
  return { toChild: [], toClient: [line] };
}

function classifyServerElem(elem: unknown, policy: Policy | null): ServerElemAction {
  if (elem === null || typeof elem !== "object" || Array.isArray(elem)) return { kind: "forward" };
  const m = elem as Record<string, unknown>;
  if (typeof m.method !== "string") return { kind: "forward" }; // response
  if (m.id === undefined) return { kind: "forward" }; // notification

  if (isServerRequestAllowed(m.method, policy)) return { kind: "forward" };
  return {
    kind: "deny",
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
      // Any other server->client request is denied by default.
      return false;
  }
}

// ---------------------------------------------------------------------------
// Host filtering. A string is "URL-shaped" when it names a host in one of:
//   scheme://host[:port][/path]   any scheme (http, https, ftp, ssh, ...)
//   //host[:port][/path]          protocol-relative
//   host[:port][/path]            bare host (dotted name, IP, or localhost)
// Anything else — a plain word, a sentence with spaces, a file path — is not
// URL-shaped and is not host-filtered. Malformed ports and non-http schemes
// are still URL-shaped: the host is what we check, not the validity of the URL.
// ---------------------------------------------------------------------------

function urlShapedHosts(args: unknown): string[] {
  const strings: string[] = [];
  collectStrings(args, strings);
  const hosts: string[] = [];
  for (const s of strings) {
    const h = hostOfUrlShaped(s);
    if (h !== null) hosts.push(h);
  }
  return hosts;
}

function firstUrlShapedHost(args: unknown): string | null {
  const hosts = urlShapedHosts(args);
  return hosts.length > 0 ? hosts[0]! : null;
}

function firstOffListHost(args: unknown, entries: string[]): string | null {
  for (const h of urlShapedHosts(args)) {
    if (!hostAllowed(h, entries)) return h;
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

function hostOfUrlShaped(s: string): string | null {
  const t = s.trim();
  if (!t) return null;

  const scheme = /^[a-zA-Z][a-zA-Z0-9+.\-]*:/.exec(t);
  if (scheme) {
    const rest = t.slice(scheme[0].length);
    if (!rest.startsWith("//")) return null; // mailto:, data:, javascript: — no host authority
    return hostFromAuthority(rest.slice(2));
  }

  if (t.startsWith("//")) return hostFromAuthority(t.slice(2));

  return bareHost(t);
}

function hostFromAuthority(authority: string): string | null {
  let s = authority;
  const cut = s.search(/[/?#]/);
  if (cut !== -1) s = s.slice(0, cut);
  const at = s.lastIndexOf("@");
  if (at !== -1) s = s.slice(at + 1);

  let host = s;
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close === -1) return null;
    host = host.slice(1, close);
  } else {
    const colon = host.indexOf(":");
    if (colon !== -1) host = host.slice(0, colon);
  }
  if (!host) return null;
  return host.toLowerCase();
}

function bareHost(t: string): string | null {
  if (/\s/.test(t)) return null; // a sentence is not a bare host
  const m = /^([a-zA-Z0-9._-]+)(?::[0-9]+)?(?:[/?#].*)?$/.exec(t);
  if (!m) return null;
  const host = m[1]!;
  if (host === "") return null;
  const lower = host.toLowerCase();
  const isDotted = host.includes(".");
  const isIp = /^\d+(\.\d+){3}$/.test(host);
  if (!isDotted && lower !== "localhost" && !isIp) return null;
  return lower;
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

// Reads the client's stdin, yielding lines. A trailing line without a newline
// is flushed on clean EOF. When the wrapped server exits first, the reader is
// cancelled so the proxy can exit with the server's code rather than blocking
// on a still-open client stdin.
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
      if (!cancelled) {
        buf += decoder.decode();
        if (buf.length > 0) yield buf;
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
