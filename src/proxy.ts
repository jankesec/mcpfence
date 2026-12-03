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

interface LineAction {
  toChild: string[];
  toClient: string[];
}

type ClientElemAction =
  | { kind: "forward" }
  | { kind: "refuse"; response: string }
  | { kind: "drop" }; // id-less tools/call: refuse without responding

type ServerElemAction = { kind: "forward" } | { kind: "deny"; response: string };

interface BatchSlot {
  kind: "allowed" | "refused";
  id?: unknown; // for allowed slots, to match the server response
  response: unknown; // server response (allowed) or synthesized error (refused)
}

interface PendingBatch {
  slots: BatchSlot[];
  remaining: number;
  timer: ReturnType<typeof setTimeout>;
}

export interface ProxyOptions {
  policy: Policy | null;
  cmd: string[];
}

function refusal(id: unknown, code: number, message: string): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    // Unref so a losing race timer does not keep the event loop alive after
    // the proxy has finished (the child process itself still keeps it alive
    // while we are waiting for it).
    if (typeof t.unref === "function") t.unref();
  });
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

  // Batch-response assembly state (client->server batches).
  let batchSeq = 0;
  const pendingBatches = new Map<number, PendingBatch>();
  const idToBatchSlot = new Map<string, { batch: number; slot: number }>();
  const batchTimeoutMs = opts.policy?.batchTimeoutMs ?? 30000;

  // Signal handling: forward the signal to the child, and if it has not exited
  // within 1s, SIGKILL it; the proxy then exits with the signal's code (143/130)
  // within 2s even when the child ignores the signal.
  let signalCode: number | null = null;
  const onSignal = (signal: "SIGINT" | "SIGTERM", code: number): void => {
    if (signalCode !== null) return;
    signalCode = code;
    try {
      child.kill(signal);
    } catch {
      /* ignore */
    }
    setTimeout(() => {
      try {
        child.kill(9);
      } catch {
        /* ignore */
      }
    }, 1000);
  };
  const onSigint = (): void => onSignal("SIGINT", 130);
  const onSigterm = (): void => onSignal("SIGTERM", 143);
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);

  const stderrLoop = (async () => {
    for await (const line of readLines(child.stderr)) {
      process.stderr.write(line + "\n");
    }
  })();

  const stdoutLoop = (async () => {
    for await (const line of readLines(child.stdout)) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        parsed = undefined;
      }
      // Intercept a single response that belongs to an in-flight batch.
      if (parsed !== undefined && parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) && isResponse(parsed as Record<string, unknown>)) {
        const loc = idToBatchSlot.get(idKey((parsed as Record<string, unknown>).id));
        if (loc !== undefined) {
          recordBatchResponse(loc, parsed);
          continue;
        }
      }
      const action = classifyServerLine(line, opts.policy);
      for (const l of action.toClient) process.stdout.write(l + "\n");
      for (const l of action.toChild) await writeChild(child, l);
    }
  })();

  const clientLoop = (async () => {
    for await (const line of readClientLines(exited)) {
      let msg: unknown;
      try {
        msg = JSON.parse(line);
      } catch {
        await writeChild(child, line); // not JSON: pass through
        continue;
      }
      if (Array.isArray(msg)) {
        await handleClientBatch(msg, opts.policy);
        continue;
      }
      const action = classifyClientElem(msg, opts.policy);
      if (action.kind === "forward") await writeChild(child, line);
      else if (action.kind === "refuse") process.stdout.write(action.response + "\n");
      // "drop": refused id-less tools/call, no response
    }
  })();

  function recordBatchResponse(loc: { batch: number; slot: number }, response: unknown): void {
    const pb = pendingBatches.get(loc.batch);
    if (!pb) return;
    pb.slots[loc.slot].response = response;
    pb.remaining--;
    if (pb.remaining === 0) {
      clearTimeout(pb.timer);
      process.stdout.write(JSON.stringify(pb.slots.map((s) => s.response)) + "\n");
      pendingBatches.delete(loc.batch);
      for (const [k, v] of idToBatchSlot) {
        if (v.batch === loc.batch) idToBatchSlot.delete(k);
      }
    }
  }

  function finishBatch(batch: number): void {
    const pb = pendingBatches.get(batch);
    if (!pb) return;
    // Fill still-pending allowed slots with a timeout error so a stalled server
    // can never hide a refusal.
    for (const slot of pb.slots) {
      if (slot.kind === "allowed" && slot.response === null) {
        slot.response = {
          jsonrpc: "2.0",
          id: slot.id,
          error: { code: -32005, message: "mcpfence: timeout waiting for server response" },
        };
      }
    }
    pendingBatches.delete(batch);
    for (const [k, v] of idToBatchSlot) {
      if (v.batch === batch) idToBatchSlot.delete(k);
    }
    process.stdout.write(JSON.stringify(pb.slots.map((s) => s.response)) + "\n");
  }

  async function handleClientBatch(arr: unknown[], policy: Policy | null): Promise<void> {
    const slots: BatchSlot[] = [];
    let remaining = 0;
    for (const elem of arr) {
      const action = classifyClientElem(elem, policy);
      if (action.kind === "refuse") {
        slots.push({ kind: "refused", response: JSON.parse(action.response) });
      } else if (action.kind === "forward" && isRequest(elem)) {
        slots.push({ kind: "allowed", id: (elem as Record<string, unknown>).id, response: null });
        remaining++;
      }
    }

    if (remaining > 0) {
      const batch = ++batchSeq;
      const timer = setTimeout(() => finishBatch(batch), batchTimeoutMs);
      pendingBatches.set(batch, { slots, remaining, timer });
      for (let si = 0; si < slots.length; si++) {
        const slot = slots[si];
        if (slot.kind === "allowed") idToBatchSlot.set(idKey(slot.id), { batch, slot: si });
      }
    }

    // Forward non-refused, non-dropped elements individually.
    for (const elem of arr) {
      const action = classifyClientElem(elem, policy);
      if (action.kind === "forward") await writeChild(child, JSON.stringify(elem));
    }

    // If nothing needs a server round-trip (no allowed requests), the batch
    // response is just the synthesized refusals.
    if (remaining === 0 && slots.length > 0) {
      process.stdout.write(JSON.stringify(slots.map((s) => s.response)) + "\n");
    }
  }

  await clientLoop;

  try {
    child.stdin.end();
  } catch {
    /* already closed */
  }

  let code: number;
  if (signalCode !== null) {
    // Signal received: the child is being torn down; bound the wait so the
    // proxy exits within 2s even if the child ignores the signal.
    await Promise.race([exited, sleep(1500)]).catch(() => 0);
    code = signalCode;
  } else {
    code = await waitForChild(child, exited);
  }

  // Drain both forwarder loops to completion (the child has exited, so its
  // pipes are closed and these loops terminate on their own), guaranteeing a
  // large final result is fully forwarded before we return.
  await Promise.allSettled([stderrLoop, stdoutLoop]);

  process.removeListener("SIGINT", onSigint);
  process.removeListener("SIGTERM", onSigterm);

  // Drop any pending batch timers so the process can exit naturally (they would
  // otherwise keep the event loop alive until the timeout).
  for (const pb of pendingBatches.values()) clearTimeout(pb.timer);
  pendingBatches.clear();
  idToBatchSlot.clear();
  void childExited;

  return code;
}

function isRequest(m: unknown): boolean {
  return (
    m !== null &&
    typeof m === "object" &&
    !Array.isArray(m) &&
    typeof (m as Record<string, unknown>).method === "string" &&
    (m as Record<string, unknown>).id !== undefined
  );
}

function isResponse(m: Record<string, unknown>): boolean {
  return typeof m.method !== "string" && m.id !== undefined;
}

function idKey(id: unknown): string {
  return typeof id === "number" ? `n:${id}` : `s:${String(id)}`;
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

  // Host filtering applies only to the tool's declared urlArgs. A tool without
  // urlArgs never has an argument treated as a host.
  if (entry.urlArgs !== undefined && entry.hosts !== undefined) {
    const violation = urlArgsViolation(params.arguments, entry.urlArgs, entry.hosts);
    if (violation !== null) {
      return {
        kind: "refuse",
        response: refusal(m.id, CODE_HOST_NOT_ALLOWED, `mcpfence: tool "${name}" ${violation}`),
      };
    }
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
// Host filtering. A declared urlArgs key makes every value under that key a
// URL: each value is parsed with the runtime's own `new URL`. A value that
// fails to parse is refused (fail closed) rather than treated as "not a URL";
// a value that parses must resolve to a host in the tool's hosts allowlist.
// There is no string sniffing, bare-host heuristic, or scheme regex — the
// fence and the consumer of the URL share the exact same parser.
// ---------------------------------------------------------------------------

function urlArgsViolation(args: unknown, urlArgs: string[], hosts: string[]): string | null {
  // A missing `arguments` means no URL was passed; a non-object or array
  // `arguments` is refused outright.
  if (args === undefined) return null;
  if (args === null || typeof args !== "object" || Array.isArray(args)) {
    return `arguments must be an object when urlArgs are declared`;
  }
  const a = args as Record<string, unknown>;
  for (const key of urlArgs) {
    if (!(key in a)) continue; // missing key: no URL passed, allowed
    const v = a[key];
    if (typeof v !== "string") {
      return `argument "${key}" must be a string (got ${describeType(v)})`;
    }
    let host: string;
    try {
      host = new URL(v).hostname;
    } catch {
      return `argument "${key}" is not a parseable URL`;
    }
    if (!hostAllowed(host, hosts)) {
      return host
        ? `argument "${key}" references host "${host}" which is outside its allowlist`
        : `argument "${key}" has no host matching the allowlist`;
    }
  }
  return null;
}

function describeType(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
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
      reader.cancel().catch(() => {
        /* the stream may already be closed */
      });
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
