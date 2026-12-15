import type { Subprocess, FileSink } from "bun";
import { basename } from "node:path";
import { AuditLog } from "./audit";
import { emptyPolicy, type Policy } from "./policy";
import { Scanner, type Match } from "./scanner";
import { loadPatternFile } from "./signatures";
import { refuseForKeys } from "./jsonguard";

type Child = Subprocess & {
  stdin: FileSink;
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
};

const CODE_TOOL_NOT_ALLOWED = -32001;
const CODE_HOST_NOT_ALLOWED = -32002;
const CODE_SERVER_REQUEST_DENIED = -32003;
const CODE_NO_POLICY = -32004;
const CODE_INJECTION_BLOCKED = -32006; // -32005 is the batch timeout
const CODE_INTERNAL = -32007; // an internal failure: the fence fails closed

// A message above this size is never forwarded or scanned (ISC-46): it is
// replaced by a structured error. Default 64 MiB, above the 32 MiB result the
// transport must deliver in full (ISC-62). The env var exists for operators and tests.
function maxMessageBytes(): number {
  const n = Number(process.env.MCPFENCE_MAX_MESSAGE_BYTES);
  return Number.isFinite(n) && n > 0 ? n : 64 * 1024 * 1024;
}

interface ScanContext {
  scanner: Scanner;
  modes: Policy["modes"];
}

interface LineAction {
  toChild: string[];
  toClient: string[];
  malformed: boolean;
  deniedMethods: (string | null)[];
}

type ClientElemAction =
  | { kind: "forward"; matches?: Match[] } // matches set: observe-mode flag
  | { kind: "refuse"; response: string; matches?: Match[]; failureClass?: string }
  | { kind: "drop" }; // id-less tools/call: refuse without responding

type ServerElemAction = { kind: "forward" } | { kind: "deny"; response: string; method: string };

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
  // The scanner is built before the server is spawned: a pattern file that does
  // not load refuses to start (fail closed) instead of running with fewer rules.
  let userSignatures: ReturnType<typeof loadPatternFile>["signatures"] = [];
  if (opts.policy?.patternFile !== undefined) {
    const loaded = loadPatternFile(opts.policy.patternFile);
    if (loaded.defects.length > 0) {
      throw new Error(
        `cannot load pattern file: ${loaded.defects.map((d) => `${d.path}: ${d.message}`).join("; ")}`,
      );
    }
    userSignatures = loaded.signatures;
  }
  const scan: ScanContext = {
    scanner: new Scanner(userSignatures),
    modes: opts.policy?.modes ?? emptyPolicy().modes,
  };

  let child: Child;
  try {
    child = Bun.spawn(opts.cmd, { stdin: "pipe", stdout: "pipe", stderr: "pipe" }) as Child;
  } catch (err) {
    throw new Error(`cannot spawn ${opts.cmd[0]}: ${(err as Error).message}`);
  }

  const serverName = serverIdentity(opts.cmd);
  const audit = new AuditLog({
    path: opts.policy?.log.path,
    maxBytes: opts.policy?.log.maxBytes,
    fullContent: opts.policy?.log.fullContent,
    redactKeys: opts.policy?.log.redactKeys,
  });

  // The log is the product's proof, but a log failure must never take the
  // fence down: say it on stderr and keep fenced traffic flowing.
  const logRow = (fields: Parameters<AuditLog["append"]>[0]): void => {
    try {
      audit.append(fields);
    } catch (err) {
      process.stderr.write(`mcpfence: log write failed: ${(err as Error).message}\n`);
    }
  };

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

  // Classification must never throw content through: an internal failure on the
  // client side refuses the call with a structured error (ISC-46) and the
  // refusal's log row carries the failure class (ISC-50).
  const classifyClientSafe = (elem: unknown): ClientElemAction => {
    try {
      return classifyClientElem(elem, opts.policy, scan);
    } catch (err) {
      const id = elem !== null && typeof elem === "object" && !Array.isArray(elem) ? (elem as Record<string, unknown>).id : undefined;
      if (id === undefined) return { kind: "drop" };
      return {
        kind: "refuse",
        response: refusal(id, CODE_INTERNAL, "mcpfence: internal error; call refused (failed closed)"),
        failureClass: "scanner-exception",
      };
    }
  };

  // Server side: a response that cannot be checked is withheld and replaced by
  // a structured error; the row records why. Returns null for an id-less message
  // (nothing to answer), which is dropped rather than forwarded unchecked.
  const failClosedServer = (rawLine: string, failureClass: string, id: unknown, reason: string): string | null => {
    logRow({
      server: serverName,
      tool: null,
      method: null,
      direction: "server->client",
      verdict: "blocked",
      latencyMs: 0,
      payload: rawLine.length > 4096 ? rawLine.slice(0, 4096) : rawLine,
      reason,
      failureClass,
    });
    if (id === undefined) return null;
    return JSON.stringify({ jsonrpc: "2.0", id, error: { code: CODE_INTERNAL, message: `mcpfence: internal error (${failureClass}); response withheld` } });
  };

  // Remember which method each in-flight request id asked for, so a response is
  // scanned by what it answers (tools/list vs anything else), not by its shape.
  const methodById = new Map<string, string>();
  const noteRequest = (elem: unknown): void => {
    if (elem === null || typeof elem !== "object" || Array.isArray(elem)) return;
    const m = elem as Record<string, unknown>;
    if (typeof m.method === "string" && m.id !== undefined) methodById.set(idKey(m.id), m.method);
  };

  const stdoutLoop = (async () => {
    for await (const rawLine of readLines(child.stdout)) {
      let line = rawLine;
      if (line.trim().length === 0) continue; // a blank line carries nothing to forward
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        // Output the fence cannot parse is output it cannot scan: dropped and
        // logged, never forwarded (ISC-10).
        failClosedServer(line, "unparseable-output", undefined, "malformed JSON from server dropped");
        continue;
      }

      // Duplicate keys: the fence read the last value, the client may read the
      // first. Withheld rather than guessed at (ISC-10).
      if (refuseForKeys(line)) {
        const id =
          parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>).id : undefined;
        const replacement = failClosedServer(line, "duplicate-keys", id, "server message with duplicate keys withheld");
        if (replacement !== null) process.stdout.write(replacement + "\n");
        continue;
      }

      // A message above the size cap is never forwarded or scanned (ISC-46).
      if (line.length > maxMessageBytes()) {
        const id =
          parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>).id : undefined;
        const replacement = failClosedServer(line, "result-too-large", id, `message of ${line.length} bytes is above the size cap`);
        if (replacement !== null) process.stdout.write(replacement + "\n");
        continue;
      }

      // Scan what travels toward the client (ISC-19, 20): tool definitions,
      // results and any other response body. The line is rewritten only when a
      // block or redaction changed it; otherwise the original bytes pass. If the
      // scan itself fails, nothing is forwarded (ISC-46).
      if (parsed !== undefined && parsed !== null && typeof parsed === "object") {
        try {
          if (Array.isArray(parsed)) {
            let changed = false;
            const mapped = parsed.map((e) => {
              if (e === null || typeof e !== "object" || Array.isArray(e) || !isResponse(e as Record<string, unknown>)) return e;
              const s2 = scanResponse(e as Record<string, unknown>, line);
              if (s2 !== e) changed = true;
              return s2;
            });
            if (changed) {
              parsed = mapped;
              line = JSON.stringify(mapped);
            }
          } else if (isResponse(parsed as Record<string, unknown>)) {
            const s2 = scanResponse(parsed as Record<string, unknown>, line);
            if (s2 !== parsed) {
              parsed = s2;
              line = JSON.stringify(s2);
            }
          }
        } catch (err) {
          const id =
            !Array.isArray(parsed) ? (parsed as Record<string, unknown>).id : undefined;
          const replacement = failClosedServer(line, "scanner-exception", id, `scanner failed: ${(err as Error).message}`);
          if (replacement === null) continue;
          line = replacement;
          parsed = JSON.parse(replacement);
        }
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
      if (action.malformed) {
        logRow({
          server: serverName,
          tool: null,
          method: null,
          direction: "server->client",
          verdict: "passthrough",
          latencyMs: 0,
          payload: line,
          reason: "malformed JSON from server",
          raw: line,
        });
      }
      for (const method of action.deniedMethods) {
        logRow({
          server: serverName,
          tool: null,
          method,
          direction: "server->client",
          verdict: "blocked",
          latencyMs: 0,
          payload: line,
          reason:
            method === null
              ? "nested batch element refused"
              : `server->client request "${method}" is denied by policy`,
          raw: line,
        });
      }
      for (const l of action.toClient) process.stdout.write(l + "\n");
      for (const l of action.toChild) await writeChild(child, l);
    }
  })();

  const clientLoop = (async () => {
    for await (const line of readClientLines(exited)) {
      if (line.trim().length === 0) continue; // a blank line carries nothing to forward
      const t0 = performance.now();
      let msg: unknown;
      // A line the fence cannot parse is a line it cannot classify, so it is
      // never forwarded: a more lenient server parser could read it as a call
      // the policy would have refused (ISC-10). Same for duplicate keys, which
      // JSON.parse and a server may resolve differently (ISC-10).
      let refusalClass: string | null = null;
      try {
        msg = JSON.parse(line);
        if (refuseForKeys(line)) refusalClass = "duplicate-keys";
      } catch {
        refusalClass = "unparseable-input";
      }
      if (refusalClass !== null) {
        const unparseable = refusalClass === "unparseable-input";
        process.stdout.write(
          refusal(null, unparseable ? -32700 : -32600, unparseable ? "mcpfence: unparseable input refused" : "mcpfence: message with duplicate keys refused") + "\n",
        );
        logRow({
          server: serverName,
          tool: null,
          method: null,
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload: line,
          reason: unparseable ? "malformed JSON from client refused" : "duplicate keys in client message refused",
          raw: line,
          failureClass: refusalClass,
        });
        continue;
      }
      if (Array.isArray(msg)) {
        await handleClientBatch(msg);
        continue;
      }
      noteRequest(msg);
      const action = classifyClientSafe(msg);
      if (action.kind === "forward") {
        await writeChild(child, line);
        if (methodOf(msg) === "tools/call") {
          logRow({
            server: serverName,
            tool: toolName(msg),
            method: "tools/call",
            direction: "client->server",
            verdict: action.matches !== undefined ? "flagged" : "allowed",
            latencyMs: performance.now() - t0,
            payload: line,
            raw: line,
            reason: action.matches !== undefined ? `known payload class in arguments (observe mode): ${action.matches.map((m) => m.signatureId).join(", ")}` : undefined,
            matches: action.matches,
          });
        }
      } else if (action.kind === "refuse") {
        process.stdout.write(action.response + "\n");
        logRow({
          server: serverName,
          tool: toolName(msg),
          method: methodOf(msg),
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload: line,
          reason: refusalReason(action.response),
          raw: line,
          matches: action.matches,
          failureClass: action.failureClass,
        });
      } else {
        // id-less tools/call: refused without a response
        logRow({
          server: serverName,
          tool: toolName(msg),
          method: "tools/call",
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload: line,
          reason: "id-less tools/call refused; no response is possible",
          raw: line,
        });
      }
    }
  })();

  // Scan one server response. A tools/list answer has its tool definitions
  // checked under the descriptions mode; every other byte of the response
  // (the rest of a tools/list result, any other result, and error bodies) is
  // checked under the results mode. Returns the same object when nothing
  // changed so the caller can keep the original bytes.
  function scanResponse(resp: Record<string, unknown>, rawLine: string): Record<string, unknown> {
    const key = resp.id === undefined ? undefined : idKey(resp.id);
    const method = key === undefined ? undefined : methodById.get(key);
    if (key !== undefined) methodById.delete(key);

    const result = resp.result;
    let out = resp;
    let rest: unknown = result !== undefined ? result : resp.error;

    const isList =
      result !== null &&
      typeof result === "object" &&
      !Array.isArray(result) &&
      Array.isArray((result as Record<string, unknown>).tools) &&
      (method === "tools/list" || method === undefined);

    if (isList) {
      const r = result as Record<string, unknown>;
      const enforce = scan.modes.descriptions === "enforce";
      let changed = false;
      const tools = (r.tools as unknown[]).map((tool: unknown, i: number) => {
        const matches = scan.scanner.scanValue(tool);
        if (matches.length === 0) return tool;
        const ids = matches.map((m) => m.signatureId).join(", ");
        logRow({
          server: serverName,
          tool: toolName({ params: tool }),
          method: "tools/list",
          direction: "server->client",
          verdict: enforce ? "blocked" : "flagged",
          latencyMs: 0,
          payload: rawLine,
          reason: enforce
            ? `tool definition redacted, known payload class: ${ids}`
            : `known payload class in tool definition (observe mode): ${ids}`,
          raw: rawLine,
          matches,
        });
        if (!enforce) return tool;
        changed = true;
        return redactedTool(tool, i, scan.scanner);
      });
      if (changed) out = { ...resp, result: { ...r, tools } };
      const { tools: _tools, ...others } = r;
      rest = others;
    }

    if (rest === undefined || rest === null) return out;
    const matches = scan.scanner.scanValue(rest);
    if (matches.length === 0) return out;
    const ids = matches.map((m) => m.signatureId).join(", ");
    const enforce = scan.modes.results === "enforce";
    logRow({
      server: serverName,
      tool: null,
      method: method ?? null,
      direction: "server->client",
      verdict: enforce ? "blocked" : "flagged",
      latencyMs: 0,
      payload: rawLine,
      reason: enforce
        ? `response blocked, known payload class: ${ids}`
        : `known payload class in response (observe mode): ${ids}`,
      raw: rawLine,
      matches,
    });
    if (!enforce) return out;
    return {
      jsonrpc: "2.0",
      id: resp.id,
      error: { code: CODE_INJECTION_BLOCKED, message: `mcpfence: response blocked: known payload class ${ids}` },
    };
  }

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

  async function handleClientBatch(arr: unknown[]): Promise<void> {
    const slots: BatchSlot[] = [];
    let remaining = 0;
    for (const elem of arr) noteRequest(elem);
    for (const elem of arr) {
      if (Array.isArray(elem)) {
        // JSON-RPC has no nested batches. Refusing the element (fail closed)
        // is the only shape that cannot smuggle a call past the policy.
        slots.push({
          kind: "refused",
          response: {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "mcpfence: nested batches are not allowed; element refused" },
          },
        });
        continue;
      }
      const action = classifyClientSafe(elem);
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

    // Forward non-refused, non-dropped elements individually, and log the
    // decision for each tools/call element (one row per call, never per batch).
    for (const elem of arr) {
      const t0 = performance.now();
      const payload = JSON.stringify(elem);
      if (Array.isArray(elem)) {
        logRow({
          server: serverName,
          tool: null,
          method: null,
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload,
          reason: "nested batch element refused",
          raw: payload,
        });
        continue;
      }
      const action = classifyClientSafe(elem);
      if (action.kind === "forward") {
        await writeChild(child, payload);
        if (methodOf(elem) === "tools/call") {
          logRow({
            server: serverName,
            tool: toolName(elem),
            method: "tools/call",
            direction: "client->server",
            verdict: action.matches !== undefined ? "flagged" : "allowed",
            latencyMs: performance.now() - t0,
            payload,
            raw: payload,
            reason: action.matches !== undefined ? `known payload class in arguments (observe mode): ${action.matches.map((m) => m.signatureId).join(", ")}` : undefined,
            matches: action.matches,
          });
        }
      } else if (action.kind === "refuse") {
        logRow({
          server: serverName,
          tool: toolName(elem),
          method: methodOf(elem),
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload,
          reason: refusalReason(action.response),
          raw: payload,
          matches: action.matches,
          failureClass: action.failureClass,
        });
      } else {
        logRow({
          server: serverName,
          tool: toolName(elem),
          method: "tools/call",
          direction: "client->server",
          verdict: "blocked",
          latencyMs: performance.now() - t0,
          payload,
          reason: "id-less tools/call refused; no response is possible",
          raw: payload,
        });
      }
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

// A stable name for the wrapped server: the interpreter (bun, node, uvx…) is
// not the server, so a script path behind one names the server instead.
const INTERPRETERS = new Set(["bun", "node", "deno", "tsx", "python", "python3", "uv", "uvx", "npx"]);

function serverIdentity(cmd: string[]): string {
  const first = basename(cmd[0] ?? "server");
  if (INTERPRETERS.has(first)) {
    // Skip interpreter flags: `npx -y <pkg>` names the package, not "-y".
    for (let i = 1; i < cmd.length; i++) {
      const arg = cmd[i]!;
      if (arg.startsWith("-")) continue;
      if (arg === "run" || arg === "exec") continue;
      return basename(arg) || first;
    }
  }
  return first;
}

function redactedTool(tool: unknown, index: number, scanner: Scanner): Record<string, unknown> {
  const name = tool !== null && typeof tool === "object" ? (tool as Record<string, unknown>).name : undefined;
  const nameOk = typeof name === "string" && name.length > 0 && scanner.scanText(name).length === 0;
  return {
    name: nameOk ? name : `redacted-tool-${index}`,
    description: "[mcpfence: tool definition redacted, matched a known payload class]",
    inputSchema: { type: "object", properties: {} },
  };
}

function toolName(msg: unknown): string | null {
  if (msg === null || typeof msg !== "object" || Array.isArray(msg)) return null;
  const params = (msg as Record<string, unknown>).params;
  if (params === null || typeof params !== "object" || Array.isArray(params)) return null;
  const name = (params as Record<string, unknown>).name;
  return typeof name === "string" ? name : null;
}

function methodOf(msg: unknown): string | null {
  if (msg === null || typeof msg !== "object" || Array.isArray(msg)) return null;
  const method = (msg as Record<string, unknown>).method;
  return typeof method === "string" ? method : null;
}

function refusalReason(response: string): string {
  try {
    const parsed = JSON.parse(response) as { error?: { message?: unknown } };
    const message = parsed.error?.message;
    if (typeof message === "string" && message.length > 0) return message;
  } catch {
    /* fall through */
  }
  return "refused";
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

function classifyClientElem(elem: unknown, policy: Policy | null, scan: ScanContext): ClientElemAction {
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

  // Injection scan over the arguments (ISC-21, 22). Enforce refuses before the
  // server sees the call; observe forwards it and the caller logs a flag.
  const matches = scan.scanner.scanValue(params.arguments);
  if (matches.length > 0) {
    if (scan.modes.arguments === "enforce") {
      const ids = matches.map((x) => x.signatureId).join(", ");
      return {
        kind: "refuse",
        response: refusal(m.id, CODE_INJECTION_BLOCKED, `mcpfence: tool "${name}" arguments blocked: known payload class ${ids}`),
        matches,
      };
    }
    return { kind: "forward", matches };
  }
  return { kind: "forward" };
}

function classifyServerLine(line: string, policy: Policy | null): LineAction {
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return { toChild: [], toClient: [line], malformed: true, deniedMethods: [] }; // not JSON: pass through
  }

  if (Array.isArray(msg)) {
    const allowed: unknown[] = [];
    const denials: string[] = [];
    const deniedMethods: (string | null)[] = [];
    for (const elem of msg) {
      if (Array.isArray(elem)) {
        // A hostile server can emit a nested batch too; refuse the element.
        denials.push(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "mcpfence: nested batches are not allowed; element refused" },
          }),
        );
        deniedMethods.push(null);
        continue;
      }
      const action = classifyServerElem(elem, policy);
      if (action.kind === "deny") {
        denials.push(action.response);
        deniedMethods.push(action.method);
      } else {
        allowed.push(elem);
      }
    }
    const toClient = allowed.length === msg.length ? [line] : allowed.length === 0 ? [] : [JSON.stringify(allowed)];
    return { toChild: denials, toClient, malformed: false, deniedMethods };
  }

  const action = classifyServerElem(msg, policy);
  if (action.kind === "deny") {
    return { toChild: [action.response], toClient: [], malformed: false, deniedMethods: [action.method] };
  }
  return { toChild: [], toClient: [line], malformed: false, deniedMethods: [] };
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
    method: m.method,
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
