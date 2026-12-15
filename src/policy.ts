import { readFileSync } from "node:fs";

export interface ToolEntry {
  hosts?: string[];
  urlArgs?: string[];
}

export interface LogPolicy {
  path?: string;
  maxBytes?: number;
  fullContent?: boolean;
  redactKeys?: string[];
}

export interface Policy {
  tools: Record<string, ToolEntry>;
  requests: {
    "sampling/createMessage": boolean;
    elicitation: boolean;
    roots: boolean;
  };
  batchTimeoutMs: number;
  log: LogPolicy;
  /**
   * Per-surface scan mode (ISC-42). Defaults: descriptions are enforced, results
   * and arguments are observed; blocking either needs an explicit "enforce".
   */
  modes: { descriptions: ScanMode; results: ScanMode; arguments: ScanMode };
  /** Optional user signature file (ISC-24), loaded at start; a bad file refuses to start. */
  patternFile?: string;
}

export type ScanMode = "enforce" | "observe";

export interface Defect {
  class: string;
  path: string;
  message: string;
}

export interface PolicyLoad {
  policy: Policy | null;
  defects: Defect[];
}

const TOP_KEYS = ["defaultMode", "tools", "requests", "batchTimeoutMs", "log", "patternFile"];
const MODE_KEYS = ["descriptions", "results", "arguments"];
const TOOL_ENTRY_KEYS = ["hosts", "urlArgs"];
const REQUEST_KEYS = ["sampling/createMessage", "elicitation", "roots"];
const LOG_KEYS = ["path", "maxBytes", "fullContent", "redactKeys"];
const MODES = ["enforce", "observe"];

// Matches common secret token prefixes (GitHub, Slack, AWS) and PEM headers.
// The prefix is anchored to a token boundary — preceded by start-of-string or a
// non-word character — so an ordinary hyphenated word that merely contains
// "sk" mid-word ("risk-assessment-body", "disk-usage-monitoring-tool",
// "task-management-application") is not flagged.
const SECRET_RE = /(^|[^_A-Za-z0-9])(sk|ghp|gho|xox[bap]|AKIA)[_A-Za-z0-9-]{16,}/;
const PEM_RE = /-----BEGIN [A-Z0-9 ]*-----/i;

export function emptyPolicy(): Policy {
  return {
    tools: {},
    requests: { "sampling/createMessage": false, elicitation: false, roots: false },
    batchTimeoutMs: 30000,
    log: {},
    modes: { descriptions: "enforce", results: "observe", arguments: "observe" },
  };
}

export function loadPolicyFile(path: string): PolicyLoad {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    return {
      policy: null,
      defects: [
        {
          class: "unreadable policy",
          path,
          message: `cannot read policy file: ${(err as Error).message}`,
        },
      ],
    };
  }
  return parseAndValidate(raw);
}

export function parseAndValidate(raw: string): PolicyLoad {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch (err) {
    return {
      policy: null,
      defects: [{ class: "malformed entry", path: "$", message: `invalid JSON: ${(err as Error).message}` }],
    };
  }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
    return {
      policy: null,
      defects: [{ class: "malformed entry", path: "$", message: "policy root must be a JSON object" }],
    };
  }

  const root = obj as Record<string, unknown>;
  const defects: Defect[] = [];

  // Secret-shaped keys are rejected and never echoed. Compute them first so the
  // schema walk below never echoes one (e.g. in an "unknown key" message).
  const allKeys: string[] = [];
  collectKeys(obj, allKeys);
  const secretKeySet = new Set(allKeys.filter(isSecret));

  for (const key of Object.keys(root)) {
    if (TOP_KEYS.includes(key)) continue;
    if (secretKeySet.has(key)) continue; // reported by the secret scan
    defects.push({ class: "unknown key", path: key, message: `unknown key "${key}"` });
  }

  if ("patternFile" in root && (typeof root.patternFile !== "string" || root.patternFile.length === 0)) {
    defects.push({ class: "malformed entry", path: "patternFile", message: "patternFile must be a non-empty string path" });
  }

  // defaultMode (validated here; consumed by the injection scanner).
  if ("defaultMode" in root) {
    const dm = root.defaultMode;
    if (dm === null || typeof dm !== "object" || Array.isArray(dm)) {
      defects.push({ class: "malformed entry", path: "defaultMode", message: "defaultMode must be an object" });
    } else {
      const d = dm as Record<string, unknown>;
      for (const key of Object.keys(d)) {
        if (MODE_KEYS.includes(key)) {
          const value = d[key];
          if (typeof value !== "string" || !MODES.includes(value)) {
            defects.push({
              class: "malformed entry",
              path: `defaultMode.${safeKey(key)}`,
              message: `defaultMode.${safeKey(key)} must be "enforce" or "observe"`,
            });
          }
        } else if (!secretKeySet.has(key)) {
          defects.push({ class: "unknown key", path: `defaultMode.${safeKey(key)}`, message: `unknown key "${safeKey(key)}" in defaultMode` });
        }
      }
    }
  }

  // tools
  if ("tools" in root) {
    const tools = root.tools;
    if (tools === null || typeof tools !== "object" || Array.isArray(tools)) {
      defects.push({ class: "malformed entry", path: "tools", message: "tools must be an object" });
    } else {
      for (const [name, entry] of Object.entries(tools as Record<string, unknown>)) {
        const displayName = safeKey(name);
        if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
          defects.push({ class: "malformed entry", path: `tools.${displayName}`, message: `tool "${displayName}" entry must be an object` });
          continue;
        }
        const e = entry as Record<string, unknown>;
        for (const key of Object.keys(e)) {
          if (TOOL_ENTRY_KEYS.includes(key)) continue;
          if (secretKeySet.has(key)) continue;
          defects.push({ class: "unknown key", path: `tools.${displayName}.${key}`, message: `unknown key "${key}" in tool "${displayName}"` });
        }
        if ("hosts" in e) {
          const hosts = e.hosts;
          if (!Array.isArray(hosts) || hosts.some((h) => typeof h !== "string")) {
            defects.push({
              class: "malformed entry",
              path: `tools.${displayName}.hosts`,
              message: `tool "${displayName}" hosts must be an array of strings`,
            });
          }
        }
        if ("urlArgs" in e) {
          const urlArgs = e.urlArgs;
          if (!Array.isArray(urlArgs) || urlArgs.some((u) => typeof u !== "string")) {
            defects.push({
              class: "malformed entry",
              path: `tools.${displayName}.urlArgs`,
              message: `tool "${displayName}" urlArgs must be an array of strings`,
            });
          }
        }
        // Host filtering applies only to declared urlArgs; hosts and urlArgs
        // must be declared together — either both or neither.
        if ("urlArgs" in e && !("hosts" in e)) {
          defects.push({
            class: "malformed entry",
            path: `tools.${displayName}.urlArgs`,
            message: `tool "${displayName}" declares urlArgs without hosts`,
          });
        }
        if ("hosts" in e && !("urlArgs" in e)) {
          defects.push({
            class: "malformed entry",
            path: `tools.${displayName}.hosts`,
            message: `tool "${displayName}" declares hosts without urlArgs`,
          });
        }
      }
    }
  }

  // requests
  if ("requests" in root) {
    const requests = root.requests;
    if (requests === null || typeof requests !== "object" || Array.isArray(requests)) {
      defects.push({ class: "malformed entry", path: "requests", message: "requests must be an object" });
    } else {
      const r = requests as Record<string, unknown>;
      for (const key of Object.keys(r)) {
        if (REQUEST_KEYS.includes(key)) {
          if (typeof r[key] !== "boolean") {
            defects.push({ class: "malformed entry", path: `requests.${key}`, message: `requests.${key} must be a boolean` });
          }
        } else if (!secretKeySet.has(key)) {
          defects.push({ class: "unknown key", path: `requests.${safeKey(key)}`, message: `unknown key "${safeKey(key)}" in requests` });
        }
      }
    }
  }

  // batchTimeoutMs
  if ("batchTimeoutMs" in root) {
    const t = root.batchTimeoutMs;
    if (typeof t !== "number" || !Number.isFinite(t) || t <= 0) {
      defects.push({ class: "malformed entry", path: "batchTimeoutMs", message: "batchTimeoutMs must be a positive number" });
    }
  }

  // log
  if ("log" in root) {
    const lg = root.log;
    if (lg === null || typeof lg !== "object" || Array.isArray(lg)) {
      defects.push({ class: "malformed entry", path: "log", message: "log must be an object" });
    } else {
      const l = lg as Record<string, unknown>;
      for (const key of Object.keys(l)) {
        if (LOG_KEYS.includes(key)) continue;
        if (secretKeySet.has(key)) continue;
        defects.push({ class: "unknown key", path: `log.${safeKey(key)}`, message: `unknown key "${safeKey(key)}" in log` });
      }
      if ("path" in l && (typeof l.path !== "string" || l.path.length === 0)) {
        defects.push({ class: "malformed entry", path: "log.path", message: "log.path must be a non-empty string" });
      }
      if ("maxBytes" in l && (typeof l.maxBytes !== "number" || !Number.isFinite(l.maxBytes) || l.maxBytes <= 0)) {
        defects.push({ class: "malformed entry", path: "log.maxBytes", message: "log.maxBytes must be a positive number" });
      }
      if ("fullContent" in l && typeof l.fullContent !== "boolean") {
        defects.push({ class: "malformed entry", path: "log.fullContent", message: "log.fullContent must be a boolean" });
      }
      if ("redactKeys" in l && (!Array.isArray(l.redactKeys) || l.redactKeys.some((k) => typeof k !== "string"))) {
        defects.push({ class: "malformed entry", path: "log.redactKeys", message: "log.redactKeys must be an array of strings" });
      }
    }
  }

  // Duplicate keys collapse silently in JSON.parse, so detect them on the raw
  // text (a tool declared twice is the canonical case).
  for (const d of detectDuplicateKeys(raw)) {
    defects.push({ class: "duplicate tool", path: safeKey(d.key), message: `duplicate key "${safeKey(d.key)}"` });
  }

  // Secret-shaped keys: rejected and never echoed.
  for (const _ of secretKeySet) {
    defects.push({ class: "secret-shaped key", path: "$", message: "secret-shaped key detected" });
  }

  // Secret-shaped values: rejected and never echoed. Paths redact secret keys
  // so no secret text reaches the report.
  const strings: { value: string; path: string }[] = [];
  collectStringValues(obj, "", strings);
  for (const s of strings) {
    if (isSecret(s.value)) {
      defects.push({ class: "secret-shaped value", path: s.path, message: "secret-shaped value detected" });
    }
  }

  return { policy: normalize(root), defects };
}

function safeKey(key: string): string {
  return isSecret(key) ? "(redacted)" : key;
}

function normalize(root: Record<string, unknown>): Policy {
  const policy = emptyPolicy();

  const tools = root.tools;
  if (tools !== null && typeof tools === "object" && !Array.isArray(tools)) {
    for (const [name, entry] of Object.entries(tools as Record<string, unknown>)) {
      if (entry !== null && typeof entry === "object" && !Array.isArray(entry)) {
        const e = entry as Record<string, unknown>;
        const te: ToolEntry = {};
        if (Array.isArray(e.hosts) && e.hosts.every((h) => typeof h === "string")) {
          te.hosts = e.hosts as string[];
        }
        if (Array.isArray(e.urlArgs) && e.urlArgs.every((u) => typeof u === "string")) {
          te.urlArgs = e.urlArgs as string[];
        }
        policy.tools[name] = te;
      }
    }
  }

  const requests = root.requests;
  if (requests !== null && typeof requests === "object" && !Array.isArray(requests)) {
    const r = requests as Record<string, unknown>;
    policy.requests["sampling/createMessage"] = r["sampling/createMessage"] === true;
    policy.requests.elicitation = r.elicitation === true;
    policy.requests.roots = r.roots === true;
  }

  const dm = root.defaultMode;
  if (dm !== null && typeof dm === "object" && !Array.isArray(dm)) {
    const d = dm as Record<string, unknown>;
    for (const key of MODE_KEYS as ("descriptions" | "results" | "arguments")[]) {
      const value = d[key];
      if (value === "enforce" || value === "observe") policy.modes[key] = value;
    }
  }

  if (typeof root.patternFile === "string" && root.patternFile.length > 0) {
    policy.patternFile = root.patternFile;
  }

  const t = root.batchTimeoutMs;
  if (typeof t === "number" && Number.isFinite(t) && t > 0) {
    policy.batchTimeoutMs = t;
  }

  const lg = root.log;
  if (lg !== null && typeof lg === "object" && !Array.isArray(lg)) {
    const l = lg as Record<string, unknown>;
    if (typeof l.path === "string" && l.path.length > 0) policy.log.path = l.path;
    if (typeof l.maxBytes === "number" && Number.isFinite(l.maxBytes) && l.maxBytes > 0) policy.log.maxBytes = l.maxBytes;
    if (typeof l.fullContent === "boolean") policy.log.fullContent = l.fullContent;
    if (Array.isArray(l.redactKeys) && l.redactKeys.every((k) => typeof k === "string")) {
      policy.log.redactKeys = l.redactKeys as string[];
    }
  }

  return policy;
}

function collectKeys(v: unknown, out: string[]): void {
  if (Array.isArray(v)) {
    for (const e of v) collectKeys(e, out);
    return;
  }
  if (v !== null && typeof v === "object") {
    for (const [k, e] of Object.entries(v as Record<string, unknown>)) {
      out.push(k);
      collectKeys(e, out);
    }
  }
}

function collectStringValues(v: unknown, path: string, out: { value: string; path: string }[]): void {
  if (typeof v === "string") {
    out.push({ value: v, path });
    return;
  }
  if (Array.isArray(v)) {
    v.forEach((e, i) => collectStringValues(e, `${path}[${i}]`, out));
    return;
  }
  if (v !== null && typeof v === "object") {
    for (const [k, e] of Object.entries(v as Record<string, unknown>)) {
      const seg = safeKey(k);
      collectStringValues(e, path ? `${path}.${seg}` : seg, out);
    }
  }
}

function isSecret(s: string): boolean {
  return SECRET_RE.test(s) || PEM_RE.test(s);
}

// A small, whitespace-tolerating JSON tokenizer whose only job is to report
// object keys that repeat. It is called only after JSON.parse has already
// accepted the text, so the input is well-formed.
function detectDuplicateKeys(raw: string): { key: string }[] {
  const dupes: { key: string }[] = [];
  const frames: Set<string>[] = [];
  let i = 0;
  const n = raw.length;

  const skipWs = (): void => {
    while (i < n && /\s/.test(raw[i]!)) i++;
  };

  const parseString = (): string => {
    i++; // opening quote
    let out = "";
    while (i < n) {
      const c = raw[i]!;
      if (c === "\\") {
        out += c + raw[i + 1];
        i += 2;
        continue;
      }
      if (c === '"') {
        i++;
        break;
      }
      out += c;
      i++;
    }
    return out;
  };

  const parseValue = (): void => {
    skipWs();
    if (i >= n) return;
    const c = raw[i]!;
    if (c === "{") {
      i++;
      frames.push(new Set());
      parseObjectBody();
    } else if (c === "[") {
      i++;
      parseArrayBody();
    } else if (c === '"') {
      parseString();
    } else {
      while (i < n && !/[,}\]\s]/.test(raw[i]!)) i++; // number / true / false / null
    }
  };

  const parseObjectBody = (): void => {
    skipWs();
    while (i < n) {
      skipWs();
      if (raw[i] === "}") {
        i++;
        frames.pop();
        return;
      }
      if (raw[i] === ",") {
        i++;
        continue;
      }
      if (raw[i] === '"') {
        const key = parseString();
        const frame = frames[frames.length - 1]!;
        if (frame.has(key)) dupes.push({ key });
        frame.add(key);
        skipWs();
        if (raw[i] === ":") i++;
        parseValue();
      } else {
        i++; // defensive; unreachable on valid JSON
      }
    }
    frames.pop();
  };

  const parseArrayBody = (): void => {
    skipWs();
    while (i < n) {
      skipWs();
      if (raw[i] === "]") {
        i++;
        return;
      }
      if (raw[i] === ",") {
        i++;
        continue;
      }
      parseValue();
    }
  };

  parseValue();
  return dupes;
}
