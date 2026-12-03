import { readFileSync } from "node:fs";

export interface ToolEntry {
  hosts?: string[];
}

export interface Policy {
  tools: Record<string, ToolEntry>;
  requests: {
    "sampling/createMessage": boolean;
    elicitation: boolean;
    roots: boolean;
  };
}

export interface Defect {
  class: string;
  path: string;
  message: string;
}

export interface PolicyLoad {
  policy: Policy | null;
  defects: Defect[];
}

const TOP_KEYS = ["defaultMode", "tools", "requests"];
const MODE_KEYS = ["descriptions", "results", "arguments"];
const TOOL_ENTRY_KEYS = ["hosts"];
const REQUEST_KEYS = ["sampling/createMessage", "elicitation", "roots"];
const MODES = ["enforce", "observe"];

// Matches common secret token prefixes (GitHub, Slack, AWS) and PEM headers.
const SECRET_RE = /(sk|ghp|gho|xox[bap]|AKIA)[_A-Za-z0-9-]{16,}/;
const PEM_RE = /-----BEGIN [A-Z0-9 ]*-----/i;

export function emptyPolicy(): Policy {
  return {
    tools: {},
    requests: { "sampling/createMessage": false, elicitation: false, roots: false },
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

  for (const key of Object.keys(root)) {
    if (!TOP_KEYS.includes(key)) {
      defects.push({ class: "unknown key", path: key, message: `unknown key "${key}"` });
    }
  }

  // defaultMode (validated here; consumed by the injection-scan slice F3).
  if ("defaultMode" in root) {
    const dm = root.defaultMode;
    if (dm === null || typeof dm !== "object" || Array.isArray(dm)) {
      defects.push({ class: "malformed entry", path: "defaultMode", message: "defaultMode must be an object" });
    } else {
      const d = dm as Record<string, unknown>;
      for (const key of Object.keys(d)) {
        if (!MODE_KEYS.includes(key)) {
          defects.push({ class: "unknown key", path: `defaultMode.${key}`, message: `unknown key "${key}" in defaultMode` });
        } else {
          const value = d[key];
          if (typeof value !== "string" || !MODES.includes(value)) {
            defects.push({
              class: "malformed entry",
              path: `defaultMode.${key}`,
              message: `defaultMode.${key} must be "enforce" or "observe"`,
            });
          }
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
        if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
          defects.push({ class: "malformed entry", path: `tools.${name}`, message: `tool "${name}" entry must be an object` });
          continue;
        }
        const e = entry as Record<string, unknown>;
        for (const key of Object.keys(e)) {
          if (!TOOL_ENTRY_KEYS.includes(key)) {
            defects.push({ class: "unknown key", path: `tools.${name}.${key}`, message: `unknown key "${key}" in tool "${name}"` });
          }
        }
        if ("hosts" in e) {
          const hosts = e.hosts;
          if (!Array.isArray(hosts) || hosts.some((h) => typeof h !== "string")) {
            defects.push({
              class: "malformed entry",
              path: `tools.${name}.hosts`,
              message: `tool "${name}" hosts must be an array of strings`,
            });
          }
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
        if (!REQUEST_KEYS.includes(key)) {
          defects.push({ class: "unknown key", path: `requests.${key}`, message: `unknown key "${key}" in requests` });
        } else if (typeof r[key] !== "boolean") {
          defects.push({ class: "malformed entry", path: `requests.${key}`, message: `requests.${key} must be a boolean` });
        }
      }
    }
  }

  // Duplicate keys collapse silently in JSON.parse, so detect them on the raw
  // text (a tool declared twice is the canonical case).
  for (const d of detectDuplicateKeys(raw)) {
    defects.push({ class: "duplicate tool", path: d.key, message: `duplicate key "${d.key}"` });
  }

  // Secret-shaped values: rejected and never echoed. Only the class and path
  // are reported; the value itself never reaches the report.
  const strings: { value: string; path: string }[] = [];
  collectStringValues(obj, "", strings);
  for (const s of strings) {
    if (isSecret(s.value)) {
      defects.push({ class: "secret-shaped value", path: s.path, message: "secret-shaped value detected" });
    }
  }

  return { policy: normalize(root), defects };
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

  return policy;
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
      collectStringValues(e, path ? `${path}.${k}` : k, out);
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
