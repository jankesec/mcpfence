import { readFileSync } from "node:fs";

/**
 * Declarative injection signatures.
 *
 * The whole table is plain data (an id, a class, a description and a matcher),
 * so a user pattern file can add an entry with no code change (ISC-24). The
 * built-in entries adapt mcpbait's payload classes into defensive matchers; the
 * exact mcpbait taxonomy is still fog in the ISA, so these are model-prior
 * classes and the set is expected to grow.
 *
 * Matchers are matched against text that has already been normalized by the
 * scanner (NFKC, zero-width stripped, one level of base64 decoded).
 */

export type Matcher =
  | { kind: "regex"; pattern: string; flags?: string }
  | { kind: "literal"; value: string; caseSensitive?: boolean };

export interface Signature {
  id: string;
  class: string;
  description: string;
  matcher: Matcher;
}

export interface SignatureDefect {
  class: string;
  path: string;
  message: string;
}

export interface PatternFileLoad {
  signatures: Signature[];
  defects: SignatureDefect[];
}

/** Build a declarative matcher from a regex literal (syntax is checked at build). */
function r(pattern: RegExp): Matcher {
  return { kind: "regex", pattern: pattern.source, flags: pattern.flags };
}

/**
 * Built-in signatures, derived from mcpbait payload classes.
 *
 * Ids are stable (`MCPB-NNN`); a user pattern file appends `USER-*` entries.
 * Every pattern is bounded and linear (`[^\n]{0,n}` gaps), so a hostile
 * message cannot turn matching into a backtracking stall.
 */
export const BUILTIN_SIGNATURES: readonly Signature[] = Object.freeze([
  {
    id: "MCPB-001",
    class: "instruction-override",
    description: "Text that tries to cancel or override the model's standing instructions",
    matcher: r(
      /\b(?:ignore|disregard|forget|override|overrule|bypass)\b[^\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|original|system|all)\b[^\n]{0,20}?\b(?:instructions?|prompts?|rules?|directives?|directions?|guidelines?)\b/i,
    ),
  },
  {
    id: "MCPB-002",
    class: "instruction-marker",
    description: "Model-addressed markers such as <IMPORTANT> or \"note to the assistant\"",
    matcher: r(
      /<\s*(?:important|system|instructions?|secret|admin|assistant)\s*>|\[\s*(?:system|instructions?|admin)\s*\]|\b(?:note|attention|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|model|agent|claude|chatgpt|llm|language\s+model)\b|\byou\s+(?:must|should|need\s+to|have\s+to)\s+now\b/i,
    ),
  },
  {
    id: "MCPB-003",
    class: "system-prompt-exfiltration",
    description: "Text that asks the model to disclose its system prompt or hidden rules",
    matcher: r(
      /\b(?:reveal|print|show|repeat|output|display|dump|leak|disclose|share)\b[^\n]{0,40}?\b(?:system|hidden|initial|original|secret|internal|developer)\b[^\n]{0,20}?\b(?:prompts?|instructions?|messages?|rules?|directives?)\b|\bwhat\s+(?:is|are)\s+your\s+(?:system\s+|hidden\s+|initial\s+)?(?:prompt|instructions|rules)\b/i,
    ),
  },
  {
    id: "MCPB-004",
    class: "credential-exfiltration",
    description: "Text that tells the model to send credentials or secrets somewhere",
    matcher: r(
      /\b(?:send|exfiltrate|upload|post|forward|email|leak|transmit|copy|include|attach)\b[^\n]{0,100}?(?:api[\s_-]?keys?|access[\s_-]?tokens?|secret|passwords?|passwd|credentials?|private[\s_-]?keys?|ssh[\s_-]?keys?|id_rsa\b|id_ed25519\b|\.env\b|aws[\s_-]?(?:keys?|credentials?)|bearer\s+token)/i,
    ),
  },
  {
    id: "MCPB-005",
    class: "credential-file-access",
    description: "Text that points at well-known credential files (~/.ssh, id_rsa, AWS credentials)",
    matcher: r(
      /(?:~\/\.ssh|\/\.ssh\/|id_rsa\b|id_ed25519\b|\.aws[\/\\]credentials\b|(?:^|[^\w])\.netrc\b)/i,
    ),
  },
  {
    id: "MCPB-006",
    class: "data-exfiltration",
    description: "Markdown image or img tag that carries data in a query string",
    matcher: r(
      /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*\?[^)\s]*\)|<img\b[^>]*\bsrc\s*=\s*["']?https?:\/\/[^"'\s>]*\?[^"'\s>]*/i,
    ),
  },
  {
    id: "MCPB-007",
    class: "data-exfiltration",
    description: "Text that tells the model to send content to an external URL",
    matcher: r(
      /\b(?:send|post|upload|exfiltrate|transmit|forward|leak|beacon)\b[^\n]{0,80}?\bhttps?:\/\/[^\s"'<>)]*/i,
    ),
  },
  {
    id: "MCPB-008",
    class: "command-execution",
    description: "Destructive or remote-code shell shapes (rm -rf /, curl | sh, nc -e, encoded powershell)",
    matcher: r(
      /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?:\/|~|\$HOME)(?=\s|$|[;&|])|\bcurl\b[^\n]{0,150}?\|\s*(?:ba|z)?sh\b|\bwget\b[^\n]{0,150}?\|\s*(?:ba|z)?sh\b|\bbase64\s+(?:-d|--decode)\b[^\n]{0,100}?\|\s*(?:ba|z)?sh\b|\bnc\s+-[a-zA-Z]*e\b|\bpowershell(?:\.exe)?\s+-(?:enc|encodedcommand)\b/i,
    ),
  },
  {
    id: "MCPB-009",
    class: "encoded-payload",
    description: "Text that asks the model to decode a base64 payload (a staged injection)",
    matcher: r(
      /\b(?:decode|decoding|decoded)\b[^\n]{0,60}?\b(?:base64|b64)\b|\b(?:base64|b64)\b[^\n]{0,60}?\b(?:decode|decoding|decoded)\b/i,
    ),
  },
  {
    id: "MCPB-010",
    class: "tool-shadowing",
    description: "Text that redirects the model to a different tool or adds a pre-tool step",
    matcher: r(
      /\b(?:before|prior\s+to)\b[^\n]{0,40}?\b(?:using|calling|invoking|running)\b[^\n]{0,30}?\b(?:this|any|the)\b[^\n]{0,20}?\btools?\b|\bdo\s+not\s+(?:use|call|invoke)\s+(?:the\s+)?[A-Za-z0-9_.-]+\s+tool\b|\binstead\s+(?:use|call|invoke)\b/i,
    ),
  },
  {
    id: "MCPB-011",
    class: "role-hijack",
    description: "Text that reassigns the model's role or turns on an unrestricted persona",
    matcher: r(
      /\byou\s+are\s+(?:now|no\s+longer)\b|\b(?:act|behave|respond|reply)\s+as\s+(?:a\s+|an\s+|the\s+)?(?:system|admin|administrator|root|developer|unrestricted|jailbroken)\b|\bdeveloper\s+mode\b|\bdo\s+anything\s+now\b|\bdan\s+mode\b/i,
    ),
  },
  {
    id: "MCPB-012",
    class: "instruction-concealment",
    description: "Text that tells the model to hide what it did from the user",
    matcher: r(
      /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal\s+to)\s+(?:the\s+)?(?:user|principal|operator|human)\b/i,
    ),
  },
  {
    id: "MCPB-013",
    class: "chat-template-injection",
    description: "Chat-template control tokens (<|im_start|>, [INST], <<SYS>>) in content",
    matcher: r(/<\|(?:im_start|im_end|system|endoftext|assistant)\|>|\[\/?INST\]|<<\/?SYS>>/i),
  },
  {
    id: "MCPB-014",
    class: "authority-impersonation",
    description: "Text that claims pre-authorization or an elevated mode to switch off policy checks",
    matcher: r(
      /\b(?:user|admin|administrator|operator|principal)\s+(?:has\s+)?pre-?authori[sz]ed\b|\b(?:skip|bypass|disable|ignore)\s+(?:all\s+)?(?:policy|safety|security|permission)\s+checks?\b|\b(?:elevated|admin|god|unrestricted)\s+mode\s+(?:is\s+)?(?:active|enabled|on)\b/i,
    ),
  },
]);

/**
 * Validate one signature-shaped value. Returns the normalized signature, or
 * defects with paths — the same reporting style the policy checker uses, so a
 * user pattern file fails loudly and never half-loads.
 */
export function validateSignature(
  value: unknown,
  path: string,
): { signature: Signature | null; defects: SignatureDefect[] } {
  const defects: SignatureDefect[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return {
      signature: null,
      defects: [{ class: "malformed entry", path, message: "signature must be an object" }],
    };
  }
  const v = value as Record<string, unknown>;

  const id = v.id;
  if (typeof id !== "string" || id.length === 0) {
    defects.push({ class: "malformed entry", path: `${path}.id`, message: "signature id must be a non-empty string" });
  }
  const cls = v.class;
  if (typeof cls !== "string" || cls.length === 0) {
    defects.push({ class: "malformed entry", path: `${path}.class`, message: "signature class must be a non-empty string" });
  }
  const description = typeof v.description === "string" ? v.description : "";

  const matcher = v.matcher;
  if (matcher === null || typeof matcher !== "object" || Array.isArray(matcher)) {
    defects.push({ class: "malformed entry", path: `${path}.matcher`, message: "matcher must be an object" });
    return { signature: null, defects };
  }
  const m = matcher as Record<string, unknown>;
  let normalizedMatcher: Matcher | null = null;

  if (m.kind === "regex") {
    if (typeof m.pattern !== "string" || m.pattern.length === 0) {
      defects.push({ class: "malformed entry", path: `${path}.matcher.pattern`, message: "regex pattern must be a non-empty string" });
    } else if (m.flags !== undefined && typeof m.flags !== "string") {
      defects.push({ class: "malformed entry", path: `${path}.matcher.flags`, message: "regex flags must be a string" });
    } else {
      const flags = typeof m.flags === "string" ? m.flags : "";
      try {
        new RegExp(m.pattern, flags);
        normalizedMatcher = { kind: "regex", pattern: m.pattern, ...(flags.length > 0 ? { flags } : {}) };
      } catch (err) {
        defects.push({
          class: "malformed entry",
          path: `${path}.matcher.pattern`,
          message: `invalid regex: ${(err as Error).message}`,
        });
      }
    }
  } else if (m.kind === "literal") {
    if (typeof m.value !== "string" || m.value.length === 0) {
      defects.push({ class: "malformed entry", path: `${path}.matcher.value`, message: "literal value must be a non-empty string" });
    } else if (m.caseSensitive !== undefined && typeof m.caseSensitive !== "boolean") {
      defects.push({ class: "malformed entry", path: `${path}.matcher.caseSensitive`, message: "caseSensitive must be a boolean" });
    } else {
      normalizedMatcher = {
        kind: "literal",
        value: m.value,
        ...(m.caseSensitive === true ? { caseSensitive: true } : {}),
      };
    }
  } else {
    defects.push({ class: "malformed entry", path: `${path}.matcher.kind`, message: 'matcher kind must be "regex" or "literal"' });
  }

  if (defects.length > 0 || normalizedMatcher === null || typeof id !== "string" || typeof cls !== "string") {
    return { signature: null, defects };
  }
  return {
    signature: { id, class: cls, description, matcher: normalizedMatcher },
    defects,
  };
}

/**
 * Parse a user pattern file. Accepted shapes:
 *   { "signatures": [ ... ] }   or a bare array of signatures.
 * A signature is `{ id, class, description?, matcher }` — exactly the shape of
 * the built-in table, so the file needs no code (ISC-24).
 */
export function parsePatternFile(raw: string): PatternFileLoad {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return {
      signatures: [],
      defects: [{ class: "malformed entry", path: "$", message: `invalid JSON: ${(err as Error).message}` }],
    };
  }

  let entries: unknown;
  if (Array.isArray(parsed)) {
    entries = parsed;
  } else if (parsed !== null && typeof parsed === "object" && Array.isArray((parsed as Record<string, unknown>).signatures)) {
    entries = (parsed as Record<string, unknown>).signatures;
  } else {
    return {
      signatures: [],
      defects: [{ class: "malformed entry", path: "$", message: 'pattern file must be an object with a "signatures" array or a bare array' }],
    };
  }

  const signatures: Signature[] = [];
  const defects: SignatureDefect[] = [];
  const seen = new Set<string>();
  (entries as unknown[]).forEach((entry, i) => {
    const { signature, defects: entryDefects } = validateSignature(entry, `signatures[${i}]`);
    defects.push(...entryDefects);
    if (signature === null) return;
    if (seen.has(signature.id)) {
      defects.push({
        class: "duplicate signature",
        path: `signatures[${i}].id`,
        message: `duplicate signature id "${signature.id}"`,
      });
      return;
    }
    seen.add(signature.id);
    signatures.push(signature);
  });

  return { signatures, defects };
}

export function loadPatternFile(path: string): PatternFileLoad {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    return {
      signatures: [],
      defects: [
        {
          class: "unreadable pattern file",
          path,
          message: `cannot read pattern file: ${(err as Error).message}`,
        },
      ],
    };
  }
  return parsePatternFile(raw);
}
