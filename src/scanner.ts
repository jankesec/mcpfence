import { createHash } from "node:crypto";
import { BUILTIN_SIGNATURES, type Signature } from "./signatures";

/**
 * Injection scanner (ISC-19..24, 38, 40).
 *
 * Text is normalized before matching: Unicode NFKC, zero-width and bidi control
 * characters stripped, and one level of base64 decoded. The decoded text is a
 * second view of the same string, so a payload is caught whether it travels
 * plain or one encoding down. The detection covers known payload classes only;
 * it is not a claim of general injection immunity (ISC-41).
 */

export type Surface = "descriptions" | "results" | "arguments";

export interface Match {
  signatureId: string;
  class: string;
  /** SHA-256 of the matched bytes (UTF-8 of the normalized matched text). */
  sha256: string;
  /** Which view matched: the text itself, or its base64 decoding. */
  view: "text" | "base64";
}

// Zero-width, invisible-format and bidi-control characters. Stripped so that a
// payload split by invisible characters ("ig<ZWSP>nore") matches again.
const INVISIBLE_RE = /[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]/g;

// A base64 run long enough to be a hidden sentence, not a short identifier.
const BASE64_RUN_RE = /[A-Za-z0-9+/_-]{24,}={0,2}/g;

// Scanning bound: a hostile server cannot stall the fence with a huge string.
export const MAX_SCAN_CHARS = 1_000_000;
export const MAX_DEPTH = 64;
/** Pseudo-signature reported when input exceeds a scan bound (fail closed). */
export const LIMIT_ID = "MCPF-LIMIT";

export function normalizeText(text: string): string {
  return text.normalize("NFKC").replace(INVISIBLE_RE, "");
}

function printableRatio(s: string): number {
  if (s.length === 0) return 0;
  let ok = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && c !== 0xfffd)) ok++;
  }
  return ok / [...s].length;
}

/** Decode every base64 run in the text once; keep only mostly-printable results. */
export function decodeBase64Runs(text: string): string[] {
  const out: string[] = [];
  for (const run of text.match(BASE64_RUN_RE) ?? []) {
    const std = run.replace(/-/g, "+").replace(/_/g, "/");
    let decoded: string;
    try {
      decoded = Buffer.from(std, "base64").toString("utf8");
    } catch {
      continue;
    }
    if (decoded.length >= 8 && printableRatio(decoded) >= 0.9) out.push(normalizeText(decoded));
  }
  return out;
}

const compiled = new WeakMap<Signature, RegExp | null>();

function regexFor(sig: Signature): RegExp | null {
  const cached = compiled.get(sig);
  if (cached !== undefined) return cached;
  let re: RegExp | null = null;
  try {
    if (sig.matcher.kind === "regex") {
      const flags = (sig.matcher.flags ?? "").replace(/[gy]/g, "");
      re = new RegExp(sig.matcher.pattern, flags);
    } else {
      const escaped = sig.matcher.value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      re = new RegExp(escaped, sig.matcher.caseSensitive === true ? "" : "i");
    }
  } catch {
    re = null;
  }
  compiled.set(sig, re);
  return re;
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Fault injection for the fail-closed tests (ISC-46, 50): with
 * MCPFENCE_FAULT_INJECT=scanner every scan throws. It can only make the fence
 * refuse more, never less, so it is safe to leave in the shipped code.
 */
function faultCheck(): void {
  if (process.env.MCPFENCE_FAULT_INJECT === "scanner") throw new Error("injected scanner fault");
}

export class Scanner {
  readonly signatures: readonly Signature[];

  constructor(extra: readonly Signature[] = []) {
    // A user signature may not shadow a built-in id: the log must stay unambiguous.
    const taken = new Set(BUILTIN_SIGNATURES.map((s) => s.id));
    const added = extra.filter((s) => !taken.has(s.id));
    this.signatures = [...BUILTIN_SIGNATURES, ...added];
  }

  /** Scan one string. One match per signature, first view that hits wins. */
  scanText(text: string): Match[] {
    faultCheck();
    const oversize = text.length > MAX_SCAN_CHARS;
    const bounded = oversize ? text.slice(0, MAX_SCAN_CHARS) : text;
    const plain = normalizeText(bounded);
    const views: { view: Match["view"]; text: string }[] = [{ view: "text", text: plain }];
    for (const decoded of decodeBase64Runs(plain)) views.push({ view: "base64", text: decoded });

    const matches: Match[] = [];
    // Bytes past the bound are never scanned, so they are never trusted: an
    // oversize string is reported as a match (blocked in enforce mode).
    if (oversize) matches.push({ signatureId: LIMIT_ID, class: "scan-limit", sha256: sha256(text), view: "text" });
    for (const sig of this.signatures) {
      const re = regexFor(sig);
      if (re === null) continue;
      for (const v of views) {
        const m = re.exec(v.text);
        if (m !== null) {
          matches.push({ signatureId: sig.id, class: sig.class, sha256: sha256(m[0]), view: v.view });
          break;
        }
      }
    }
    return matches;
  }

  /** Scan every string (keys included) inside a JSON value. */
  scanValue(value: unknown): Match[] {
    faultCheck();
    const strings: string[] = [];
    const overflow = { deep: false };
    collectStrings(value, strings, 0, overflow);
    const seen = new Set<string>();
    const matches: Match[] = [];
    if (overflow.deep) {
      matches.push({ signatureId: LIMIT_ID, class: "scan-limit", sha256: sha256(`depth>${MAX_DEPTH}`), view: "text" });
    }
    for (const s of strings) {
      for (const m of this.scanText(s)) {
        const key = `${m.signatureId}:${m.sha256}`;
        if (seen.has(key)) continue;
        seen.add(key);
        matches.push(m);
      }
    }
    return matches;
  }
}

function collectStrings(v: unknown, out: string[], depth: number, overflow: { deep: boolean }): void {
  if (depth > MAX_DEPTH) {
    overflow.deep = true;
    return;
  }
  if (typeof v === "string") {
    out.push(v);
  } else if (Array.isArray(v)) {
    for (const e of v) collectStrings(e, out, depth + 1, overflow);
  } else if (v !== null && typeof v === "object") {
    for (const [k, e] of Object.entries(v as Record<string, unknown>)) {
      out.push(k);
      collectStrings(e, out, depth + 1, overflow);
    }
  }
}
