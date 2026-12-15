/**
 * Duplicate-key detection for already-valid JSON text.
 *
 * `JSON.parse` keeps the last of two equal keys; a downstream parser may keep
 * the first. A message with duplicate keys therefore means one thing to the
 * fence and another to the server (a parser differential), so the fence
 * refuses it instead of guessing. Keys are compared after unescaping, so
 * "a" and "a" count as the same key, and after folding what other parsers
 * fold: case (Go's decoder matches struct fields case-insensitively, so "Name"
 * and "name" can merge) and lone surrogates (which become U+FFFD). Messages
 * without duplicates are forwarded byte for byte.
 *
 * Call it only on text `JSON.parse` already accepted. Anything unexpected
 * (including nesting deeper than MAX_DEPTH) throws, and the caller treats a
 * throw as a refusal.
 */

const MAX_DEPTH = 256;

export function hasDuplicateKeys(text: string): boolean {
  let i = 0;
  const n = text.length;

  const skipWs = (): void => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) i++;
      else break;
    }
  };

  const readString = (): string => {
    const start = i;
    i++; // opening quote
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x5c) {
        i += 2; // backslash escape
        continue;
      }
      if (c === 0x22) {
        i++;
        return JSON.parse(text.slice(start, i)) as string;
      }
      i++;
    }
    throw new Error("unterminated string");
  };

  const readValue = (depth: number): boolean => {
    if (depth > MAX_DEPTH) throw new Error("nesting too deep");
    skipWs();
    const c = text[i];
    if (c === "{") {
      i++;
      skipWs();
      if (text[i] === "}") {
        i++;
        return false;
      }
      const keys = new Set<string>();
      while (true) {
        skipWs();
        if (text[i] !== '"') throw new Error("expected a key");
        // lower -> upper -> lower folds what Go and similar decoders fold: the
        // long s and the Kelvin sign land on "s" and "k". Over-merging (for
        // example "ß" and "ss") only causes a safe refusal.
        // The Turkish dotted and dotless i are mapped to plain "i" first: a
        // locale-aware parser may merge them with it, and a key pair like
        // "isim" / "İsim" never occurs legitimately in one object.
        const key = readString().toWellFormed().replace(/i̇|[İı]/gi, "i").toLowerCase().toUpperCase().toLowerCase();
        if (keys.has(key)) return true;
        keys.add(key);
        skipWs();
        if (text[i] !== ":") throw new Error("expected a colon");
        i++;
        if (readValue(depth + 1)) return true;
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return false;
        }
        throw new Error("expected a comma or a closing brace");
      }
    }
    if (c === "[") {
      i++;
      skipWs();
      if (text[i] === "]") {
        i++;
        return false;
      }
      while (true) {
        if (readValue(depth + 1)) return true;
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return false;
        }
        throw new Error("expected a comma or a closing bracket");
      }
    }
    if (c === '"') {
      readString();
      return false;
    }
    // number, true, false, null: run to the next delimiter
    const start = i;
    while (i < n && ",]} \n\r\t".indexOf(text[i]!) === -1) i++;
    if (i === start) throw new Error("expected a value");
    return false;
  };

  const found = readValue(0);
  if (found) return true;
  skipWs();
  if (i !== n) throw new Error("trailing data");
  return false;
}

/** True when the text must be refused: duplicate keys, or a shape this guard cannot vouch for. */
export function refuseForKeys(text: string): boolean {
  try {
    return hasDuplicateKeys(text);
  } catch {
    return true;
  }
}
