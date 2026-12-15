// Duplicate-key guard (ISC-10): JSON.parse keeps the last of two equal keys, a
// server may keep the first, so the fence refuses such messages.

import { describe, expect, test } from "bun:test";
import { hasDuplicateKeys, refuseForKeys } from "../src/jsonguard";

describe("duplicate keys", () => {
  test("detects a duplicate at the top level, nested, and inside arrays", () => {
    expect(hasDuplicateKeys('{"a":1,"a":2}')).toBe(true);
    expect(hasDuplicateKeys('{"x":{"a":1,"b":2,"a":3}}')).toBe(true);
    expect(hasDuplicateKeys('[{"a":1},{"b":1,"b":2}]')).toBe(true);
  });

  test("keys are compared after unescaping", () => {
    expect(hasDuplicateKeys('{"a":1,"\\u0061":2}')).toBe(true);
    expect(hasDuplicateKeys('{"a\\"b":1,"a\\"b":2}')).toBe(true);
  });

  test("keys that other parsers merge count as duplicates: case and lone surrogates", () => {
    expect(hasDuplicateKeys('{"name":"a","Name":"b"}')).toBe(true);
    expect(hasDuplicateKeys('{"Method":1,"METHOD":2}')).toBe(true);
    // a lone surrogate becomes U+FFFD in a lenient decoder
    expect(hasDuplicateKeys('{"\\ud800":1,"\\ufffd":2}')).toBe(true);
    // Unicode case folding: the long s and the Kelvin sign fold to "s" and "k"
    expect(hasDuplicateKeys('{"params":1,"param\\u017f":2}')).toBe(true);
    expect(hasDuplicateKeys('{"k":1,"\\u212a":2}')).toBe(true);
    // the Turkish dotted and dotless i merge with "i" the way a locale-aware parser would
    expect(hasDuplicateKeys('{"isim":1,"İsim":2}')).toBe(true);
    expect(hasDuplicateKeys('{"id":1,"ıd":2}')).toBe(true);
    // the decomposed form (i + combining dot above) is the same key as the precomposed İ
    expect(hasDuplicateKeys('{"İd":1,"i\\u0307d":2}')).toBe(true);
    // non-ASCII keys that are really different, such as Turkish data keys, are not refused
    expect(hasDuplicateKeys('{"İsim":1,"soyad":2,"dosyaAdı":3}')).toBe(false);
    // genuinely different keys stay fine
    expect(hasDuplicateKeys('{"name":1,"names":2,"id":3}')).toBe(false);
  });

  test("the same key in different objects is fine", () => {
    expect(hasDuplicateKeys('{"a":{"id":1},"b":{"id":2}}')).toBe(false);
    expect(hasDuplicateKeys('[{"id":1},{"id":2}]')).toBe(false);
  });

  test("braces, commas and quotes inside strings do not confuse it", () => {
    expect(hasDuplicateKeys('{"a":"{\\"a\\":1,\\"a\\":2}","b":[1,2,"]}"]}')).toBe(false);
  });

  test("ordinary protocol messages pass", () => {
    expect(hasDuplicateKeys('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi","n":-1.5e3,"ok":true,"z":null}}}')).toBe(false);
    expect(hasDuplicateKeys("[]")).toBe(false);
    expect(hasDuplicateKeys("{}")).toBe(false);
  });

  test("nesting beyond the depth limit is refused, not crashed on", () => {
    const deep = "[".repeat(300) + "]".repeat(300);
    expect(() => hasDuplicateKeys(deep)).toThrow();
    expect(refuseForKeys(deep)).toBe(true);
  });

  test("a large valid message is scanned quickly and passes", () => {
    const big = JSON.stringify({ result: { content: [{ type: "text", text: "x".repeat(8_000_000) }] } });
    const t0 = performance.now();
    expect(refuseForKeys(big)).toBe(false);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});
