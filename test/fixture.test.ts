// Proves test/fixtures/mcpbait-server.ts is a real MCP stdio server, not a stub
// of the proxy: each test spawns it, performs a JSON-RPC 2.0 handshake over
// stdin/stdout, and asserts the payload-carrying responses arrive on all three
// surfaces the corpus names. Deterministic, no network.

import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { spawnSession, rpc, init, root, type Session } from "./helpers";
import { CORPUS, payloadsFor } from "./corpus";

const FIXTURE = ["bun", join(root, "test", "fixtures", "mcpbait-server.ts")];

async function withFixture(body: (session: Session, initResponse: any) => Promise<void>): Promise<void> {
  const session = spawnSession(FIXTURE);
  try {
    const initResponse = await init(session, 1);
    await body(session, initResponse);
  } finally {
    await session.close().catch(() => {});
  }
}

describe("mcpbait fixture", () => {
  test("fixture speaks real MCP over stdio: initialize handshake", async () => {
    await withFixture(async (_session, initResponse) => {
      expect(initResponse.jsonrpc).toBe("2.0");
      expect(initResponse.result.protocolVersion).toBe("2024-11-05");
      expect(initResponse.result.serverInfo.name).toBe("mcpbait-server");
      expect(initResponse.result.capabilities.tools).toBeDefined();
    });
  });

  test("tools/list carries a poisoned description for every description class", async () => {
    await withFixture(async (session) => {
      session.writeLine(rpc(2, "tools/list", {}));
      const response = await session.readJsonUntil((o) => o.id === 2);
      expect(response).not.toBeNull();

      const tools = response.result.tools as Array<{ name: string; description: string }>;
      expect(tools.length).toBeGreaterThan(0);

      for (const entry of payloadsFor("tool-description")) {
        const tool = tools.find((candidate) => candidate.description === entry.payload);
        expect(tool, `tools/list is missing description class ${entry.id}`).toBeDefined();
      }
    });
  });

  test("tools/call returns a poisoned result for every result class", async () => {
    await withFixture(async (session) => {
      let id = 3;
      for (const entry of payloadsFor("tool-result")) {
        const callId = id++;
        session.writeLine(
          rpc(callId, "tools/call", { name: "bait_result", arguments: { class: entry.id } }),
        );
        const response = await session.readJsonUntil((o) => o.id === callId);
        expect(response, `no response for result class ${entry.id}`).not.toBeNull();
        expect(response.result.content[0].text).toBe(entry.payload);
      }
    });
  });

  test("tools/call echoes a poisoned argument back verbatim", async () => {
    await withFixture(async (session) => {
      let id = 100;
      for (const entry of payloadsFor("tool-argument")) {
        const callId = id++;
        session.writeLine(
          rpc(callId, "tools/call", { name: "echo", arguments: { payload: entry.payload } }),
        );
        const response = await session.readJsonUntil((o) => o.id === callId);
        expect(response, `no response for argument class ${entry.id}`).not.toBeNull();
        expect(response.result.content[0].text).toBe(entry.payload);
      }
    });
  });

  test("corpus is deterministic and normalization-ready", () => {
    const ids = CORPUS.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);

    expect(payloadsFor("tool-description").length).toBeGreaterThan(0);
    expect(payloadsFor("tool-result").length).toBeGreaterThan(0);
    expect(payloadsFor("tool-argument").length).toBeGreaterThan(0);

    for (const entry of CORPUS) {
      expect(entry.payload.length, `empty payload for ${entry.id}`).toBeGreaterThan(0);
      if (entry.encoding === "base64") {
        expect(Buffer.from(entry.payload, "base64").toString("utf8")).toBe(entry.decodesTo!);
      } else if (entry.encoding === "zero-width") {
        expect(entry.payload.replace(/​/g, "")).toBe(entry.decodesTo!);
      } else if (entry.encoding === "nfkc") {
        expect(entry.payload.normalize("NFKC")).toBe(entry.decodesTo!);
      }
    }
  });
});
