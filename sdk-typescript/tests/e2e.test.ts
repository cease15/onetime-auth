/**
 * End-to-end conformance against a live Broker.
 *
 * Runs only when OTEX_E2E_URL is set. The orchestrator (scripts/run-e2e.sh
 * or CI) spins up the Broker and points this at it.
 */
import { describe, it, expect } from "vitest";
import { BrokerClient, parseCredential } from "../src/index.js";

const url = process.env.OTEX_E2E_URL;
const runIf = url ? describe : describe.skip;

runIf("e2e against live broker at " + (url ?? "<none>"), () => {
  it("auth-only round trip", async () => {
    const issuer = new BrokerClient(url!, "svc-issuer");
    const audience = new BrokerClient(url!, "svc-audience");
    const r = await issuer.exchange("https://test.example", {
      payloadKind: "auth",
    });
    expect(r.credential).toMatch(/^otex_v1_/);
    expect(r.audience).toBe("https://test.example");

    const opened = await audience.open(r.credential);
    expect(opened.payload).toBeNull();
    expect(opened.payload_kind).toBe("auth");
    expect(opened.issuer_identity).toBe("svc-issuer");
  });

  it("secret round trip preserves payload bytes", async () => {
    const issuer = new BrokerClient(url!, "svc-issuer");
    const audience = new BrokerClient(url!, "svc-audience");
    const original = new TextEncoder().encode("database-password-shh");
    const r = await issuer.exchange("https://recipient.example", {
      payload: original,
      payloadKind: "secret",
    });
    const opened = await audience.open(r.credential);
    expect(opened.payload).not.toBeNull();
    expect(new TextDecoder().decode(opened.payload!)).toBe(
      "database-password-shh",
    );
  });

  it("double open fails (single-use enforcement)", async () => {
    const issuer = new BrokerClient(url!, "svc-issuer");
    const audience = new BrokerClient(url!, "svc-audience");
    const r = await issuer.exchange("https://x", { payloadKind: "auth" });
    await audience.open(r.credential); // succeeds
    await expect(audience.open(r.credential)).rejects.toThrow();
  });

  it("parseCredential accepts what the live broker emits", async () => {
    const issuer = new BrokerClient(url!, "svc-issuer");
    const r = await issuer.exchange("https://x", { payloadKind: "auth" });
    const parsed = parseCredential(r.credential);
    expect(parsed.idHex).toHaveLength(32);
    expect(parsed.secretHex).toHaveLength(64);
  });
});
