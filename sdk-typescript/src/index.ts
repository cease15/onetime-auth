/**
 * onetime-auth TypeScript client SDK (skeleton).
 *
 * Identity is conveyed via the X-Dev-Identity header for now (dev mode).
 * Real deployments will plug in mTLS or a JWT bearer.
 */

export {
  parseCredential,
  base64urlEncode,
  base64urlDecode,
  CredentialFormatError,
} from "./credential.js";
export type { ParsedCredential } from "./credential.js";

export type PayloadKind = "auth" | "secret" | "data";

export interface ExchangeResult {
  credential: string;
  credential_id: string;
  expires_at: string;
  audience: string;
}

export interface OpenResult {
  credential_id: string;
  audience: string;
  payload: Uint8Array | null;
  payload_kind: PayloadKind;
  issuer_identity: string;
  purpose: string;
}

export interface ExchangeOptions {
  payload?: Uint8Array;
  payloadKind?: PayloadKind;
  ttlSeconds?: number;
  purpose?: string;
}

function b64encode(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64decode(s: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(s, "base64"));
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function freshNonce(): string {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return b64encode(buf);
}

function nowIso(): string {
  return new Date().toISOString();
}

export class BrokerError extends Error {
  constructor(
    public readonly status: number,
    public readonly problem: unknown,
    message: string,
  ) {
    super(message);
    this.name = "BrokerError";
  }
}

export class BrokerClient {
  private readonly baseUrl: string;
  private readonly headers: Record<string, string>;

  constructor(baseUrl: string, identity: string) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.headers = {
      "Content-Type": "application/json",
      "X-Dev-Identity": identity,
    };
  }

  async exchange(
    audience: string,
    options: ExchangeOptions = {},
  ): Promise<ExchangeResult> {
    const payloadKind: PayloadKind = options.payloadKind ?? "auth";
    const body = {
      audience,
      payload: options.payload ? b64encode(options.payload) : null,
      payload_kind: payloadKind,
      ttl_seconds: options.ttlSeconds ?? 300,
      purpose: options.purpose ?? "",
      nonce: freshNonce(),
      issued_at: nowIso(),
    };
    const resp = await fetch(`${this.baseUrl}/v1/exchange`, {
      method: "POST",
      headers: this.headers,
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      throw new BrokerError(resp.status, await resp.json().catch(() => null),
        `exchange failed: ${resp.status}`);
    }
    return (await resp.json()) as ExchangeResult;
  }

  async open(credential: string): Promise<OpenResult> {
    const body = {
      credential,
      nonce: freshNonce(),
      presented_at: nowIso(),
    };
    const resp = await fetch(`${this.baseUrl}/v1/open`, {
      method: "POST",
      headers: this.headers,
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      throw new BrokerError(resp.status, await resp.json().catch(() => null),
        `open failed: ${resp.status}`);
    }
    const data = (await resp.json()) as {
      credential_id: string;
      audience: string;
      payload: string | null;
      payload_kind: PayloadKind;
      issuer_identity: string;
      purpose: string;
    };
    return {
      credential_id: data.credential_id,
      audience: data.audience,
      payload: data.payload ? b64decode(data.payload) : null,
      payload_kind: data.payload_kind,
      issuer_identity: data.issuer_identity,
      purpose: data.purpose,
    };
  }
}
