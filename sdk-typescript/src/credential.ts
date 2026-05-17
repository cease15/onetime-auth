/**
 * onetime-auth credential parsing (otex_v1 format, spec §6.1).
 *
 * Wire format: `otex_v1_<id>.<secret>`
 *   - id:     base64url-no-padding of exactly 16 bytes
 *   - secret: base64url-no-padding of exactly 32 bytes
 */

const CREDENTIAL_PREFIX = "otex_v1_";
const ID_BYTES_LEN = 16;
const SECRET_BYTES_LEN = 32;

/** Strict base64url alphabet (RFC 4648 §5), no padding. */
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export class CredentialFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CredentialFormatError";
  }
}

/** Encode bytes as base64url with no padding. */
export function base64urlEncode(bytes: Uint8Array): string {
  let b64: string;
  if (typeof Buffer !== "undefined") {
    b64 = Buffer.from(bytes).toString("base64");
  } else {
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    b64 = btoa(bin);
  }
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decode a base64url (no padding) string. Throws CredentialFormatError on invalid input. */
export function base64urlDecode(s: string): Uint8Array {
  if (!BASE64URL_RE.test(s)) {
    throw new CredentialFormatError("invalid base64url characters");
  }
  // Re-pad to a multiple of 4 for the underlying base64 decoder.
  const mod = s.length % 4;
  if (mod === 1) {
    throw new CredentialFormatError("invalid base64url length");
  }
  const padded = s + (mod === 0 ? "" : "=".repeat(4 - mod));
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(b64, "base64"));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    throw new CredentialFormatError("invalid base64url encoding");
  }
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

export interface ParsedCredential {
  idBytes: Uint8Array;
  secretBytes: Uint8Array;
  idHex: string;
  secretHex: string;
}

/**
 * Parse a credential string in `otex_v1_<id>.<secret>` form.
 * Throws CredentialFormatError on any malformed input.
 */
export function parseCredential(s: string): ParsedCredential {
  if (typeof s !== "string") {
    throw new CredentialFormatError("credential must be a string");
  }
  if (!s.startsWith(CREDENTIAL_PREFIX)) {
    throw new CredentialFormatError("credential missing 'otex_v1_' prefix");
  }
  const body = s.slice(CREDENTIAL_PREFIX.length);
  const dotIdx = body.indexOf(".");
  if (dotIdx < 0) {
    throw new CredentialFormatError("credential missing '.' separator");
  }
  // Ensure there is exactly one '.' separator inside the body.
  if (body.indexOf(".", dotIdx + 1) >= 0) {
    throw new CredentialFormatError("credential contains multiple '.' separators");
  }
  const idPart = body.slice(0, dotIdx);
  const secretPart = body.slice(dotIdx + 1);

  const idBytes = base64urlDecode(idPart);
  if (idBytes.length !== ID_BYTES_LEN) {
    throw new CredentialFormatError(
      `credential id must decode to ${ID_BYTES_LEN} bytes, got ${idBytes.length}`,
    );
  }
  const secretBytes = base64urlDecode(secretPart);
  if (secretBytes.length !== SECRET_BYTES_LEN) {
    throw new CredentialFormatError(
      `credential secret must decode to ${SECRET_BYTES_LEN} bytes, got ${secretBytes.length}`,
    );
  }

  return {
    idBytes,
    secretBytes,
    idHex: toHex(idBytes),
    secretHex: toHex(secretBytes),
  };
}
