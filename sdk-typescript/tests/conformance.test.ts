/**
 * Cross-SDK conformance: drive the TS parseCredential implementation
 * against the shared JSON vectors at tests/vectors/credential_format.json.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import { parseCredential, CredentialFormatError } from "../src/credential.js";

interface Vector {
  name: string;
  credential: string;
  must_fail?: boolean;
  expected_id_hex?: string;
  expected_secret_hex?: string;
}

interface VectorFile {
  version: string;
  description?: string;
  tests: Vector[];
}

const here = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(here, "../../tests/vectors/credential_format.json");
const data = JSON.parse(readFileSync(vectorsPath, "utf-8")) as VectorFile;

describe(`credential_format.json (${data.version})`, () => {
  it("contains at least one vector", () => {
    expect(data.tests.length).toBeGreaterThan(0);
  });

  for (const vec of data.tests) {
    if (vec.must_fail) {
      it(`rejects: ${vec.name}`, () => {
        expect(() => parseCredential(vec.credential)).toThrow(
          CredentialFormatError,
        );
      });
    } else {
      it(`accepts: ${vec.name}`, () => {
        const parsed = parseCredential(vec.credential);
        expect(parsed.idHex).toBe(vec.expected_id_hex);
        expect(parsed.secretHex).toBe(vec.expected_secret_hex);
        expect(parsed.idBytes).toBeInstanceOf(Uint8Array);
        expect(parsed.secretBytes).toBeInstanceOf(Uint8Array);
        expect(parsed.idBytes.length).toBe(16);
        expect(parsed.secretBytes.length).toBe(32);
      });
    }
  }
});
