import { sha256, constantTimeEqual } from "./util.js";
import { RPIDMismatchError, UnsupportedAlgorithmError } from "./errors.js";
import { decode } from "cbor-x";
import { cborItemEnd } from "./cbor-boundary.js";

const MIN_AUTH_DATA_LEN = 37;

export interface ParsedAuthData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  credentialId?: Uint8Array;
  credentialKey?: Uint8Array;
}

export function parseAuthenticatorData(
  authData: Uint8Array,
  expectCredData: boolean,
): ParsedAuthData {
  if (authData.length < MIN_AUTH_DATA_LEN) {
    throw new Error("authenticator_data_too_short");
  }

  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const view = new DataView(
    authData.buffer,
    authData.byteOffset,
    authData.byteLength,
  );
  const signCount = view.getUint32(33);

  const result: ParsedAuthData = { rpIdHash, flags, signCount };

  if (expectCredData) {
    const hasAttestedCredData = (flags & 0x40) !== 0;
    if (!hasAttestedCredData) {
      throw new Error("no_attested_credential_data");
    }

    // Need at least 37 + 16 (AAGUID) + 2 (credID length) = 55 bytes
    if (authData.length < 55) {
      throw new Error("authenticator_data_too_short");
    }

    let offset = 37;
    // AAGUID: 16 bytes
    offset += 16;
    // Credential ID length: 2 bytes big-endian
    const credIdLen = view.getUint16(offset);
    offset += 2;
    if (authData.length < offset + credIdLen) {
      throw new Error("authenticator_data_too_short");
    }
    result.credentialId = authData.slice(offset, offset + credIdLen);
    offset += credIdLen;
    let keyEnd: number;
    try {
      keyEnd = cborItemEnd(authData, offset);
    } catch { throw new UnsupportedAlgorithmError(); }
    result.credentialKey = authData.slice(offset, keyEnd);
    if ((flags & 0x80) !== 0) {
      const extensionBytes = authData.slice(keyEnd);
      if (extensionBytes.length === 0 || extensionBytes[0] >> 5 !== 5 || cborItemEnd(extensionBytes) !== extensionBytes.length) {
        throw new Error("invalid authenticator extensions");
      }
      decode(extensionBytes);
    } else if (keyEnd !== authData.length) {
      throw new Error("authenticator_data_trailing_bytes");
    }
  }

  return result;
}

export function verifyRPIdHash(
  authDataRPIdHash: Uint8Array,
  rpId: string,
): void {
  const expected = sha256(new TextEncoder().encode(rpId));
  if (!constantTimeEqual(authDataRPIdHash, expected)) {
    throw new RPIDMismatchError();
  }
}
