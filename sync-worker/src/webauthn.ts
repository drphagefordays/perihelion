/**
 * Zero-dependency WebAuthn Level 3 / FIDO2 cryptographic verifier for Cloudflare Workers.
 *
 * Security invariants enforced:
 *  - Constant-time challenge and rpIdHash comparison
 *  - Strict clientDataJSON.type ("webauthn.create" / "webauthn.get") and origin allowlisting
 *    (HTTPS web origins + verified Android APK signing-certificate SHA-256 `android:apk-key-hash:`)
 *  - Mandatory User Presence (UP, bit 0) AND User Verification (UV, bit 2) authenticator flags
 *  - Bounded deterministic CBOR decoding for attestationObject and COSE public keys
 *  - WebCrypto curve-point & key validation (`ES256` P-256, `EdDSA` Ed25519, `RS256`)
 *  - Strict ASN.1 DER -> IEEE P1363 ECDSA signature conversion & cryptographic signature verification
 *  - Monotonic signCount anti-cloning check
 */

export const DEFAULT_ALLOWED_RP_IDS = [
  "perihelion.davidparker.se",
  "emberglass.davidparker.se",
]

// Release & local debug APK signing certificate SHA-256 digests (hex) for `se.davidparker.readingportal`
export const DEFAULT_ANDROID_CERT_SHA256_HEX = [
  "9c5fbb14e1825ec3dfb755cae75acfaa5469730317f91e843e3a85afe05a3f7d",
  "84c5d3980cb70983d9dedb7b2e1e3519b29e0dff745e77e92dd675c0a22f51cf",
]

const COSE_ALG_ES256 = -7
const COSE_ALG_EDDSA = -8
const COSE_ALG_RS256 = -257

const FLAG_UP = 0x01 // User Present
const FLAG_UV = 0x04 // User Verified (Biometric / PIN)
const FLAG_AT = 0x40 // Attested Credential Data included

export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = ""
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i])
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

export function base64UrlToBytes(input: string): Uint8Array | null {
  if (typeof input !== "string" || input.length === 0 || input.length > 65536) return null
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(input)) return null
  const std = input.replace(/-/g, "+").replace(/_/g, "/")
  const mod = std.length % 4
  if (mod === 1) return null
  const padded = mod === 0 ? std : std + "=".repeat(4 - mod)
  try {
    const bin = atob(padded)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i)
    }
    return out
  } catch {
    return null
  }
}

function hexToBytes32(hex: string): Uint8Array | null {
  const clean = hex.trim().replace(/:/g, "").toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(clean)) return null
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function bytesToStdBase64(bytes: Uint8Array): string {
  let bin = ""
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i])
  }
  return btoa(bin)
}

export function androidApkOriginFromCertSha256Hex(hex: string): string | null {
  const bytes = hexToBytes32(hex)
  if (!bytes) return null
  return `android:apk-key-hash:${bytesToBase64Url(bytes)}`
}

export function androidApkOriginVariantsFromCertSha256Hex(hex: string): string[] {
  const bytes = hexToBytes32(hex)
  if (!bytes) return []
  const b64url = bytesToBase64Url(bytes)
  const stdB64 = bytesToStdBase64(bytes)
  return [
    `android:apk-key-hash:${b64url}`,
    `android:apk-key-hash:${stdB64}`,
    `android:apk-key-hash-sha256:${b64url}`,
  ]
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  let diff = 0
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength)
  copy.set(data)
  const digest = await crypto.subtle.digest("SHA-256", copy)
  return new Uint8Array(digest)
}

export function buildAllowedWebAuthnOrigins(
  allowedHttpOrigins: Set<string>,
  rawAndroidCertHashes?: string
): Set<string> {
  const set = new Set<string>(allowedHttpOrigins)
  const certHexes = new Set<string>(DEFAULT_ANDROID_CERT_SHA256_HEX)
  if (rawAndroidCertHashes) {
    for (const part of rawAndroidCertHashes.split(",")) {
      const clean = part.trim().replace(/:/g, "").toLowerCase()
      if (clean) certHexes.add(clean)
    }
  }
  for (const hex of certHexes) {
    for (const apkOrigin of androidApkOriginVariantsFromCertSha256Hex(hex)) {
      set.add(apkOrigin)
    }
  }
  return set
}

export function isValidRpId(rpId: string, httpOrigin: string | null): boolean {
  if (DEFAULT_ALLOWED_RP_IDS.includes(rpId)) return true
  if (rpId === "localhost" && httpOrigin) {
    try {
      const parsed = new URL(httpOrigin)
      return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1"
    } catch {
      return false
    }
  }
  return false
}

function isAllowedClientOrigin(
  clientOrigin: string,
  rpId: string,
  allowedOrigins: Set<string>
): boolean {
  if (allowedOrigins.has(clientOrigin)) return true
  if (rpId === "localhost") {
    try {
      const parsed = new URL(clientOrigin)
      return (
        (parsed.protocol === "http:" || parsed.protocol === "https:") &&
        (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
      )
    } catch {
      return false
    }
  }
  return false
}

// ---------------------------------------------------------------- Minimal Bounded CBOR Decoder

type CborValue = number | string | Uint8Array | CborValue[] | Map<number | string, CborValue> | boolean | null

function decodeCborItem(buf: Uint8Array, offset: number, depth = 0): { value: CborValue; next: number } {
  if (depth > 8) throw new Error("cbor_max_depth")
  if (offset >= buf.length) throw new Error("cbor_eof")

  const initial = buf[offset]
  const major = initial >> 5
  const info = initial & 0x1f
  let pos = offset + 1

  const readLength = (): number => {
    if (info < 24) return info
    if (info === 24) {
      if (pos + 1 > buf.length) throw new Error("cbor_eof")
      return buf[pos++]
    }
    if (info === 25) {
      if (pos + 2 > buf.length) throw new Error("cbor_eof")
      const v = (buf[pos] << 8) | buf[pos + 1]
      pos += 2
      return v
    }
    if (info === 26) {
      if (pos + 4 > buf.length) throw new Error("cbor_eof")
      const v =
        buf[pos] * 0x1000000 +
        ((buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3])
      pos += 4
      if (v > 0x7fffffff) throw new Error("cbor_int_overflow")
      return v
    }
    throw new Error("cbor_unsupported_length")
  }

  switch (major) {
    case 0: // Unsigned integer
      return { value: readLength(), next: pos }
    case 1: // Negative integer (-1 - n)
      return { value: -1 - readLength(), next: pos }
    case 2: { // Byte string
      const len = readLength()
      if (pos + len > buf.length) throw new Error("cbor_eof")
      const slice = buf.slice(pos, pos + len)
      return { value: slice, next: pos + len }
    }
    case 3: { // Text string
      const len = readLength()
      if (pos + len > buf.length) throw new Error("cbor_eof")
      const text = new TextDecoder().decode(buf.subarray(pos, pos + len))
      return { value: text, next: pos + len }
    }
    case 4: { // Array
      const len = readLength()
      if (len > 256) throw new Error("cbor_array_too_large")
      const arr: CborValue[] = []
      let cur = pos
      for (let i = 0; i < len; i++) {
        const item = decodeCborItem(buf, cur, depth + 1)
        arr.push(item.value)
        cur = item.next
      }
      return { value: arr, next: cur }
    }
    case 5: { // Map
      const len = readLength()
      if (len > 128) throw new Error("cbor_map_too_large")
      const map = new Map<number | string, CborValue>()
      let cur = pos
      for (let i = 0; i < len; i++) {
        const k = decodeCborItem(buf, cur, depth + 1)
        if (typeof k.value !== "number" && typeof k.value !== "string") {
          throw new Error("cbor_invalid_map_key")
        }
        const v = decodeCborItem(buf, k.next, depth + 1)
        map.set(k.value, v.value)
        cur = v.next
      }
      return { value: map, next: cur }
    }
    case 7: { // Simple / Booleans / Null
      if (info === 20) return { value: false, next: pos }
      if (info === 21) return { value: true, next: pos }
      if (info === 22 || info === 23) return { value: null, next: pos }
      throw new Error("cbor_unsupported_simple")
    }
    default:
      throw new Error("cbor_unsupported_major")
  }
}

// ---------------------------------------------------------------- COSE Public Key & Signature Helpers

interface ParsedCosePublicKey {
  coseAlg: number
  jwk: JsonWebKey
  cryptoKey: CryptoKey
}

async function importCosePublicKey(coseMap: Map<number | string, CborValue>): Promise<ParsedCosePublicKey> {
  const kty = coseMap.get(1)
  const alg = coseMap.get(3)

  // ES256 (ECDSA P-256 + SHA-256)
  if (kty === 2 && alg === COSE_ALG_ES256) {
    const crv = coseMap.get(-1)
    const x = coseMap.get(-2)
    const y = coseMap.get(-3)
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new Error("invalid_es256_cose_key")
    }
    const jwk: JsonWebKey = {
      kty: "EC",
      crv: "P-256",
      x: bytesToBase64Url(x),
      y: bytesToBase64Url(y),
      ext: true,
    }
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    )
    return { coseAlg: COSE_ALG_ES256, jwk, cryptoKey }
  }

  // EdDSA (Ed25519)
  if (kty === 1 && alg === COSE_ALG_EDDSA) {
    const crv = coseMap.get(-1)
    const x = coseMap.get(-2)
    if (crv !== 6 || !(x instanceof Uint8Array) || x.length !== 32) {
      throw new Error("invalid_ed25519_cose_key")
    }
    const jwk: JsonWebKey = {
      kty: "OKP",
      crv: "Ed25519",
      x: bytesToBase64Url(x),
      ext: true,
    }
    const cryptoKey = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"])
    return { coseAlg: COSE_ALG_EDDSA, jwk, cryptoKey }
  }

  // RS256 (RSASSA-PKCS1-v1_5 + SHA-256)
  if (kty === 3 && alg === COSE_ALG_RS256) {
    const n = coseMap.get(-1)
    const e = coseMap.get(-2)
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 256 || e.length < 1) {
      throw new Error("invalid_rs256_cose_key")
    }
    const jwk: JsonWebKey = {
      kty: "RSA",
      alg: "RS256",
      n: bytesToBase64Url(n),
      e: bytesToBase64Url(e),
      ext: true,
    }
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    )
    return { coseAlg: COSE_ALG_RS256, jwk, cryptoKey }
  }

  throw new Error("unsupported_cose_algorithm")
}

async function importStoredJwk(jwkJson: string, coseAlg: number): Promise<CryptoKey> {
  const jwk = JSON.parse(jwkJson) as JsonWebKey
  if (coseAlg === COSE_ALG_ES256) {
    return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
  }
  if (coseAlg === COSE_ALG_EDDSA) {
    return crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"])
  }
  if (coseAlg === COSE_ALG_RS256) {
    return crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"])
  }
  throw new Error("unsupported_stored_cose_alg")
}

/**
 * Convert an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
 * into a 64-byte IEEE P1363 `(r_32B || s_32B)` buffer required by WebCrypto `ECDSA`.
 */
export function derToP1363Ecdsa256(der: Uint8Array): Uint8Array | null {
  // Already 64-byte P1363? Reject if starts with valid DER SEQUENCE matching full length, else parse strictly as DER
  if (der.length < 8 || der.length > 73 || der[0] !== 0x30) return null
  let pos = 1
  let seqLen = der[pos++]
  if (seqLen & 0x80) {
    const nBytes = seqLen & 0x7f
    if (nBytes !== 1 || pos >= der.length) return null
    seqLen = der[pos++]
  }
  if (pos + seqLen !== der.length) return null

  const readInt32 = (): Uint8Array | null => {
    if (pos + 2 > der.length || der[pos++] !== 0x02) return null
    const len = der[pos++]
    if (len < 1 || len > 33 || pos + len > der.length) return null
    let slice = der.subarray(pos, pos + len)
    pos += len
    while (slice.length > 32 && slice[0] === 0x00) {
      slice = slice.subarray(1)
    }
    if (slice.length > 32) return null
    const out = new Uint8Array(32)
    out.set(slice, 32 - slice.length)
    return out
  }

  const r = readInt32()
  const s = readInt32()
  if (!r || !s || pos !== der.length) return null
  const combined = new Uint8Array(64)
  combined.set(r, 0)
  combined.set(s, 32)
  return combined
}

// ---------------------------------------------------------------- Registration & Assertion Verifiers

export interface VerifiedRegistration {
  credentialId: string
  publicKeyJwk: string
  coseAlg: number
  signCount: number
}

export async function verifyPasskeyRegistration(opts: {
  attestationObjectB64Url: string
  clientDataJsonB64Url: string
  expectedChallengeB64Url: string
  expectedRpId: string
  allowedOrigins: Set<string>
}): Promise<{ ok: true; data: VerifiedRegistration } | { ok: false; error: string }> {
  const clientDataBytes = base64UrlToBytes(opts.clientDataJsonB64Url)
  const attBytes = base64UrlToBytes(opts.attestationObjectB64Url)
  const expectedChallengeBytes = base64UrlToBytes(opts.expectedChallengeB64Url)
  if (!clientDataBytes || !attBytes || !expectedChallengeBytes) {
    return { ok: false, error: "malformed_base64url" }
  }

  let clientData: { type?: unknown; challenge?: unknown; origin?: unknown }
  try {
    clientData = JSON.parse(new TextDecoder().decode(clientDataBytes))
  } catch {
    return { ok: false, error: "invalid_client_data_json" }
  }

  if (clientData.type !== "webauthn.create") {
    return { ok: false, error: "invalid_ceremony_type" }
  }
  if (typeof clientData.challenge !== "string") {
    return { ok: false, error: "missing_challenge" }
  }
  const gotChallengeBytes = base64UrlToBytes(clientData.challenge)
  if (!gotChallengeBytes || !constantTimeEqualBytes(gotChallengeBytes, expectedChallengeBytes)) {
    return { ok: false, error: "challenge_mismatch" }
  }
  if (
    typeof clientData.origin !== "string" ||
    !isAllowedClientOrigin(clientData.origin, opts.expectedRpId, opts.allowedOrigins)
  ) {
    return { ok: false, error: "disallowed_webauthn_origin" }
  }

  let authData: Uint8Array
  try {
    const decoded = decodeCborItem(attBytes, 0)
    if (!(decoded.value instanceof Map)) return { ok: false, error: "invalid_attestation_cbor" }
    const rawAuth = decoded.value.get("authData")
    if (!(rawAuth instanceof Uint8Array)) return { ok: false, error: "missing_auth_data" }
    authData = rawAuth
  } catch {
    return { ok: false, error: "attestation_cbor_decode_failed" }
  }

  // Minimum authData with attested credential data: 32 (rpIdHash) + 1 (flags) + 4 (signCount) + 16 (AAGUID) + 2 (credIdLen) + 16 + 1
  if (authData.byteLength < 56) {
    return { ok: false, error: "auth_data_too_short" }
  }

  const rpIdHash = authData.subarray(0, 32)
  const expectedRpIdHash = await sha256(new TextEncoder().encode(opts.expectedRpId))
  if (!constantTimeEqualBytes(rpIdHash, expectedRpIdHash)) {
    return { ok: false, error: "rp_id_hash_mismatch" }
  }

  const flags = authData[32]
  if ((flags & FLAG_UP) === 0 || (flags & FLAG_UV) === 0) {
    return { ok: false, error: "user_verification_required" }
  }
  if ((flags & FLAG_AT) === 0) {
    return { ok: false, error: "missing_attested_credential_data" }
  }

  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength)
  const signCount = view.getUint32(33, false)
  const credIdLen = view.getUint16(53, false)
  if (credIdLen < 16 || credIdLen > 1024 || 55 + credIdLen >= authData.byteLength) {
    return { ok: false, error: "invalid_credential_id_length" }
  }

  const credIdBytes = authData.subarray(55, 55 + credIdLen)
  const coseOffset = 55 + credIdLen

  let parsedKey: ParsedCosePublicKey
  try {
    const coseDecoded = decodeCborItem(authData, coseOffset)
    if (!(coseDecoded.value instanceof Map)) {
      return { ok: false, error: "invalid_cose_key_map" }
    }
    parsedKey = await importCosePublicKey(coseDecoded.value)
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "invalid_cose_public_key" }
  }

  return {
    ok: true,
    data: {
      credentialId: bytesToBase64Url(credIdBytes),
      publicKeyJwk: JSON.stringify(parsedKey.jwk),
      coseAlg: parsedKey.coseAlg,
      signCount,
    },
  }
}

export async function verifyPasskeyAuthentication(opts: {
  authenticatorDataB64Url: string
  clientDataJsonB64Url: string
  signatureB64Url: string
  expectedChallengeB64Url: string
  expectedRpId: string
  allowedOrigins: Set<string>
  storedPublicKeyJwk: string
  storedCoseAlg: number
  storedSignCount: number
}): Promise<{ ok: true; nextSignCount: number } | { ok: false; error: string }> {
  const authData = base64UrlToBytes(opts.authenticatorDataB64Url)
  const clientDataBytes = base64UrlToBytes(opts.clientDataJsonB64Url)
  const sigBytes = base64UrlToBytes(opts.signatureB64Url)
  const expectedChallengeBytes = base64UrlToBytes(opts.expectedChallengeB64Url)
  if (!authData || !clientDataBytes || !sigBytes || !expectedChallengeBytes) {
    return { ok: false, error: "malformed_base64url" }
  }
  if (authData.byteLength < 37) {
    return { ok: false, error: "auth_data_too_short" }
  }

  let clientData: { type?: unknown; challenge?: unknown; origin?: unknown }
  try {
    clientData = JSON.parse(new TextDecoder().decode(clientDataBytes))
  } catch {
    return { ok: false, error: "invalid_client_data_json" }
  }

  if (clientData.type !== "webauthn.get") {
    return { ok: false, error: "invalid_ceremony_type" }
  }
  if (typeof clientData.challenge !== "string") {
    return { ok: false, error: "missing_challenge" }
  }
  const gotChallengeBytes = base64UrlToBytes(clientData.challenge)
  if (!gotChallengeBytes || !constantTimeEqualBytes(gotChallengeBytes, expectedChallengeBytes)) {
    return { ok: false, error: "challenge_mismatch" }
  }
  if (
    typeof clientData.origin !== "string" ||
    !isAllowedClientOrigin(clientData.origin, opts.expectedRpId, opts.allowedOrigins)
  ) {
    return { ok: false, error: "disallowed_webauthn_origin" }
  }

  const rpIdHash = authData.subarray(0, 32)
  const expectedRpIdHash = await sha256(new TextEncoder().encode(opts.expectedRpId))
  if (!constantTimeEqualBytes(rpIdHash, expectedRpIdHash)) {
    return { ok: false, error: "rp_id_hash_mismatch" }
  }

  const flags = authData[32]
  if ((flags & FLAG_UP) === 0 || (flags & FLAG_UV) === 0) {
    return { ok: false, error: "user_verification_required" }
  }

  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength)
  const signCount = view.getUint32(33, false)
  // WebAuthn Level 3 anti-cloning check: synced passkeys report 0; hardware counters must strictly advance
  if (opts.storedSignCount > 0 || signCount > 0) {
    if (signCount <= opts.storedSignCount) {
      return { ok: false, error: "sign_count_regression_detected" }
    }
  }

  const clientDataHash = await sha256(clientDataBytes)
  const signedPayload = new Uint8Array(authData.byteLength + clientDataHash.byteLength)
  signedPayload.set(authData, 0)
  signedPayload.set(clientDataHash, authData.byteLength)

  let validSignature = false
  try {
    const cryptoKey = await importStoredJwk(opts.storedPublicKeyJwk, opts.storedCoseAlg)
    if (opts.storedCoseAlg === COSE_ALG_ES256) {
      const p1363 = derToP1363Ecdsa256(sigBytes)
      if (!p1363) return { ok: false, error: "invalid_ecdsa_der_signature" }
      const sigBuf = new Uint8Array(p1363.byteLength)
      sigBuf.set(p1363)
      validSignature = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        cryptoKey,
        sigBuf,
        signedPayload
      )
    } else if (opts.storedCoseAlg === COSE_ALG_EDDSA) {
      const sigBuf = new Uint8Array(sigBytes.byteLength)
      sigBuf.set(sigBytes)
      validSignature = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, sigBuf, signedPayload)
    } else if (opts.storedCoseAlg === COSE_ALG_RS256) {
      const sigBuf = new Uint8Array(sigBytes.byteLength)
      sigBuf.set(sigBytes)
      validSignature = await crypto.subtle.verify(
        { name: "RSASSA-PKCS1-v1_5" },
        cryptoKey,
        sigBuf,
        signedPayload
      )
    }
  } catch {
    return { ok: false, error: "signature_verification_error" }
  }

  if (!validSignature) {
    return { ok: false, error: "invalid_signature" }
  }

  return { ok: true, nextSignCount: Math.max(opts.storedSignCount, signCount) }
}
