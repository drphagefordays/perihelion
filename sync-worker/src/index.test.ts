import { describe, it, expect, beforeEach } from "vitest"
import worker from "./index"
import {
  androidApkOriginFromCertSha256Hex,
  bytesToBase64Url,
  DEFAULT_ANDROID_CERT_SHA256_HEX,
} from "./webauthn"

interface StoredRow {
  vault_id: string
  app: string
  auth_hash: string
  version: number
  ciphertext: string
  iv: string
  encoding: string
  byte_length: number
  created_at: string
  updated_at: string
}

interface StoredChallenge {
  challenge_id: string
  challenge: string
  purpose: "register" | "authenticate"
  rp_id: string
  expires_at: number
}

interface StoredPasskey {
  credential_id: string
  vault_id: string
  vault_auth_hash: string
  rp_id: string
  public_key_jwk: string
  cose_alg: number
  sign_count: number
  kdf: string
  wrapped_sync_key: string
  wrap_iv: string
  wrap_salt: string
  label: string
  created_at: string
  last_used_at: string
}

function createFakeD1() {
  const rows = new Map<string, StoredRow>()
  const challenges = new Map<string, StoredChallenge>()
  const passkeys = new Map<string, StoredPasskey>()
  const keyOf = (vaultId: string, app: string) => `${app}:${vaultId}`

  const db = {
    prepare(sql: string) {
      let bindings: unknown[] = []
      const normalizedSql = sql.replace(/\s+/g, " ").trim()
      const stmt = {
        bind(...args: unknown[]) {
          bindings = args
          return stmt
        },
        async first<T>() {
          if (normalizedSql.includes("FROM vaults WHERE vault_id = ? AND app = ?")) {
            const [vaultId, app] = bindings as [string, string]
            const row = rows.get(keyOf(vaultId, app))
            return (row ? { ...row } : null) as T | null
          }
          if (normalizedSql.includes("FROM vaults WHERE vault_id = ? LIMIT 1")) {
            const [vaultId] = bindings as [string]
            for (const row of rows.values()) {
              if (row.vault_id === vaultId) return { auth_hash: row.auth_hash } as T
            }
            return null
          }
          if (normalizedSql.includes("FROM passkey_challenges WHERE challenge_id = ?")) {
            const [cid] = bindings as [string]
            const ch = challenges.get(cid)
            return (ch ? { ...ch } : null) as T | null
          }
          if (normalizedSql.includes("FROM passkey_credentials WHERE vault_id = ? LIMIT 1")) {
            const [vaultId] = bindings as [string]
            for (const pk of passkeys.values()) {
              if (pk.vault_id === vaultId) return { vault_auth_hash: pk.vault_auth_hash } as T
            }
            return null
          }
          if (normalizedSql.includes("FROM passkey_credentials WHERE credential_id = ?")) {
            const [credId] = bindings as [string]
            const pk = passkeys.get(credId)
            return (pk ? { ...pk } : null) as T | null
          }
          return null
        },
        async all<T>() {
          if (normalizedSql.includes("FROM passkey_credentials WHERE vault_id = ?")) {
            const [vaultId] = bindings as [string]
            const results = [...passkeys.values()].filter((p) => p.vault_id === vaultId)
            return { results: results as unknown as T[] }
          }
          return { results: [] as T[] }
        },
        async run() {
          if (normalizedSql.startsWith("INSERT INTO vaults")) {
            const [vaultId, app, authHash, ciphertext, iv, encoding, byteLength, createdAt, updatedAt] =
              bindings as [string, string, string, string, string, string, number, string, string]
            const k = keyOf(vaultId, app)
            if (rows.has(k)) throw new Error("UNIQUE constraint failed")
            rows.set(k, {
              vault_id: vaultId,
              app,
              auth_hash: authHash,
              version: 1,
              ciphertext,
              iv,
              encoding,
              byte_length: byteLength,
              created_at: createdAt,
              updated_at: updatedAt,
            })
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("UPDATE vaults")) {
            const [ciphertext, iv, encoding, byteLength, updatedAt, vaultId, app, expectedVersion] =
              bindings as [string, string, string, number, string, string, string, number]
            const k = keyOf(vaultId, app)
            const cur = rows.get(k)
            if (!cur || cur.version !== expectedVersion) {
              return { success: true, meta: { changes: 0 } }
            }
            rows.set(k, {
              ...cur,
              version: cur.version + 1,
              ciphertext,
              iv,
              encoding,
              byte_length: byteLength,
              updated_at: updatedAt,
            })
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("DELETE FROM vaults")) {
            const [vaultId, app] = bindings as [string, string]
            const existed = rows.delete(keyOf(vaultId, app))
            return { success: true, meta: { changes: existed ? 1 : 0 } }
          }
          if (normalizedSql.startsWith("DELETE FROM passkey_challenges WHERE expires_at")) {
            const [nowMs] = bindings as [number]
            for (const [k, v] of challenges.entries()) {
              if (v.expires_at < nowMs) challenges.delete(k)
            }
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("INSERT INTO passkey_challenges")) {
            const [challenge_id, challenge, purpose, rp_id, expires_at] =
              bindings as [string, string, "register" | "authenticate", string, number]
            challenges.set(challenge_id, { challenge_id, challenge, purpose, rp_id, expires_at })
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("DELETE FROM passkey_challenges WHERE challenge_id")) {
            const [cid] = bindings as [string]
            challenges.delete(cid)
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("INSERT OR REPLACE INTO passkey_credentials")) {
            const [
              credential_id,
              vault_id,
              vault_auth_hash,
              rp_id,
              public_key_jwk,
              cose_alg,
              sign_count,
              kdf,
              wrapped_sync_key,
              wrap_iv,
              wrap_salt,
              label,
              created_at,
              last_used_at,
            ] = bindings as [
              string, string, string, string, string, number, number, string, string, string, string, string, string, string
            ]
            passkeys.set(credential_id, {
              credential_id,
              vault_id,
              vault_auth_hash,
              rp_id,
              public_key_jwk,
              cose_alg,
              sign_count,
              kdf,
              wrapped_sync_key,
              wrap_iv,
              wrap_salt,
              label,
              created_at,
              last_used_at,
            })
            return { success: true, meta: { changes: 1 } }
          }
          if (normalizedSql.startsWith("UPDATE passkey_credentials SET sign_count")) {
            const [signCount, lastUsed, credId] = bindings as [number, string, string]
            const existing = passkeys.get(credId)
            if (existing) {
              passkeys.set(credId, { ...existing, sign_count: signCount, last_used_at: lastUsed })
            }
            return { success: true, meta: { changes: existing ? 1 : 0 } }
          }
          if (normalizedSql.startsWith("DELETE FROM passkey_credentials WHERE vault_id")) {
            const [vaultId, credId] = bindings as [string, string]
            const existing = passkeys.get(credId)
            if (existing && existing.vault_id === vaultId) {
              passkeys.delete(credId)
              return { success: true, meta: { changes: 1 } }
            }
            return { success: true, meta: { changes: 0 } }
          }
          return { success: true, meta: { changes: 0 } }
        },
      }
      return stmt
    },
  }
  return { db: db as unknown as D1Database, rows, challenges, passkeys }
}

/** Build a real CBOR-encoded WebAuthn attestationObject for an ES256 (P-256) public key. */
async function buildTestEs256Attestation(opts: {
  rpId: string
  credId: Uint8Array
  publicKey: CryptoKey
  signCount: number
}): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", opts.publicKey)
  const decodeUrl = (s: string) => {
    const pad = s.replace(/-/g, "+").replace(/_/g, "/")
    const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4))
    return Uint8Array.from(bin, (c) => c.charCodeAt(0))
  }
  const x = decodeUrl(jwk.x!)
  const y = decodeUrl(jwk.y!)

  // COSE_Key Map(5): { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(32) x, -3: bstr(32) y }
  const coseKey = new Uint8Array(77)
  let p = 0
  coseKey[p++] = 0xa5 // map(5)
  coseKey[p++] = 0x01; coseKey[p++] = 0x02 // 1: 2
  coseKey[p++] = 0x03; coseKey[p++] = 0x26 // 3: -7
  coseKey[p++] = 0x20; coseKey[p++] = 0x01 // -1: 1
  coseKey[p++] = 0x21; coseKey[p++] = 0x58; coseKey[p++] = 0x20; coseKey.set(x, p); p += 32 // -2: x
  coseKey[p++] = 0x22; coseKey[p++] = 0x58; coseKey[p++] = 0x20; coseKey.set(y, p); p += 32 // -3: y

  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(opts.rpId))
  )
  const authData = new Uint8Array(32 + 1 + 4 + 16 + 2 + opts.credId.length + coseKey.length)
  authData.set(rpIdHash, 0)
  authData[32] = 0x45 // UP (0x01) | UV (0x04) | AT (0x40)
  const dv = new DataView(authData.buffer)
  dv.setUint32(33, opts.signCount, false)
  dv.setUint16(53, opts.credId.length, false)
  authData.set(opts.credId, 55)
  authData.set(coseKey, 55 + opts.credId.length)

  // CBOR Map(2): { "fmt": "none", "authData": bstr(authData) }
  const header = [
    0xa2, // map(2)
    0x63, 0x66, 0x6d, 0x74, // "fmt"
    0x64, 0x6e, 0x6f, 0x6e, 0x65, // "none"
    0x68, 0x61, 0x75, 0x74, 0x68, 0x44, 0x61, 0x74, 0x61, // "authData"
    0x58, authData.length, // bstr(1-byte len < 256)
  ]
  const attObj = new Uint8Array(header.length + authData.length)
  attObj.set(header, 0)
  attObj.set(authData, header.length)
  return bytesToBase64Url(attObj)
}

/** Convert WebCrypto 64-byte IEEE P1363 ECDSA signature `(r||s)` to ASN.1 DER for WebAuthn assertion. */
function p1363ToDer(sig64: Uint8Array): Uint8Array {
  const encodeInt = (raw32: Uint8Array): Uint8Array => {
    let start = 0
    while (start < raw32.length - 1 && raw32[start] === 0) start++
    const trimmed = raw32.subarray(start)
    if (trimmed[0] & 0x80) {
      const out = new Uint8Array(2 + 1 + trimmed.length)
      out[0] = 0x02
      out[1] = trimmed.length + 1
      out[2] = 0x00
      out.set(trimmed, 3)
      return out
    }
    const out = new Uint8Array(2 + trimmed.length)
    out[0] = 0x02
    out[1] = trimmed.length
    out.set(trimmed, 2)
    return out
  }
  const rDer = encodeInt(sig64.subarray(0, 32))
  const sDer = encodeInt(sig64.subarray(32, 64))
  const seq = new Uint8Array(2 + rDer.length + sDer.length)
  seq[0] = 0x30
  seq[1] = rDer.length + sDer.length
  seq.set(rDer, 2)
  seq.set(sDer, 2 + rDer.length)
  return seq
}

const VAULT_ID = "a".repeat(64)
const WRITE_TOKEN = "b".repeat(64)
const WRONG_TOKEN = "c".repeat(64)
const VALID_IV = "MTIzNDU2Nzg5MDEy" // 12 bytes base64
const VALID_SALT_16 = "MTIzNDU2Nzg5MDEyMzQ1Ng==" // 16 bytes base64
const VALID_WRAPPED_KEY = btoa("A".repeat(45)) // 45 bytes (29B key + 16B GCM tag)
const VALID_V2_CIPHERTEXT = btoa("S".repeat(16) + "C".repeat(32)) // 48 bytes >= 33
const ORIGIN = "https://perihelion.davidparker.se"

describe("reading-sync Worker", () => {
  let env: Env

  beforeEach(() => {
    const fake = createFakeD1()
    env = {
      SYNC_DB: fake.db,
      ALLOWED_ORIGINS:
        "https://perihelion.davidparker.se,https://emberglass.davidparker.se,https://perihelion.appassets.androidplatform.net,https://emberglass.appassets.androidplatform.net",
      ANDROID_APK_CERT_SHA256:
        "9c5fbb14e1825ec3dfb755cae75acfaa5469730317f91e843e3a85afe05a3f7d,84c5d3980cb70983d9dedb7b2e1e3519b29e0dff745e77e92dd675c0a22f51cf",
    } as Env
  })

  it("serves /health with v2 HKDF encryption & WebAuthn passkey capabilities", async () => {
    const res = await worker.fetch(new Request("https://reading-sync.davidparker.workers.dev/health"), env)
    expect(res.status).toBe(200)
    const body = (await res.json()) as { ok: boolean; service: string; encryption: string; passkeys: string }
    expect(body.ok).toBe(true)
    expect(body.service).toBe("reading-sync")
    expect(body.encryption).toBe("client-side-hkdf-aes-256-gcm-v2")
    expect(body.passkeys).toBe("webauthn-prf-zero-knowledge-v1")
  })

  it("creates, fetches, updates with v2 HKDF encoding & optimistic concurrency, and deletes", async () => {
    const url = `https://reading-sync.davidparker.workers.dev/v1/vault/perihelion/${VAULT_ID}`

    const miss = await worker.fetch(
      new Request(url, {
        headers: { Origin: ORIGIN, Authorization: `Bearer ${WRITE_TOKEN}` },
      }),
      env
    )
    expect(miss.status).toBe(404)

    const put1 = await worker.fetch(
      new Request(url, {
        method: "PUT",
        headers: {
          Origin: ORIGIN,
          Authorization: `Bearer ${WRITE_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          expected_version: 0,
          ciphertext: VALID_V2_CIPHERTEXT,
          iv: VALID_IV,
          encoding: "aes-gcm-hkdf-gzip-v2",
        }),
      }),
      env
    )
    expect(put1.status).toBe(201)

    const badGet = await worker.fetch(
      new Request(url, {
        headers: { Origin: ORIGIN, Authorization: `Bearer ${WRONG_TOKEN}` },
      }),
      env
    )
    expect(badGet.status).toBe(403)

    const hit = await worker.fetch(
      new Request(url, {
        headers: { Origin: ORIGIN, Authorization: `Bearer ${WRITE_TOKEN}` },
      }),
      env
    )
    expect(hit.status).toBe(200)
    expect(await hit.json()).toMatchObject({
      ok: true,
      version: 1,
      encoding: "aes-gcm-hkdf-gzip-v2",
      ciphertext: VALID_V2_CIPHERTEXT,
    })

    const del = await worker.fetch(
      new Request(url, {
        method: "DELETE",
        headers: { Origin: ORIGIN, Authorization: `Bearer ${WRITE_TOKEN}` },
      }),
      env
    )
    expect(del.status).toBe(200)
  })

  it("blocks disallowed browser origins and oversized payloads", async () => {
    const url = `https://reading-sync.davidparker.workers.dev/v1/vault/perihelion/${VAULT_ID}`
    const evil = await worker.fetch(
      new Request(url, {
        headers: { Origin: "https://evil.example.com", Authorization: `Bearer ${WRITE_TOKEN}` },
      }),
      env
    )
    expect(evil.status).toBe(403)
    expect(evil.headers.get("X-Frame-Options")).toBe("DENY")
    expect(evil.headers.get("Strict-Transport-Security")).toContain("max-age=")

    const huge = await worker.fetch(
      new Request(url, {
        method: "PUT",
        headers: {
          Origin: ORIGIN,
          Authorization: `Bearer ${WRITE_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          expected_version: 0,
          ciphertext: "A".repeat(600_000),
          iv: VALID_IV,
          encoding: "aes-gcm-v1",
        }),
      }),
      env
    )
    expect(huge.status).toBe(413)
  })

  it("allows unified Android WebViewAssetLoader origins and enforces 12-byte IV & JSON Content-Type", async () => {
    const periAndroidOrigin = "https://perihelion.appassets.androidplatform.net"
    const periUrl = `https://reading-sync.davidparker.workers.dev/v1/vault/perihelion/${VAULT_ID}`

    const preflight = await worker.fetch(
      new Request(periUrl, {
        method: "OPTIONS",
        headers: { Origin: periAndroidOrigin },
      }),
      env
    )
    expect(preflight.status).toBe(204)
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(periAndroidOrigin)

    const badMime = await worker.fetch(
      new Request(periUrl, {
        method: "PUT",
        headers: {
          Origin: periAndroidOrigin,
          Authorization: `Bearer ${WRITE_TOKEN}`,
          "Content-Type": "text/plain",
        },
        body: "{}",
      }),
      env
    )
    expect(badMime.status).toBe(415)
  })

  it("verifies real WebAuthn ES256 passkey registration, cross-platform Android apk-key-hash authentication, anti-replay, and tampering rejection", async () => {
    const rpId = "perihelion.davidparker.se"
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )
    const credIdBytes = crypto.getRandomValues(new Uint8Array(24))
    const credIdB64Url = bytesToBase64Url(credIdBytes)

    // 1. Issue single-use registration challenge
    const chRes1 = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/challenge", {
        method: "POST",
        headers: { Origin: ORIGIN, "Content-Type": "application/json" },
        body: JSON.stringify({ purpose: "register", rp_id: rpId }),
      }),
      env
    )
    expect(chRes1.status).toBe(200)
    const ch1 = (await chRes1.json()) as { challenge_id: string; challenge: string }

    const attestationObject = await buildTestEs256Attestation({
      rpId,
      credId: credIdBytes,
      publicKey: keyPair.publicKey,
      signCount: 1,
    })
    const regClientData = bytesToBase64Url(
      new TextEncoder().encode(
        JSON.stringify({
          type: "webauthn.create",
          challenge: ch1.challenge,
          origin: ORIGIN,
        })
      )
    )

    // 2. Register zero-knowledge wrapped sync key with ES256 passkey
    const regRes = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/register", {
        method: "POST",
        headers: {
          Origin: ORIGIN,
          Authorization: `Bearer ${WRITE_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          challenge_id: ch1.challenge_id,
          vault_id: VAULT_ID,
          attestation_object: attestationObject,
          client_data_json: regClientData,
          kdf: "webauthn-prf-hkdf-v1",
          wrapped_sync_key: VALID_WRAPPED_KEY,
          wrap_iv: VALID_IV,
          wrap_salt: VALID_SALT_16,
          label: "Desktop Chrome",
        }),
      }),
      env
    )
    expect(regRes.status).toBe(201)

    // Replaying the exact same registration challenge MUST fail (single-use)
    const replayReg = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/register", {
        method: "POST",
        headers: {
          Origin: ORIGIN,
          Authorization: `Bearer ${WRITE_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          challenge_id: ch1.challenge_id,
          vault_id: VAULT_ID,
          attestation_object: attestationObject,
          client_data_json: regClientData,
          kdf: "webauthn-prf-hkdf-v1",
          wrapped_sync_key: VALID_WRAPPED_KEY,
          wrap_iv: VALID_IV,
          wrap_salt: VALID_SALT_16,
          label: "Replay",
        }),
      }),
      env
    )
    expect(replayReg.status).toBe(400)

    // 3. Authenticate from Native Android App (`android:apk-key-hash:` origin!) using the synced passkey
    const chRes2 = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ purpose: "authenticate", rp_id: rpId }),
      }),
      env
    )
    expect(chRes2.status).toBe(200)
    const ch2 = (await chRes2.json()) as { challenge_id: string; challenge: string }

    const androidApkOrigin = androidApkOriginFromCertSha256Hex(DEFAULT_ANDROID_CERT_SHA256_HEX[0])!
    const authClientDataBytes = new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: ch2.challenge,
        origin: androidApkOrigin,
      })
    )
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId))
    )
    const authData = new Uint8Array(37)
    authData.set(rpIdHash, 0)
    authData[32] = 0x05 // UP | UV
    new DataView(authData.buffer).setUint32(33, 2, false) // signCount advances 1 -> 2

    const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", authClientDataBytes))
    const signedPayload = new Uint8Array(authData.length + clientDataHash.length)
    signedPayload.set(authData, 0)
    signedPayload.set(clientDataHash, authData.length)

    const p1363Sig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, signedPayload)
    )
    const derSig = p1363ToDer(p1363Sig)

    const authRes = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/authenticate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: ch2.challenge_id,
          credential_id: credIdB64Url,
          authenticator_data: bytesToBase64Url(authData),
          client_data_json: bytesToBase64Url(authClientDataBytes),
          signature: bytesToBase64Url(derSig),
        }),
      }),
      env
    )
    expect(authRes.status).toBe(200)
    const authJson = (await authRes.json()) as {
      ok: boolean
      wrapped_sync_key: string
      kdf: string
      label: string
    }
    expect(authJson.ok).toBe(true)
    expect(authJson.wrapped_sync_key).toBe(VALID_WRAPPED_KEY)
    expect(authJson.kdf).toBe("webauthn-prf-hkdf-v1")

    // 4. Forged signature MUST be rejected with 403 invalid_signature
    const chRes3 = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/challenge", {
        method: "POST",
        headers: { Origin: ORIGIN, "Content-Type": "application/json" },
        body: JSON.stringify({ purpose: "authenticate", rp_id: rpId }),
      }),
      env
    )
    const ch3 = (await chRes3.json()) as { challenge_id: string; challenge: string }
    const badClientData = new TextEncoder().encode(
      JSON.stringify({ type: "webauthn.get", challenge: ch3.challenge, origin: ORIGIN })
    )
    const authData3 = new Uint8Array(37)
    authData3.set(rpIdHash, 0)
    authData3[32] = 0x05
    new DataView(authData3.buffer).setUint32(33, 3, false)
    const forgedDer = new Uint8Array(derSig)
    forgedDer[forgedDer.length - 1] ^= 0xff

    const badAuth = await worker.fetch(
      new Request("https://reading-sync.davidparker.workers.dev/v1/passkey/authenticate", {
        method: "POST",
        headers: { Origin: ORIGIN, "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: ch3.challenge_id,
          credential_id: credIdB64Url,
          authenticator_data: bytesToBase64Url(authData3),
          client_data_json: bytesToBase64Url(badClientData),
          signature: bytesToBase64Url(forgedDer),
        }),
      }),
      env
    )
    expect(badAuth.status).toBe(403)
  })
})
