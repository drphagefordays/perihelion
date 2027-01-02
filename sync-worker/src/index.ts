/**
 * Reading Sync — Zero-knowledge E2E encrypted profile sync + WebAuthn Passkey Worker + D1.
 *
 * Shared backend for Perihelion (perihelion.davidparker.se),
 * Emberglass (emberglass.davidparker.se), and the unified Android app
 * (`se.davidparker.readingportal`).
 *
 * Security & Cryptography model:
 * - Client holds a 120-bit Sync Key and never transmits it in plaintext.
 * - Vault ciphertexts use per-write salted RFC 5869 HKDF-SHA256 + AES-256-GCM with
 *   context-bound AAD (`aes-gcm-hkdf-gzip-v2` / `aes-gcm-hkdf-v2`), retaining
 *   seamless backwards compatibility with `v1` vaults.
 * - Passkey login uses WebAuthn Level 3 discoverable credentials + client-side
 *   WebAuthn `prf` -> HKDF-SHA256 -> AES-256-GCM key wrapping (or 600k-iteration
 *   PBKDF2-HMAC-SHA256 fallback) so Cloudflare D1 only ever stores opaque wrapped
 *   ciphertext alongside the verified COSE public key.
 */
import {
  buildAllowedWebAuthnOrigins,
  bytesToBase64Url,
  isValidRpId,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
} from "./webauthn"
import {
  MAX_STEERING_BODY_BYTES,
  type ScanDropBook,
  type ScanDropRow,
  type ScanSteeringRow,
  buildAnonymizedAggregate,
  pruneStaleMultiUserResources,
  runWeeklyScanPass,
  safeParseJson,
  sanitizeSteeringPayload,
} from "./steering"

interface WorkerEnv extends Env {
  SCAN_STEERING_SECRET?: string
  MAX_TOTAL_VAULTS?: string
}

const DEFAULT_MAX_TOTAL_VAULTS = 500
const RATE_LIMIT_WINDOW_MS = 60_000
const CHALLENGE_RATE_LIMIT = 30
const VAULT_CREATE_RATE_LIMIT = 20

const VALID_APPS = new Set(["perihelion", "emberglass"] as const)
type SyncApp = "perihelion" | "emberglass"

const VALID_ENCODINGS = new Set([
  "aes-gcm-v1",
  "aes-gcm-gzip-v1",
  "aes-gcm-hkdf-v2",
  "aes-gcm-hkdf-gzip-v2",
] as const)
type VaultEncoding =
  | "aes-gcm-v1"
  | "aes-gcm-gzip-v1"
  | "aes-gcm-hkdf-v2"
  | "aes-gcm-hkdf-gzip-v2"

const VALID_PASSKEY_KDFS = new Set([
  "webauthn-prf-hkdf-v1",
  "pbkdf2-sha256-600k",
] as const)
type PasskeyKdf = "webauthn-prf-hkdf-v1" | "pbkdf2-sha256-600k"

const HEX_64_RE = /^[0-9a-f]{64}$/
const HEX_32_RE = /^[0-9a-f]{32}$/
const BASE64_RE = /^[A-Za-z0-9+/=_-]+$/
const MAX_CIPHERTEXT_CHARS = 524_288
const MAX_BODY_BYTES = 560_000
const MAX_PASSKEY_BODY_BYTES = 32_768
const CHALLENGE_TTL_MS = 120_000 // 120 seconds

const DEFAULT_ALLOWED_ORIGINS = [
  "https://perihelion.davidparker.se",
  "https://emberglass.davidparker.se",
  "https://perihelion.appassets.androidplatform.net",
  "https://emberglass.appassets.androidplatform.net",
]

interface VaultRow {
  vault_id: string
  app: SyncApp
  auth_hash: string
  version: number
  ciphertext: string
  iv: string
  encoding: VaultEncoding
  byte_length: number
  created_at: string
  updated_at: string
}

interface PasskeyChallengeRow {
  challenge_id: string
  challenge: string
  purpose: "register" | "authenticate"
  rp_id: string
  expires_at: number
}

interface PasskeyCredentialRow {
  credential_id: string
  vault_id: string
  vault_auth_hash: string
  rp_id: string
  public_key_jwk: string
  cose_alg: number
  sign_count: number
  kdf: PasskeyKdf
  wrapped_sync_key: string
  wrap_iv: string
  wrap_salt: string
  label: string
  created_at: string
  last_used_at: string
}

interface PutVaultBody {
  expected_version: number
  ciphertext: string
  iv: string
  encoding: VaultEncoding
}

interface SubtleWithTimingSafeEqual extends SubtleCrypto {
  timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean
}

function decodedBase64Length(b64: string): number | null {
  if (!b64 || !BASE64_RE.test(b64)) return null
  const normalized = b64.replace(/-/g, "+").replace(/_/g, "/")
  const padMod = normalized.length % 4
  if (padMod === 1) return null
  const padded = padMod === 0 ? normalized : normalized + "=".repeat(4 - padMod)
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) return null
  try {
    return atob(padded).length
  } catch {
    return null
  }
}

function parseAllowedOrigins(raw: string | undefined): Set<string> {
  const set = new Set<string>(DEFAULT_ALLOWED_ORIGINS)
  if (!raw) return set
  for (const entry of raw.split(",")) {
    const trimmed = entry.trim()
    if (trimmed) set.add(trimmed)
  }
  return set
}

function isAllowedOrigin(origin: string | null, allowed: Set<string>): boolean {
  if (!origin) return false
  if (allowed.has(origin)) return true
  try {
    const parsed = new URL(origin)
    if (
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true
    }
  } catch {
    return false
  }
  return false
}

function buildHeaders(origin: string | null, allowed: Set<string>, allowAnyOrigin = false): Headers {
  const originAllowed = Boolean(origin && isAllowedOrigin(origin, allowed))
  const headers = new Headers({
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": allowAnyOrigin || originAllowed ? "cross-origin" : "same-origin",
    Vary: "Origin",
  })
  if (allowAnyOrigin) {
    headers.set("Access-Control-Allow-Origin", "*")
  } else if (origin && originAllowed) {
    headers.set("Access-Control-Allow-Origin", origin)
    headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type")
    headers.set("Access-Control-Max-Age", "86400")
  }
  return headers
}

function jsonResponse(
  payload: unknown,
  status: number,
  origin: string | null,
  allowed: Set<string>,
  allowAnyOrigin = false
): Response {
  const headers = buildHeaders(origin, allowed, allowAnyOrigin)
  headers.set("Content-Type", "application/json; charset=utf-8")
  return new Response(JSON.stringify(payload), { status, headers })
}

async function sha256Bytes(text: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))
  return new Uint8Array(digest)
}

function bytesToHex(bytes: Uint8Array): string {
  let out = ""
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0")
  }
  return out
}

function hexToBytes(hex: string): Uint8Array | null {
  if (!HEX_64_RE.test(hex)) return null
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function constantTimeEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== 32 || b.byteLength !== 32) return false
  const subtle = crypto.subtle as SubtleWithTimingSafeEqual
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b)
  }
  let diff = 0
  for (let i = 0; i < 32; i++) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

function extractWriteToken(request: Request): string | null {
  const auth = request.headers.get("Authorization")
  if (!auth) return null
  const match = /^Bearer\s+([0-9a-f]{64})$/i.exec(auth.trim())
  return match ? match[1].toLowerCase() : null
}

function requireJsonContentType(request: Request): boolean {
  const ct = request.headers.get("Content-Type") ?? ""
  return ct.toLowerCase().startsWith("application/json")
}

async function readBoundedUtf8(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false; status: number; error: string }> {
  const contentLengthHeader = request.headers.get("Content-Length")
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader)
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large" }
    }
  }
  if (!request.body) {
    return { ok: false, status: 400, error: "empty_body" }
  }
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel()
        return { ok: false, status: 413, error: "payload_too_large" }
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return { ok: true, text: new TextDecoder().decode(merged) }
}

function validatePutBody(raw: unknown): { ok: true; body: PutVaultBody } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "invalid_json_object" }
  }
  const obj = raw as Record<string, unknown>
  const expectedVersion = obj.expected_version
  if (
    typeof expectedVersion !== "number" ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 0 ||
    expectedVersion > 1_000_000_000
  ) {
    return { ok: false, error: "invalid_expected_version" }
  }
  const encoding = obj.encoding
  if (typeof encoding !== "string" || !VALID_ENCODINGS.has(encoding as VaultEncoding)) {
    return { ok: false, error: "invalid_encoding" }
  }
  const iv = obj.iv
  if (
    typeof iv !== "string" ||
    iv.length < 16 ||
    iv.length > 24 ||
    decodedBase64Length(iv) !== 12
  ) {
    return { ok: false, error: "invalid_iv" }
  }
  const ciphertext = obj.ciphertext
  const decodedCtLen = typeof ciphertext === "string" ? decodedBase64Length(ciphertext) : null
  if (
    typeof ciphertext !== "string" ||
    ciphertext.length === 0 ||
    ciphertext.length > MAX_CIPHERTEXT_CHARS ||
    decodedCtLen === null
  ) {
    return { ok: false, error: "invalid_ciphertext" }
  }
  // v2 HKDF-salted envelopes carry 16B salt + >=17B AES-GCM ciphertext+tag
  if (
    (encoding === "aes-gcm-hkdf-v2" || encoding === "aes-gcm-hkdf-gzip-v2") &&
    decodedCtLen < 33
  ) {
    return { ok: false, error: "invalid_v2_ciphertext_length" }
  }
  return {
    ok: true,
    body: {
      expected_version: expectedVersion,
      ciphertext,
      iv,
      encoding: encoding as VaultEncoding,
    },
  }
}

function serializeVault(row: VaultRow) {
  return {
    app: row.app,
    version: row.version,
    ciphertext: row.ciphertext,
    iv: row.iv,
    encoding: row.encoding,
    byte_length: row.byte_length,
    updated_at: row.updated_at,
  }
}

function logEvent(fields: Record<string, unknown>): void {
  console.log(JSON.stringify({ service: "reading-sync", ...fields }))
}

/**
 * Privacy-preserving sliding-window rate limiter using SHA-256 hashed bucket keys
 * (never stores raw client IP addresses in D1).
 */
async function checkHashedIpRateLimit(
  db: D1Database,
  scope: string,
  request: Request,
  maxRequests: number,
  windowMs = RATE_LIMIT_WINDOW_MS
): Promise<{ allowed: boolean; retryAfterSeconds: number }> {
  const rawIp =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "anon"
  const bucketHash = bytesToHex(await sha256Bytes(`reading-sync:rl:v1:${scope}:${rawIp}`)).slice(0, 32)
  const nowMs = Date.now()
  const resetAt = nowMs + windowMs

  try {
    const existing = await db
      .prepare("SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?")
      .bind(bucketHash)
      .first<{ count: number; reset_at: number }>()

    if (!existing || existing.reset_at <= nowMs) {
      await db
        .prepare(
          "INSERT INTO rate_limits (bucket_key, count, reset_at) VALUES (?, 1, ?) ON CONFLICT(bucket_key) DO UPDATE SET count = 1, reset_at = excluded.reset_at"
        )
        .bind(bucketHash, resetAt)
        .run()
      return { allowed: true, retryAfterSeconds: 0 }
    }

    if (existing.count >= maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.reset_at - nowMs) / 1000))
      return { allowed: false, retryAfterSeconds }
    }

    await db
      .prepare("UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?")
      .bind(bucketHash)
      .run()
    return { allowed: true, retryAfterSeconds: 0 }
  } catch {
    // Fail open if rate_limits table is mid-migration so legitimate syncs never break
    return { allowed: true, retryAfterSeconds: 0 }
  }
}

// ---------------------------------------------------------------- Passkey Handlers

async function handlePasskeyChallenge(
  request: Request,
  env: WorkerEnv,
  origin: string | null,
  allowedOrigins: Set<string>
): Promise<Response> {
  if (!requireJsonContentType(request)) {
    return jsonResponse({ error: "unsupported_media_type" }, 415, origin, allowedOrigins)
  }
  const rl = await checkHashedIpRateLimit(env.SYNC_DB, "passkey_challenge", request, CHALLENGE_RATE_LIMIT)
  if (!rl.allowed) {
    return jsonResponse(
      { error: "rate_limited", retry_after_seconds: rl.retryAfterSeconds },
      429,
      origin,
      allowedOrigins
    )
  }
  const rawBody = await readBoundedUtf8(request, 2048)
  if (!rawBody.ok) {
    return jsonResponse({ error: rawBody.error }, rawBody.status, origin, allowedOrigins)
  }
  let parsed: Record<string, unknown>
  try {
    parsed = JSON.parse(rawBody.text) as Record<string, unknown>
  } catch {
    return jsonResponse({ error: "malformed_json" }, 400, origin, allowedOrigins)
  }

  const purpose = parsed.purpose
  if (purpose !== "register" && purpose !== "authenticate") {
    return jsonResponse({ error: "invalid_purpose" }, 400, origin, allowedOrigins)
  }
  const rpId = typeof parsed.rp_id === "string" ? parsed.rp_id.trim().toLowerCase() : ""
  if (!isValidRpId(rpId, origin)) {
    return jsonResponse({ error: "invalid_rp_id" }, 400, origin, allowedOrigins)
  }

  const idBytes = new Uint8Array(16)
  const challengeBytes = new Uint8Array(32)
  crypto.getRandomValues(idBytes)
  crypto.getRandomValues(challengeBytes)
  const challengeId = bytesToHex(idBytes)
  const challenge = bytesToBase64Url(challengeBytes)
  const nowMs = Date.now()
  const expiresAt = nowMs + CHALLENGE_TTL_MS

  // Prune expired challenges opportunistically and store new single-use challenge
  await env.SYNC_DB.prepare("DELETE FROM passkey_challenges WHERE expires_at < ?")
    .bind(nowMs)
    .run()
    .catch(() => undefined)

  await env.SYNC_DB.prepare(
    "INSERT INTO passkey_challenges (challenge_id, challenge, purpose, rp_id, expires_at) VALUES (?, ?, ?, ?, ?)"
  )
    .bind(challengeId, challenge, purpose, rpId, expiresAt)
    .run()

  return jsonResponse(
    { ok: true, challenge_id: challengeId, challenge, rp_id: rpId, expires_at: expiresAt },
    200,
    origin,
    allowedOrigins
  )
}

async function consumeChallenge(
  env: Env,
  challengeId: string,
  expectedPurpose: "register" | "authenticate"
): Promise<PasskeyChallengeRow | null> {
  if (!HEX_32_RE.test(challengeId)) return null
  const row = await env.SYNC_DB.prepare(
    "SELECT challenge_id, challenge, purpose, rp_id, expires_at FROM passkey_challenges WHERE challenge_id = ?"
  )
    .bind(challengeId)
    .first<PasskeyChallengeRow>()

  // Always delete immediately so challenges are strictly single-use
  await env.SYNC_DB.prepare("DELETE FROM passkey_challenges WHERE challenge_id = ?")
    .bind(challengeId)
    .run()

  if (!row) return null
  if (row.purpose !== expectedPurpose) return null
  if (row.expires_at < Date.now()) return null
  return row
}

async function handlePasskeyRegister(
  request: Request,
  env: Env,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  if (!requireJsonContentType(request)) {
    return jsonResponse({ error: "unsupported_media_type" }, 415, origin, allowedOrigins)
  }
  const writeToken = extractWriteToken(request)
  if (!writeToken) {
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }

  const rawBody = await readBoundedUtf8(request, MAX_PASSKEY_BODY_BYTES)
  if (!rawBody.ok) {
    return jsonResponse({ error: rawBody.error }, rawBody.status, origin, allowedOrigins)
  }
  let obj: Record<string, unknown>
  try {
    obj = JSON.parse(rawBody.text) as Record<string, unknown>
  } catch {
    return jsonResponse({ error: "malformed_json" }, 400, origin, allowedOrigins)
  }

  const challengeId = typeof obj.challenge_id === "string" ? obj.challenge_id : ""
  const vaultId = typeof obj.vault_id === "string" ? obj.vault_id.toLowerCase() : ""
  const attestationObject = typeof obj.attestation_object === "string" ? obj.attestation_object : ""
  const clientDataJson = typeof obj.client_data_json === "string" ? obj.client_data_json : ""
  const kdf = typeof obj.kdf === "string" ? obj.kdf : ""
  const wrappedSyncKey = typeof obj.wrapped_sync_key === "string" ? obj.wrapped_sync_key : ""
  const wrapIv = typeof obj.wrap_iv === "string" ? obj.wrap_iv : ""
  const wrapSalt = typeof obj.wrap_salt === "string" ? obj.wrap_salt : ""
  const rawLabel = typeof obj.label === "string" ? obj.label.trim() : "Passkey"
  const safeLabel = rawLabel.replace(/[^\w\s.·()-]/g, "").slice(0, 64) || "Passkey"

  if (!HEX_64_RE.test(vaultId)) {
    return jsonResponse({ error: "invalid_vault_id" }, 400, origin, allowedOrigins)
  }
  if (!VALID_PASSKEY_KDFS.has(kdf as PasskeyKdf)) {
    return jsonResponse({ error: "invalid_kdf" }, 400, origin, allowedOrigins)
  }
  const wrappedLen = decodedBase64Length(wrappedSyncKey)
  if (
    decodedBase64Length(wrapIv) !== 12 ||
    decodedBase64Length(wrapSalt) !== 16 ||
    wrappedLen === null ||
    wrappedLen < 36 ||
    wrappedLen > 160
  ) {
    return jsonResponse({ error: "invalid_wrapped_key_envelope" }, 400, origin, allowedOrigins)
  }

  const challengeRow = await consumeChallenge(env, challengeId, "register")
  if (!challengeRow) {
    return jsonResponse({ error: "invalid_or_expired_challenge" }, 400, origin, allowedOrigins)
  }

  // Verify caller owns the vault if any vault or passkey already exists for this vault_id
  const presentedHashBytes = await sha256Bytes(writeToken)
  const presentedHashHex = bytesToHex(presentedHashBytes)

  const existingVault = await env.SYNC_DB.prepare(
    "SELECT auth_hash FROM vaults WHERE vault_id = ? LIMIT 1"
  )
    .bind(vaultId)
    .first<{ auth_hash: string }>()

  if (existingVault) {
    const storedBytes = hexToBytes(existingVault.auth_hash)
    if (!storedBytes || !constantTimeEqual32(presentedHashBytes, storedBytes)) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }
  } else {
    const existingPasskey = await env.SYNC_DB.prepare(
      "SELECT vault_auth_hash FROM passkey_credentials WHERE vault_id = ? LIMIT 1"
    )
      .bind(vaultId)
      .first<{ vault_auth_hash: string }>()
    if (existingPasskey) {
      const storedBytes = hexToBytes(existingPasskey.vault_auth_hash)
      if (!storedBytes || !constantTimeEqual32(presentedHashBytes, storedBytes)) {
        return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
      }
    }
  }

  const webAuthnOrigins = buildAllowedWebAuthnOrigins(
    allowedOrigins,
    (env as unknown as { ANDROID_APK_CERT_SHA256?: string }).ANDROID_APK_CERT_SHA256
  )

  const verified = await verifyPasskeyRegistration({
    attestationObjectB64Url: attestationObject,
    clientDataJsonB64Url: clientDataJson,
    expectedChallengeB64Url: challengeRow.challenge,
    expectedRpId: challengeRow.rp_id,
    allowedOrigins: webAuthnOrigins,
  })

  if (!verified.ok) {
    logEvent({ event: "passkey_register_rejected", error: verified.error, status: 400 })
    return jsonResponse({ error: verified.error }, 400, origin, allowedOrigins)
  }

  const now = new Date().toISOString()
  await env.SYNC_DB.prepare(
    `INSERT OR REPLACE INTO passkey_credentials (
      credential_id, vault_id, vault_auth_hash, rp_id, public_key_jwk, cose_alg,
      sign_count, kdf, wrapped_sync_key, wrap_iv, wrap_salt, label, created_at, last_used_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      verified.data.credentialId,
      vaultId,
      presentedHashHex,
      challengeRow.rp_id,
      verified.data.publicKeyJwk,
      verified.data.coseAlg,
      verified.data.signCount,
      kdf,
      wrappedSyncKey,
      wrapIv,
      wrapSalt,
      safeLabel,
      now,
      now
    )
    .run()

  logEvent({
    event: "passkey_registered",
    rp_id: challengeRow.rp_id,
    alg: verified.data.coseAlg,
    kdf,
    status: 201,
    duration_ms: Date.now() - startedAt,
  })

  return jsonResponse(
    {
      ok: true,
      credential_id: verified.data.credentialId,
      rp_id: challengeRow.rp_id,
      kdf,
      label: safeLabel,
      created_at: now,
    },
    201,
    origin,
    allowedOrigins
  )
}

async function handlePasskeyAuthenticate(
  request: Request,
  env: Env,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  if (!requireJsonContentType(request)) {
    return jsonResponse({ error: "unsupported_media_type" }, 415, origin, allowedOrigins)
  }
  const rawBody = await readBoundedUtf8(request, MAX_PASSKEY_BODY_BYTES)
  if (!rawBody.ok) {
    return jsonResponse({ error: rawBody.error }, rawBody.status, origin, allowedOrigins)
  }
  let obj: Record<string, unknown>
  try {
    obj = JSON.parse(rawBody.text) as Record<string, unknown>
  } catch {
    return jsonResponse({ error: "malformed_json" }, 400, origin, allowedOrigins)
  }

  const challengeId = typeof obj.challenge_id === "string" ? obj.challenge_id : ""
  const credentialId = typeof obj.credential_id === "string" ? obj.credential_id : ""
  const authenticatorData = typeof obj.authenticator_data === "string" ? obj.authenticator_data : ""
  const clientDataJson = typeof obj.client_data_json === "string" ? obj.client_data_json : ""
  const signature = typeof obj.signature === "string" ? obj.signature : ""

  if (!credentialId || credentialId.length > 1400 || !BASE64_RE.test(credentialId)) {
    return jsonResponse({ error: "invalid_credential_id" }, 400, origin, allowedOrigins)
  }

  const challengeRow = await consumeChallenge(env, challengeId, "authenticate")
  if (!challengeRow) {
    return jsonResponse({ error: "invalid_or_expired_challenge" }, 400, origin, allowedOrigins)
  }

  const stored = await env.SYNC_DB.prepare(
    `SELECT credential_id, vault_id, vault_auth_hash, rp_id, public_key_jwk, cose_alg,
            sign_count, kdf, wrapped_sync_key, wrap_iv, wrap_salt, label, created_at, last_used_at
       FROM passkey_credentials
      WHERE credential_id = ?`
  )
    .bind(credentialId)
    .first<PasskeyCredentialRow>()

  if (!stored || stored.rp_id !== challengeRow.rp_id) {
    logEvent({ event: "passkey_auth_unknown_credential", status: 404 })
    return jsonResponse({ error: "passkey_not_registered" }, 404, origin, allowedOrigins)
  }

  const webAuthnOrigins = buildAllowedWebAuthnOrigins(
    allowedOrigins,
    (env as unknown as { ANDROID_APK_CERT_SHA256?: string }).ANDROID_APK_CERT_SHA256
  )

  const verified = await verifyPasskeyAuthentication({
    authenticatorDataB64Url: authenticatorData,
    clientDataJsonB64Url: clientDataJson,
    signatureB64Url: signature,
    expectedChallengeB64Url: challengeRow.challenge,
    expectedRpId: stored.rp_id,
    allowedOrigins: webAuthnOrigins,
    storedPublicKeyJwk: stored.public_key_jwk,
    storedCoseAlg: stored.cose_alg,
    storedSignCount: stored.sign_count,
  })

  if (!verified.ok) {
    logEvent({ event: "passkey_auth_rejected", error: verified.error, status: 403 })
    return jsonResponse({ error: verified.error }, 403, origin, allowedOrigins)
  }

  const now = new Date().toISOString()
  await env.SYNC_DB.prepare(
    "UPDATE passkey_credentials SET sign_count = ?, last_used_at = ? WHERE credential_id = ?"
  )
    .bind(verified.nextSignCount, now, stored.credential_id)
    .run()

  logEvent({
    event: "passkey_authenticated",
    rp_id: stored.rp_id,
    kdf: stored.kdf,
    status: 200,
    duration_ms: Date.now() - startedAt,
  })

  return jsonResponse(
    {
      ok: true,
      credential_id: stored.credential_id,
      rp_id: stored.rp_id,
      kdf: stored.kdf,
      wrapped_sync_key: stored.wrapped_sync_key,
      wrap_iv: stored.wrap_iv,
      wrap_salt: stored.wrap_salt,
      label: stored.label,
    },
    200,
    origin,
    allowedOrigins
  )
}

async function handlePasskeyListOrDelete(
  request: Request,
  env: Env,
  vaultId: string,
  credentialId: string | null,
  origin: string | null,
  allowedOrigins: Set<string>
): Promise<Response> {
  const writeToken = extractWriteToken(request)
  if (!writeToken) {
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }
  const presentedHashBytes = await sha256Bytes(writeToken)

  const rowsRes = await env.SYNC_DB.prepare(
    `SELECT credential_id, vault_auth_hash, rp_id, kdf, label, created_at, last_used_at
       FROM passkey_credentials
      WHERE vault_id = ?
      ORDER BY created_at DESC`
  )
    .bind(vaultId)
    .all<{
      credential_id: string
      vault_auth_hash: string
      rp_id: string
      kdf: PasskeyKdf
      label: string
      created_at: string
      last_used_at: string
    }>()

  const rows = rowsRes.results ?? []
  if (rows.length > 0) {
    const storedHashBytes = hexToBytes(rows[0].vault_auth_hash)
    if (!storedHashBytes || !constantTimeEqual32(presentedHashBytes, storedHashBytes)) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }
  }

  if (request.method === "GET" && credentialId === null) {
    return jsonResponse(
      {
        ok: true,
        passkeys: rows.map((r) => ({
          credential_id: r.credential_id,
          rp_id: r.rp_id,
          kdf: r.kdf,
          label: r.label,
          created_at: r.created_at,
          last_used_at: r.last_used_at,
        })),
      },
      200,
      origin,
      allowedOrigins
    )
  }

  if (request.method === "DELETE" && credentialId) {
    await env.SYNC_DB.prepare(
      "DELETE FROM passkey_credentials WHERE vault_id = ? AND credential_id = ?"
    )
      .bind(vaultId, credentialId)
      .run()
    return jsonResponse({ ok: true, deleted: true }, 200, origin, allowedOrigins)
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, origin, allowedOrigins)
}

// ---------------------------------------------------------------- Vault CRUD Handler

async function handleVaultRequest(
  request: Request,
  env: WorkerEnv,
  app: SyncApp,
  vaultId: string,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  const writeToken = extractWriteToken(request)
  if (!writeToken) {
    logEvent({ event: "auth_missing", method: request.method, app, status: 401 })
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }

  const presentedHashBytes = await sha256Bytes(writeToken)
  const presentedHashHex = bytesToHex(presentedHashBytes)

  if (request.method === "GET") {
    const row = await env.SYNC_DB.prepare(
      "SELECT vault_id, app, auth_hash, version, ciphertext, iv, encoding, byte_length, created_at, updated_at FROM vaults WHERE vault_id = ? AND app = ?"
    )
      .bind(vaultId, app)
      .first<VaultRow>()

    if (!row) {
      logEvent({ event: "vault_get", app, status: 404, duration_ms: Date.now() - startedAt })
      return jsonResponse({ error: "not_found" }, 404, origin, allowedOrigins)
    }

    const storedHashBytes = hexToBytes(row.auth_hash)
    if (!storedHashBytes || !constantTimeEqual32(presentedHashBytes, storedHashBytes)) {
      logEvent({ event: "vault_get_forbidden", app, status: 403, duration_ms: Date.now() - startedAt })
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }

    logEvent({
      event: "vault_get",
      app,
      status: 200,
      version: row.version,
      bytes: row.byte_length,
      duration_ms: Date.now() - startedAt,
    })
    return jsonResponse({ ok: true, ...serializeVault(row) }, 200, origin, allowedOrigins)
  }

  if (request.method === "PUT") {
    if (!requireJsonContentType(request)) {
      logEvent({ event: "vault_put_bad_content_type", app, status: 415 })
      return jsonResponse({ error: "unsupported_media_type" }, 415, origin, allowedOrigins)
    }

    const rawBody = await readBoundedUtf8(request, MAX_BODY_BYTES)
    if (!rawBody.ok) {
      logEvent({ event: "vault_put_rejected", app, status: rawBody.status, error: rawBody.error })
      return jsonResponse({ error: rawBody.error }, rawBody.status, origin, allowedOrigins)
    }

    let parsedJson: unknown
    try {
      parsedJson = JSON.parse(rawBody.text)
    } catch {
      return jsonResponse({ error: "malformed_json" }, 400, origin, allowedOrigins)
    }

    const validated = validatePutBody(parsedJson)
    if (!validated.ok) {
      return jsonResponse({ error: validated.error }, 400, origin, allowedOrigins)
    }

    const { expected_version, ciphertext, iv, encoding } = validated.body
    const byteLength = ciphertext.length
    const now = new Date().toISOString()

    const existing = await env.SYNC_DB.prepare(
      "SELECT vault_id, app, auth_hash, version, ciphertext, iv, encoding, byte_length, created_at, updated_at FROM vaults WHERE vault_id = ? AND app = ?"
    )
      .bind(vaultId, app)
      .first<VaultRow>()

    if (!existing) {
      if (expected_version !== 0) {
        logEvent({ event: "vault_put_conflict_missing", app, status: 409, expected_version })
        return jsonResponse(
          { error: "version_conflict", current_version: 0, vault: null },
          409,
          origin,
          allowedOrigins
        )
      }

      const rl = await checkHashedIpRateLimit(env.SYNC_DB, "vault_create", request, VAULT_CREATE_RATE_LIMIT)
      if (!rl.allowed) {
        return jsonResponse(
          { error: "rate_limited", retry_after_seconds: rl.retryAfterSeconds },
          429,
          origin,
          allowedOrigins
        )
      }

      const maxVaultsParsed = Number(env.MAX_TOTAL_VAULTS)
      const maxVaults =
        Number.isFinite(maxVaultsParsed) && maxVaultsParsed > 0 ? maxVaultsParsed : DEFAULT_MAX_TOTAL_VAULTS
      const countRow = await env.SYNC_DB.prepare("SELECT COUNT(*) AS total FROM vaults")
        .first<{ total: number }>()
        .catch(() => null)
      if (countRow && typeof countRow.total === "number" && countRow.total >= maxVaults) {
        logEvent({ event: "vault_capacity_reached", app, status: 507, total: countRow.total })
        return jsonResponse({ error: "vault_capacity_reached" }, 507, origin, allowedOrigins)
      }

      try {
        await env.SYNC_DB.prepare(
          "INSERT INTO vaults (vault_id, app, auth_hash, version, ciphertext, iv, encoding, byte_length, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?)"
        )
          .bind(vaultId, app, presentedHashHex, ciphertext, iv, encoding, byteLength, now, now)
          .run()

        logEvent({
          event: "vault_created",
          app,
          status: 201,
          version: 1,
          encoding,
          bytes: byteLength,
          duration_ms: Date.now() - startedAt,
        })
        return jsonResponse(
          { ok: true, app, version: 1, byte_length: byteLength, updated_at: now },
          201,
          origin,
          allowedOrigins
        )
      } catch {
        const raced = await env.SYNC_DB.prepare(
          "SELECT vault_id, app, auth_hash, version, ciphertext, iv, encoding, byte_length, created_at, updated_at FROM vaults WHERE vault_id = ? AND app = ?"
        )
          .bind(vaultId, app)
          .first<VaultRow>()

        if (!raced) throw new Error("Failed to insert vault")
        const racedHashBytes = hexToBytes(raced.auth_hash)
        if (!racedHashBytes || !constantTimeEqual32(presentedHashBytes, racedHashBytes)) {
          return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
        }
        return jsonResponse(
          { error: "version_conflict", current_version: raced.version, vault: serializeVault(raced) },
          409,
          origin,
          allowedOrigins
        )
      }
    }

    const storedHashBytes = hexToBytes(existing.auth_hash)
    if (!storedHashBytes || !constantTimeEqual32(presentedHashBytes, storedHashBytes)) {
      logEvent({ event: "vault_put_forbidden", app, status: 403, duration_ms: Date.now() - startedAt })
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }

    if (expected_version !== existing.version) {
      logEvent({
        event: "vault_put_conflict",
        app,
        status: 409,
        expected_version,
        current_version: existing.version,
        duration_ms: Date.now() - startedAt,
      })
      return jsonResponse(
        {
          error: "version_conflict",
          current_version: existing.version,
          vault: serializeVault(existing),
        },
        409,
        origin,
        allowedOrigins
      )
    }

    const updateRes = await env.SYNC_DB.prepare(
      "UPDATE vaults SET version = version + 1, ciphertext = ?, iv = ?, encoding = ?, byte_length = ?, updated_at = ? WHERE vault_id = ? AND app = ? AND version = ?"
    )
      .bind(ciphertext, iv, encoding, byteLength, now, vaultId, app, expected_version)
      .run()

    if ((updateRes.meta?.changes ?? 0) !== 1) {
      const latest = await env.SYNC_DB.prepare(
        "SELECT vault_id, app, auth_hash, version, ciphertext, iv, encoding, byte_length, created_at, updated_at FROM vaults WHERE vault_id = ? AND app = ?"
      )
        .bind(vaultId, app)
        .first<VaultRow>()

      return jsonResponse(
        {
          error: "version_conflict",
          current_version: latest?.version ?? 0,
          vault: latest ? serializeVault(latest) : null,
        },
        409,
        origin,
        allowedOrigins
      )
    }

    const nextVersion = existing.version + 1
    logEvent({
      event: "vault_updated",
      app,
      status: 200,
      version: nextVersion,
      encoding,
      bytes: byteLength,
      duration_ms: Date.now() - startedAt,
    })
    return jsonResponse(
      { ok: true, app, version: nextVersion, byte_length: byteLength, updated_at: now },
      200,
      origin,
      allowedOrigins
    )
  }

  if (request.method === "DELETE") {
    const existing = await env.SYNC_DB.prepare(
      "SELECT auth_hash FROM vaults WHERE vault_id = ? AND app = ?"
    )
      .bind(vaultId, app)
      .first<{ auth_hash: string }>()

    if (!existing) {
      return jsonResponse({ error: "not_found" }, 404, origin, allowedOrigins)
    }

    const storedHashBytes = hexToBytes(existing.auth_hash)
    if (!storedHashBytes || !constantTimeEqual32(presentedHashBytes, storedHashBytes)) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }

    await env.SYNC_DB.prepare("DELETE FROM vaults WHERE vault_id = ? AND app = ?")
      .bind(vaultId, app)
      .run()
    await env.SYNC_DB.prepare("DELETE FROM scan_steering WHERE vault_id = ? AND app = ?")
      .bind(vaultId, app)
      .run()
    await env.SYNC_DB.prepare("DELETE FROM scan_drops WHERE vault_id = ? AND app = ?")
      .bind(vaultId, app)
      .run()

    logEvent({ event: "vault_deleted", app, status: 200, duration_ms: Date.now() - startedAt })
    return jsonResponse({ ok: true, deleted: true }, 200, origin, allowedOrigins)
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, origin, allowedOrigins)
}

async function verifyVaultAuthForSteering(
  env: WorkerEnv,
  vaultId: string,
  app: SyncApp,
  presentedHashBytes: Uint8Array
): Promise<boolean> {
  const vaultRow = await env.SYNC_DB.prepare(
    "SELECT auth_hash FROM vaults WHERE vault_id = ? AND app = ?"
  )
    .bind(vaultId, app)
    .first<{ auth_hash: string }>()
  if (vaultRow) {
    const stored = hexToBytes(vaultRow.auth_hash)
    if (!stored || !constantTimeEqual32(presentedHashBytes, stored)) return false
  }
  const existingSteering = await env.SYNC_DB.prepare(
    "SELECT auth_hash FROM scan_steering WHERE vault_id = ? AND app = ?"
  )
    .bind(vaultId, app)
    .first<{ auth_hash: string }>()
  if (existingSteering) {
    const stored = hexToBytes(existingSteering.auth_hash)
    if (!stored || !constantTimeEqual32(presentedHashBytes, stored)) return false
  }
  const existingDrop = await env.SYNC_DB.prepare(
    "SELECT auth_hash FROM scan_drops WHERE vault_id = ? AND app = ?"
  )
    .bind(vaultId, app)
    .first<{ auth_hash: string }>()
  if (existingDrop) {
    const stored = hexToBytes(existingDrop.auth_hash)
    if (!stored || !constantTimeEqual32(presentedHashBytes, stored)) return false
  }
  return true
}

async function handleSteeringRequest(
  request: Request,
  env: WorkerEnv,
  app: SyncApp,
  vaultId: string,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  const token = extractWriteToken(request)
  if (!token) {
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }
  const presentedHashBytes = await sha256Bytes(token)
  const presentedHashHex = bytesToHex(presentedHashBytes)

  if (request.method === "GET") {
    const row = await env.SYNC_DB.prepare(
      "SELECT vault_id, app, auth_hash, discovery_focus_json, tag_weights_json, authors_json, edition_language, updated_at, last_scanned_at FROM scan_steering WHERE vault_id = ? AND app = ?"
    )
      .bind(vaultId, app)
      .first<ScanSteeringRow>()
    if (!row) {
      return jsonResponse({ enabled: false, app }, 200, origin, allowedOrigins)
    }
    const stored = hexToBytes(row.auth_hash)
    if (!stored || !constantTimeEqual32(presentedHashBytes, stored)) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }
    const focus = safeParseJson<string[]>(row.discovery_focus_json, [])
    const authors = safeParseJson<unknown[]>(row.authors_json, [])
    return jsonResponse(
      {
        enabled: true,
        app,
        updated_at: row.updated_at,
        last_scanned_at: row.last_scanned_at,
        author_count: authors.length,
        focus_count: focus.length,
      },
      200,
      origin,
      allowedOrigins
    )
  }

  if (request.method === "PUT") {
    if (!requireJsonContentType(request)) {
      return jsonResponse({ error: "unsupported_media_type" }, 415, origin, allowedOrigins)
    }
    const authorized = await verifyVaultAuthForSteering(env, vaultId, app, presentedHashBytes)
    if (!authorized) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }
    const bodyRead = await readBoundedUtf8(request, MAX_STEERING_BODY_BYTES)
    if (!bodyRead.ok) {
      return jsonResponse({ error: bodyRead.error }, bodyRead.status, origin, allowedOrigins)
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(bodyRead.text)
    } catch {
      return jsonResponse({ error: "invalid_json" }, 400, origin, allowedOrigins)
    }
    const clean = sanitizeSteeringPayload(parsed)
    if (!clean) {
      return jsonResponse({ error: "invalid_steering_payload" }, 400, origin, allowedOrigins)
    }

    const now = new Date().toISOString()
    await env.SYNC_DB.prepare(
      "INSERT INTO scan_steering (vault_id, app, auth_hash, discovery_focus_json, tag_weights_json, authors_json, edition_language, updated_at, last_scanned_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT(vault_id, app) DO UPDATE SET auth_hash = excluded.auth_hash, discovery_focus_json = excluded.discovery_focus_json, tag_weights_json = excluded.tag_weights_json, authors_json = excluded.authors_json, edition_language = excluded.edition_language, updated_at = excluded.updated_at"
    )
      .bind(
        vaultId,
        app,
        presentedHashHex,
        JSON.stringify(clean.discovery_focus),
        JSON.stringify(clean.tag_weights),
        JSON.stringify(clean.authors),
        clean.edition_language,
        now
      )
      .run()

    const saved = await env.SYNC_DB.prepare(
      "SELECT updated_at, last_scanned_at FROM scan_steering WHERE vault_id = ? AND app = ?"
    )
      .bind(vaultId, app)
      .first<{ updated_at: string; last_scanned_at: string | null }>()

    logEvent({
      event: "steering_updated",
      app,
      status: 200,
      authors: clean.authors.length,
      focus: clean.discovery_focus.length,
      duration_ms: Date.now() - startedAt,
    })
    return jsonResponse(
      {
        ok: true,
        app,
        updated_at: saved?.updated_at ?? now,
        last_scanned_at: saved?.last_scanned_at ?? null,
      },
      200,
      origin,
      allowedOrigins
    )
  }

  if (request.method === "DELETE") {
    const authorized = await verifyVaultAuthForSteering(env, vaultId, app, presentedHashBytes)
    if (!authorized) {
      return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
    }
    await env.SYNC_DB.prepare("DELETE FROM scan_steering WHERE vault_id = ? AND app = ?")
      .bind(vaultId, app)
      .run()
    await env.SYNC_DB.prepare("DELETE FROM scan_drops WHERE vault_id = ? AND app = ?")
      .bind(vaultId, app)
      .run()
    logEvent({ event: "steering_deleted", app, status: 200, duration_ms: Date.now() - startedAt })
    return jsonResponse({ ok: true, deleted: true }, 200, origin, allowedOrigins)
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, origin, allowedOrigins)
}

async function handleScanDropRequest(
  request: Request,
  env: WorkerEnv,
  app: SyncApp,
  vaultId: string,
  sinceParam: string | null,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  if (request.method !== "GET") {
    return jsonResponse({ error: "method_not_allowed" }, 405, origin, allowedOrigins)
  }
  const token = extractWriteToken(request)
  if (!token) {
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }
  const presentedHashBytes = await sha256Bytes(token)

  const drop = await env.SYNC_DB.prepare(
    "SELECT vault_id, app, auth_hash, scanned_at, books_json, stats_json FROM scan_drops WHERE vault_id = ? AND app = ?"
  )
    .bind(vaultId, app)
    .first<ScanDropRow>()

  if (!drop) {
    return jsonResponse({ has_drop: false, app, scanned_at: null, books: [] }, 200, origin, allowedOrigins)
  }

  const stored = hexToBytes(drop.auth_hash)
  if (!stored || !constantTimeEqual32(presentedHashBytes, stored)) {
    return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
  }

  if (sinceParam && drop.scanned_at <= sinceParam) {
    return jsonResponse(
      { has_drop: false, app, scanned_at: drop.scanned_at, books: [] },
      200,
      origin,
      allowedOrigins
    )
  }

  const books = safeParseJson<ScanDropBook[]>(drop.books_json, [])
  const stats = safeParseJson<Record<string, unknown>>(drop.stats_json, {})
  logEvent({
    event: "scan_drop_fetched",
    app,
    status: 200,
    books: books.length,
    duration_ms: Date.now() - startedAt,
  })
  return jsonResponse(
    {
      has_drop: books.length > 0,
      app,
      scanned_at: drop.scanned_at,
      books,
      stats,
    },
    200,
    origin,
    allowedOrigins
  )
}

async function handleSteeringAggregateRequest(
  request: Request,
  env: WorkerEnv,
  app: SyncApp,
  origin: string | null,
  allowedOrigins: Set<string>,
  startedAt: number
): Promise<Response> {
  if (request.method !== "GET") {
    return jsonResponse({ error: "method_not_allowed" }, 405, origin, allowedOrigins)
  }
  const configuredSecret = (env.SCAN_STEERING_SECRET ?? "").trim()
  if (configuredSecret.length < 16) {
    return jsonResponse({ error: "steering_export_disabled" }, 503, origin, allowedOrigins)
  }
  const authHeader = request.headers.get("Authorization") ?? ""
  const match = /^Bearer\s+(\S{16,256})$/i.exec(authHeader.trim())
  if (!match) {
    return jsonResponse({ error: "unauthorized" }, 401, origin, allowedOrigins)
  }
  const [presentedHash, expectedHash] = await Promise.all([
    sha256Bytes(match[1]),
    sha256Bytes(configuredSecret),
  ])
  if (!constantTimeEqual32(presentedHash, expectedHash)) {
    logEvent({ event: "steering_aggregate_forbidden", app, status: 403 })
    return jsonResponse({ error: "forbidden" }, 403, origin, allowedOrigins)
  }

  const now = new Date()
  const cutoffIso = new Date(now.getTime() - 90 * 86_400_000).toISOString()
  const rowsRes = await env.SYNC_DB.prepare(
    "SELECT vault_id, app, auth_hash, discovery_focus_json, tag_weights_json, authors_json, edition_language, updated_at, last_scanned_at FROM scan_steering WHERE app = ? AND updated_at >= ?"
  )
    .bind(app, cutoffIso)
    .all<ScanSteeringRow>()

  const aggregate = buildAnonymizedAggregate(app, rowsRes.results ?? [], now.toISOString())
  logEvent({
    event: "steering_aggregate_served",
    app,
    status: 200,
    active_vaults: aggregate.active_vaults,
    authors: aggregate.authors.length,
    duration_ms: Date.now() - startedAt,
  })
  return jsonResponse(aggregate, 200, origin, allowedOrigins)
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const startedAt = Date.now()
    const origin = request.headers.get("Origin")
    const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS)

    try {
      const url = new URL(request.url)

      if (request.method === "OPTIONS") {
        if (origin && !isAllowedOrigin(origin, allowedOrigins)) {
          return jsonResponse({ error: "origin_not_allowed" }, 403, origin, allowedOrigins)
        }
        return new Response(null, {
          status: 204,
          headers: buildHeaders(origin, allowedOrigins),
        })
      }

      if (url.pathname === "/health" && request.method === "GET") {
        return jsonResponse(
          {
            ok: true,
            service: "reading-sync",
            apps: ["perihelion", "emberglass"],
            encryption: "client-side-hkdf-aes-256-gcm-v2",
            passkeys: "webauthn-prf-zero-knowledge-v1",
            steering: "multi-user-split-plane-v1",
          },
          200,
          origin,
          allowedOrigins,
          true
        )
      }

      if (origin && !isAllowedOrigin(origin, allowedOrigins)) {
        logEvent({ event: "cors_blocked", method: request.method, status: 403 })
        return jsonResponse({ error: "origin_not_allowed" }, 403, origin, allowedOrigins)
      }

      // WebAuthn Zero-Knowledge Passkey Routes
      if (url.pathname === "/v1/passkey/challenge" && request.method === "POST") {
        return await handlePasskeyChallenge(request, env, origin, allowedOrigins)
      }
      if (url.pathname === "/v1/passkey/register" && request.method === "POST") {
        return await handlePasskeyRegister(request, env, origin, allowedOrigins, startedAt)
      }
      if (url.pathname === "/v1/passkey/authenticate" && request.method === "POST") {
        return await handlePasskeyAuthenticate(request, env, origin, allowedOrigins, startedAt)
      }
      const pkListMatch = /^\/v1\/passkey\/list\/([0-9a-f]{64})$/.exec(url.pathname)
      if (pkListMatch && request.method === "GET") {
        return await handlePasskeyListOrDelete(request, env, pkListMatch[1], null, origin, allowedOrigins)
      }
      const pkDelMatch = /^\/v1\/passkey\/credential\/([0-9a-f]{64})\/([A-Za-z0-9_-]{16,1400})$/.exec(url.pathname)
      if (pkDelMatch && request.method === "DELETE") {
        return await handlePasskeyListOrDelete(request, env, pkDelMatch[1], pkDelMatch[2], origin, allowedOrigins)
      }

      // Server-to-server anonymized aggregate steering endpoint (for weekly GitHub Actions enrichment)
      const aggMatch = /^\/v1\/steering-aggregate\/([a-z]+)$/.exec(url.pathname)
      if (aggMatch) {
        const [, rawApp] = aggMatch
        if (!VALID_APPS.has(rawApp as SyncApp)) {
          return jsonResponse({ error: "invalid_app" }, 400, origin, allowedOrigins)
        }
        return await handleSteeringAggregateRequest(
          request,
          env,
          rawApp as SyncApp,
          origin,
          allowedOrigins,
          startedAt
        )
      }

      // Per-vault anonymized steering signal routes
      const steeringMatch = /^\/v1\/steering\/([a-z]+)\/([0-9a-f]{64})$/.exec(url.pathname)
      if (steeringMatch) {
        const [, rawApp, vaultId] = steeringMatch
        if (!VALID_APPS.has(rawApp as SyncApp)) {
          return jsonResponse({ error: "invalid_app" }, 400, origin, allowedOrigins)
        }
        return await handleSteeringRequest(
          request,
          env,
          rawApp as SyncApp,
          vaultId,
          origin,
          allowedOrigins,
          startedAt
        )
      }

      // Per-vault private weekly scan drop route
      const dropMatch = /^\/v1\/scan-drop\/([a-z]+)\/([0-9a-f]{64})$/.exec(url.pathname)
      if (dropMatch) {
        const [, rawApp, vaultId] = dropMatch
        if (!VALID_APPS.has(rawApp as SyncApp)) {
          return jsonResponse({ error: "invalid_app" }, 400, origin, allowedOrigins)
        }
        return await handleScanDropRequest(
          request,
          env,
          rawApp as SyncApp,
          vaultId,
          url.searchParams.get("since"),
          origin,
          allowedOrigins,
          startedAt
        )
      }

      const match = /^\/v1\/vault\/([a-z]+)\/([0-9a-f]{64})$/.exec(url.pathname)
      if (!match) {
        return jsonResponse({ error: "not_found" }, 404, origin, allowedOrigins)
      }

      const [, rawApp, vaultId] = match
      if (!VALID_APPS.has(rawApp as SyncApp)) {
        return jsonResponse({ error: "invalid_app" }, 400, origin, allowedOrigins)
      }

      return await handleVaultRequest(
        request,
        env,
        rawApp as SyncApp,
        vaultId,
        origin,
        allowedOrigins,
        startedAt
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      console.error(
        JSON.stringify({
          service: "reading-sync",
          event: "unhandled_error",
          method: request.method,
          error: message,
          duration_ms: Date.now() - startedAt,
        })
      )
      return jsonResponse({ error: "internal_server_error" }, 500, origin, allowedOrigins)
    }
  },

  async scheduled(_controller: ScheduledController, env: WorkerEnv): Promise<void> {
    const startedAt = Date.now()
    try {
      await env.SYNC_DB.prepare("DELETE FROM passkey_challenges WHERE expires_at < ?")
        .bind(Date.now())
        .run()
      await pruneStaleMultiUserResources(env.SYNC_DB)
    } catch {
      // Non-fatal challenge & TTL cleanup
    }
    try {
      const summary = await runWeeklyScanPass({ db: env.SYNC_DB })
      logEvent({
        event: "weekly_scan_pass_completed",
        ...summary,
        duration_ms: Date.now() - startedAt,
      })
    } catch (error) {
      console.error(
        JSON.stringify({
          service: "reading-sync",
          event: "weekly_scan_pass_error",
          error: error instanceof Error ? error.message : String(error),
          duration_ms: Date.now() - startedAt,
        })
      )
    }
  },
} satisfies ExportedHandler<WorkerEnv>
