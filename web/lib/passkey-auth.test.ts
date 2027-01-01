import { describe, it, expect } from "vitest"
import {
  CANONICAL_PASSKEY_RP_ID,
  EMBERGLASS_FALLBACK_RP_ID,
  bytesToBase64Url,
  candidateRpIdsForHost,
  computePrfEvalSalt,
  unwrapSyncKeyWithPassphrase,
  unwrapSyncKeyWithPrf,
  wrapSyncKeyWithPassphrase,
  wrapSyncKeyWithPrf,
} from "./passkey-auth"
import { generateSyncKey } from "./cloud-sync"

describe("passkey-auth zero-knowledge key wrapping", () => {
  it("computes deterministic 32-byte SHA-256 PRF evaluation salt", async () => {
    const a = await computePrfEvalSalt()
    const b = await computePrfEvalSalt()
    expect(a.byteLength).toBe(32)
    expect(bytesToBase64Url(a)).toBe(bytesToBase64Url(b))
  })

  it("wraps and unwraps Sync Keys via PRF -> HKDF-SHA256 -> AES-256-GCM and enforces credentialId AAD binding", async () => {
    const syncKey = "K7M9-P4QX-R2VN-T8WJ-B3YF-C6HD"
    const prfOutput = new Uint8Array(32)
    for (let i = 0; i < 32; i++) prfOutput[i] = (i * 7 + 13) & 0xff
    const fixedSalt = new Uint8Array(16)
    for (let i = 0; i < 16; i++) fixedSalt[i] = (i * 11 + 3) & 0xff
    const fixedIv = new Uint8Array(12)
    for (let i = 0; i < 12; i++) fixedIv[i] = (i * 5 + 9) & 0xff

    const credentialId = "cred_test_vector_alpha_01"
    const wrapped = await wrapSyncKeyWithPrf({
      syncKey,
      prfOutput,
      credentialId,
      fixedSalt16: fixedSalt,
      fixedIv12: fixedIv,
    })

    expect(wrapped.kdf).toBe("webauthn-prf-hkdf-v1")
    expect(wrapped.wrappedSyncKey).not.toContain("K7M9")

    const recovered = await unwrapSyncKeyWithPrf({
      ...wrapped,
      prfOutput,
      credentialId,
    })
    expect(recovered).toBe(syncKey)

    // Swapping credentialId MUST fail AEAD AAD + HKDF info binding
    await expect(
      unwrapSyncKeyWithPrf({
        ...wrapped,
        prfOutput,
        credentialId: "cred_swapped_attacker_02",
      })
    ).rejects.toThrow(/unwrap/i)

    // Wrong PRF secret MUST fail decryption
    const wrongPrf = new Uint8Array(prfOutput)
    wrongPrf[0] ^= 0x01
    await expect(
      unwrapSyncKeyWithPrf({
        ...wrapped,
        prfOutput: wrongPrf,
        credentialId,
      })
    ).rejects.toThrow(/unwrap/i)
  })

  it("wraps and unwraps Sync Keys via 600k-iteration PBKDF2-HMAC-SHA256 fallback and enforces AAD", async () => {
    const syncKey = generateSyncKey()
    const credentialId = "cred_pbkdf2_fallback_99"
    const passphrase = "correct-horse-orbital-ember"

    const wrapped = await wrapSyncKeyWithPassphrase({
      syncKey,
      passphrase,
      credentialId,
    })
    expect(wrapped.kdf).toBe("pbkdf2-sha256-600k")

    const recovered = await unwrapSyncKeyWithPassphrase({
      ...wrapped,
      passphrase,
      credentialId,
    })
    expect(recovered).toBe(syncKey)

    await expect(
      unwrapSyncKeyWithPassphrase({
        ...wrapped,
        passphrase: "wrong-passphrase-attempt",
        credentialId,
      })
    ).rejects.toThrow(/passphrase/i)

    await expect(
      unwrapSyncKeyWithPassphrase({
        ...wrapped,
        passphrase,
        credentialId: "cred_different_id",
      })
    ).rejects.toThrow(/passphrase/i)
  })

  it("selects shared Related Origin RP ID first on Emberglass with fallback", () => {
    expect(candidateRpIdsForHost("perihelion.davidparker.se")).toEqual([
      CANONICAL_PASSKEY_RP_ID,
    ])
    expect(candidateRpIdsForHost("emberglass.davidparker.se")).toEqual([
      CANONICAL_PASSKEY_RP_ID,
      EMBERGLASS_FALLBACK_RP_ID,
    ])
    expect(candidateRpIdsForHost("localhost")).toEqual(["localhost"])
  })
})
