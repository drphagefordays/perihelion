import { describe, expect, it } from "vitest"
import { deriveSyncCredentials, encryptEnvelope, generateSyncKey } from "./cloud-sync"
import { fetchCompanionCrossoverAuthors, mapCrossoverTags } from "./crossover-bridge"
import type { MemoryFileEnvelope } from "./local-memory"
import type { Author } from "./types"

describe("crossover-bridge zero-knowledge companion author import", () => {
  it("maps only genuine thematic crossover tags and never invents unmapped tags (B7)", () => {
    const perihelionAllowed = new Set([
      "hard-sf",
      "political-imperial-sf",
      "speculative-history",
      "temporal-paradox",
      "cozy-humanist-sf",
      "cyberpunk-noir",
      "weird-slipstream",
    ])
    expect(
      mapCrossoverTags(
        ["epic-political-fantasy", "dragons-mythic-beasts", "cozy-tavern-hearth"],
        "perihelion",
        perihelionAllowed
      )
    ).toEqual(["political-imperial-sf", "cozy-humanist-sf"])

    expect(
      mapCrossoverTags(["dragons-mythic-beasts", "locked-room-puzzle"], "perihelion", perihelionAllowed)
    ).toEqual([])
  })

  it("decrypts companion vault in memory, skips muted and already-tracked authors (including alias matches), and sorts followed/core first", async () => {
    const syncKey = generateSyncKey()
    const creds = await deriveSyncCredentials(syncKey)

    const emberglassEnvelope: MemoryFileEnvelope = {
      app: "emberglass",
      schema_version: 1,
      saved_at: "2027-01-02T08:00:00Z",
      profile_name: "Archivist",
      onboarding_completed: true,
      follows: {
        authors: { "n-k-jemisin": "2027-01-01" },
        series: {},
        known: [],
        dates: {},
        seen: [],
      },
      state: {
        authorsData: {
          schema_version: 2,
          updated_at: "2027-01-02",
          authors: [
            {
              id: "adrian-tchaikovsky",
              name: "A. Tchaikovsky",
              tier: "core",
              affinity: 5,
              tags: ["epic-political-fantasy"],
            },
            {
              id: "n-k-jemisin",
              name: "N. K. Jemisin",
              tier: "watchlist",
              affinity: 4,
              tags: ["epic-political-fantasy", "whimsical-folklore"],
              notable_works: ["The Fifth Season"],
            },
            {
              id: "silvia-moreno-garcia",
              name: "Silvia Moreno-Garcia",
              tier: "core",
              affinity: 5,
              tags: ["atmospheric-noir"],
            },
            {
              id: "muted-author",
              name: "Muted Author",
              tier: "muted",
              affinity: 1,
              tags: ["epic-political-fantasy"],
            },
          ],
        },
        tasteData: {
          schema_version: 2,
          updated_at: "2027-01-02",
          email_threshold: 73,
          tier_base_scores: { core: 62, watchlist: 46, discovered: 34 },
          tag_weights: { "epic-political-fantasy": { label: "Epic", weight: 1.2 } },
          award_boosts: {},
          imprint_boosts: {},
          launch_week_boost: 6,
          feedback_history: [],
        },
        booksData: { schema_version: 2, updated_at: "2027-01-02", books: [] },
      },
    }

    const encrypted = await encryptEnvelope(syncKey, emberglassEnvelope)
    const existingPerihelion: Author[] = [
      {
        id: "tchaikovsky",
        name: "Adrian Tchaikovsky",
        tier: "core",
        affinity: 5,
        tags: ["space-opera"],
      },
    ]

    const res = await fetchCompanionCrossoverAuthors({
      currentApp: "perihelion",
      syncKey,
      existingAuthors: existingPerihelion,
      allowedTagKeys: ["political-imperial-sf", "weird-slipstream", "cyberpunk-noir"],
      apiBase: "https://reading-sync.davidparker.workers.dev",
      fetchImpl: async (input) => {
        expect(String(input)).toContain(`/v1/vault/emberglass/${creds.vaultId}`)
        return new Response(
          JSON.stringify({
            version: 3,
            updated_at: "2027-01-02T08:00:00Z",
            ...encrypted,
          }),
          { status: 200 }
        )
      },
    })

    expect(res.status).toBe("ok")
    if (res.status === "ok") {
      expect(res.companionApp).toBe("emberglass")
      expect(res.companionProfileName).toBe("Archivist")
      // A. Tchaikovsky matched existing Adrian Tchaikovsky by initials; muted-author skipped.
      expect(res.candidates.map((c) => c.id)).toEqual(["n-k-jemisin", "silvia-moreno-garcia"])
      expect(res.candidates[0]).toMatchObject({
        name: "N. K. Jemisin",
        followedInCompanion: true,
        mappedTags: ["political-imperial-sf", "weird-slipstream"],
        notable_works: ["The Fifth Season"],
      })
      expect(res.candidates[1]).toMatchObject({
        name: "Silvia Moreno-Garcia",
        tier: "core",
        mappedTags: ["cyberpunk-noir"],
      })
    }
  })
})
