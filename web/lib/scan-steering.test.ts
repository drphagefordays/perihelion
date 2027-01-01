import { describe, it, expect } from "vitest"
import {
  buildAnonymizedSteeringSignal,
  dropBookToBookRecord,
  isLocalAutoScanDue,
} from "./scan-steering"
import type { Author, TasteData } from "./types"

describe("scan-steering privacy & extraction", () => {
  it("extracts ONLY anonymized tag weights, discovery focus, and non-muted authors", () => {
    const authors: Author[] = [
      { id: "a1", name: "Adrian Tchaikovsky", tier: "core", affinity: 5, tags: ["hard-sf"], notes: "Private note!" } as unknown as Author,
      { id: "a2", name: "Muted Author", tier: "muted", affinity: 1, tags: ["hard-sf"] },
      { id: "a3", name: "Martha Wells", tier: "watchlist", affinity: 4, tags: ["cozy-humanist-sf"] },
    ]
    const taste: TasteData = {
      schema_version: 1,
      updated_at: "2027-01-01",
      email_threshold: 73,
      tier_base_scores: { core: 62, watchlist: 46, discovered: 34 },
      tag_weights: {
        "hard-sf": { label: "Hard SF", weight: 1.55, description: "desc" },
        "cozy-humanist-sf": { label: "Cozy SF", weight: 1.1 },
      },
      award_boosts: {},
      imprint_boosts: {},
      launch_week_boost: 6,
      discovery_focus: ["hard-sf", "cozy-humanist-sf"],
      feedback_history: [
        { date: "2027-01-01", action: "rate", target: "secret-book", note: "Super private reading note" },
      ],
    }

    const signal = buildAnonymizedSteeringSignal(authors, taste, "eng")
    const serialized = JSON.stringify(signal)

    expect(serialized).not.toContain("Private note!")
    expect(serialized).not.toContain("Super private reading note")
    expect(serialized).not.toContain("Muted Author")
    expect(signal.discovery_focus).toEqual(["hard-sf", "cozy-humanist-sf"])
    expect(signal.tag_weights).toEqual({ "hard-sf": 1.55, "cozy-humanist-sf": 1.1 })
    expect(signal.authors.map((a) => a.name)).toEqual(["Adrian Tchaikovsky", "Martha Wells"])
  })

  it("converts weekly scan drop items to BookRecords and checks weekly cooldown", () => {
    const rec = dropBookToBookRecord({
      id: "adrian-tchaikovsky-shroud",
      title: "Shroud",
      author: "Adrian Tchaikovsky",
      author_id: "adrian-tchaikovsky",
      release_date: "2027-05-01",
      status: "Upcoming",
      tags: ["hard-sf"],
      synopsis: "Weekly private scan hit.",
      ol_work: "/works/OL123W",
    })
    expect(rec.id).toBe("adrian-tchaikovsky-shroud")
    expect(rec.status).toBe("Upcoming")
    expect(rec.ol_work).toBe("/works/OL123W")

    expect(isLocalAutoScanDue(null, Date.parse("2027-01-10T00:00:00Z"))).toBe(false)
    expect(isLocalAutoScanDue("2027-01-08T00:00:00Z", Date.parse("2027-01-10T00:00:00Z"))).toBe(false)
    expect(isLocalAutoScanDue("2027-01-01T00:00:00Z", Date.parse("2027-01-10T00:00:00Z"))).toBe(true)
  })
})
