import { describe, expect, it } from "vitest"
import { EMPTY_FOLLOWS } from "./follows"
import { buildPersonalReleaseIcs, foldIcsLine, selectPersonalCalendarBooks } from "./personal-ics"
import type { Author, BookRecord } from "./types"

const authors: Author[] = [
  { id: "adrian-tchaikovsky", name: "Adrian Tchaikovsky", tier: "core", affinity: 5, tags: ["space-opera"] },
  { id: "martha-wells", name: "Martha Wells", tier: "watchlist", affinity: 4, tags: ["post-human-ai"] },
  { id: "muted-writer", name: "Muted Writer", tier: "muted", affinity: 1, tags: [] },
]

const books: BookRecord[] = [
  {
    id: "tchaikovsky-shroud",
    author: "Adrian Tchaikovsky",
    author_id: "adrian-tchaikovsky",
    title: "Shroud, Book One: A Very Long Subtitle Requiring RFC 5545 Folding Across Seventy-Five Octets",
    release_date: "2027-04-15",
    synopsis: "First contact under crushing darkness; survival, math & empathy.",
    url: "https://example.com/shroud",
  },
  {
    id: "wells-system-collapse-2",
    author: "Martha Wells",
    author_id: "martha-wells",
    title: "Platform Decay",
    release_date: "2027-05-04",
    user_signal: "liked",
    series: "The Murderbot Diaries",
    series_number: 8,
  },
  {
    id: "backlist-item",
    author: "Adrian Tchaikovsky",
    author_id: "adrian-tchaikovsky",
    title: "Children of Time",
    release_date: "2027-02-01",
    origin: "backlist",
  },
  {
    id: "year-only-item",
    author: "Adrian Tchaikovsky",
    author_id: "adrian-tchaikovsky",
    title: "Undated Orbit",
    release_date: "2027",
  },
  {
    id: "dismissed-item",
    author: "Adrian Tchaikovsky",
    author_id: "adrian-tchaikovsky",
    title: "Skipped Book",
    release_date: "2027-06-01",
    user_signal: "dismissed",
  },
]

describe("personal-ics RFC 5545 release calendar export", () => {
  it("selects followed, core, highlighted, and want-to-read full-date releases while excluding backlist and dismissed", () => {
    const selected = selectPersonalCalendarBooks({
      books,
      authors,
      follows: { ...EMPTY_FOLLOWS, authors: { "martha-wells": "2027-01-01" } },
      todayIso: "2027-01-02",
    })
    expect(selected.map((e) => e.book.id)).toEqual(["tchaikovsky-shroud", "wells-system-collapse-2"])
    expect(selected[0].reasons).toContain("Core Author")
    expect(selected[1].reasons).toEqual(expect.arrayContaining(["Followed", "Highlighted"]))
  })

  it("emits CRLF-delimited, 75-octet-folded RFC 5545 VCALENDAR with exclusive next-day DTEND", () => {
    const { ics, eventCount, filename } = buildPersonalReleaseIcs({
      app: "perihelion",
      profileName: "Commander Park",
      books,
      authors,
      follows: EMPTY_FOLLOWS,
      todayIso: "2027-01-02",
      generatedAtIso: "2027-01-02T08:00:00Z",
    })
    expect(eventCount).toBe(2)
    expect(filename).toBe("perihelion-commander-park-releases.ics")
    expect(ics.includes("\r\n")).toBe(true)
    expect(ics).toContain("BEGIN:VCALENDAR\r\n")
    expect(ics).toContain("DTSTART;VALUE=DATE:20270415\r\n")
    expect(ics).toContain("DTEND;VALUE=DATE:20270416\r\n")
    expect(ics).toContain("DTSTART;VALUE=DATE:20270504\r\n")
    expect(ics).toContain("DTEND;VALUE=DATE:20270505\r\n")
    expect(ics).toContain("UID:tchaikovsky-shroud@perihelion.davidparker.se\r\n")

    const encoder = new TextEncoder()
    for (const physicalLine of ics.split("\r\n")) {
      expect(encoder.encode(physicalLine).byteLength).toBeLessThanOrEqual(75)
    }
    expect(foldIcsLine("SUMMARY:" + "Ä".repeat(50)).split("\r\n").every((l) => encoder.encode(l).byteLength <= 75)).toBe(true)
  })
})
