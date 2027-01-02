/**
 * Multi-user privacy-preserving scan steering & weekly Open Library drop runner.
 *
 * Isolation & resource guarantees:
 * - Each discrete user is keyed by `(vault_id, app)` and authenticated via their
 *   own `auth_hash`; no user can read, modify, or infer another user's drops.
 * - Cron execution deduplicates identical Open Library author/theme lookups in
 *   memory across all users in a run, and uses a strict per-run subrequest budget
 *   + oldest-scanned-first ordering (6-day cooldown) so free-tier Worker limits
 *   and D1 storage remain strictly bounded even as users grow.
 * - Aggregate steering export (`buildAnonymizedAggregate`) strips all vault IDs
 *   and merges weights/authors across opted-in vaults for shared catalogue enrichment.
 */

export type SyncApp = "perihelion" | "emberglass"

export interface SteeringAuthor {
  id: string
  name: string
  tier: "core" | "watchlist"
  tags: string[]
}

export interface SteeringPayload {
  discovery_focus: string[]
  tag_weights: Record<string, number>
  authors: SteeringAuthor[]
  edition_language: string
}

export interface ScanSteeringRow {
  vault_id: string
  app: SyncApp
  auth_hash: string
  discovery_focus_json: string
  tag_weights_json: string
  authors_json: string
  edition_language: string
  updated_at: string
  last_scanned_at: string | null
  author_cursor?: number
}

export interface ScanDropRow {
  vault_id: string
  app: SyncApp
  auth_hash: string
  scanned_at: string
  books_json: string
  stats_json: string
}

export interface ScanDropBook {
  id: string
  title: string
  author: string
  author_id: string
  release_date: string
  status: "Upcoming" | "Released"
  tags: string[]
  synopsis: string
  cover_url?: string
  ol_work?: string
  isbn13?: string
  pages?: number
  url?: string
  source: "weekly-scan"
}

export interface AnonymizedSteeringAggregate {
  app: SyncApp
  generated_at: string
  active_vaults: number
  discovery_focus: string[]
  tag_weights: Record<string, number>
  authors: SteeringAuthor[]
}

export const MAX_STEERING_BODY_BYTES = 16_384
const MAX_FOCUS_TAGS = 6
const MAX_TAG_WEIGHTS = 40
const MAX_AUTHORS = 60
const MAX_DROP_BOOKS = 24
const MAX_AUTHORS_PER_VAULT_SCAN = 10
const MAX_ITUNES_CORE_PER_VAULT = 3
const MAX_THEMES_PER_VAULT_SCAN = 2
const DEFAULT_MAX_SUBREQUESTS = 35
const COOLDOWN_DAYS = 6
const ABANDONED_TTL_DAYS = 180

const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/
const LANG_ALIAS: Record<string, string> = {
  en: "eng",
  sv: "swe",
  no: "nor",
  da: "dan",
  fi: "fin",
  is: "ice",
  es: "spa",
  fr: "fre",
  de: "ger",
  pt: "por",
  it: "ita",
  ja: "jpn",
}
const VALID_LANGS = new Set([
  "eng",
  "swe",
  "nor",
  "dan",
  "fin",
  "ice",
  "spa",
  "fre",
  "ger",
  "por",
  "ita",
  "jpn",
  "all",
])

const THEME_SEARCH_TERMS: Record<string, string> = {
  // Perihelion (Sci-Fi)
  "hard-sf": "hard science fiction space physics",
  "space-opera": "space opera interstellar empire",
  "first-contact": "first contact alien linguistics science fiction",
  "political-imperial-sf": "galactic empire political science fiction",
  "near-future-tech": "near future technology thriller science fiction",
  "post-human-ai": "artificial intelligence posthuman science fiction",
  "alien-biology-uplift": "alien biology evolution science fiction",
  "climate-sf": "climate fiction ecological terraforming",
  cosmology: "deep time cosmology megastructure science fiction",
  "cozy-humanist-sf": "cozy science fiction humanist space",
  "speculative-history": "alternate history speculative science fiction",
  "biopunk-ecology": "biopunk ecological science fiction",
  "cyberpunk-noir": "cyberpunk noir espionage science fiction",
  "temporal-paradox": "time travel paradox science fiction",
  "weird-slipstream": "new weird slipstream speculative fiction",
  "solarpunk-futures": "solarpunk regenerative science fiction",
  "science-fantasy": "science fantasy far future",
  // Emberglass (Fantasy / Mystery / Romantasy)
  "arcane-mystery": "fantasy mystery magic detective",
  "dragons-mythic-beasts": "dragon fantasy mythic beasts",
  "elemental-spellcraft": "magic academy alchemy elemental fantasy",
  "locked-room-puzzle": "locked room mystery whodunit",
  "whimsical-folklore": "dark folklore fae fairytale fantasy",
  "cozy-tavern-hearth": "cozy fantasy tavern bookshop found family",
  "cozy-whodunit": "cozy mystery village detective",
  "dark-romantasy": "dark romantasy gothic fantasy romance",
  bibliomystery: "bookshop library mystery rare books",
  "gaslamp-manners": "gaslamp fantasy victorian sorcery mystery",
  "historical-mystery": "historical mystery regency victorian detective",
  "atmospheric-noir": "gothic mystery atmospheric noir",
  "mythic-retelling": "mythology retelling ancient gods fantasy",
  "epic-political-fantasy": "epic political fantasy dynasty intrigue",
  "arcane-heist-noir": "fantasy heist thieves guild caper",
  "historical-speculative": "historical fantasy secret history occult",
  "weird-surreal": "weird surreal labyrinth fantasy",
  "folk-horror-haunting": "folk horror gothic haunted manor",
}

const OL_USER_AGENT = "reading-sync-weekly/1 (privacy-preserving book radar; cloudflare-worker)"

function slugify(text: string): string {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 64) || "item"
  )
}

function cleanText(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") return ""
  return raw.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen)
}

/**
 * Strictly validates and bounds a client-submitted anonymized steering payload.
 * Rejects malformed inputs and strips any unexpected fields (zero PII / zero notes).
 */
export function sanitizeSteeringPayload(raw: unknown): SteeringPayload | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const obj = raw as Record<string, unknown>

  const focusSet = new Set<string>()
  if (Array.isArray(obj.discovery_focus)) {
    for (const item of obj.discovery_focus) {
      if (typeof item !== "string") continue
      const key = item.trim().toLowerCase()
      if (SLUG_RE.test(key)) {
        focusSet.add(key)
        if (focusSet.size >= MAX_FOCUS_TAGS) break
      }
    }
  }

  const tagWeights: Record<string, number> = {}
  if (obj.tag_weights && typeof obj.tag_weights === "object" && !Array.isArray(obj.tag_weights)) {
    let count = 0
    for (const [rawKey, rawVal] of Object.entries(obj.tag_weights as Record<string, unknown>)) {
      if (count >= MAX_TAG_WEIGHTS) break
      const key = rawKey.trim().toLowerCase()
      if (!SLUG_RE.test(key)) continue
      const num = typeof rawVal === "number" ? rawVal : Number(rawVal)
      if (!Number.isFinite(num)) continue
      const clamped = Math.max(0.2, Math.min(3.0, Math.round(num * 1000) / 1000))
      tagWeights[key] = clamped
      count++
    }
  }

  const authors: SteeringAuthor[] = []
  const seenAuthorIds = new Set<string>()
  if (Array.isArray(obj.authors)) {
    for (const entry of obj.authors) {
      if (authors.length >= MAX_AUTHORS) break
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue
      const rec = entry as Record<string, unknown>
      const name = cleanText(rec.name, 80)
      if (name.length < 2) continue
      const id = cleanText(rec.id, 80).toLowerCase() || slugify(name)
      const normalizedId = slugify(id)
      if (seenAuthorIds.has(normalizedId)) continue
      seenAuthorIds.add(normalizedId)
      const tier: "core" | "watchlist" = rec.tier === "core" ? "core" : "watchlist"
      const tags: string[] = []
      if (Array.isArray(rec.tags)) {
        for (const t of rec.tags) {
          if (tags.length >= 4) break
          if (typeof t === "string") {
            const k = t.trim().toLowerCase()
            if (SLUG_RE.test(k) && !tags.includes(k)) tags.push(k)
          }
        }
      }
      authors.push({ id: normalizedId, name, tier, tags })
    }
  }

  const rawLang = typeof obj.edition_language === "string" ? obj.edition_language.trim().toLowerCase() : "eng"
  const mappedLang = LANG_ALIAS[rawLang] ?? rawLang
  const editionLanguage = VALID_LANGS.has(mappedLang) ? mappedLang : "eng"

  return {
    discovery_focus: [...focusSet],
    tag_weights: tagWeights,
    authors,
    edition_language: editionLanguage,
  }
}

export function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

/**
 * Computes an anonymized aggregate across all opted-in vaults for one realm.
 * Strips vault IDs and blends tag weights + author union alphabetically so
 * individual users cannot be distinguished in shared catalogue enrichment.
 */
export function buildAnonymizedAggregate(
  app: SyncApp,
  rows: ScanSteeringRow[],
  nowIso: string
): AnonymizedSteeringAggregate {
  const tagSums = new Map<string, { sum: number; count: number }>()
  const focusCounts = new Map<string, number>()
  const authorMap = new Map<string, SteeringAuthor>()

  for (const row of rows) {
    const weights = safeParseJson<Record<string, number>>(row.tag_weights_json, {})
    for (const [k, v] of Object.entries(weights)) {
      if (!SLUG_RE.test(k) || typeof v !== "number" || !Number.isFinite(v)) continue
      const prev = tagSums.get(k) ?? { sum: 0, count: 0 }
      prev.sum += v
      prev.count += 1
      tagSums.set(k, prev)
    }

    const focus = safeParseJson<string[]>(row.discovery_focus_json, [])
    focus.forEach((k, idx) => {
      if (!SLUG_RE.test(k)) return
      const pts = Math.max(1, MAX_FOCUS_TAGS - idx)
      focusCounts.set(k, (focusCounts.get(k) ?? 0) + pts)
    })

    const authors = safeParseJson<SteeringAuthor[]>(row.authors_json, [])
    for (const a of authors) {
      if (!a?.name || !a?.id) continue
      const existing = authorMap.get(a.id)
      if (!existing) {
        authorMap.set(a.id, {
          id: a.id,
          name: a.name,
          tier: a.tier === "core" ? "core" : "watchlist",
          tags: Array.isArray(a.tags) ? a.tags.slice(0, 4) : [],
        })
      } else {
        if (a.tier === "core") existing.tier = "core"
        for (const t of a.tags ?? []) {
          if (existing.tags.length < 4 && !existing.tags.includes(t)) existing.tags.push(t)
        }
      }
    }
  }

  const tagWeights: Record<string, number> = {}
  for (const [k, { sum, count }] of [...tagSums.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    tagWeights[k] = Math.round((sum / count) * 1000) / 1000
  }

  const discoveryFocus = [...focusCounts.entries()]
    .sort((a, b) => b[1] - a[1] || (tagWeights[b[0]] ?? 1) - (tagWeights[a[0]] ?? 1) || a[0].localeCompare(b[0]))
    .slice(0, MAX_FOCUS_TAGS)
    .map(([k]) => k)

  const authors = [...authorMap.values()]
    .sort((a, b) => a.name.localeCompare(b.name))
    .slice(0, MAX_AUTHORS)

  return {
    app,
    generated_at: nowIso,
    active_vaults: rows.length,
    discovery_focus: discoveryFocus,
    tag_weights: tagWeights,
    authors,
  }
}

// ---------------------------------------------------------------- Open Library weekly drop runner

interface OpenLibraryDoc {
  key?: string
  title?: string
  author_name?: string[]
  first_publish_year?: number
  publish_date?: string[]
  isbn?: string[]
  cover_i?: number
  number_of_pages_median?: number
  language?: string[]
  subject?: string[]
}

const MONTH_MAP: Record<string, string> = {
  jan: "01",
  january: "01",
  feb: "02",
  february: "02",
  mar: "03",
  march: "03",
  apr: "04",
  april: "04",
  may: "05",
  jun: "06",
  june: "06",
  jul: "07",
  july: "07",
  aug: "08",
  august: "08",
  sep: "09",
  sept: "09",
  september: "09",
  oct: "10",
  october: "10",
  nov: "11",
  november: "11",
  dec: "12",
  december: "12",
}

function parseOlDate(doc: OpenLibraryDoc, minYear: number, maxYear: number): string | null {
  const candidates: string[] = []
  if (Array.isArray(doc.publish_date)) {
    for (const raw of doc.publish_date.slice(0, 8)) {
      if (typeof raw !== "string") continue
      const s = raw.trim()
      const iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)
      if (iso) {
        const y = Number(iso[1])
        if (y >= minYear && y <= maxYear) candidates.push(`${iso[1]}-${iso[2]}-${iso[3]}`)
        continue
      }
      const mdy = /^([A-Za-z]+)\.?\s+(\d{1,2}),?\s+(\d{4})$/.exec(s)
      if (mdy) {
        const m = MONTH_MAP[mdy[1].toLowerCase()]
        const y = Number(mdy[3])
        if (m && y >= minYear && y <= maxYear) {
          candidates.push(`${mdy[3]}-${m}-${String(Number(mdy[2])).padStart(2, "0")}`)
        }
        continue
      }
      const my = /^([A-Za-z]+)\.?\s+(\d{4})$/.exec(s)
      if (my) {
        const m = MONTH_MAP[my[1].toLowerCase()]
        const y = Number(my[2])
        if (m && y >= minYear && y <= maxYear) {
          candidates.push(`${my[2]}-${m}-15`)
        }
      }
    }
  }
  if (candidates.length > 0) {
    candidates.sort()
    return candidates[0]
  }
  if (typeof doc.first_publish_year === "number" && doc.first_publish_year >= minYear && doc.first_publish_year <= maxYear) {
    return `${doc.first_publish_year}`
  }
  return null
}

function normalizeBookKey(author: string, title: string): string {
  const cleanTitle = title.toLowerCase().replace(/\([^)]*\)/g, "").replace(/[^a-z0-9]+/g, "")
  const cleanAuthor = author.toLowerCase().replace(/[^a-z0-9]+/g, "")
  return `${cleanAuthor}::${cleanTitle}`
}

function pickIsbn13(isbns?: string[]): string | undefined {
  if (!Array.isArray(isbns)) return undefined
  for (const raw of isbns) {
    if (typeof raw !== "string") continue
    const digits = raw.replace(/[^0-9]/g, "")
    if (digits.length === 13 && (digits.startsWith("978") || digits.startsWith("979"))) {
      return digits
    }
  }
  return undefined
}

function docToDropBook(
  doc: OpenLibraryDoc,
  fallbackAuthor: { id: string; name: string } | null,
  fallbackTags: string[],
  todayIso: string,
  minYear: number,
  maxYear: number,
  langCode: string | null
): ScanDropBook | null {
  const title = cleanText(doc.title, 140)
  if (!title || title.length < 2) return null
  if (/\b(box\s*set|omnibus|study\s+guide|summary\s+of|coloring\s+book)\b/i.test(title)) {
    return null
  }
  if (langCode && Array.isArray(doc.language) && doc.language.length > 0 && !doc.language.includes(langCode)) {
    return null
  }
  const author = fallbackAuthor?.name || cleanText(doc.author_name?.[0], 80)
  if (!author) return null
  const releaseDate = parseOlDate(doc, minYear, maxYear)
  if (!releaseDate) return null

  const authorId = fallbackAuthor?.id || slugify(author)
  const bookId = `${authorId}-${slugify(title)}`.slice(0, 96)
  const olWork = typeof doc.key === "string" && doc.key.startsWith("/works/") ? doc.key : undefined
  const coverUrl =
    typeof doc.cover_i === "number" && doc.cover_i > 0
      ? `https://covers.openlibrary.org/b/id/${doc.cover_i}-M.jpg`
      : undefined
  const isbn13 = pickIsbn13(doc.isbn)
  const pages =
    typeof doc.number_of_pages_median === "number" &&
    doc.number_of_pages_median >= 40 &&
    doc.number_of_pages_median <= 2400
      ? Math.round(doc.number_of_pages_median)
      : undefined

  const compareDate = releaseDate.length === 4 ? `${releaseDate}-12-31` : releaseDate
  const status: "Upcoming" | "Released" = compareDate >= todayIso ? "Upcoming" : "Released"
  const subjects = Array.isArray(doc.subject) ? doc.subject.slice(0, 3).map((s) => cleanText(s, 36)).filter(Boolean) : []
  const synopsis =
    subjects.length > 0
      ? `Discovered via weekly private scan (${subjects.join(" · ")}).`
      : `Discovered via weekly private scan for your calibrated radar.`

  return {
    id: bookId,
    title,
    author,
    author_id: authorId,
    release_date: releaseDate,
    status,
    tags: fallbackTags.slice(0, 3),
    synopsis,
    ...(coverUrl ? { cover_url: coverUrl } : {}),
    ...(olWork ? { ol_work: olWork } : {}),
    ...(isbn13 ? { isbn13 } : {}),
    ...(pages ? { pages } : {}),
    ...(olWork ? { url: `https://openlibrary.org${olWork}` } : {}),
    source: "weekly-scan",
  }
}

export function sliceRotatingWindow<T>(
  items: T[],
  startCursor: number,
  windowSize: number
): { window: T[]; nextCursor: number } {
  const total = items.length
  if (total === 0) return { window: [], nextCursor: 0 }
  const normalizedStart = ((Math.trunc(startCursor) % total) + total) % total
  if (total <= windowSize) {
    return { window: [...items], nextCursor: 0 }
  }
  const out: T[] = []
  for (let i = 0; i < windowSize; i++) {
    out.push(items[(normalizedStart + i) % total])
  }
  return {
    window: out,
    nextCursor: (normalizedStart + windowSize) % total,
  }
}

interface AppleEbookResult {
  trackId?: number
  trackName?: string
  artistName?: string
  releaseDate?: string
  description?: string
  artworkUrl100?: string
  trackViewUrl?: string
  genres?: string[]
}

function stripHtmlTags(raw: string): string {
  return raw
    .replace(/<br\s*\/?>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim()
}

function appleDocToDropBook(
  item: AppleEbookResult,
  targetAuthor: { id: string; name: string },
  fallbackTags: string[],
  todayIso: string,
  minYear: number,
  maxYear: number
): ScanDropBook | null {
  const title = cleanText(item.trackName, 140)
  if (!title || title.length < 2) return null
  if (/\b(box\s*set|omnibus|study\s+guide|summary\s+of|coloring\s+book|sampler)\b/i.test(title)) {
    return null
  }
  const artist = cleanText(item.artistName, 80)
  if (!artist) return null
  // Confirm author last token matches so unrelated namesakes don't leak in
  const targetTokens = targetAuthor.name.toLowerCase().split(/\s+/).filter(Boolean)
  const lastToken = targetTokens[targetTokens.length - 1] ?? ""
  if (lastToken.length >= 3 && !artist.toLowerCase().includes(lastToken)) return null

  const relRaw = typeof item.releaseDate === "string" ? item.releaseDate.slice(0, 10) : ""
  if (!/^\d{4}-\d{2}-\d{2}$/.test(relRaw)) return null
  const year = Number(relRaw.slice(0, 4))
  if (year < minYear || year > maxYear) return null

  const bookId = `${targetAuthor.id}-${slugify(title)}`.slice(0, 96)
  const coverUrl =
    typeof item.artworkUrl100 === "string" && item.artworkUrl100.startsWith("https://")
      ? item.artworkUrl100.replace(/100x100bb/i, "600x600bb")
      : undefined
  const cleanDesc =
    typeof item.description === "string" && item.description.trim().length > 20
      ? cleanText(stripHtmlTags(item.description), 360)
      : `Pre-order / release discovered via weekly private scan.`
  const status: "Upcoming" | "Released" = relRaw >= todayIso ? "Upcoming" : "Released"

  return {
    id: bookId,
    title,
    author: targetAuthor.name,
    author_id: targetAuthor.id,
    release_date: relRaw,
    status,
    tags: fallbackTags.slice(0, 3),
    synopsis: cleanDesc,
    ...(coverUrl ? { cover_url: coverUrl } : {}),
    ...(typeof item.trackViewUrl === "string" && item.trackViewUrl.startsWith("https://")
      ? { url: item.trackViewUrl }
      : {}),
    source: "weekly-scan",
  }
}

async function queryAppleBooks(
  url: string,
  fetchImpl: typeof fetch
): Promise<AppleEbookResult[]> {
  try {
    const res = await fetchImpl(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": OL_USER_AGENT,
      },
    })
    if (!res.ok) return []
    const json = (await res.json()) as { results?: AppleEbookResult[] }
    return Array.isArray(json.results) ? json.results : []
  } catch {
    return []
  }
}

async function queryOpenLibrary(
  url: string,
  fetchImpl: typeof fetch
): Promise<OpenLibraryDoc[]> {
  try {
    const res = await fetchImpl(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": OL_USER_AGENT,
      },
    })
    if (!res.ok) return []
    const json = (await res.json()) as { docs?: OpenLibraryDoc[] }
    return Array.isArray(json.docs) ? json.docs : []
  } catch {
    return []
  }
}

export interface WeeklyCronSummary {
  vaults_due: number
  vaults_scanned: number
  subrequests_used: number
  cache_hits: number
  books_dropped: number
}

/**
 * Executes a resource-bounded, multi-user weekly scan pass:
 * - Picks vaults whose `last_scanned_at` is null or older than COOLDOWN_DAYS, oldest first.
 * - Deduplicates Open Library queries in memory across all users in the pass.
 * - Writes isolated private results into each user's own `scan_drops` row.
 */
export async function runWeeklyScanPass(opts: {
  db: D1Database
  fetchImpl?: typeof fetch
  now?: Date
  maxSubrequests?: number
}): Promise<WeeklyCronSummary> {
  const fetchImpl = opts.fetchImpl ?? fetch
  const now = opts.now ?? new Date()
  const nowIso = now.toISOString()
  const todayIso = nowIso.slice(0, 10)
  const currentYear = now.getUTCFullYear()
  const minYear = currentYear - 1
  const maxYear = currentYear + 2
  const maxSubrequests = opts.maxSubrequests ?? DEFAULT_MAX_SUBREQUESTS
  const cutoffIso = new Date(now.getTime() - COOLDOWN_DAYS * 86_400_000).toISOString()

  const dueRes = await opts.db
    .prepare(
      "SELECT vault_id, app, auth_hash, discovery_focus_json, tag_weights_json, authors_json, edition_language, updated_at, last_scanned_at, author_cursor FROM scan_steering WHERE last_scanned_at IS NULL OR last_scanned_at < ? ORDER BY COALESCE(last_scanned_at, '1970-01-01T00:00:00.000Z') ASC LIMIT 25"
    )
    .bind(cutoffIso)
    .all<ScanSteeringRow>()

  const dueRows = dueRes.results ?? []
  const queryCache = new Map<string, OpenLibraryDoc[]>()
  const appleCache = new Map<string, AppleEbookResult[]>()
  let subrequestsUsed = 0
  let cacheHits = 0
  let vaultsScanned = 0
  let booksDropped = 0

  const fetchCached = async (url: string): Promise<OpenLibraryDoc[] | null> => {
    const cached = queryCache.get(url)
    if (cached) {
      cacheHits++
      return cached
    }
    if (subrequestsUsed >= maxSubrequests) return null
    subrequestsUsed++
    const docs = await queryOpenLibrary(url, fetchImpl)
    queryCache.set(url, docs)
    return docs
  }

  const fetchAppleCached = async (url: string): Promise<AppleEbookResult[] | null> => {
    const cached = appleCache.get(url)
    if (cached) {
      cacheHits++
      return cached
    }
    if (subrequestsUsed >= maxSubrequests) return null
    subrequestsUsed++
    const results = await queryAppleBooks(url, fetchImpl)
    appleCache.set(url, results)
    return results
  }

  const fields = "key,title,author_name,first_publish_year,publish_date,isbn,cover_i,number_of_pages_median,language,subject"

  for (const row of dueRows) {
    if (subrequestsUsed >= maxSubrequests) break

    const focus = safeParseJson<string[]>(row.discovery_focus_json, [])
    const authors = safeParseJson<SteeringAuthor[]>(row.authors_json, [])
    const normalizedLang = LANG_ALIAS[row.edition_language] ?? row.edition_language
    const langCode = normalizedLang && normalizedLang !== "all" && VALID_LANGS.has(normalizedLang) ? normalizedLang : null

    // Prioritize core authors first, then watchlist, and rotate through full 60-author roster across weekly passes!
    const orderedAuthors = [
      ...authors.filter((a) => a.tier === "core"),
      ...authors.filter((a) => a.tier !== "core"),
    ]
    const startCursor = typeof row.author_cursor === "number" && Number.isFinite(row.author_cursor) ? row.author_cursor : 0
    const { window: sortedAuthors } = sliceRotatingWindow(
      orderedAuthors,
      startCursor,
      MAX_AUTHORS_PER_VAULT_SCAN
    )
    const topThemes = focus.slice(0, MAX_THEMES_PER_VAULT_SCAN)

    const dropBooks: ScanDropBook[] = []
    const seenKeys = new Set<string>()
    let authorsChecked = 0
    let themesChecked = 0
    let appleAuthorsChecked = 0
    let budgetExhaustedMidVault = false

    for (const author of sortedAuthors) {
      const url = `https://openlibrary.org/search.json?author=${encodeURIComponent(author.name)}&sort=new&fields=${fields}&limit=8`
      const docs = await fetchCached(url)
      if (docs === null) {
        budgetExhaustedMidVault = true
        break
      }
      authorsChecked++
      const fallbackTags = author.tags.length > 0 ? author.tags : focus.slice(0, 2)
      let addedForAuthor = 0
      for (const doc of docs) {
        if (addedForAuthor >= 2 || dropBooks.length >= MAX_DROP_BOOKS) break
        const book = docToDropBook(
          doc,
          { id: author.id, name: author.name },
          fallbackTags,
          todayIso,
          minYear,
          maxYear,
          langCode
        )
        if (!book) continue
        const key = normalizeBookKey(book.author, book.title)
        if (seenKeys.has(key)) continue
        seenKeys.add(key)
        dropBooks.push(book)
        addedForAuthor++
      }

      // Supplement top core authors with Apple Books pre-order lookup (exact future dates & 600x600 covers)
      if (
        author.tier === "core" &&
        appleAuthorsChecked < MAX_ITUNES_CORE_PER_VAULT &&
        (!langCode || langCode === "eng") &&
        dropBooks.length < MAX_DROP_BOOKS
      ) {
        const itunesUrl = `https://itunes.apple.com/search?term=${encodeURIComponent(author.name)}&entity=ebook&media=ebook&limit=6`
        const appleDocs = await fetchAppleCached(itunesUrl)
        if (appleDocs !== null) {
          appleAuthorsChecked++
          for (const item of appleDocs) {
            if (addedForAuthor >= 3 || dropBooks.length >= MAX_DROP_BOOKS) break
            const book = appleDocToDropBook(
              item,
              { id: author.id, name: author.name },
              fallbackTags,
              todayIso,
              minYear,
              maxYear
            )
            if (!book) continue
            const key = normalizeBookKey(book.author, book.title)
            if (seenKeys.has(key)) continue
            seenKeys.add(key)
            dropBooks.push(book)
            addedForAuthor++
          }
        }
      }
    }

    if (!budgetExhaustedMidVault) {
      for (const themeKey of topThemes) {
        const term = THEME_SEARCH_TERMS[themeKey] ?? `${themeKey.replace(/-/g, " ")} fiction`
        const url = `https://openlibrary.org/search.json?q=${encodeURIComponent(term)}&sort=new&fields=${fields}&limit=8`
        const docs = await fetchCached(url)
        if (docs === null) {
          budgetExhaustedMidVault = true
          break
        }
        themesChecked++
        let addedForTheme = 0
        for (const doc of docs) {
          if (addedForTheme >= 3 || dropBooks.length >= MAX_DROP_BOOKS) break
          const book = docToDropBook(doc, null, [themeKey], todayIso, minYear, maxYear, langCode)
          if (!book) continue
          const key = normalizeBookKey(book.author, book.title)
          if (seenKeys.has(key)) continue
          seenKeys.add(key)
          dropBooks.push(book)
          addedForTheme++
        }
      }
    }

    // Only advance cooldown & rotating author cursor if we actually ran queries (or vault had nothing to query)
    if (authorsChecked > 0 || themesChecked > 0 || (sortedAuthors.length === 0 && topThemes.length === 0)) {
      const nextCursor =
        orderedAuthors.length <= MAX_AUTHORS_PER_VAULT_SCAN
          ? 0
          : (startCursor + authorsChecked) % orderedAuthors.length
      const stats = {
        authors_checked: authorsChecked,
        apple_checked: appleAuthorsChecked,
        themes_checked: themesChecked,
        focus: topThemes,
        books_found: dropBooks.length,
        next_author_cursor: nextCursor,
      }
      await opts.db
        .prepare(
          "INSERT INTO scan_drops (vault_id, app, auth_hash, scanned_at, books_json, stats_json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(vault_id, app) DO UPDATE SET auth_hash = excluded.auth_hash, scanned_at = excluded.scanned_at, books_json = excluded.books_json, stats_json = excluded.stats_json"
        )
        .bind(
          row.vault_id,
          row.app,
          row.auth_hash,
          nowIso,
          JSON.stringify(dropBooks),
          JSON.stringify(stats)
        )
        .run()

      await opts.db
        .prepare("UPDATE scan_steering SET last_scanned_at = ?, author_cursor = ? WHERE vault_id = ? AND app = ?")
        .bind(nowIso, nextCursor, row.vault_id, row.app)
        .run()

      vaultsScanned++
      booksDropped += dropBooks.length
    }
  }

  return {
    vaults_due: dueRows.length,
    vaults_scanned: vaultsScanned,
    subrequests_used: subrequestsUsed,
    cache_hits: cacheHits,
    books_dropped: booksDropped,
  }
}

export async function pruneStaleMultiUserResources(
  db: D1Database,
  now = new Date()
): Promise<void> {
  const nowMs = now.getTime()
  const staleIso = new Date(nowMs - ABANDONED_TTL_DAYS * 86_400_000).toISOString()
  await db.prepare("DELETE FROM rate_limits WHERE reset_at < ?").bind(nowMs).run().catch(() => undefined)
  // Prune abandoned empty v1 vaults and stale scan rows inactive for > 180 days
  await db
    .prepare("DELETE FROM vaults WHERE version = 1 AND updated_at < ?")
    .bind(staleIso)
    .run()
    .catch(() => undefined)
  await db
    .prepare("DELETE FROM scan_steering WHERE updated_at < ?")
    .bind(staleIso)
    .run()
    .catch(() => undefined)
  await db
    .prepare("DELETE FROM scan_drops WHERE scanned_at < ?")
    .bind(staleIso)
    .run()
    .catch(() => undefined)
}
