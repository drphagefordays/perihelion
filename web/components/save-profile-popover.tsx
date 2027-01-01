"use client"

import * as React from "react"
import {
  CheckIcon,
  ChevronDownIcon,
  CloudIcon,
  CloudOffIcon,
  CopyIcon,
  DownloadIcon,
  FingerprintIcon,
  FolderOpenIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LayersIcon,
  Link2Icon,
  Link2OffIcon,
  Loader2Icon,
  LockIcon,
  RefreshCwIcon,
  Share2Icon,
  ShieldCheckIcon,
  SparklesIcon,
  Trash2Icon,
  UploadIcon,
  UserIcon,
} from "lucide-react"
import {
  type CloudSyncState,
  buildCompanionRealmSyncLink,
  buildMagicSyncLink,
  isValidSyncKey,
} from "@/lib/cloud-sync"
import {
  type RegisteredPasskeySummary,
  MIN_PASSPHRASE_LENGTH,
  deleteRegisteredPasskey,
  isWebAuthnPasskeySupported,
  listRegisteredPasskeys,
  registerPasskey,
  signInWithPasskey,
} from "@/lib/passkey-auth"
import {
  copyViaAndroidBridge,
  isAndroidPortal,
  openAndroidPortal,
  shareViaAndroidBridge,
  switchAndroidSkin,
} from "@/lib/android-bridge"

export interface SaveProfilePopoverProps {
  profileName: string
  onChangeProfileName: (name: string) => void
  cloudSyncKey: string
  cloudSyncStatus: CloudSyncState
  cloudSyncVersion: number
  cloudSyncLastAt: string | null
  cloudSyncError?: string | null
  onSyncCloudNow: () => void
  onLinkCloudKey: (rawKey: string) => Promise<boolean>
  linkedFileName: string | null
  linkedFileNeedsReconnect: boolean
  supportsDiskMemory: boolean
  onLinkNewMemoryFile: () => void
  onOpenMemoryFile: () => void
  onReconnectMemoryFile: () => void
  onUnlinkMemoryFile: () => void
  onExportArchive: () => void
  onImportArchive: (file: File) => void
  onOpenWelcomeWizard: () => void
  onOpenProfileDrawer: () => void
  steeringEnabled?: boolean
  onToggleSteering?: (enabled: boolean) => void
}

function formatSyncTime(iso: string | null): string {
  if (!iso) return "ready"
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return "saved"
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
}

export function SaveProfilePopover({
  profileName,
  onChangeProfileName,
  cloudSyncKey,
  cloudSyncStatus,
  cloudSyncVersion,
  cloudSyncLastAt,
  cloudSyncError = null,
  onSyncCloudNow,
  onLinkCloudKey,
  linkedFileName,
  linkedFileNeedsReconnect,
  supportsDiskMemory,
  onLinkNewMemoryFile,
  onOpenMemoryFile,
  onReconnectMemoryFile,
  onUnlinkMemoryFile,
  onExportArchive,
  onImportArchive,
  onOpenWelcomeWizard,
  onOpenProfileDrawer,
  steeringEnabled = true,
  onToggleSteering,
}: SaveProfilePopoverProps) {
  const [open, setOpen] = React.useState(false)
  const [copiedWhat, setCopiedWhat] = React.useState<"key" | "link" | null>(null)
  const [showRestoreForm, setShowRestoreForm] = React.useState(false)
  const [restoreInput, setRestoreInput] = React.useState("")
  const [restoring, setRestoring] = React.useState(false)
  const [restoreErr, setRestoreErr] = React.useState<string | null>(null)
  const [showFileBackup, setShowFileBackup] = React.useState(false)
  const passkeySupported = React.useSyncExternalStore(
    () => () => {},
    isWebAuthnPasskeySupported,
    () => false
  )
  const [passkeys, setPasskeys] = React.useState<RegisteredPasskeySummary[]>([])
  const [passkeyBusy, setPasskeyBusy] = React.useState<"register" | "signin" | null>(null)
  const [passkeyMsg, setPasskeyMsg] = React.useState<{ text: string; isError?: boolean } | null>(null)
  const [showPasskeysList, setShowPasskeysList] = React.useState(false)
  const [passphrasePrompt, setPassphrasePrompt] = React.useState<{
    mode: "create" | "unlock"
    resolve: (value: string | null) => void
  } | null>(null)
  const [passphraseDraft, setPassphraseDraft] = React.useState("")
  const androidPortal = isAndroidPortal()

  React.useEffect(() => {
    if (!open || !cloudSyncKey || androidPortal) return
    let cancelled = false
    void listRegisteredPasskeys({ syncKey: cloudSyncKey }).then((list) => {
      if (!cancelled) setPasskeys(list)
    })
    return () => {
      cancelled = true
    }
  }, [open, cloudSyncKey, androidPortal])

  const askPassphrase = React.useCallback((mode: "create" | "unlock") => {
    setPassphraseDraft("")
    return new Promise<string | null>((resolve) => {
      setPassphrasePrompt({ mode, resolve })
    })
  }, [])

  const handleRegisterPasskey = async () => {
    if (!cloudSyncKey) return
    setPasskeyBusy("register")
    setPasskeyMsg(null)
    try {
      const saved = await registerPasskey({
        syncKey: cloudSyncKey,
        profileName,
        requestPassphrase: () => askPassphrase("create"),
      })
      setPasskeys((prev) => [saved, ...prev.filter((p) => p.credential_id !== saved.credential_id)])
      setPasskeyMsg({
        text:
          saved.kdf === "webauthn-prf-hkdf-v1"
            ? `Passkey "${saved.label}" linked with hardware PRF + AES-256-GCM.`
            : `Passkey "${saved.label}" linked with 600k PBKDF2 + AES-256-GCM.`,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not add passkey."
      if (!/abort|cancel|NotAllowedError/i.test(msg)) {
        setPasskeyMsg({ text: msg, isError: true })
      }
    } finally {
      setPasskeyBusy(null)
    }
  }

  const handleSignInPasskey = async () => {
    setPasskeyBusy("signin")
    setPasskeyMsg(null)
    try {
      const res = await signInWithPasskey({
        requestPassphrase: () => askPassphrase("unlock"),
      })
      const ok = await onLinkCloudKey(res.syncKey)
      if (ok) {
        setPasskeyMsg({ text: `Unlocked vault via "${res.label}".` })
        setOpen(false)
      } else {
        setPasskeyMsg({ text: "Verified passkey, but could not load vault.", isError: true })
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Passkey sign-in failed."
      if (!/abort|cancel|NotAllowedError/i.test(msg)) {
        setPasskeyMsg({ text: msg, isError: true })
      }
    } finally {
      setPasskeyBusy(null)
    }
  }

  const handleRevokePasskey = async (credentialId: string) => {
    if (!cloudSyncKey) return
    const ok = await deleteRegisteredPasskey({ syncKey: cloudSyncKey, credentialId })
    if (ok) {
      setPasskeys((prev) => prev.filter((p) => p.credential_id !== credentialId))
      setPasskeyMsg({ text: "Passkey removed from cloud vault." })
    }
  }

  const wrapRef = React.useRef<HTMLDivElement>(null)
  const importInputRef = React.useRef<HTMLInputElement>(null)

  React.useEffect(() => {
    if (!open) return
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false)
    }
    document.addEventListener("mousedown", onPointerDown)
    window.addEventListener("keydown", onKeyDown)
    return () => {
      document.removeEventListener("mousedown", onPointerDown)
      window.removeEventListener("keydown", onKeyDown)
    }
  }, [open])

  const copyText = (text: string, which: "key" | "link") => {
    if (!text) return
    const markCopied = () => {
      setCopiedWhat(which)
      window.setTimeout(() => setCopiedWhat((cur) => (cur === which ? null : cur)), 1800)
    }
    if (copyViaAndroidBridge(text)) {
      markCopied()
      return
    }
    void navigator.clipboard?.writeText(text).then(markCopied)
  }

  const handleRestoreSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!isValidSyncKey(restoreInput)) {
      setRestoreErr("Paste a valid 24-character Sync Key or Magic Sync Link.")
      return
    }
    setRestoring(true)
    setRestoreErr(null)
    const ok = await onLinkCloudKey(restoreInput)
    setRestoring(false)
    if (ok) {
      setRestoreInput("")
      setShowRestoreForm(false)
      setOpen(false)
    } else {
      setRestoreErr("Could not unlock vault with that key — double-check it and try again.")
    }
  }

  const isSynced = cloudSyncStatus === "synced" || (linkedFileName && !linkedFileNeedsReconnect)
  const isSyncing = cloudSyncStatus === "syncing"
  const isOffline = cloudSyncStatus === "offline" || cloudSyncStatus === "error"

  return (
    <div ref={wrapRef} className="relative">
      <input
        ref={importInputRef}
        type="file"
        accept=".json,application/json"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (file) {
            onImportArchive(file)
            setOpen(false)
          }
          e.target.value = ""
        }}
      />

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        title={
          isSyncing
            ? "Encrypting and syncing profile to Cloudflare…"
            : isOffline
              ? "Cloud sync paused offline (saved locally in browser) — click to manage"
              : cloudSyncStatus === "synced"
                ? `Encrypted Cloud Sync active (v${cloudSyncVersion}) — click to view Sync Key or link another device`
                : "Automatic encrypted Cloud Sync & profile backup"
        }
        className={`inline-flex h-8 shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 font-mono text-[10.5px] whitespace-nowrap transition-all sm:px-2.5 ${
          isSynced
            ? "border-emerald-500/55 bg-emerald-950/65 text-emerald-200 hover:border-emerald-400"
            : isSyncing
              ? "border-cyan-400/65 bg-cyan-950/65 text-cyan-100 hover:border-cyan-300"
              : isOffline
                ? "border-amber-400/70 bg-amber-950/75 text-amber-100 hover:border-amber-300"
                : "border-cyan-400/45 bg-cyan-500/10 text-cyan-100 hover:border-cyan-300 hover:bg-cyan-500/20"
        }`}
      >
        {isSyncing ? (
          <>
            <Loader2Icon className="size-3 shrink-0 animate-spin text-cyan-300" />
            <span>Syncing…</span>
          </>
        ) : isSynced ? (
          <>
            <span className="size-2 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_8px_#34d399]" />
            <span className="sm:hidden">Synced</span>
            <span className="hidden sm:inline">Cloud Synced</span>
          </>
        ) : isOffline ? (
          <>
            <CloudOffIcon className="size-3.5 shrink-0 text-amber-300" />
            <span className="sm:hidden">Offline</span>
            <span className="hidden sm:inline">Sync Offline</span>
          </>
        ) : (
          <>
            <CloudIcon className="size-3.5 shrink-0 text-cyan-300" />
            <span className="sm:hidden">Sync</span>
            <span className="hidden sm:inline">Cloud Sync</span>
          </>
        )}
      </button>

      {open && (
        <div
          role="dialog"
          aria-label="Profile and Encrypted Cloud Sync"
          className="fixed top-[66px] right-2.5 left-2.5 z-60 mx-auto max-h-[calc(100dvh-84px)] w-auto max-w-[23rem] overflow-y-auto rounded-xl border border-cyan-400/35 bg-[#080d1a]/98 p-4 text-slate-100 shadow-2xl backdrop-blur-md sm:absolute sm:top-full sm:right-0 sm:left-auto sm:mx-0 sm:mt-2.5 sm:max-h-[82dvh] sm:w-[23rem]"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.16em] text-cyan-300 uppercase">
              <LockIcon className="size-3.5" />
              <span>Encrypted Cloud Sync</span>
            </div>
            <span className="font-mono text-[9px] text-emerald-300/90">Zero-Knowledge E2E</span>
          </div>

          {/* Editable Reader Name */}
          <div className="mt-3 space-y-1">
            <label
              htmlFor="perihelion-topbar-profile-name"
              className="flex items-center gap-1 font-mono text-[9.5px] tracking-wider text-slate-400 uppercase"
            >
              <UserIcon className="size-3" />
              <span>Profile Name</span>
            </label>
            <input
              id="perihelion-topbar-profile-name"
              type="text"
              value={profileName}
              onChange={(e) => onChangeProfileName(e.target.value)}
              placeholder="Add your callsign..."
              className="h-8 w-full rounded-md border border-slate-700/90 bg-[#04070f] px-2.5 text-xs text-white outline-none placeholder:text-slate-500 focus:border-cyan-400"
            />
          </div>

          {/* Automatic Cloud Vault Status */}
          <div className="mt-3 rounded-lg border border-emerald-500/35 bg-emerald-950/30 p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-emerald-200">
                {isSyncing ? (
                  <Loader2Icon className="size-3 animate-spin text-cyan-300" />
                ) : isOffline ? (
                  <CloudOffIcon className="size-3 text-amber-300" />
                ) : (
                  <CheckIcon className="size-3 text-emerald-400" />
                )}
                <span>
                  {isSyncing
                    ? "Encrypting & saving…"
                    : isOffline
                      ? "Offline — saved locally"
                      : cloudSyncVersion > 0
                        ? `Auto-synced · v${cloudSyncVersion} · ${formatSyncTime(cloudSyncLastAt)}`
                        : "Auto-sync ready"}
                </span>
              </div>
              <button
                type="button"
                onClick={onSyncCloudNow}
                disabled={isSyncing}
                title="Sync with encrypted cloud vault now"
                className="inline-flex cursor-pointer items-center gap-1 rounded border border-emerald-500/40 bg-black/30 px-2 py-0.5 font-mono text-[9px] text-emerald-200 uppercase hover:border-emerald-300 disabled:opacity-50"
              >
                <RefreshCwIcon className={`size-2.5 ${isSyncing ? "animate-spin" : ""}`} />
                <span>Sync</span>
              </button>
            </div>
            <p className="mt-1 text-[10.5px] leading-snug text-slate-300/85">
              End-to-end HKDF + AES-256-GCM encrypted. One Unified Sync Key or Passkey unlocks both Perihelion &amp;
              Emberglass across Web and Android.
            </p>
            {cloudSyncError && (
              <p className="mt-1.5 rounded bg-amber-950/60 px-2 py-1 text-[10px] text-amber-200">{cloudSyncError}</p>
            )}

            {/* Zero-Knowledge Passkey Controls */}
            {androidPortal ? (
              <button
                type="button"
                onClick={() => {
                  setOpen(false)
                  openAndroidPortal()
                }}
                className="mt-2.5 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-emerald-400/45 bg-emerald-500/12 px-2.5 py-1.5 font-mono text-[9.5px] font-semibold text-emerald-100 uppercase hover:border-emerald-300 hover:bg-emerald-500/22"
              >
                <FingerprintIcon className="size-3.5 text-emerald-300" />
                <span>Passkey Login on Android Portal →</span>
              </button>
            ) : (
              passkeySupported && (
                <div className="mt-2.5 space-y-1.5 rounded-md border border-cyan-400/30 bg-[#050a14]/90 p-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1 font-mono text-[9px] font-semibold tracking-wider text-cyan-200 uppercase">
                      <ShieldCheckIcon className="size-3 text-emerald-300" />
                      <span>Zero-Knowledge Passkey</span>
                    </span>
                    {passkeys.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setShowPasskeysList((v) => !v)}
                        className="cursor-pointer font-mono text-[9px] text-emerald-300 hover:underline"
                      >
                        {passkeys.length} linked {showPasskeysList ? "▴" : "▾"}
                      </button>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      disabled={passkeyBusy !== null}
                      onClick={() => void handleSignInPasskey()}
                      className="flex cursor-pointer items-center justify-center gap-1 rounded border border-emerald-400/50 bg-emerald-500/15 px-2 py-1.5 font-mono text-[9px] font-semibold text-emerald-100 uppercase hover:border-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
                    >
                      {passkeyBusy === "signin" ? (
                        <Loader2Icon className="size-3 animate-spin" />
                      ) : (
                        <FingerprintIcon className="size-3 text-emerald-300" />
                      )}
                      <span>Sign in</span>
                    </button>
                    <button
                      type="button"
                      disabled={passkeyBusy !== null || !cloudSyncKey}
                      onClick={() => void handleRegisterPasskey()}
                      className="flex cursor-pointer items-center justify-center gap-1 rounded border border-cyan-400/50 bg-cyan-500/15 px-2 py-1.5 font-mono text-[9px] font-semibold text-cyan-100 uppercase hover:border-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50"
                    >
                      {passkeyBusy === "register" ? (
                        <Loader2Icon className="size-3 animate-spin" />
                      ) : (
                        <FingerprintIcon className="size-3 text-cyan-300" />
                      )}
                      <span>Add Passkey</span>
                    </button>
                  </div>

                  {passphrasePrompt && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault()
                        if (passphraseDraft.length < MIN_PASSPHRASE_LENGTH) return
                        const resolver = passphrasePrompt.resolve
                        setPassphrasePrompt(null)
                        resolver(passphraseDraft)
                        setPassphraseDraft("")
                      }}
                      className="mt-1.5 space-y-1.5 rounded border border-amber-400/45 bg-amber-950/30 p-2"
                    >
                      <p className="text-[10px] leading-snug text-amber-100">
                        {passphrasePrompt.mode === "create"
                          ? "This authenticator lacks hardware PRF. Choose a Vault Passphrase (8+ chars, 600k PBKDF2) to encrypt your Sync Key:"
                          : "Enter your Vault Passphrase to unwrap this passkey's Sync Key:"}
                      </p>
                      <div className="flex gap-1.5">
                        <input
                          type="password"
                          autoComplete={passphrasePrompt.mode === "create" ? "new-password" : "current-password"}
                          minLength={MIN_PASSPHRASE_LENGTH}
                          value={passphraseDraft}
                          onChange={(e) => setPassphraseDraft(e.target.value)}
                          placeholder="8+ character passphrase"
                          className="h-7 min-w-0 flex-1 rounded border border-amber-400/50 bg-[#04070f] px-2 font-mono text-[10px] text-white outline-none focus:border-amber-300"
                        />
                        <button
                          type="submit"
                          disabled={passphraseDraft.length < MIN_PASSPHRASE_LENGTH}
                          className="shrink-0 cursor-pointer rounded border border-amber-400/70 bg-amber-500/25 px-2 font-mono text-[9px] font-semibold text-amber-100 uppercase disabled:opacity-50"
                        >
                          OK
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const resolver = passphrasePrompt.resolve
                            setPassphrasePrompt(null)
                            setPassphraseDraft("")
                            resolver(null)
                          }}
                          className="shrink-0 cursor-pointer rounded border border-slate-700 px-1.5 font-mono text-[9px] text-slate-300 uppercase"
                        >
                          ✕
                        </button>
                      </div>
                    </form>
                  )}

                  {showPasskeysList && passkeys.length > 0 && (
                    <div className="mt-1 space-y-1 border-t border-slate-800 pt-1.5">
                      {passkeys.map((pk) => (
                        <div
                          key={pk.credential_id}
                          className="flex items-center justify-between gap-2 rounded bg-[#080f1e] px-2 py-1 text-[9.5px]"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-slate-200">{pk.label}</div>
                            <div className="font-mono text-[8.5px] text-slate-400">
                              {pk.kdf === "webauthn-prf-hkdf-v1" ? "Hardware PRF · HKDF" : "PBKDF2-600k"}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleRevokePasskey(pk.credential_id)}
                            title="Remove this passkey"
                            className="cursor-pointer rounded p-1 text-slate-400 hover:text-rose-300"
                          >
                            <Trash2Icon className="size-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  {passkeyMsg && (
                    <p className={`text-[10px] leading-snug ${passkeyMsg.isError ? "text-rose-300" : "text-emerald-200"}`}>
                      {passkeyMsg.text}
                    </p>
                  )}
                </div>
              )
            )}

            {/* Sync Key display & one-click copy */}
            {cloudSyncKey && (
              <div className="mt-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-1.5 rounded border border-slate-700/80 bg-[#04070f] px-2.5 py-1.5">
                  <code className="truncate font-mono text-[10px] tracking-wider text-cyan-200 select-all">
                    {cloudSyncKey}
                  </code>
                  <button
                    type="button"
                    onClick={() => copyText(cloudSyncKey, "key")}
                    className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[9px] text-cyan-200 uppercase hover:bg-cyan-500/30"
                  >
                    {copiedWhat === "key" ? <CheckIcon className="size-2.5 text-emerald-300" /> : <CopyIcon className="size-2.5" />}
                    <span>{copiedWhat === "key" ? "Copied" : "Key"}</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => copyText(buildMagicSyncLink(cloudSyncKey), "link")}
                    className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-cyan-400/45 bg-cyan-500/12 px-2 py-1.5 font-mono text-[9.5px] font-semibold text-cyan-100 uppercase hover:border-cyan-300 hover:bg-cyan-500/22"
                  >
                    {copiedWhat === "link" ? <CheckIcon className="size-3 text-emerald-300" /> : <Link2Icon className="size-3" />}
                    <span>{copiedWhat === "link" ? "Link Copied!" : "Copy Sync Link"}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShowRestoreForm((v) => !v)
                      setRestoreErr(null)
                    }}
                    className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0d1424] px-2 py-1.5 font-mono text-[9.5px] text-slate-200 uppercase hover:border-amber-400/70 hover:text-amber-100"
                  >
                    <KeyRoundIcon className="size-3 text-amber-300" />
                    <span>Use Sync Key</span>
                  </button>
                </div>

                {androidPortal ? (
                  <div className="grid grid-cols-2 gap-1.5 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setOpen(false)
                        switchAndroidSkin("emberglass")
                      }}
                      className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-amber-500/45 bg-amber-950/35 px-2 py-1.5 font-mono text-[9.5px] font-semibold text-amber-200 uppercase hover:border-amber-300"
                    >
                      <SparklesIcon className="size-3 text-amber-300" />
                      <span>Emberglass</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        shareViaAndroidBridge(
                          "Unified Reading Sync Link",
                          buildMagicSyncLink(cloudSyncKey)
                        )
                      }}
                      className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0d1424] px-2 py-1.5 font-mono text-[9.5px] text-slate-200 uppercase hover:border-cyan-400/70"
                    >
                      <Share2Icon className="size-3 text-cyan-300" />
                      <span>Share Link</span>
                    </button>
                  </div>
                ) : (
                  <a
                    href={buildCompanionRealmSyncLink(cloudSyncKey, "perihelion")}
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={() => setOpen(false)}
                    className="mt-1 flex items-center justify-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-950/25 px-2.5 py-1.5 font-mono text-[9.5px] font-semibold text-amber-200 uppercase transition-colors hover:border-amber-300 hover:bg-amber-900/35"
                  >
                    <LayersIcon className="size-3 text-amber-300" />
                    <span>Open Emberglass with Unified Key ↗</span>
                  </a>
                )}
              </div>
            )}

            {/* Private Weekly Scan Steering Toggle */}
            {onToggleSteering && (
              <div className="mt-2.5 flex items-start justify-between gap-2.5 rounded border border-slate-700/75 bg-[#060a14]/90 p-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1 font-mono text-[9.5px] font-semibold tracking-wider text-slate-200 uppercase">
                    <SparklesIcon className="size-3 shrink-0 text-cyan-300" />
                    <span>Guide Weekly Scans</span>
                  </div>
                  <p className="mt-0.5 text-[10px] leading-snug text-slate-400">
                    Shares only anonymized genre weights &amp; followed authors with your private scan worker. Ratings, log &amp; notes stay encrypted.
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={steeringEnabled}
                  onClick={() => onToggleSteering(!steeringEnabled)}
                  className={`mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border p-0.5 transition-colors ${
                    steeringEnabled
                      ? "justify-end border-emerald-400/70 bg-emerald-500/35"
                      : "justify-start border-slate-600 bg-slate-800/80"
                  }`}
                >
                  <span
                    className={`size-3.5 rounded-full transition-colors ${
                      steeringEnabled ? "bg-emerald-300" : "bg-slate-400"
                    }`}
                  />
                </button>
              </div>
            )}

            {/* Inline Restore / Link Another Device Form */}
            {showRestoreForm && (
              <form onSubmit={handleRestoreSubmit} className="mt-2.5 space-y-1.5 border-t border-emerald-500/20 pt-2.5">
                <label className="block font-mono text-[9.5px] tracking-wider text-amber-200 uppercase">
                  Paste Sync Key or Magic Link
                </label>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    value={restoreInput}
                    onChange={(e) => {
                      setRestoreInput(e.target.value)
                      setRestoreErr(null)
                    }}
                    placeholder="XXXX-XXXX-XXXX-…"
                    className="h-8 min-w-0 flex-1 rounded border border-amber-400/50 bg-[#04070f] px-2 font-mono text-[10.5px] text-white outline-none focus:border-amber-300"
                  />
                  <button
                    type="submit"
                    disabled={restoring || !restoreInput.trim()}
                    className="shrink-0 cursor-pointer rounded border border-amber-400/70 bg-amber-500/25 px-2.5 font-mono text-[9.5px] font-semibold text-amber-100 uppercase hover:bg-amber-500/40 disabled:opacity-50"
                  >
                    {restoring ? "…" : "Load"}
                  </button>
                </div>
                {restoreErr && <p className="text-[10px] text-rose-300">{restoreErr}</p>}
              </form>
            )}
          </div>

          {/* Collapsible Offline File Backup (.json) */}
          <div className="mt-3 border-t border-slate-800/80 pt-2.5">
            <button
              type="button"
              onClick={() => setShowFileBackup((v) => !v)}
              className="flex w-full cursor-pointer items-center justify-between font-mono text-[9.5px] tracking-wider text-slate-400 uppercase hover:text-slate-200"
            >
              <span className="flex items-center gap-1.5">
                <HardDriveIcon className="size-3" />
                <span>Offline File Backup (.json){linkedFileName ? ` · ${linkedFileName}` : ""}</span>
              </span>
              <ChevronDownIcon className={`size-3.5 transition-transform ${showFileBackup ? "rotate-180" : ""}`} />
            </button>

            {showFileBackup && (
              <div className="mt-2.5 space-y-2">
                {linkedFileName && (
                  <div className="flex items-center justify-between gap-2 rounded border border-slate-700/80 bg-[#0d1424] px-2.5 py-1.5 text-[10px]">
                    <span className="truncate font-mono text-slate-200">
                      {linkedFileNeedsReconnect ? `Paused: ${linkedFileName}` : `Disk: ${linkedFileName}`}
                    </span>
                    <div className="flex items-center gap-1">
                      {linkedFileNeedsReconnect && (
                        <button
                          type="button"
                          onClick={() => {
                            onReconnectMemoryFile()
                            setOpen(false)
                          }}
                          className="cursor-pointer rounded bg-amber-500/25 px-1.5 py-0.5 font-mono text-[9px] text-amber-200 uppercase"
                        >
                          Resume
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={onUnlinkMemoryFile}
                        title="Unlink local disk file"
                        className="cursor-pointer rounded p-1 text-slate-400 hover:text-rose-300"
                      >
                        <Link2OffIcon className="size-3" />
                      </button>
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      onExportArchive()
                      setOpen(false)
                    }}
                    className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0d1424] px-2.5 py-1.5 font-mono text-[9.5px] text-slate-200 uppercase hover:border-cyan-400/70 hover:text-white"
                  >
                    <DownloadIcon className="size-3 text-cyan-300" />
                    <span>Export</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (supportsDiskMemory) {
                        onOpenMemoryFile()
                        setOpen(false)
                      } else {
                        importInputRef.current?.click()
                      }
                    }}
                    className="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0d1424] px-2.5 py-1.5 font-mono text-[9.5px] text-slate-200 uppercase hover:border-cyan-400/70 hover:text-white"
                  >
                    {supportsDiskMemory ? <FolderOpenIcon className="size-3 text-cyan-300" /> : <UploadIcon className="size-3 text-cyan-300" />}
                    <span>Import</span>
                  </button>
                </div>

                {supportsDiskMemory && (
                  <button
                    type="button"
                    onClick={() => {
                      onLinkNewMemoryFile()
                      setOpen(false)
                    }}
                    className="flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0a101d] px-2.5 py-1.5 font-mono text-[9.5px] text-slate-300 uppercase hover:border-amber-400/60 hover:text-amber-100"
                  >
                    <HardDriveIcon className="size-3 text-amber-300" />
                    <span>{linkedFileName ? "Switch Disk File" : "Also Link Local Disk File"}</span>
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Footer Links */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2.5">
            <div className="flex items-center gap-3">
              {androidPortal && (
                <button
                  type="button"
                  onClick={() => {
                    setOpen(false)
                    openAndroidPortal()
                  }}
                  className="cursor-pointer font-mono text-[9.5px] font-semibold text-cyan-300 hover:underline"
                >
                  ← Portal
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setOpen(false)
                  onOpenWelcomeWizard()
                }}
                className="cursor-pointer font-mono text-[9.5px] text-amber-300 hover:underline"
              >
                {androidPortal ? "Taste Quiz & Setup" : "Open Setup Wizard"}
              </button>
            </div>
            <button
              type="button"
              onClick={() => {
                setOpen(false)
                onOpenProfileDrawer()
              }}
              className="cursor-pointer font-mono text-[9.5px] text-slate-400 hover:text-cyan-200"
            >
              Profiles &amp; Patches →
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
