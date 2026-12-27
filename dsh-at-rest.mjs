// Ported from dingminhua/dsh-connect-workbuddy (MIT License)
// src/at-rest.ts -> pure zero-dep ESM for @magpie-community/opencode-workbuddy-auth
//
// Read-only decryption for WorkBuddy desktop 5.6+ / 5.12.x / 5.13.0+ sealed auth files
// ({ $wbEncrypted: 1, envelope }) for both domestic (WorkBuddy) and international (WorkBuddy AI).

import { execFile } from "node:child_process"
import { createDecipheriv, createHash } from "node:crypto"
import { readFileSync, readdirSync } from "node:fs"
import { homedir } from "node:os"
import { join, win32 } from "node:path"
import { promisify } from "node:util"
import {
  APP_EXECUTABLE_NAMES,
  VERSIONED_EXECUTABLE_NAMES,
  executableNamesForVariant,
  existsSyncNoAsar,
  matchesExecutableVariant,
  normalizeVariant,
  resolveHostEnvironment,
  resolveVersionedWindowsExecutable,
  windowsSubdirsForVariant,
} from "./dsh-host-env.mjs"

const execFileAsync = promisify(execFile)

const AAD_MAGIC = Buffer.from("WB-AAD\0", "ascii")
const AAD_VERSION = 1
const ENVELOPE_FORMAT = "WBEV1"
const ENVELOPE_ALG = "sym-v1"
const NONCE_BYTES = 12
const TAG_BYTES = 16
const KEY_ID_HEX_LENGTH = 16
const MIN_SECRET_LENGTH = 8

const ELECTRON_EXTRACT_SCRIPT = "process.stdout.write(process._linkedBinding('electron_browser_workbuddy_storage').loggerGet())"
const ELECTRON_EXTRACT_TIMEOUT_MS = 10_000
const REGISTRY_QUERY_TIMEOUT_MS = 3_000
const FAILED_SECRET_CACHE_TTL_MS = 60_000

const WINDOWS_UNINSTALL_REGISTRY_KEYS = [
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
  "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
  "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
]

const WINDOWS_DEFAULT_PROBE = {
  exists: (path) => {
    try {
      return existsSyncNoAsar(path)
    } catch {
      return false
    }
  },
  readFile: (path) => {
    try {
      return readFileSync(path, "utf8")
    } catch {
      return undefined
    }
  },
  readDir: (path) => {
    try {
      return readdirSync(path)
    } catch {
      return []
    }
  },
}

const REGISTRY_KEY_NAMES = ["DisplayIcon", "InstallLocation"]

export function isEncryptedValue(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    value.$wbEncrypted === 1 &&
    typeof value.envelope === "string" &&
    value.envelope.length > 0
  )
}

export function hasEncryptedFields(record) {
  if (!record || typeof record !== "object") return false
  const auth = record.auth
  if (auth && typeof auth === "object") {
    for (const v of Object.values(auth)) {
      if (isEncryptedValue(v)) return true
    }
  }
  const account = record.account
  if (account && typeof account === "object") {
    for (const v of Object.values(account)) {
      if (isEncryptedValue(v)) return true
    }
  }
  return false
}

export function deriveAtRestKey(secret) {
  return createHash("sha256").update(secret, "utf8").digest()
}

export function keyIdOf(key) {
  return createHash("sha256").update(key).digest("hex").slice(0, KEY_ID_HEX_LENGTH)
}

function encodeLengthPrefixedUtf8(value) {
  const bytes = Buffer.from(value, "utf8")
  const length = Buffer.allocUnsafe(4)
  length.writeUInt32BE(bytes.length, 0)
  return Buffer.concat([length, bytes])
}

function buildAad(suite, keyId) {
  const version = Buffer.allocUnsafe(1)
  version.writeUInt8(AAD_VERSION, 0)
  const suiteBytes = Buffer.allocUnsafe(4)
  suiteBytes.writeUInt32BE(suite, 0)
  const framing = Buffer.allocUnsafe(3)
  framing.writeUInt8(2, 0)
  framing.writeUInt8(0, 1)
  framing.writeUInt8(0, 2)
  return Buffer.concat([
    AAD_MAGIC,
    version,
    encodeLengthPrefixedUtf8(ENVELOPE_FORMAT),
    encodeLengthPrefixedUtf8(ENVELOPE_ALG),
    suiteBytes,
    encodeLengthPrefixedUtf8(keyId),
    framing,
  ])
}

function decodeStrictBase64(input) {
  if (typeof input !== "string" || input.length === 0) return undefined
  const clean = input.trim()
  if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    return undefined
  }
  return Buffer.from(clean, "base64")
}

export function decryptAtRestEnvelope(envelopeBase64, key) {
  const raw = decodeStrictBase64(envelopeBase64)
  if (!raw) return { ok: false, reason: "invalid-envelope" }

  let parsed
  try {
    parsed = JSON.parse(raw.toString("utf8"))
  } catch {
    return { ok: false, reason: "invalid-envelope" }
  }
  if (!parsed || typeof parsed !== "object") return { ok: false, reason: "invalid-envelope" }

  const { v, alg, suite, keyId, n, c } = parsed
  if (
    v !== ENVELOPE_FORMAT ||
    alg !== ENVELOPE_ALG ||
    typeof suite !== "number" ||
    !Number.isInteger(suite) ||
    suite < 0 ||
    suite > 0xffffffff ||
    typeof keyId !== "string" ||
    keyId.length === 0 ||
    typeof n !== "string" ||
    typeof c !== "string"
  ) {
    return { ok: false, reason: "invalid-envelope" }
  }

  const expectedKeyId = keyIdOf(key)
  if (keyId !== expectedKeyId) {
    return { ok: false, reason: "key-mismatch", expectedKeyId: keyId, actualKeyId: expectedKeyId }
  }

  const nonce = decodeStrictBase64(n)
  const ctWithTag = decodeStrictBase64(c)
  if (!nonce || nonce.length !== NONCE_BYTES || !ctWithTag || ctWithTag.length < TAG_BYTES) {
    return { ok: false, reason: "invalid-envelope" }
  }

  const ciphertext = ctWithTag.subarray(0, ctWithTag.length - TAG_BYTES)
  const authTag = ctWithTag.subarray(ctWithTag.length - TAG_BYTES)
  const aad = buildAad(suite, keyId)

  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce)
    decipher.setAAD(aad)
    decipher.setAuthTag(authTag)
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return { ok: true, value: plaintext.toString("utf8") }
  } catch {
    return { ok: false, reason: "auth-failed" }
  }
}

export function decryptWithSecret(value, secret) {
  if (typeof value === "string") return { ok: true, value }
  if (!isEncryptedValue(value)) return { ok: false, reason: "invalid-envelope" }
  return decryptAtRestEnvelope(value.envelope, deriveAtRestKey(secret))
}

export function parseStoragePayload(raw) {
  const trimmed = String(raw ?? "").trim()
  if (!trimmed) return undefined
  let parsed
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return undefined
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined
  const secret = parsed.atRestSecretKey
  if (typeof secret !== "string" || secret.length < MIN_SECRET_LENGTH) return undefined
  return secret
}

export async function extractKeyFromElectron(executable, options = {}) {
  const host = options.host ?? resolveHostEnvironment({ platform: options.platform, env: options.env })
  const crossEnv = host.crossBoundaryEnv(["ELECTRON_RUN_AS_NODE"])
  const env = {
    ...(options.env ?? process.env),
    ELECTRON_RUN_AS_NODE: "1",
    ...(crossEnv ?? {}),
  }
  const runner =
    options.exec ??
    (async (file, args, opts) => {
      const { stdout } = await execFileAsync(file, args, {
        ...opts,
        encoding: "utf8",
        windowsHide: true,
        maxBuffer: 1024 * 1024,
      })
      return stdout
    })
  try {
    const stdout = await runner(executable, ["-e", ELECTRON_EXTRACT_SCRIPT], {
      env,
      timeout: options.timeoutMs ?? ELECTRON_EXTRACT_TIMEOUT_MS,
    })
    return parseStoragePayload(stdout)
  } catch {
    return undefined
  }
}

function unquote(value) {
  const trimmed = value.trim()
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).trim()
  }
  return trimmed
}

function isAllowedWindowsExecutable(candidate) {
  const base = win32.basename(candidate).toLowerCase()
  return VERSIONED_EXECUTABLE_NAMES.some((name) => name.toLowerCase() === base)
}

export function parseRegistryUninstallOutput(stdout) {
  const results = []
  const seen = new Set()
  const add = (p) => {
    const clean = unquote(p)
    if (!clean || !isAllowedWindowsExecutable(clean)) return
    const key = clean.toLowerCase()
    if (seen.has(key)) return
    seen.add(key)
    results.push(clean)
  }

  for (const line of String(stdout ?? "").split(/\r?\n/u)) {
    const match = /^\s*(DisplayIcon|InstallLocation)\s+REG_(?:EXPAND_)?SZ\s+(.+)$/iu.exec(line)
    if (!match) continue
    const field = match[1].toLowerCase()
    let val = unquote(match[2])
    if (field === "displayicon") {
      // Strip trailing ",0" icon index if present.
      val = val.replace(/,-?\d+$/, "").trim()
      val = unquote(val)
      add(val)
    } else if (field === "installlocation") {
      for (const name of APP_EXECUTABLE_NAMES) {
        add(win32.join(val, name))
      }
    }
  }
  return results
}

async function queryWindowsRegistryExecutables(execFn, timeoutMs = REGISTRY_QUERY_TIMEOUT_MS) {
  const found = []
  const seen = new Set()
  for (const root of WINDOWS_UNINSTALL_REGISTRY_KEYS) {
    for (const valueName of REGISTRY_KEY_NAMES) {
      try {
        const stdout = await execFn("reg.exe", ["query", root, "/s", "/v", valueName], { timeout: timeoutMs })
        for (const candidate of parseRegistryUninstallOutput(stdout)) {
          const key = candidate.toLowerCase()
          if (!seen.has(key)) {
            seen.add(key)
            found.push(candidate)
          }
        }
      } catch {
        // Ignore missing/unreadable registry hives.
      }
    }
  }
  return found
}

function readMacBundleExecutable(appBundlePath, existsFn, readFileFn) {
  const plistPath = join(appBundlePath, "Contents", "Info.plist")
  if (!existsFn(plistPath)) return undefined
  let plist
  try {
    plist = readFileFn(plistPath)
  } catch {
    return undefined
  }
  const match = /<key>\s*CFBundleExecutable\s*<\/key>\s*<string>([^<]+)<\/string>/u.exec(plist)
  if (!match) return undefined
  const execName = match[1].trim()
  if (!execName || execName.includes("/") || execName.includes("..")) return undefined
  const full = join(appBundlePath, "Contents", "MacOS", execName)
  return existsFn(full) ? full : undefined
}

export async function discoverAppExecutables(options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const home = options.home ?? homedir()
  const exists = options.exists ?? existsSyncNoAsar
  const probe = options.probe ?? WINDOWS_DEFAULT_PROBE
  const readFile = options.readFile ?? ((p) => readFileSync(p, "utf8"))
  const host = options.host ?? resolveHostEnvironment({ platform, env })
  const variant = normalizeVariant(options.variant)

  const out = []
  const seen = new Set()
  const pushIfExists = (candidate) => {
    if (!candidate) return
    const key = platform === "win32" ? candidate.toLowerCase() : candidate
    if (seen.has(key)) return
    if (!exists(candidate)) return
    seen.add(key)
    out.push(candidate)
  }

  // 1. Explicit env override (strictly isolated per variant)
  const envKeys =
    variant === "ai"
      ? ["WORKBUDDY_AI_APP_EXECUTABLE"]
      : variant === "cn"
        ? ["WORKBUDDY_CN_APP_EXECUTABLE", "WORKBUDDY_APP_EXECUTABLE"]
        : ["WORKBUDDY_APP_EXECUTABLE", "WORKBUDDY_CN_APP_EXECUTABLE", "WORKBUDDY_AI_APP_EXECUTABLE"]
  for (const envKey of envKeys) {
    const envExe = (env[envKey] ?? "").trim()
    if (!envExe) continue
    if (platform === "win32") {
      const resolved = resolveVersionedWindowsExecutable(envExe, probe, win32, variant)
      if (resolved) pushIfExists(resolved)
    }
    pushIfExists(envExe)
  }

  // 2. macOS app bundles (strictly separated per variant)
  if (platform === "darwin") {
    const appRoots = ["/Applications", join(home, "Applications")]
    const bundleSpecs =
      variant === "ai"
        ? [
            { bundle: "WorkBuddy AI.app", exes: ["WorkBuddy AI", "WorkBuddyAI"] },
            { bundle: "WorkBuddyAI.app", exes: ["WorkBuddyAI", "WorkBuddy AI"] },
          ]
        : variant === "cn"
          ? [{ bundle: "WorkBuddy.app", exes: ["WorkBuddy"] }]
          : [
              { bundle: "WorkBuddy.app", exes: ["WorkBuddy"] },
              { bundle: "WorkBuddy AI.app", exes: ["WorkBuddy AI", "WorkBuddyAI"] },
              { bundle: "WorkBuddyAI.app", exes: ["WorkBuddyAI", "WorkBuddy AI"] },
            ]
    for (const root of appRoots) {
      for (const spec of bundleSpecs) {
        const bundlePath = join(root, spec.bundle)
        const fromPlist = readMacBundleExecutable(bundlePath, exists, readFile)
        if (fromPlist) pushIfExists(fromPlist)
        for (const exeName of spec.exes) {
          pushIfExists(join(bundlePath, "Contents", "MacOS", exeName))
        }
      }
    }
    return out
  }

  // 3. Windows native discovery (localappdata + Program Files + Uninstall registry + 5.12.x versioned layout)
  if (platform === "win32") {
    const names = executableNamesForVariant(variant)
    const subdirs = windowsSubdirsForVariant(variant)
    const pfDirs = variant === "ai" ? ["WorkBuddyAI"] : variant === "cn" ? ["WorkBuddy"] : ["WorkBuddy", "WorkBuddyAI"]
    const flat = []
    const localAppData = (env["LOCALAPPDATA"] ?? "").trim() || win32.join(home, "AppData", "Local")
    for (const sub of subdirs) {
      for (const name of names) {
        flat.push(win32.join(localAppData, ...sub, name))
      }
    }
    for (const envKey of ["ProgramFiles", "ProgramFiles(x86)"]) {
      const pf = (env[envKey] ?? "").trim()
      if (!pf) continue
      for (const dir of pfDirs) {
        for (const name of names) {
          flat.push(win32.join(pf, dir, name))
        }
      }
    }

    const pushWin = (candidate) => {
      if (!matchesExecutableVariant(candidate, variant)) return
      const resolved = resolveVersionedWindowsExecutable(candidate, probe, win32, variant)
      if (resolved && resolved !== candidate) pushIfExists(resolved)
      pushIfExists(candidate)
    }

    for (const candidate of flat) pushWin(candidate)

    // Registry fallback for custom install locations (e.g. D:\WorkBuddy)
    if (options.queryRegistry !== false) {
      const regExec =
        options.registryExec ??
        (async (file, args, opts) => {
          const { stdout } = await execFileAsync(file, args, {
            ...opts,
            encoding: "utf8",
            windowsHide: true,
            maxBuffer: 2 * 1024 * 1024,
          })
          return stdout
        })
      const regCandidates = await queryWindowsRegistryExecutables(regExec)
      for (const candidate of regCandidates) pushWin(candidate)
    }
    return out
  }

  // 4. WSL host candidates (Windows desktop installed on host drives)
  if (host.kind === "wsl") {
    for (const candidate of host.appExecutableCandidates(variant)) {
      if (matchesExecutableVariant(candidate, variant)) pushIfExists(candidate)
    }
  }

  return out
}

// ---- Desktop auth file path candidates (5.13.0+ ~/.workbuddy/auth/ + legacy) ----

export function desktopAuthFileCandidates(authID, options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const home = options.home ?? homedir()
  const host = options.host ?? resolveHostEnvironment({ platform, env })
  const variant = normalizeVariant(options.variant ?? (authID === "workbuddy-desktop-ai" ? "ai" : "cn"))
  const fileName = `${authID}.info`
  const out = []
  const seen = new Set()
  const add = (p) => {
    if (!p) return
    const key = platform === "win32" ? p.toLowerCase() : p
    if (seen.has(key)) return
    seen.add(key)
    out.push(p)
  }

  // Optional explicit override (strictly separated per variant)
  const envFileKey = variant === "ai" ? "WORKBUDDY_AI_AUTH_FILE" : "WORKBUDDY_AUTH_FILE"
  const envFile = (env[envFileKey] ?? "").trim()
  if (envFile) add(envFile)

  // WorkBuddy 5.13.0+ live auth directory (~/.workbuddy/auth/<authID>.info)
  add(join(home, ".workbuddy", "auth", fileName))

  // Legacy CodeBuddyExtension paths
  if (platform === "darwin") {
    add(join(home, "Library", "Application Support", "CodeBuddyExtension", "Data", "Public", "auth", fileName))
  } else if (platform === "win32") {
    const local = (env["LOCALAPPDATA"] ?? "").trim() || join(home, "AppData", "Local")
    const roaming = (env["APPDATA"] ?? "").trim() || join(home, "AppData", "Roaming")
    add(join(local, "CodeBuddyExtension", "Data", "Public", "auth", fileName))
    add(join(roaming, "CodeBuddyExtension", "Data", "Public", "auth", fileName))
  } else {
    add(join(home, ".local", "share", "CodeBuddyExtension", "Data", "Public", "auth", fileName))
  }

  // WSL Windows-side auth directories
  if (host.kind === "wsl") {
    for (const dir of host.desktopAuthDirs()) {
      add(join(dir, fileName))
    }
  }

  return out
}

// ---- Per-variant cached secret resolution + record decryption ----

const secretCaches = new Map()

function cacheEntryFor(variant) {
  const key = normalizeVariant(variant)
  let entry = secretCaches.get(key)
  if (!entry) {
    entry = { secret: undefined, key: undefined, lastFailedAt: 0 }
    secretCaches.set(key, entry)
  }
  return entry
}

export function clearDesktopSecretCache(variant) {
  if (variant === undefined) {
    secretCaches.clear()
    return
  }
  secretCaches.delete(normalizeVariant(variant))
}

export async function resolveDesktopSecret(options = {}) {
  const now = options.now ?? Date.now
  const force = options.force === true
  const variant = normalizeVariant(options.variant)
  const useCache = !options.executables && !options.extract && !options.platform && !options.env && !options.home
  const cache = cacheEntryFor(variant)

  if (useCache && !force) {
    if (cache.secret) return cache.secret
    if (cache.lastFailedAt > 0 && now() - cache.lastFailedAt < FAILED_SECRET_CACHE_TTL_MS) return undefined
  }

  const executables = options.executables ?? (await discoverAppExecutables({ ...options, variant }))
  const extract = options.extract ?? ((exe) => extractKeyFromElectron(exe, options))

  for (const exe of executables) {
    const secret = await extract(exe)
    if (secret) {
      if (useCache) {
        cache.secret = secret
        cache.key = deriveAtRestKey(secret)
        cache.lastFailedAt = 0
      }
      return secret
    }
  }

  if (useCache) cache.lastFailedAt = now()
  return undefined
}

function decryptSection(section, key) {
  if (!section || typeof section !== "object") return { ok: true, value: section, keyMismatch: false }
  const out = { ...section }
  for (const [field, val] of Object.entries(section)) {
    if (!isEncryptedValue(val)) continue
    const res = decryptAtRestEnvelope(val.envelope, key)
    if (!res.ok) {
      return { ok: false, reason: res.reason, keyMismatch: res.reason === "key-mismatch" }
    }
    out[field] = res.value
  }
  return { ok: true, value: out, keyMismatch: false }
}

function decryptRecordWithKey(record, key) {
  const authRes = decryptSection(record.auth, key)
  if (!authRes.ok) return { ok: false, reason: authRes.reason, keyMismatch: authRes.keyMismatch }

  const accountRes = decryptSection(record.account, key)
  if (!accountRes.ok) return { ok: false, reason: accountRes.reason, keyMismatch: accountRes.keyMismatch }

  return {
    ok: true,
    record: {
      ...record,
      ...(record.auth ? { auth: authRes.value } : {}),
      ...(record.account ? { account: accountRes.value } : {}),
    },
    keyMismatch: false,
  }
}

/**
 * Decrypts any `{ $wbEncrypted: 1, envelope }` fields inside a WorkBuddy desktop `.info` JSON object.
 * Caches secrets strictly per variant (`cn` vs `ai`) and tries all discovered executables on key mismatch.
 */
export async function decryptAuthRecord(record, options = {}) {
  if (!record || typeof record !== "object") return { ok: false, reason: "invalid-record" }
  if (!hasEncryptedFields(record)) return { ok: true, record }

  const variant = normalizeVariant(options.variant)
  const useCache = !options.executables && !options.extract && !options.platform && !options.env && !options.home

  const attempt = async (force) => {
    const secret = options.secret ?? (await resolveDesktopSecret({ ...options, variant, force }))
    if (!secret) return { ok: false, reason: "secret-unavailable", keyMismatch: false }
    const key = options.secret
      ? deriveAtRestKey(secret)
      : (useCache ? cacheEntryFor(variant).key : undefined) ?? deriveAtRestKey(secret)
    return decryptRecordWithKey(record, key)
  }

  const first = await attempt(false)
  if (first.ok) return { ok: true, record: first.record }

  // If the desktop app rotated its key or multiple installations exist for this variant,
  // clear this variant's cache and probe every discovered executable for this variant.
  if (first.keyMismatch && !options.secret) {
    if (useCache) clearDesktopSecretCache(variant)
    const executables = options.executables ?? (await discoverAppExecutables({ ...options, variant }))
    const extract = options.extract ?? ((exe) => extractKeyFromElectron(exe, options))
    let lastReason = first.reason
    for (const exe of executables) {
      const secret = await extract(exe)
      if (!secret) continue
      const key = deriveAtRestKey(secret)
      const res = decryptRecordWithKey(record, key)
      if (res.ok) {
        if (useCache) {
          const cache = cacheEntryFor(variant)
          cache.secret = secret
          cache.key = key
          cache.lastFailedAt = 0
        }
        return { ok: true, record: res.record }
      }
      lastReason = res.reason
    }
    return { ok: false, reason: lastReason }
  }

  return { ok: false, reason: first.reason }
}
