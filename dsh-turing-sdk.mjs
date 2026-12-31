// Ported from dingminhua/dsh-connect-workbuddy (MIT License)
// src/turing-sdk.ts -> pure zero-dep ESM for @magpie-community/opencode-workbuddy-auth
//
// Discovers the locally installed WorkBuddy desktop Turing Shield SDK and fetches
// real X-Device-Token values in an isolated child process (native/turing-sdk/worker.cjs),
// with TTL caching, stale grace period, retry backoff, and singleflight deduplication.

import { execFile } from "node:child_process"
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { basename, dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { discoverAppExecutables } from "./dsh-at-rest.mjs"
import { existsSyncNoAsar, normalizeVariant, resolveHostEnvironment } from "./dsh-host-env.mjs"

export const WORKBUDDY_TURING_SDK_DIR_ENV = "WORKBUDDY_TURING_SDK_DIR"
export const WORKBUDDY_AI_TURING_SDK_DIR_ENV = "WORKBUDDY_AI_TURING_SDK_DIR"
export const WORKBUDDY_DEVICE_SDK_ENABLED_ENV = "WORKBUDDY_DEVICE_SDK_ENABLED"
export const WORKBUDDY_AI_DEVICE_SDK_ENABLED_ENV = "WORKBUDDY_AI_DEVICE_SDK_ENABLED"
export const WORKBUDDY_DEVICE_TOKEN_FILE_ENV = "WORKBUDDY_DEVICE_TOKEN_FILE"
export const WORKBUDDY_AI_DEVICE_TOKEN_FILE_ENV = "WORKBUDDY_AI_DEVICE_TOKEN_FILE"
export const TURING_CHANNEL_ID = "109144"
export const TURING_PRODUCT_NAME = "WorkBuddy"
export const TURING_PRODUCT_VERSION = "5.13.2"
export const TURING_AI_CHANNEL_ID = "400111"
export const TURING_AI_PRODUCT_NAME = "workbuddy-ai"
export const TURING_AI_PRODUCT_VERSION = "5.13.4"
export const TURING_AI_TMF_SERVER_URL = "https://www.turingfraud.net"

const MAX_TOKEN_FILE_BYTES = 65536

export function turingConfigForVariant(variant, env = process.env) {
  const v = normalizeVariant(variant)
  if (v === "ai") {
    return {
      variant: "ai",
      expectedSdkVariant: "overseas",
      sdkDirEnv: WORKBUDDY_AI_TURING_SDK_DIR_ENV,
      enabledEnv: WORKBUDDY_AI_DEVICE_SDK_ENABLED_ENV,
      tokenFileEnv: WORKBUDDY_AI_DEVICE_TOKEN_FILE_ENV,
      channelId: (env["WORKBUDDY_AI_TURING_CHANNEL_ID"] ?? "").trim() || TURING_AI_CHANNEL_ID,
      productName: (env["WORKBUDDY_AI_TURING_PRODUCT_NAME"] ?? "").trim() || TURING_AI_PRODUCT_NAME,
      productVersion: (env["WORKBUDDY_AI_TURING_PRODUCT_VERSION"] ?? "").trim() || TURING_AI_PRODUCT_VERSION,
      tmfServerUrl:
        (env["WORKBUDDY_AI_TURING_TMF_SERVER_URL"] ?? env["WORKBUDDY_TURING_TMF_SERVER_URL"] ?? "").trim() ||
        TURING_AI_TMF_SERVER_URL,
    }
  }
  return {
    variant: v,
    expectedSdkVariant: v === "cn" ? "domestic" : undefined,
    sdkDirEnv: WORKBUDDY_TURING_SDK_DIR_ENV,
    enabledEnv: WORKBUDDY_DEVICE_SDK_ENABLED_ENV,
    tokenFileEnv: WORKBUDDY_DEVICE_TOKEN_FILE_ENV,
    channelId: (env["WORKBUDDY_TURING_CHANNEL_ID"] ?? "").trim() || TURING_CHANNEL_ID,
    productName: (env["WORKBUDDY_TURING_PRODUCT_NAME"] ?? "").trim() || TURING_PRODUCT_NAME,
    productVersion: (env["WORKBUDDY_TURING_PRODUCT_VERSION"] ?? "").trim() || TURING_PRODUCT_VERSION,
    tmfServerUrl: (env["WORKBUDDY_TURING_TMF_SERVER_URL"] ?? "").trim() || undefined,
  }
}

export function readExternalTokenFile(filePath, { readFile = (p) => readFileSync(p, "utf8"), stat = statSync } = {}) {
  const p = String(filePath ?? "").trim()
  if (!p) return { ok: false, error: "token-file-missing" }
  try {
    const st = stat(p)
    if (!st.isFile() || st.size <= 0 || st.size > MAX_TOKEN_FILE_BYTES) {
      return { ok: false, error: "token-file-invalid-size" }
    }
    const raw = String(readFile(p) ?? "").trim()
    if (!raw) return { ok: false, error: "token-file-empty" }
    let tok = raw
    if (raw.startsWith("{")) {
      const parsed = JSON.parse(raw)
      tok = typeof parsed?.token === "string" ? parsed.token.trim() : ""
    }
    if (!tok.startsWith("v3:") || tok.length < 100) {
      return { ok: false, error: "token-file-malformed" }
    }
    return { ok: true, token: tok }
  } catch {
    return { ok: false, error: "token-file-unreadable" }
  }
}

export function readSdkVariantMarker(sdkDir, readFile = (p) => readFileSync(p, "utf8")) {
  if (!sdkDir) return undefined
  try {
    const raw = readFile(join(sdkDir, "build", "Release", "turing-sdk-variant.json"))
    const parsed = JSON.parse(raw)
    return typeof parsed?.variant === "string" && parsed.variant.trim() ? parsed.variant.trim() : undefined
  } catch {
    return undefined
  }
}

export const TURING_TOKEN_TTL_MS = 4 * 60_000
export const TURING_STALE_GRACE_MS = 5 * 60_000
export const TURING_RETRY_BACKOFF_MS = 30_000
export const TURING_REFRESH_LEAD_MS = 60_000

const WORKER_PROBE_TIMEOUT_MS = 15_000
const WORKER_TOKEN_TIMEOUT_MS = 20_000
const DISCOVERY_MISS_BACKOFF_MS = 30_000

const ENV_WHITELIST_KEYS = [
  "PATH",
  "Path",
  "PATHEXT",
  "SYSTEMROOT",
  "SystemRoot",
  "COMSPEC",
  "ComSpec",
  "WINDIR",
  "TEMP",
  "TMP",
  "TMPDIR",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
  "PROGRAMDATA",
  "ProgramData",
  "HOMEDRIVE",
  "HOMEPATH",
  "COMPUTERNAME",
  "USERNAME",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LC_ALL",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
]

function defaultWorkerPath() {
  return fileURLToPath(new URL("./native/turing-sdk/worker.cjs", import.meta.url))
}

function isDirValidSdk(sdkDir, exists) {
  if (!sdkDir) return false
  return exists(join(sdkDir, "turing_sdk.node")) || exists(join(sdkDir, "build", "Release", "turing_sdk.node"))
}

export function sdkDirFromExecutable(executable, platform = process.platform, host = resolveHostEnvironment({ platform })) {
  if (!executable) return undefined
  if (host.kind === "wsl") {
    return host.sdkDirFromExecutable(executable)
  }
  if (platform === "darwin") {
    // <App>.app/Contents/MacOS/<Binary> -> <App>.app/Contents/Resources/app.asar.unpacked/native/turing-sdk
    const contentsDir = dirname(dirname(executable))
    return join(contentsDir, "Resources", "app.asar.unpacked", "native", "turing-sdk")
  }
  // Windows: <install>/WorkBuddy.exe or <install>/versions/<ver>/WorkBuddy-app.exe
  return join(dirname(executable), "resources", "app.asar.unpacked", "native", "turing-sdk")
}

export function shimCandidatesForVariant(variant, env = process.env, home = homedir()) {
  const v = normalizeVariant(variant)
  if (v === "ai") {
    const custom = (env["WORKBUDDY_AI_TURING_SHIM_DIR"] ?? "").trim()
    return [
      ...(custom ? [custom] : []),
      join(home, ".local", "share", "opencode-workbuddy-auth-plus-ai-shim"),
    ]
  }
  const custom = (env["WORKBUDDY_TURING_SHIM_DIR"] ?? "").trim()
  return [
    ...(custom ? [custom] : []),
    join(home, ".local", "share", "opencode-workbuddy-auth-plus-shim"),
    join(home, ".local", "share", "magpie-workbuddy-turing-shim"),
    join(home, ".dsh", "turing-sdk-macos-shim"),
  ]
}

function toWinePath(posixPath) {
  return "Z:" + String(posixPath).replace(/\//g, "\\")
}

function toWslWinPath(posixPath) {
  const m = /^\/mnt\/([a-zA-Z])\/(.*)$/.exec(String(posixPath))
  if (!m) return ""
  return `${m[1].toUpperCase()}:\\${m[2].replace(/\//g, "\\")}`
}

export function loadLinuxRunner(
  variant,
  env = process.env,
  home = homedir(),
  exists = existsSyncNoAsar,
  readFile = (p) => readFileSync(p, "utf8"),
) {
  const v = normalizeVariant(variant)
  for (const dir of shimCandidatesForVariant(v, env, home)) {
    const manifestPath = join(dir, "runner.json")
    if (!exists(manifestPath)) continue
    try {
      const cfg = JSON.parse(readFile(manifestPath))
      if (cfg?.variant && normalizeVariant(cfg.variant) !== v && v !== "any") continue
      if (cfg?.mode === "wine" && cfg.wineBin && cfg.nodeExe && cfg.sdkDirLinux) {
        if (
          exists(cfg.wineBin) &&
          exists(cfg.nodeExe) &&
          isDirValidSdk(cfg.sdkDirLinux, exists)
        ) {
          return {
            mode: "wine",
            shimDir: dir,
            wineBin: cfg.wineBin,
            winePrefix: cfg.winePrefix || join(dir, ".wineprefix"),
            nodeExe: cfg.nodeExe,
            sdkDir: cfg.sdkDirLinux,
            sdkDirWin: cfg.sdkDirWin || toWinePath(cfg.sdkDirLinux),
          }
        }
      }
      if (cfg?.mode === "wsl" && cfg.nodeExe && cfg.sdkDirLinux) {
        if (exists(cfg.nodeExe) && isDirValidSdk(cfg.sdkDirLinux, exists)) {
          return {
            mode: "wsl",
            shimDir: dir,
            nodeExe: cfg.nodeExe,
            sdkDir: cfg.sdkDirLinux,
            sdkDirWin: cfg.sdkDirWin || toWslWinPath(cfg.sdkDirLinux),
          }
        }
      }
    } catch {}
  }
  return undefined
}

export async function discoverTuringSdkDir(options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const home = options.home ?? homedir()
  const exists = options.exists ?? existsSyncNoAsar
  const readFile = options.readFile ?? ((p) => readFileSync(p, "utf8"))
  const host = options.host ?? resolveHostEnvironment({ platform, env })
  const variant = normalizeVariant(options.variant)
  const cfg = turingConfigForVariant(variant, env)
  const label = variant === "ai" ? "WorkBuddy AI" : "WorkBuddy"

  // 1. Explicit env override (strictly per variant; never cross-borrows)
  const envDir = (env[cfg.sdkDirEnv] ?? "").trim()
  if (envDir) {
    const resolved = resolve(envDir)
    if (!isDirValidSdk(resolved, exists)) {
      return { found: false, sdkDir: resolved, source: "env", variant, reason: `turing_sdk.node not found in ${cfg.sdkDirEnv}` }
    }
    const marker = readSdkVariantMarker(resolved, readFile)
    if (cfg.expectedSdkVariant && marker && marker !== cfg.expectedSdkVariant) {
      return {
        found: false,
        sdkDir: resolved,
        source: "env",
        variant,
        sdkVariant: marker,
        reason: `Turing SDK variant mismatch: built=${marker}, expected=${cfg.expectedSdkVariant}`,
      }
    }
    return { found: true, sdkDir: resolved, source: "env", variant, ...(marker ? { sdkVariant: marker } : {}) }
  }

  // 2. macOS compiled CFRunLoop shim (preferred on darwin so plain Node/Bun doesn't hang 15s)
  if (platform === "darwin") {
    for (const dir of shimCandidatesForVariant(variant, env, home)) {
      if (!exists(join(dir, "index.cjs")) || !isDirValidSdk(dir, exists)) continue
      const marker = readSdkVariantMarker(dir, readFile)
      if (cfg.expectedSdkVariant && marker && marker !== cfg.expectedSdkVariant) continue
      return {
        found: true,
        sdkDir: dir,
        source: "shim",
        variant,
        ...(marker ? { sdkVariant: marker } : {}),
      }
    }
  }

  // 3. Linux standalone x86_64 Wine or WSL2 runner configured via scripts/setup-shim.sh
  if (platform === "linux") {
    const runner = loadLinuxRunner(variant, env, home, exists, readFile)
    if (runner) {
      const marker = readSdkVariantMarker(runner.sdkDir, readFile)
      if (!cfg.expectedSdkVariant || !marker || marker === cfg.expectedSdkVariant) {
        return {
          found: true,
          sdkDir: runner.sdkDir,
          source: runner.mode,
          variant,
          runner,
          ...(marker ? { sdkVariant: marker } : {}),
        }
      }
    }
  }

  // 4. Derive from discovered desktop executables for this variant only
  const executables =
    options.executables ??
    (await discoverAppExecutables({ platform, env, home, exists, host, variant }))
  for (const exe of executables) {
    const candidate = sdkDirFromExecutable(exe, platform, host)
    if (!candidate || !isDirValidSdk(candidate, exists)) continue
    const marker = readSdkVariantMarker(candidate, readFile)
    if (cfg.expectedSdkVariant && marker && marker !== cfg.expectedSdkVariant) continue
    return {
      found: true,
      sdkDir: candidate,
      source: "desktop",
      executable: exe,
      variant,
      ...(marker ? { sdkVariant: marker } : {}),
    }
  }

  return { found: false, source: "none", variant, reason: `${label} desktop Turing SDK not found` }
}

export function buildWorkerEnv(sdkDir, options = {}) {
  const baseEnv = options.env ?? process.env
  const host = options.host ?? resolveHostEnvironment({ platform: options.platform, env: baseEnv })
  const cfg = turingConfigForVariant(options.variant, baseEnv)
  const out = {}

  for (const key of ENV_WHITELIST_KEYS) {
    if (typeof baseEnv[key] === "string") out[key] = baseEnv[key]
  }

  const effectiveSdkDir = host.kind === "wsl" ? host.windowsPathOf(sdkDir) ?? sdkDir : sdkDir
  const tmfServerUrl = (options.tmfServerUrl ?? cfg.tmfServerUrl ?? "").trim()
  out.TURING_SDK_DIR = effectiveSdkDir
  out.TURING_CHANNEL_ID = options.channelId ?? cfg.channelId
  out.TURING_PRODUCT_NAME = options.productName ?? cfg.productName
  out.TURING_PRODUCT_VERSION = options.productVersion ?? cfg.productVersion
  out.TURING_KEYCHAIN_STORAGE = "0"
  if (tmfServerUrl) {
    out.TURING_TMF_SERVER_URL = tmfServerUrl
  }

  if (options.useElectronRuntime) {
    out.ELECTRON_RUN_AS_NODE = "1"
  }

  if (host.kind === "wsl") {
    const crossNames = [
      "TURING_SDK_DIR",
      "TURING_CHANNEL_ID",
      "TURING_PRODUCT_NAME",
      "TURING_PRODUCT_VERSION",
      "TURING_KEYCHAIN_STORAGE",
      ...(tmfServerUrl ? ["TURING_TMF_SERVER_URL"] : []),
      ...(options.useElectronRuntime ? ["ELECTRON_RUN_AS_NODE"] : []),
    ]
    Object.assign(out, host.crossBoundaryEnv(crossNames) ?? {})
  }

  return out
}

function parseWorkerJson(stdout) {
  const lines = String(stdout ?? "")
    .split(/\r?\n/u)
    .map((l) => l.trim())
    .filter(Boolean)
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const parsed = JSON.parse(lines[i])
      if (parsed && typeof parsed === "object") return parsed
    } catch {
      // Ignore non-JSON log lines printed by native addon.
    }
  }
  return undefined
}

function defaultSpawnWorker(runtime, args, env, timeoutMs) {
  return new Promise((resolvePromise) => {
    execFile(
      runtime,
      args,
      {
        env,
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 1024 * 1024,
        encoding: "utf8",
      },
      (err, stdout, stderr) => {
        resolvePromise({
          ok: !err,
          stdout: String(stdout ?? ""),
          stderr: String(stderr ?? ""),
          error: err ? err.message : undefined,
        })
      },
    )
  })
}

async function runWorkerCommand(mode, sdkDir, options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const host = options.host ?? resolveHostEnvironment({ platform, env })
  const workerPath = options.workerPath ?? defaultWorkerPath()
  const spawnWorker = options.spawnWorker ?? defaultSpawnWorker
  const timeoutMs = options.timeoutMs ?? (mode === "probe" ? WORKER_PROBE_TIMEOUT_MS : WORKER_TOKEN_TIMEOUT_MS)

  // Special path for Linux Wine / WSL2 runner configured via scripts/setup-shim.sh
  if (options.runner?.mode === "wine" || options.runner?.mode === "wsl") {
    const runner = options.runner
    const cfg = turingConfigForVariant(options.variant, env)
    const workerArg = runner.mode === "wine" ? toWinePath(workerPath) : toWslWinPath(workerPath) || workerPath
    const workerEnv = {
      ...buildWorkerEnv(runner.sdkDirWin, { ...options, env, host, useElectronRuntime: false }),
      TURING_SDK_DIR: runner.sdkDirWin,
      TURING_CHANNEL_ID: options.channelId ?? cfg.channelId,
      TURING_PRODUCT_NAME: options.productName ?? cfg.productName,
      TURING_PRODUCT_VERSION: options.productVersion ?? cfg.productVersion,
      TURING_TIMEOUT_MS: String(timeoutMs),
    }
    let stageDir
    let outFile
    try {
      if (runner.mode === "wine") {
        stageDir = mkdtempSync(join(tmpdir(), "wb-turing-"))
        outFile = join(stageDir, "out.json")
        workerEnv.WINEPREFIX = runner.winePrefix
        workerEnv.WINEDEBUG = "-all"
        workerEnv.TURING_OUT_FILE = toWinePath(outFile)
      }
      const bin = runner.mode === "wine" ? runner.wineBin : runner.nodeExe
      const args = runner.mode === "wine" ? [runner.nodeExe, workerArg, mode] : [workerArg, mode]
      const res = await spawnWorker(bin, args, workerEnv, timeoutMs)
      if (outFile) {
        try {
          const parsed = parseWorkerJson(readFileSync(outFile, "utf8"))
          if (parsed) return parsed
        } catch {}
      }
      const parsed = parseWorkerJson(res.stdout)
      if (parsed) return parsed
      return { ok: false, error: res.stderr.trim() || res.error || "runner returned empty output" }
    } finally {
      if (stageDir) {
        try { rmSync(stageDir, { recursive: true, force: true }) } catch {}
      }
    }
  }

  // Prefer Electron runtime when running in WSL (Windows .node binary needs Windows runtime)
  // or when explicitly provided; otherwise try process.execPath (Node/Bun) and fallback to Electron executable if available.
  const runtimes = []
  if (options.runtime) {
    runtimes.push({ bin: options.runtime, isElectron: Boolean(options.useElectronRuntime) })
  } else if (host.kind === "wsl") {
    if (options.executable) runtimes.push({ bin: options.executable, isElectron: true })
  } else {
    // On native Windows/macOS, turing_sdk.node is compiled for Electron's Node ABI,
    // so trying the discovered desktop Electron binary first (with ELECTRON_RUN_AS_NODE=1)
    // avoids ABI mismatch errors when Magpie runs on a different Node/Bun ABI.
    if (options.executable) runtimes.push({ bin: options.executable, isElectron: true })
    if (process.execPath) runtimes.push({ bin: process.execPath, isElectron: false })
  }

  let lastError = "no worker runtime available"
  for (const rt of runtimes) {
    const workerArg = host.kind === "wsl" ? host.uncPathOf(workerPath) ?? workerPath : workerPath
    const workerEnv = buildWorkerEnv(sdkDir, {
      ...options,
      env,
      host,
      useElectronRuntime: rt.isElectron,
    })
    const res = await spawnWorker(rt.bin, [workerArg, mode], workerEnv, timeoutMs)
    const parsed = parseWorkerJson(res.stdout)
    if (parsed) return parsed
    lastError = res.stderr.trim() || res.error || "worker returned empty output"
  }

  return { ok: false, error: lastError }
}

export async function probeTuringSdk(options = {}) {
  const discovery = options.sdkDir
    ? { found: true, sdkDir: options.sdkDir, source: "explicit", executable: options.executable }
    : await discoverTuringSdkDir(options)
  if (!discovery.found) {
    return { available: false, ...discovery }
  }
  const res = await runWorkerCommand("probe", discovery.sdkDir, {
    ...options,
    executable: options.executable ?? discovery.executable,
    runner: options.runner ?? discovery.runner,
  })
  return {
    available: Boolean(res.ok),
    sdkDir: discovery.sdkDir,
    source: discovery.source,
    ...res,
  }
}

export async function requestTuringToken(options = {}) {
  const discovery = options.sdkDir
    ? { found: true, sdkDir: options.sdkDir, source: "explicit", executable: options.executable }
    : await discoverTuringSdkDir(options)
  if (!discovery.found) {
    return { ok: false, error: discovery.reason ?? "SDK not found" }
  }
  const res = await runWorkerCommand("token", discovery.sdkDir, {
    ...options,
    executable: options.executable ?? discovery.executable,
    runner: options.runner ?? discovery.runner,
  })
  if (res.ok && typeof res.token === "string" && res.token.trim()) {
    return { ok: true, token: res.token.trim(), sdkDir: discovery.sdkDir }
  }
  return { ok: false, error: res.error ?? "token fetch failed", sdkDir: discovery.sdkDir }
}

/**
 * Creates a cached, singleflight Turing Shield token source:
 * - Fresh token cached for 4m (TURING_TOKEN_TTL_MS, before ~5m upstream expiry)
 * - Stale token served during refresh failures up to 5m hard cap (TURING_STALE_GRACE_MS)
 * - Failed fetches back off for 30s (TURING_RETRY_BACKOFF_MS)
 * - Concurrent callers share a single in-flight worker call
 */
export function createTuringTokenSource(options = {}) {
  const now = options.now ?? Date.now
  const ttlMs = options.ttlMs ?? TURING_TOKEN_TTL_MS
  const staleGraceMs = options.staleGraceMs ?? TURING_STALE_GRACE_MS
  const retryBackoffMs = options.retryBackoffMs ?? TURING_RETRY_BACKOFF_MS
  const fetcher = options.fetchToken ?? (() => requestTuringToken(options))

  let token
  let fetchedAt = 0
  let lastFailedAt = 0
  let lastError
  let inFlight = null

  const isFresh = () => Boolean(token) && now() - fetchedAt < ttlMs
  const isUsableStale = () => Boolean(token) && now() - fetchedAt < staleGraceMs

  async function refresh() {
    if (inFlight) return inFlight
    inFlight = (async () => {
      try {
        const res = await fetcher()
        if (res?.ok && typeof res.token === "string" && res.token.trim()) {
          token = res.token.trim()
          fetchedAt = now()
          lastFailedAt = 0
          lastError = undefined
          return token
        }
        lastFailedAt = now()
        lastError = res?.error ?? "unknown error"
        return isUsableStale() ? token : undefined
      } catch (e) {
        lastFailedAt = now()
        lastError = e?.message ?? String(e)
        return isUsableStale() ? token : undefined
      } finally {
        inFlight = null
      }
    })()
    return inFlight
  }

  return {
    async current() {
      if (isFresh()) return token
      if (lastFailedAt > 0 && now() - lastFailedAt < retryBackoffMs) {
        return isUsableStale() ? token : undefined
      }
      return refresh()
    },
    readout() {
      const t = now()
      const fresh = isFresh()
      const stale = !fresh && isUsableStale()
      return {
        hasToken: Boolean(token),
        fresh,
        stale,
        fetchedAt: fetchedAt || undefined,
        ageMs: fetchedAt ? t - fetchedAt : undefined,
        lastFailedAt: lastFailedAt || undefined,
        lastError,
      }
    },
    clear() {
      token = undefined
      fetchedAt = 0
      lastFailedAt = 0
      lastError = undefined
    },
  }
}

export function createTuringSdk(options = {}) {
  const now = options.now ?? Date.now
  let cachedDiscovery
  let discoveryCheckedAt = 0

  const resolveDiscovery = async () => {
    if (options.sdkDir) {
      return { found: true, sdkDir: options.sdkDir, source: "explicit", executable: options.executable }
    }
    if (cachedDiscovery?.found) return cachedDiscovery
    if (cachedDiscovery && now() - discoveryCheckedAt < DISCOVERY_MISS_BACKOFF_MS) return cachedDiscovery
    cachedDiscovery = await discoverTuringSdkDir(options)
    discoveryCheckedAt = now()
    return cachedDiscovery
  }

  const tokens = createTuringTokenSource({
    ...options,
    fetchToken:
      options.fetchToken ??
      (async () => {
        const env = options.env ?? process.env
        const cfg = turingConfigForVariant(options.variant, env)
        const tokenFile = (options.tokenFile ?? env[cfg.tokenFileEnv] ?? "").trim()
        if (tokenFile) {
          return readExternalTokenFile(tokenFile, options)
        }
        const d = await resolveDiscovery()
        if (!d.found) return { ok: false, error: d.reason ?? "SDK not found" }
        return requestTuringToken({
          ...options,
          sdkDir: d.sdkDir,
          executable: options.executable ?? d.executable,
          runner: options.runner ?? d.runner,
        })
      }),
  })

  return {
    tokens,
    async info() {
      const d = await resolveDiscovery()
      return { ...d, token: tokens.readout() }
    },
    clear() {
      cachedDiscovery = undefined
      discoveryCheckedAt = 0
      tokens.clear()
    },
  }
}

function parseBoolEnv(rawValue) {
  const raw = String(rawValue ?? "").trim().toLowerCase()
  if (raw === "0" || raw === "false" || raw === "off" || raw === "no") return false
  if (raw === "1" || raw === "true" || raw === "on" || raw === "yes") return true
  return undefined
}

export function isDeviceSdkEnvEnabled(env = process.env, variant = "any") {
  const v = normalizeVariant(variant)
  if (v === "ai") {
    const specific = parseBoolEnv(env[WORKBUDDY_AI_DEVICE_SDK_ENABLED_ENV])
    if (specific !== undefined) return specific
  } else if (v === "cn") {
    const specific = parseBoolEnv(env["WORKBUDDY_CN_DEVICE_SDK_ENABLED"])
    if (specific !== undefined) return specific
  }
  return parseBoolEnv(env[WORKBUDDY_DEVICE_SDK_ENABLED_ENV])
}
