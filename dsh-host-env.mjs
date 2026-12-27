// Ported from dingminhua/dsh-connect-workbuddy (MIT License)
// src/native-fs.ts + src/host-environment.ts -> pure zero-dep ESM for @magpie-community/opencode-workbuddy-auth

import { existsSync as nodeExistsSync, readFileSync, readdirSync } from "node:fs"
import { createRequire } from "node:module"
import { posix, win32 } from "node:path"

// ---- native-fs (avoid locking Electron's app.asar handle on Windows) ----

function loadOriginalFs() {
  try {
    const specifier = "original-fs"
    return createRequire(import.meta.url)(specifier)
  } catch {
    return undefined
  }
}

export function createNativeExistsSync(load = loadOriginalFs) {
  let selected
  let resolved = false
  return (path) => {
    if (!resolved) {
      try {
        selected = load()
      } catch {
        selected = undefined
      }
      resolved = true
    }
    return (selected ?? { existsSync: nodeExistsSync }).existsSync(path)
  }
}

export const existsSyncNoAsar = createNativeExistsSync()

// ---- host-environment (Windows versioned installs + WSL interop) --------

export const CN_APP_EXECUTABLE_NAMES = ["WorkBuddy.exe"]
export const AI_APP_EXECUTABLE_NAMES = ["WorkBuddyAI.exe"]
export const APP_EXECUTABLE_NAMES = [...CN_APP_EXECUTABLE_NAMES, ...AI_APP_EXECUTABLE_NAMES]

export const CN_VERSIONED_EXECUTABLE_NAMES = ["WorkBuddy-app.exe", "WorkBuddy.exe"]
export const AI_VERSIONED_EXECUTABLE_NAMES = ["WorkBuddyAI-app.exe", "WorkBuddyAI.exe"]
export const VERSIONED_EXECUTABLE_NAMES = ["WorkBuddy-app.exe", "WorkBuddyAI-app.exe", ...APP_EXECUTABLE_NAMES]

export const CN_WINDOWS_APP_SUBDIRECTORIES = [
  ["Programs", "WorkBuddy"],
  ["WorkBuddy"],
]
export const AI_WINDOWS_APP_SUBDIRECTORIES = [
  ["Programs", "WorkBuddyAI"],
  ["WorkBuddyAI"],
]
export const WINDOWS_APP_SUBDIRECTORIES = [
  ...CN_WINDOWS_APP_SUBDIRECTORIES,
  ...AI_WINDOWS_APP_SUBDIRECTORIES,
]

export function normalizeVariant(variant) {
  const v = String(variant ?? "").trim().toLowerCase()
  if (v === "ai" || v === "workbuddy-ai" || v === "workbuddy-desktop-ai") return "ai"
  if (v === "cn" || v === "workbuddy" || v === "workbuddy-desktop") return "cn"
  return "any"
}

export function executableNamesForVariant(variant) {
  const v = normalizeVariant(variant)
  if (v === "ai") return AI_APP_EXECUTABLE_NAMES
  if (v === "cn") return CN_APP_EXECUTABLE_NAMES
  return APP_EXECUTABLE_NAMES
}

export function versionedExecutableNamesForVariant(variant) {
  const v = normalizeVariant(variant)
  if (v === "ai") return AI_VERSIONED_EXECUTABLE_NAMES
  if (v === "cn") return CN_VERSIONED_EXECUTABLE_NAMES
  return VERSIONED_EXECUTABLE_NAMES
}

export function windowsSubdirsForVariant(variant) {
  const v = normalizeVariant(variant)
  if (v === "ai") return AI_WINDOWS_APP_SUBDIRECTORIES
  if (v === "cn") return CN_WINDOWS_APP_SUBDIRECTORIES
  return WINDOWS_APP_SUBDIRECTORIES
}

const AI_BASENAMES = new Set(["workbuddyai.exe", "workbuddyai-app.exe", "workbuddyai", "workbuddy ai"])
const CN_BASENAMES = new Set(["workbuddy.exe", "workbuddy-app.exe", "workbuddy"])

export function matchesExecutableVariant(candidatePath, variant) {
  const v = normalizeVariant(variant)
  if (v === "any") return true
  const raw = String(candidatePath ?? "").trim()
  if (!raw) return false
  const parts = raw.split(/[\\/]+/u).filter(Boolean).map((p) => p.toLowerCase())
  if (parts.length === 0) return false
  const base = parts[parts.length - 1]
  const inAiBundle = parts.some((p) => p === "workbuddy ai.app" || p === "workbuddyai.app")
  if (v === "ai") {
    return inAiBundle || AI_BASENAMES.has(base)
  }
  return !inAiBundle && CN_BASENAMES.has(base)
}

export function resolveVersionedWindowsExecutable(executable, probe, flavor = win32, variant = "any") {
  const names = versionedExecutableNamesForVariant(variant)
  const install = flavor.dirname(executable)
  if (probe.exists(flavor.join(install, "resources", "app.asar"))) return executable
  const versionsDir = flavor.join(install, "versions")

  // Route 1: activation.record line 4 holds the healthy active version.
  const record = probe.readFile?.(flavor.join(install, "activation.record"))
  if (record !== undefined) {
    const version = record.split(/\r?\n/u)[3]?.trim()
    if (version !== undefined && /^\d[\w.\-+]*$/u.test(version)) {
      for (const name of names) {
        const candidate = flavor.join(versionsDir, version, name)
        if (probe.exists(candidate)) return candidate
      }
    }
  }

  // Route 2: versions/*/.versioned-layout-complete.json with { version, executable }.
  const versionEntries = probe.readDir?.(versionsDir) ?? []
  for (const entry of versionEntries) {
    const layout = probe.readFile?.(flavor.join(versionsDir, entry, ".versioned-layout-complete.json"))
    if (layout === undefined) continue
    try {
      const parsed = JSON.parse(layout)
      if (typeof parsed?.version !== "string" || typeof parsed?.executable !== "string") continue
      const name = win32.basename(parsed.executable)
      if (!names.some((allowed) => allowed.toLowerCase() === name.toLowerCase())) continue
      const candidate = flavor.join(versionsDir, parsed.version, name)
      if (probe.exists(candidate)) return candidate
    } catch {
      // Skip malformed layout marker and continue.
    }
  }

  // Route 3: newest version directory containing resources/app.asar + known executable.
  for (const entry of [...versionEntries].sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))) {
    if (entry.startsWith(".")) continue
    const appAsar = flavor.join(versionsDir, entry, "resources", "app.asar")
    if (!probe.exists(appAsar)) continue
    for (const name of names) {
      const candidate = flavor.join(versionsDir, entry, name)
      if (probe.exists(candidate)) return candidate
    }
  }
  return undefined
}

const SKIPPED_WINDOWS_USER_DIRS = new Set([
  "Public",
  "Default",
  "Default User",
  "All Users",
  "defaultuser0",
])

const NATIVE_HOST = {
  kind: "native",
  desktopAuthDirs: () => [],
  appExecutableCandidates: () => [],
  sdkDirFromExecutable: () => undefined,
  windowsPathOf: () => undefined,
  uncPathOf: () => undefined,
  crossBoundaryEnv: () => undefined,
}

export function nativeHostEnvironment() {
  return NATIVE_HOST
}

function unescapeMountField(field) {
  return field.replace(/\\([0-7]{3})/gu, (_match, octal) => String.fromCharCode(Number.parseInt(octal, 8)))
}

export function parseDrvfsMounts(mountsFile) {
  const mounts = []
  for (const line of mountsFile.split("\n")) {
    const marker = /aname=drvfs;path=([A-Za-z]):/u.exec(line)
    if (marker === null) continue
    const fields = line.trim().split(/\s+/u)
    const rawMount = fields[1]
    if (rawMount === undefined) continue
    const mount = unescapeMountField(rawMount)
    if (!mount.startsWith("/")) continue
    mounts.push({ drive: marker[1].toUpperCase(), mount })
  }
  return mounts
}

export function windowsUserHomes(mounts, readDir) {
  const homes = []
  for (const { mount } of mounts) {
    let names
    try {
      names = readDir(posix.join(mount, "Users"))
    } catch {
      continue
    }
    for (const name of names) {
      if (SKIPPED_WINDOWS_USER_DIRS.has(name)) continue
      homes.push(posix.join(mount, "Users", name))
    }
  }
  return homes
}

export function createWslHostEnvironment(input) {
  const { env, driveMounts, userHomes, probe } = input
  const distro = (env["WSL_DISTRO_NAME"] ?? "").trim()
  const cachedByVariant = new Map()
  return {
    kind: "wsl",
    desktopAuthDirs() {
      const dirs = []
      for (const home of userHomes) {
        dirs.push(posix.join(home, ".workbuddy", "auth"))
        for (const base of ["Local", "Roaming"]) {
          dirs.push(posix.join(home, "AppData", base, "CodeBuddyExtension", "Data", "Public", "auth"))
        }
      }
      return dirs
    },
    appExecutableCandidates(variant = "any") {
      const v = normalizeVariant(variant)
      if (cachedByVariant.has(v)) return cachedByVariant.get(v)
      const names = executableNamesForVariant(v)
      const subdirs = windowsSubdirsForVariant(v)
      const pfDirs = v === "ai" ? ["WorkBuddyAI"] : v === "cn" ? ["WorkBuddy"] : ["WorkBuddy", "WorkBuddyAI"]
      const flat = []
      for (const { mount } of driveMounts) {
        for (const programFiles of ["Program Files", "Program Files (x86)"]) {
          for (const dir of pfDirs) {
            for (const name of names) {
              flat.push(posix.join(mount, programFiles, dir, name))
            }
          }
        }
      }
      for (const home of userHomes) {
        const local = posix.join(home, "AppData", "Local")
        for (const subdirectory of subdirs) {
          for (const name of names) flat.push(posix.join(local, ...subdirectory, name))
        }
      }
      const versioned = []
      if (probe !== undefined) {
        for (const candidate of flat) {
          const real = resolveVersionedWindowsExecutable(candidate, probe, posix, v)
          if (real !== undefined && real !== candidate && !versioned.includes(real)) versioned.push(real)
        }
      }
      const result = [...versioned, ...flat].filter((c) => matchesExecutableVariant(c, v))
      cachedByVariant.set(v, result)
      return result
    },
    sdkDirFromExecutable(executable) {
      return posix.join(posix.dirname(executable), "resources", "app.asar.unpacked", "native", "turing-sdk")
    },
    windowsPathOf(path) {
      for (const { drive, mount } of driveMounts) {
        const prefix = mount.endsWith("/") ? mount : `${mount}/`
        if (path === mount) return `${drive}:/`
        if (path.startsWith(prefix)) return `${drive}:/${path.slice(prefix.length)}`
      }
      return undefined
    },
    uncPathOf(path) {
      if (distro === "") return undefined
      return `\\\\wsl.localhost\\${distro}${path.split("/").join("\\")}`
    },
    crossBoundaryEnv(names) {
      return names.length === 0 ? undefined : { WSLENV: names.join(":") }
    },
  }
}

let cachedDefault

export function resolveHostEnvironment(options = {}) {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const isProcessIdentity = platform === process.platform && env === process.env
  if (isProcessIdentity && cachedDefault !== undefined) return cachedDefault

  const host = looksLikeWsl(platform, env) ? detectWslHost(env, options) : NATIVE_HOST
  if (isProcessIdentity) cachedDefault = host
  return host
}

function looksLikeWsl(platform, env) {
  if (platform !== "linux") return false
  return (env["WSL_DISTRO_NAME"] ?? "").trim() !== "" || (env["WSL_INTEROP"] ?? "").trim() !== ""
}

function detectWslHost(env, options) {
  const readFile = options.readFile ?? ((path) => readFileSync(path, "utf8"))
  const readDir = options.readDir ?? ((path) => readdirSync(path))
  let mounts = []
  try {
    mounts = parseDrvfsMounts(readFile("/proc/mounts"))
  } catch {
    mounts = []
  }
  const probe = {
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
        return undefined
      }
    },
  }
  return createWslHostEnvironment({
    env,
    driveMounts: mounts,
    userHomes: windowsUserHomes(mounts, readDir),
    probe,
  })
}
