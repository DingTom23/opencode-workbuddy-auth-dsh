import assert from "node:assert/strict"
import { createCipheriv, randomBytes } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, it } from "node:test"
import {
  clearDesktopSecretCache,
  decryptAuthRecord,
  deriveAtRestKey,
  desktopAuthFileCandidates,
  discoverAppExecutables,
  keyIdOf,
} from "../dsh-at-rest.mjs"
import {
  matchesExecutableVariant,
  normalizeVariant,
  resolveVersionedWindowsExecutable,
} from "../dsh-host-env.mjs"
import {
  TURING_AI_CHANNEL_ID,
  TURING_AI_PRODUCT_NAME,
  TURING_AI_PRODUCT_VERSION,
  TURING_AI_TMF_SERVER_URL,
  TURING_CHANNEL_ID,
  TURING_PRODUCT_NAME,
  TURING_PRODUCT_VERSION,
  TURING_STALE_GRACE_MS,
  TURING_TOKEN_TTL_MS,
  buildWorkerEnv,
  createTuringSdk,
  createTuringTokenSource,
  discoverTuringSdkDir,
  isDeviceSdkEnvEnabled,
  readExternalTokenFile,
  turingConfigForVariant,
} from "../dsh-turing-sdk.mjs"
import { _internal } from "../index.mjs"

function sealValue(plaintext, secret, suite = 1) {
  const key = deriveAtRestKey(secret)
  const keyId = keyIdOf(key)
  const nonce = randomBytes(12)
  const aadMagic = Buffer.from("WB-AAD\0", "ascii")
  const version = Buffer.from([1])
  const lenPref = (str) => {
    const b = Buffer.from(str, "utf8")
    const l = Buffer.allocUnsafe(4)
    l.writeUInt32BE(b.length, 0)
    return Buffer.concat([l, b])
  }
  const suiteBytes = Buffer.allocUnsafe(4)
  suiteBytes.writeUInt32BE(suite, 0)
  const framing = Buffer.from([2, 0, 0])
  const aad = Buffer.concat([
    aadMagic,
    version,
    lenPref("WBEV1"),
    lenPref("sym-v1"),
    suiteBytes,
    lenPref(keyId),
    framing,
  ])
  const cipher = createCipheriv("aes-256-gcm", key, nonce)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()])
  const tag = cipher.getAuthTag()
  const envelope = Buffer.from(
    JSON.stringify({
      v: "WBEV1",
      alg: "sym-v1",
      suite,
      keyId,
      n: nonce.toString("base64"),
      c: Buffer.concat([ciphertext, tag]).toString("base64"),
    }),
  ).toString("base64")
  return { $wbEncrypted: 1, envelope }
}

describe("DSH CN / AI strict separation", () => {
  it("normalizes variants and matches executable paths strictly", () => {
    assert.equal(normalizeVariant("workbuddy"), "cn")
    assert.equal(normalizeVariant("cn"), "cn")
    assert.equal(normalizeVariant("workbuddy-ai"), "ai")
    assert.equal(normalizeVariant("workbuddy-desktop-ai"), "ai")
    assert.equal(normalizeVariant("ai"), "ai")
    assert.equal(normalizeVariant(undefined), "any")

    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-cn\\WorkBuddy.exe", "cn"), true)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-cn\\WorkBuddy.exe", "ai"), false)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-cn\\versions\\5.13.2\\WorkBuddy-app.exe", "cn"), true)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-cn\\versions\\5.13.2\\WorkBuddy-app.exe", "ai"), false)

    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-ai\\WorkBuddyAI.exe", "ai"), true)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-ai\\WorkBuddyAI.exe", "cn"), false)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-ai\\versions\\5.12.5\\WorkBuddyAI-app.exe", "ai"), true)
    assert.equal(matchesExecutableVariant("D:\\Programs\\workbuddy-ai\\versions\\5.12.5\\WorkBuddyAI-app.exe", "cn"), false)

    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy.app/Contents/MacOS/WorkBuddy", "cn"), true)
    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy.app/Contents/MacOS/WorkBuddy", "ai"), false)
    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy AI.app/Contents/MacOS/WorkBuddy AI", "ai"), true)
    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy AI.app/Contents/MacOS/WorkBuddy AI", "cn"), false)
    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy AI.app/Contents/MacOS/WorkBuddy", "ai"), true)
    assert.equal(matchesExecutableVariant("/Applications/WorkBuddy AI.app/Contents/MacOS/WorkBuddy", "cn"), false)
  })

  it("resolves versioned Windows executables per variant only", () => {
    const files = new Set([
      "C:\\Apps\\Mixed\\versions\\5.13.2\\resources\\app.asar",
      "C:\\Apps\\Mixed\\versions\\5.13.2\\WorkBuddy-app.exe",
      "C:\\Apps\\Mixed\\versions\\5.12.5\\resources\\app.asar",
      "C:\\Apps\\Mixed\\versions\\5.12.5\\WorkBuddyAI-app.exe",
    ])
    const probe = {
      exists: (p) => files.has(p),
      readFile: () => undefined,
      readDir: () => ["5.13.2", "5.12.5"],
    }
    assert.equal(
      resolveVersionedWindowsExecutable("C:\\Apps\\Mixed\\WorkBuddy.exe", probe, undefined, "cn"),
      "C:\\Apps\\Mixed\\versions\\5.13.2\\WorkBuddy-app.exe",
    )
    assert.equal(
      resolveVersionedWindowsExecutable("C:\\Apps\\Mixed\\WorkBuddyAI.exe", probe, undefined, "ai"),
      "C:\\Apps\\Mixed\\versions\\5.12.5\\WorkBuddyAI-app.exe",
    )
  })

  it("isolates discoverAppExecutables and env overrides for cn vs ai", async () => {
    const existing = new Set([
      "C:\\CN\\WorkBuddy.exe",
      "C:\\AI\\WorkBuddyAI.exe",
      "C:\\Users\\Test\\AppData\\Local\\Programs\\WorkBuddy\\WorkBuddy.exe",
      "C:\\Users\\Test\\AppData\\Local\\Programs\\WorkBuddyAI\\WorkBuddyAI.exe",
    ])
    const optsBase = {
      platform: "win32",
      home: "C:\\Users\\Test",
      exists: (p) => existing.has(p),
      probe: { exists: (p) => existing.has(p), readFile: () => undefined, readDir: () => [] },
      queryRegistry: false,
      env: {
        LOCALAPPDATA: "C:\\Users\\Test\\AppData\\Local",
        WORKBUDDY_APP_EXECUTABLE: "C:\\CN\\WorkBuddy.exe",
        WORKBUDDY_AI_APP_EXECUTABLE: "C:\\AI\\WorkBuddyAI.exe",
      },
    }

    const cnExes = await discoverAppExecutables({ ...optsBase, variant: "cn" })
    const aiExes = await discoverAppExecutables({ ...optsBase, variant: "ai" })
    assert.ok(cnExes.includes("C:\\CN\\WorkBuddy.exe"))
    assert.ok(!cnExes.some((p) => /WorkBuddyAI/i.test(p)))
    assert.ok(aiExes.includes("C:\\AI\\WorkBuddyAI.exe"))
    assert.ok(!aiExes.some((p) => /\\WorkBuddy\.exe$/i.test(p) || /C:\\CN\\/i.test(p)))

    // AI must NOT inherit WORKBUDDY_APP_EXECUTABLE when its own env var is unset
    const aiNoOverride = await discoverAppExecutables({
      ...optsBase,
      variant: "ai",
      env: {
        LOCALAPPDATA: "C:\\Users\\Test\\AppData\\Local",
        WORKBUDDY_APP_EXECUTABLE: "C:\\CN\\WorkBuddy.exe",
      },
    })
    assert.ok(!aiNoOverride.includes("C:\\CN\\WorkBuddy.exe"))
  })

  it("isolates desktopAuthFileCandidates env overrides for cn vs ai", () => {
    const env = {
      WORKBUDDY_AUTH_FILE: "/custom/cn.info",
      WORKBUDDY_AI_AUTH_FILE: "/custom/ai.info",
      LOCALAPPDATA: "C:\\Local",
      APPDATA: "C:\\Roaming",
    }
    const cnFiles = desktopAuthFileCandidates("workbuddy-desktop", { platform: "linux", home: "/home/u", env })
    const aiFiles = desktopAuthFileCandidates("workbuddy-desktop-ai", { platform: "linux", home: "/home/u", env })
    assert.equal(cnFiles[0], "/custom/cn.info")
    assert.ok(!cnFiles.includes("/custom/ai.info"))
    assert.equal(aiFiles[0], "/custom/ai.info")
    assert.ok(!aiFiles.includes("/custom/cn.info"))
  })

  it("decrypts distinct CN and AI encrypted records without secret cache collisions and probes fallback exes", async () => {
    clearDesktopSecretCache()
    const cnSecret = "cn-secret-value-1234567890"
    const aiSecret = "ai-secret-value-0987654321"
    const cnRecord = {
      auth: { accessToken: sealValue("cn-access-token", cnSecret) },
      account: { uid: "cn-uid" },
    }
    const aiRecord = {
      auth: { accessToken: sealValue("ai-access-token", aiSecret) },
      account: { uid: "ai-uid" },
    }

    const cnOut = await decryptAuthRecord(cnRecord, {
      variant: "cn",
      executables: ["cn-exe"],
      extract: async () => cnSecret,
    })
    const aiOut = await decryptAuthRecord(aiRecord, {
      variant: "ai",
      executables: ["ai-exe"],
      extract: async () => aiSecret,
    })
    assert.equal(cnOut.ok, true)
    assert.equal(cnOut.record.auth.accessToken, "cn-access-token")
    assert.equal(aiOut.ok, true)
    assert.equal(aiOut.record.auth.accessToken, "ai-access-token")

    // Multi-exe fallback on key-mismatch
    const fallbackOut = await decryptAuthRecord(aiRecord, {
      variant: "ai",
      executables: ["wrong-exe", "right-ai-exe"],
      extract: async (exe) => (exe === "right-ai-exe" ? aiSecret : cnSecret),
    })
    assert.equal(fallbackOut.ok, true)
    assert.equal(fallbackOut.record.auth.accessToken, "ai-access-token")
  })

  it("isolates Turing SDK discovery and worker env for cn vs ai", async () => {
    const cnDir = resolve("tmp-cn-sdk")
    const aiDir = resolve("tmp-ai-sdk")
    const existing = new Set([
      join(cnDir, "turing_sdk.node"),
      join(aiDir, "turing_sdk.node"),
      "D:\\CN\\versions\\5.13.2\\WorkBuddy-app.exe",
      "D:\\CN\\versions\\5.13.2\\resources\\app.asar.unpacked\\native\\turing-sdk\\turing_sdk.node",
    ])
    const env = {
      WORKBUDDY_TURING_SDK_DIR: cnDir,
      WORKBUDDY_AI_TURING_SDK_DIR: aiDir,
    }
    const cnDisc = await discoverTuringSdkDir({ variant: "cn", env, exists: (p) => existing.has(p) })
    const aiDisc = await discoverTuringSdkDir({ variant: "ai", env, exists: (p) => existing.has(p) })
    assert.equal(cnDisc.found, true)
    assert.equal(cnDisc.variant, "cn")
    assert.equal(aiDisc.found, true)
    assert.equal(aiDisc.variant, "ai")
    assert.notEqual(cnDisc.sdkDir, aiDisc.sdkDir)

    // AI must NOT borrow CN desktop executables when AI isn't installed
    const aiNoBorrow = await discoverTuringSdkDir({
      variant: "ai",
      env: {},
      executables: [],
      exists: (p) => existing.has(p),
    })
    assert.equal(aiNoBorrow.found, false)
    assert.equal(aiNoBorrow.variant, "ai")
    assert.match(aiNoBorrow.reason, /WorkBuddy AI/)

    const cnCfg = turingConfigForVariant("cn", {})
    const aiCfg = turingConfigForVariant("ai", {})
    assert.equal(cnCfg.channelId, TURING_CHANNEL_ID)
    assert.equal(cnCfg.channelId, "109144")
    assert.equal(cnCfg.productName, TURING_PRODUCT_NAME)
    assert.equal(cnCfg.productVersion, TURING_PRODUCT_VERSION)
    assert.equal(cnCfg.expectedSdkVariant, "domestic")
    assert.equal(cnCfg.tmfServerUrl, undefined)

    assert.equal(aiCfg.channelId, TURING_AI_CHANNEL_ID)
    assert.equal(aiCfg.channelId, "400111")
    assert.equal(aiCfg.productName, TURING_AI_PRODUCT_NAME)
    assert.equal(aiCfg.productName, "workbuddy-ai")
    assert.equal(aiCfg.productVersion, TURING_AI_PRODUCT_VERSION)
    assert.equal(aiCfg.productVersion, "5.13.4")
    assert.equal(aiCfg.expectedSdkVariant, "overseas")
    assert.equal(aiCfg.tmfServerUrl, TURING_AI_TMF_SERVER_URL)
    assert.equal(aiCfg.tmfServerUrl, "https://www.turingfraud.net")

    const cnEnv = buildWorkerEnv("/cn-sdk", { variant: "cn", env: {} })
    const aiEnv = buildWorkerEnv("/ai-sdk", { variant: "ai", env: {} })
    assert.equal(cnEnv.TURING_CHANNEL_ID, "109144")
    assert.equal(cnEnv.TURING_PRODUCT_NAME, "WorkBuddy")
    assert.equal(cnEnv.TURING_PRODUCT_VERSION, "5.13.2")
    assert.equal(cnEnv.TURING_TMF_SERVER_URL, undefined)

    assert.equal(aiEnv.TURING_CHANNEL_ID, "400111")
    assert.equal(aiEnv.TURING_PRODUCT_NAME, "workbuddy-ai")
    assert.equal(aiEnv.TURING_PRODUCT_VERSION, "5.13.4")
    assert.equal(aiEnv.TURING_TMF_SERVER_URL, "https://www.turingfraud.net")

    // turing-sdk-variant.json guard rejects mismatched domestic/overseas SDKs
    const markerReadFile = (p) => {
      if (p.startsWith(cnDir)) return JSON.stringify({ variant: "domestic" })
      if (p.startsWith(aiDir)) return JSON.stringify({ variant: "overseas" })
      throw new Error("missing")
    }
    const aiGivenDomestic = await discoverTuringSdkDir({
      variant: "ai",
      env: { WORKBUDDY_AI_TURING_SDK_DIR: cnDir },
      exists: (p) => existing.has(p),
      readFile: markerReadFile,
    })
    assert.equal(aiGivenDomestic.found, false)
    assert.equal(aiGivenDomestic.sdkVariant, "domestic")
    assert.match(aiGivenDomestic.reason, /variant mismatch/)

    const cnGivenOverseas = await discoverTuringSdkDir({
      variant: "cn",
      env: { WORKBUDDY_TURING_SDK_DIR: aiDir },
      exists: (p) => existing.has(p),
      readFile: markerReadFile,
    })
    assert.equal(cnGivenOverseas.found, false)
    assert.equal(cnGivenOverseas.sdkVariant, "overseas")
    assert.match(cnGivenOverseas.reason, /variant mismatch/)

    assert.equal(isDeviceSdkEnvEnabled({ WORKBUDDY_DEVICE_SDK_ENABLED: "1", WORKBUDDY_AI_DEVICE_SDK_ENABLED: "0" }, "ai"), false)
    assert.equal(isDeviceSdkEnvEnabled({ WORKBUDDY_DEVICE_SDK_ENABLED: "1", WORKBUDDY_AI_DEVICE_SDK_ENABLED: "0" }, "cn"), true)
    assert.equal(isDeviceSdkEnvEnabled({ WORKBUDDY_DEVICE_SDK_ENABLED: "0" }, "ai"), false)
  })

  it("keeps separate Turing SDK instances in index.mjs and sends X-Device-Token on check-in", async () => {
    const cnSdk = _internal.getTuringSdk("workbuddy")
    const aiSdk = _internal.getTuringSdk("workbuddy-ai")
    assert.notEqual(cnSdk, aiSdk)
    assert.equal(_internal.siteVariant(_internal.SITES.workbuddy), "cn")
    assert.equal(_internal.siteVariant(_internal.SITES["workbuddy-ai"]), "ai")

    const origFetch = globalThis.fetch
    const calls = []
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), headers: init?.headers ?? {} })
      if (String(url).includes("checkin-activity-status")) {
        return new Response(JSON.stringify({ code: 0, data: { active: true, today_checked_in: false } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })
      }
      return new Response(JSON.stringify({ code: 0, data: { credit: 100, streak_days: 3, message: "ok" } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    try {
      const res = await _internal.checkinOf(
        _internal.SITES["workbuddy-ai"],
        { access: "tok", uid: "u1", domain: "www.workbuddy.ai" },
        { waits: [0], deviceToken: "v3:test-device-token" },
      )
      assert.equal(res.outcome, "claimed")
      assert.equal(calls.length, 2)
      assert.equal(calls[0].headers["X-Device-Token"], "v3:test-device-token")
      assert.equal(calls[1].headers["X-Device-Token"], "v3:test-device-token")
      assert.ok(calls[0].url.includes("/v2/billing/meter/checkin-activity-status"))
      assert.ok(calls[1].url.includes("/v2/billing/meter/daily-checkin"))
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it("attaches per-site X-Device-Token to all first-party requests and device headers to /auth/state", async () => {
    const origFetch = globalThis.fetch
    const origEnv = process.env.WORKBUDDY_DEVICE_SDK_ENABLED
    const origAiEnv = process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED
    const calls = []
    const getHeader = (h, name) => {
      if (!h) return undefined
      if (typeof h.get === "function") return h.get(name) ?? undefined
      const key = Object.keys(h).find((k) => k.toLowerCase() === name.toLowerCase())
      return key ? h[key] : undefined
    }
    const mockSdk = (tok) => ({
      tokens: {
        current: async () => tok,
        readout: () => ({ hasToken: true, fresh: true }),
        clear: () => {},
      },
      info: async () => ({ found: true }),
      clear: () => {},
    })

    _internal.setTuringSdk(mockSdk("v3:cn-mock-token"), "workbuddy")
    _internal.setTuringSdk(mockSdk("v3:ai-mock-token"), "workbuddy-ai")
    delete process.env.WORKBUDDY_DEVICE_SDK_ENABLED
    delete process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED

    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), headers: init?.headers })
      return new Response(JSON.stringify({ code: 0, data: { models: [], agents: [] } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }

    try {
      const cnAcct = { access: "cn-tok", uid: "u-cn", domain: "www.workbuddy.cn" }
      const aiAcct = { access: "ai-tok", uid: "u-ai", domain: "www.workbuddy.ai" }

      await _internal.call(_internal.SITES.workbuddy, "POST", "/v2/plugin/auth/token/refresh", {}, {})
      await _internal.call(_internal.SITES["workbuddy-ai"], "POST", "/v2/plugin/auth/state?platform=workbuddy-ai", {}, {})
      await _internal.meterAsked(_internal.SITES.workbuddy, cnAcct, "/billing/meter/get-user-resource-summary")
      await _internal.sendReports(_internal.SITES["workbuddy-ai"], aiAcct, [[{ eventCode: "test" }]])
      await _internal.liveModels(_internal.SITES.workbuddy, cnAcct)

      assert.equal(calls.length, 5)
      assert.equal(getHeader(calls[0].headers, "x-device-token"), "v3:cn-mock-token")
      assert.equal(getHeader(calls[0].headers, "x-device-id"), undefined)

      assert.equal(getHeader(calls[1].headers, "x-device-token"), "v3:ai-mock-token")
      assert.ok(getHeader(calls[1].headers, "x-device-id"))
      assert.equal(getHeader(calls[1].headers, "x-channel-device-id"), getHeader(calls[1].headers, "x-device-id"))
      assert.ok(getHeader(calls[1].headers, "x-device-name"))

      assert.equal(getHeader(calls[2].headers, "x-device-token"), "v3:cn-mock-token")
      assert.equal(getHeader(calls[3].headers, "x-device-token"), "v3:ai-mock-token")
      assert.equal(getHeader(calls[4].headers, "x-device-token"), "v3:cn-mock-token")

      // Disabling via env suppresses X-Device-Token everywhere
      calls.length = 0
      process.env.WORKBUDDY_DEVICE_SDK_ENABLED = "0"
      await _internal.call(_internal.SITES.workbuddy, "POST", "/v2/plugin/auth/token/refresh", {}, {})
      await _internal.meterAsked(_internal.SITES.workbuddy, cnAcct, "/billing/meter/get-user-resource-summary")
      await _internal.sendReports(_internal.SITES["workbuddy-ai"], aiAcct, [[{ eventCode: "test" }]])
      await _internal.liveModels(_internal.SITES.workbuddy, cnAcct)

      for (const c of calls) {
        assert.equal(getHeader(c.headers, "x-device-token"), undefined, `expected no X-Device-Token on ${c.url}`)
      }
    } finally {
      globalThis.fetch = origFetch
      _internal.setTuringSdk(undefined)
      if (origEnv === undefined) delete process.env.WORKBUDDY_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_DEVICE_SDK_ENABLED = origEnv
      if (origAiEnv === undefined) delete process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED = origAiEnv
    }
  })

  it("enforces 4m active TTL and 5m hard cap so expired tokens are never sent", async () => {
    assert.equal(TURING_TOKEN_TTL_MS, 4 * 60_000)
    assert.equal(TURING_STALE_GRACE_MS, 5 * 60_000)

    let now = 1_000_000
    let count = 0
    let shouldFail = false
    const src = createTuringTokenSource({
      now: () => now,
      fetchToken: async () => {
        if (shouldFail) return { ok: false, error: "boom" }
        count++
        return { ok: true, token: `v3:tok-${count}-${"a".repeat(120)}` }
      },
    })

    const t1 = await src.current()
    assert.ok(t1?.startsWith("v3:tok-1-"))
    assert.equal(count, 1)

    // Within 4m: cached
    now += 3 * 60_000 + 30_000
    assert.equal(await src.current(), t1)
    assert.equal(count, 1)

    // At 4m30s, refresh fails: still under 5m hard cap so stale token is allowed
    shouldFail = true
    now += 60_000
    assert.equal(await src.current(), t1)

    // At 5m01s, past hard cap: must NEVER emit expired token
    now += 31_000
    assert.equal(await src.current(), undefined)
  })

  it("reads bare and JSON external token files per variant and rejects malformed files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "wb-tok-"))
    try {
      const bareTok = "v3:" + "B".repeat(140)
      const jsonTok = "v3:" + "J".repeat(140)
      const bareFile = join(dir, "cn.txt")
      const jsonFile = join(dir, "ai.json")
      const badFile = join(dir, "bad.txt")
      writeFileSync(bareFile, bareTok + "\n", "utf8")
      writeFileSync(jsonFile, JSON.stringify({ token: jsonTok }), "utf8")
      writeFileSync(badFile, "not-a-token", "utf8")

      assert.deepEqual(readExternalTokenFile(bareFile), { ok: true, token: bareTok })
      assert.deepEqual(readExternalTokenFile(jsonFile), { ok: true, token: jsonTok })
      assert.equal(readExternalTokenFile(badFile).ok, false)

      const cnSdk = createTuringSdk({
        variant: "cn",
        env: { WORKBUDDY_DEVICE_TOKEN_FILE: bareFile, WORKBUDDY_AI_DEVICE_TOKEN_FILE: jsonFile },
      })
      const aiSdk = createTuringSdk({
        variant: "ai",
        env: { WORKBUDDY_DEVICE_TOKEN_FILE: bareFile, WORKBUDDY_AI_DEVICE_TOKEN_FILE: jsonFile },
      })
      assert.equal(await cnSdk.tokens.current(), bareTok)
      assert.equal(await aiSdk.tokens.current(), jsonTok)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("bounds multiplying $ref union folding in fitTools (upstream 0.2.92)", () => {
    const defs = {}
    for (let lvl = 0; lvl < 6; lvl++) {
      const next = lvl === 5 ? { type: "object", properties: { leaf: { type: "string" } } } : { anyOf: Array.from({ length: 5 }, (_, i) => ({ $ref: `#/$defs/L${lvl + 1}_${i}` })) }
      for (let i = 0; i < 5; i++) defs[`L${lvl}_${i}`] = next
    }
    const body = {
      tools: [
        {
          type: "function",
          function: {
            name: "deep_union",
            parameters: {
              $defs: defs,
              anyOf: Array.from({ length: 5 }, (_, i) => ({ $ref: `#/$defs/L0_${i}` })),
            },
          },
        },
      ],
    }
    const started = Date.now()
    const res = _internal.fitTools(body)
    const elapsed = Date.now() - started
    assert.equal(res.changed, true)
    assert.equal(body.tools[0].function.parameters.type, "object")
    assert.ok(elapsed < 2000, `fitTools took too long: ${elapsed}ms`)
  })

  it("exempts API-key accounts from X-Device-Token", async () => {
    const origFetch = globalThis.fetch
    const seenHeaders = []
    _internal.setTuringSdk({
      tokens: { current: async () => "v3:should-not-be-sent", readout: () => ({}), clear: () => {} },
      info: async () => ({ found: true }),
      clear: () => {},
    })
    globalThis.fetch = async (_url, init) => {
      seenHeaders.push(init?.headers)
      return new Response(JSON.stringify({ code: 0, data: { models: [], agents: [] } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    try {
      const keyAcct = { source: "key", key: "ck_test_12345678", access: "ck_test_12345678", uid: "anonymous_12345678", domain: "www.workbuddy.cn" }
      await _internal.liveModels(_internal.SITES.workbuddy, keyAcct)
      await _internal.meterAsked(_internal.SITES.workbuddy, keyAcct, "/billing/meter/get-user-resource-summary")
      await _internal.sendReports(_internal.SITES.workbuddy, keyAcct, [[{ eventCode: "test" }]])
      assert.equal(seenHeaders.length, 3)
      for (const h of seenHeaders) {
        const val = typeof h?.get === "function" ? h.get("x-device-token") : h?.["X-Device-Token"]
        assert.equal(val ?? undefined, undefined)
      }
    } finally {
      globalThis.fetch = origFetch
      _internal.setTuringSdk(undefined)
    }
  })

  it("defaults require_device_token to fail-closed ON for CN and OFF for AI (v1.3.0)", async () => {
    const { WorkBuddyAuthPlugin, WorkBuddyAIAuthPlugin } = await import("../index.mjs")
    const origFetch = globalThis.fetch
    const origEnv = process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
    const origCnEnv = process.env.WORKBUDDY_CN_REQUIRE_DEVICE_TOKEN
    const origAiEnv = process.env.WORKBUDDY_AI_REQUIRE_DEVICE_TOKEN
    const origSdkEnv = process.env.WORKBUDDY_DEVICE_SDK_ENABLED
    const origAiSdkEnv = process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED
    delete process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
    delete process.env.WORKBUDDY_CN_REQUIRE_DEVICE_TOKEN
    delete process.env.WORKBUDDY_AI_REQUIRE_DEVICE_TOKEN
    process.env.WORKBUDDY_DEVICE_SDK_ENABLED = "1"
    process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED = "1"

    let fetchCalls = 0
    globalThis.fetch = async (url) => {
      if (String(url).includes("/chat/completions")) fetchCalls++
      return new Response(JSON.stringify({ id: "x", model: "glm-5.4", choices: [{ message: { content: "ok" } }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    const unavailableSdk = {
      tokens: { current: async () => undefined, readout: () => ({ lastError: "sdk-missing" }), clear: () => {} },
      info: async () => ({ found: false, reason: "sdk-missing" }),
      clear: () => {},
    }
    _internal.setTuringSdk(unavailableSdk, "cn")
    _internal.setTuringSdk(unavailableSdk, "ai")
    try {
      const cnPlugin = await WorkBuddyAuthPlugin({ client: { auth: { set: async () => {} } } })
      const aiPlugin = await WorkBuddyAIAuthPlugin({ client: { auth: { set: async () => {} } } })
      const cnOpt = cnPlugin.auth.options.find((o) => o.key === _internal.REQUIRE_DEVICE_TOKEN)
      const aiOpt = aiPlugin.auth.options.find((o) => o.key === _internal.REQUIRE_DEVICE_TOKEN)
      assert.equal(cnOpt.default, true)
      assert.equal(aiOpt.default, false)

      const makeAuth = (domain) => async () => ({
        type: "oauth",
        access: "tok-access-123",
        refresh: "tok-refresh-123",
        expires: Date.now() + 3600_000,
        uid: "u1",
        accountId: "a1",
        domain,
      })
      const cnLoaded = await cnPlugin.auth.loader(makeAuth("www.workbuddy.cn"))
      const cnRes = await cnLoaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
      })
      assert.equal(cnRes.status, 503)
      const cnBody = await cnRes.json()
      assert.equal(cnBody.error.code, "device_token_required")
      assert.equal(fetchCalls, 0)

      // Explicit WORKBUDDY_REQUIRE_DEVICE_TOKEN=0 disables CN fail-closed
      process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = "0"
      const cnOpenRes = await cnLoaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
      })
      assert.equal(cnOpenRes.status, 200)
      assert.equal(fetchCalls, 1)

      // AI defaults to fail-open
      const aiLoaded = await aiPlugin.auth.loader(makeAuth("www.codebuddy.ai"))
      const aiRes = await aiLoaded.fetch("https://www.workbuddy.ai/v2/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
      })
      assert.equal(aiRes.status, 200)
      assert.equal(fetchCalls, 2)
    } finally {
      globalThis.fetch = origFetch
      _internal.setTuringSdk(undefined, "cn")
      _internal.setTuringSdk(undefined, "ai")
      if (origEnv === undefined) delete process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = origEnv
      if (origCnEnv === undefined) delete process.env.WORKBUDDY_CN_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_CN_REQUIRE_DEVICE_TOKEN = origCnEnv
      if (origAiEnv === undefined) delete process.env.WORKBUDDY_AI_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_AI_REQUIRE_DEVICE_TOKEN = origAiEnv
      if (origSdkEnv === undefined) delete process.env.WORKBUDDY_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_DEVICE_SDK_ENABLED = origSdkEnv
      if (origAiSdkEnv === undefined) delete process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_AI_DEVICE_SDK_ENABLED = origAiSdkEnv
    }
  })

  it("keeps sign-in without spending refresh token on bare HTML 401 (upstream 0.2.100)", async () => {
    const { WorkBuddyAuthPlugin } = await import("../index.mjs")
    const origFetch = globalThis.fetch
    const origReqEnv = process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
    process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = "0"
    let refreshCalls = 0
    globalThis.fetch = async (url) => {
      if (String(url).includes("/auth/token/refresh")) {
        refreshCalls++
        return new Response(JSON.stringify({ code: 12153, message: "refresh token revoked" }), { status: 400 })
      }
      return new Response("<html>401 Authorization Required</html>", {
        status: 401,
        headers: { "content-type": "text/html" },
      })
    }
    try {
      const plugin = await WorkBuddyAuthPlugin({ client: { auth: { set: async () => {} } } })
      const loaded = await plugin.auth.loader(async () => ({
        type: "oauth",
        access: "tok-bare-access",
        refresh: "tok-bare-refresh",
        expires: Date.now() + 3600_000,
        uid: "u-bare",
        accountId: "a-bare",
        domain: "www.workbuddy.cn",
      }))
      const res = await loaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
      })
      assert.equal(res.status, 401)
      assert.equal(res.headers.get("X-Magpie-Sign-In"), "kept")
      assert.equal(refreshCalls, 0)
    } finally {
      globalThis.fetch = origFetch
      if (origReqEnv === undefined) delete process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = origReqEnv
    }
  })

  it("skips refresh on codeless JSON/text/empty chat 401 and refreshes on coded 401 (upstream 0.2.104)", async () => {
    const { WorkBuddyAuthPlugin } = await import("../index.mjs")
    const origFetch = globalThis.fetch
    const origReqEnv = process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
    const origSdkEnv = process.env.WORKBUDDY_DEVICE_SDK_ENABLED
    process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = "0"
    process.env.WORKBUDDY_DEVICE_SDK_ENABLED = "0"
    try {
      const bareShapes = [
        { name: "codeless-json", body: JSON.stringify({ error: "unauthorized" }), type: "application/json" },
        { name: "plain-text", body: "Unauthorized", type: "text/plain" },
        { name: "empty-body", body: "", type: "text/plain" },
      ]
      for (const shape of bareShapes) {
        let refreshCalls = 0
        globalThis.fetch = async (url) => {
          if (String(url).includes("/auth/token/refresh")) {
            refreshCalls++
            return new Response(JSON.stringify({ code: 12153, message: "refresh token revoked" }), { status: 400 })
          }
          return new Response(shape.body, {
            status: 401,
            headers: { "content-type": shape.type },
          })
        }
        const plugin = await WorkBuddyAuthPlugin({ client: { auth: { set: async () => {} } } })
        const loaded = await plugin.auth.loader(async () => ({
          type: "oauth",
          access: `tok-${shape.name}-access`,
          refresh: `tok-${shape.name}-refresh`,
          expires: Date.now() + 3600_000,
          uid: `u-${shape.name}`,
          accountId: `a-${shape.name}`,
          domain: "www.workbuddy.cn",
        }))
        const res = await loaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
        })
        assert.equal(res.status, 401, shape.name)
        assert.equal(res.headers.get("X-Magpie-Sign-In"), "kept", shape.name)
        assert.equal(refreshCalls, 0, shape.name)
      }

      // Coded JSON 401 MUST still attempt renewal
      let codedRefreshCalls = 0
      globalThis.fetch = async (url) => {
        if (String(url).includes("/auth/token/refresh")) {
          codedRefreshCalls++
          return new Response(JSON.stringify({ code: 0, data: { accessToken: "tok-coded-new", refreshToken: "tok-coded-ref-new", expiresIn: 3600 } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          })
        }
        if (codedRefreshCalls === 0) {
          return new Response(JSON.stringify({ code: 10002, msg: "token expired" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          })
        }
        return new Response(JSON.stringify({ id: "x", model: "glm-5.4", choices: [{ message: { content: "ok" } }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })
      }
      const plugin = await WorkBuddyAuthPlugin({ client: { auth: { set: async () => {} } } })
      const loaded = await plugin.auth.loader(async () => ({
        type: "oauth",
        access: "tok-coded-access",
        refresh: "tok-coded-refresh",
        expires: Date.now() + 3600_000,
        uid: "u-coded",
        accountId: "a-coded",
        domain: "www.workbuddy.cn",
      }))
      const codedRes = await loaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
      })
      assert.equal(codedRes.status, 200)
      assert.equal(codedRefreshCalls, 1)
    } finally {
      globalThis.fetch = origFetch
      if (origReqEnv === undefined) delete process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = origReqEnv
      if (origSdkEnv === undefined) delete process.env.WORKBUDDY_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_DEVICE_SDK_ENABLED = origSdkEnv
    }
  })

  it("holds a conversation for 10 min with 451 after 2 accounts end in it (upstream 0.2.105)", async () => {
    const { WorkBuddyAuthPlugin } = await import("../index.mjs")
    const origFetch = globalThis.fetch
    const origReqEnv = process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
    const origSdkEnv = process.env.WORKBUDDY_DEVICE_SDK_ENABLED
    process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = "0"
    process.env.WORKBUDDY_DEVICE_SDK_ENABLED = "0"
    _internal.endedIn.clear()
    let chatCalls = 0
    let refreshCalls = 0
    try {
      const plugin = await WorkBuddyAuthPlugin({ client: { auth: { set: async () => {} } } })
      const makeLoaded = (n) =>
        plugin.auth.loader(async () => ({
          type: "oauth",
          access: `tok-cas-acc-${n}`,
          refresh: `tok-cas-ref-${n}`,
          expires: Date.now() + 3600_000,
          uid: `u-cas-${n}`,
          accountId: `a-cas-${n}`,
          domain: "www.workbuddy.cn",
        }))
      const ask = (loaded, session) =>
        loaded.fetch("https://copilot.tencent.com/v2/chat/completions", {
          method: "POST",
          headers: { "content-type": "application/json", [_internal.SESSION]: session },
          body: JSON.stringify({ model: "glm-5.4", messages: [{ role: "user", content: "hi" }] }),
        })

      // Accounts 1 & 2 get invalid_token + 12153 refresh token revoked
      globalThis.fetch = async (url) => {
        if (String(url).includes("/auth/token/refresh")) {
          refreshCalls++
          return new Response(JSON.stringify({ code: 12153, msg: "refresh token failed: invalid_grant: refresh token revoked" }), {
            status: 400,
            headers: { "content-type": "application/json" },
          })
        }
        chatCalls++
        return new Response(JSON.stringify({ code: 10002, msg: "invalid token" }), {
          status: 401,
          headers: { "content-type": "application/json", "www-authenticate": 'Bearer error="invalid_token"' },
        })
      }
      const r1 = await ask(await makeLoaded(1), "sess-cascade-1")
      assert.equal(r1.status, 401)
      assert.equal(r1.headers.get("X-Magpie-Sign-In"), "expired")
      const r2 = await ask(await makeLoaded(2), "sess-cascade-1")
      assert.equal(r2.status, 401)
      assert.equal(r2.headers.get("X-Magpie-Sign-In"), "expired")
      const callsBeforeHold = chatCalls
      const refreshesBeforeHold = refreshCalls

      // Account 3 in the SAME session is held locally with 451
      globalThis.fetch = async (url) => {
        if (String(url).includes("/auth/token/refresh")) refreshCalls++
        else if (String(url).includes("/chat/completions")) chatCalls++
        return new Response(JSON.stringify({ id: "x", model: "glm-5.4", choices: [{ message: { content: "ok" } }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })
      }
      const l3 = await makeLoaded(3)
      const r3Held = await ask(l3, "sess-cascade-1")
      assert.equal(r3Held.status, 451)
      assert.equal(r3Held.headers.get("X-Magpie-Sign-In"), "kept")
      assert.equal((await r3Held.json()).error.code, "conversation_held")
      assert.equal(chatCalls, callsBeforeHold)
      assert.equal(refreshCalls, refreshesBeforeHold)

      // Account 3 in a DIFFERENT session proceeds normally
      const r3Other = await ask(l3, "sess-other-2")
      assert.equal(r3Other.status, 200)
      assert.equal(chatCalls, callsBeforeHold + 1)
    } finally {
      _internal.endedIn.clear()
      for (const n of [1, 2]) _internal.refusedRefresh.delete(`workbuddy\ntok-cas-ref-${n}`)
      globalThis.fetch = origFetch
      if (origReqEnv === undefined) delete process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN
      else process.env.WORKBUDDY_REQUIRE_DEVICE_TOKEN = origReqEnv
      if (origSdkEnv === undefined) delete process.env.WORKBUDDY_DEVICE_SDK_ENABLED
      else process.env.WORKBUDDY_DEVICE_SDK_ENABLED = origSdkEnv
    }
  })
})
