import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { _internal, WorkBuddyAIAuthPlugin, WorkBuddyAuthPlugin } from "../index.mjs"
import { shimCandidatesForVariant } from "../dsh-turing-sdk.mjs"

const { servedGuard, SERVED_VIRTUAL_MODELS } = _internal
const site = { name: "WorkBuddy" }
const enc = new TextEncoder()

function streamResponse(chunks, contentType = "text/event-stream") {
  return new Response(
    new ReadableStream({
      start(ctl) {
        for (const c of chunks) ctl.enqueue(enc.encode(c))
        ctl.close()
      },
    }),
    { status: 200, headers: { "content-type": contentType, "content-length": "999" } },
  )
}

function sseChunk(model, text = "hi") {
  return `data: ${JSON.stringify({ id: "x", model, choices: [{ delta: { content: text } }] })}\n\n`
}

test("module still exports both plugins", () => {
  assert.equal(typeof WorkBuddyAuthPlugin, "function")
  assert.equal(typeof WorkBuddyAIAuthPlugin, "function")
})

test("same model passes through byte-for-byte", async () => {
  const raw = sseChunk("deepseek-v4.1-flash") + "data: [DONE]\n\n"
  const r = await servedGuard(site, streamResponse([raw]), "deepseek-v4.1-flash")
  assert.equal(r.verdict, "same")
  assert.equal(r.res.status, 200)
  assert.equal(await r.res.text(), raw)
  assert.equal(r.res.headers.has("content-length"), false)
})

test("free-suffix answer is a swap when allowAlias is off (strict default)", async () => {
  const r = await servedGuard(site, streamResponse([sseChunk("hy4.1-flash-free")]), "hy4.1-flash")
  assert.equal(r.verdict, "swapped")
  assert.equal(r.served, "hy4.1-flash-free")
  assert.equal(r.res.status, 503)
  assert.equal(r.res.headers.get("X-Magpie-Sign-In"), "kept")
  const body = await r.res.json()
  assert.equal(body.error.code, "model_swapped")
  assert.match(body.error.message, /hy4\.1-flash-free/)
  assert.match(body.error.message, /hy4\.1-flash/)
})

test("cross-model answer is a swap", async () => {
  for (const served of ["glm-5.4", "deepseek-v4.1-flash", "hy4.1-flash-paid", "minimax-m4"]) {
    const r = await servedGuard(site, streamResponse([sseChunk(served)]), "hy4.1-flash")
    assert.equal(r.verdict, "swapped", served)
    assert.equal(r.res.status, 503)
  }
})

test("allowAlias rewrites hy4.1-flash-free to hy4.1-flash in every chunk", async () => {
  const raw = sseChunk("hy4.1-flash-free", "a") + sseChunk("hy4.1-flash-free", "b") + "data: [DONE]\n\n"
  const r = await servedGuard(site, streamResponse([raw]), "hy4.1-flash", { allowAlias: true })
  assert.equal(r.verdict, "alias")
  assert.equal(r.res.status, 200)
  const text = await r.res.text()
  assert.equal(text.includes("hy4.1-flash-free"), false)
  assert.equal((text.match(/"model":"hy4\.1-flash"/g) || []).length, 2)
  assert.equal(text.includes("data: [DONE]"), true)
})

test("allowAlias never lets another model through or reverses the pair", async () => {
  const cross = await servedGuard(site, streamResponse([sseChunk("glm-5.4")]), "hy4.1-flash", { allowAlias: true })
  assert.equal(cross.verdict, "swapped")
  assert.equal(cross.res.status, 503)
  const rev = await servedGuard(site, streamResponse([sseChunk("hy4.1-flash")]), "hy4.1-flash-free", { allowAlias: true })
  assert.equal(rev.verdict, "swapped")
  assert.equal(rev.res.status, 503)
})

test("a model split across chunks is still read", async () => {
  const whole = sseChunk("hy4.1-flash-free")
  const cut = whole.indexOf("free")
  const r = await servedGuard(site, streamResponse([whole.slice(0, cut), whole.slice(cut)]), "hy4.1-flash")
  assert.equal(r.verdict, "swapped")
  assert.equal(r.served, "hy4.1-flash-free")
})

test("a reply that names no model passes through unchanged", async () => {
  const raw = `data: ${JSON.stringify({ id: "x", choices: [{ delta: { content: "hi" } }] })}\n\n`
  const r = await servedGuard(site, streamResponse([raw]), "deepseek-v4.1-flash")
  assert.equal(r.verdict, "unknown")
  assert.equal(r.res.status, 200)
  assert.equal(await r.res.text(), raw)
})

test("virtual router models are exempt from servedGuard", async () => {
  assert.ok(SERVED_VIRTUAL_MODELS.has("auto"))
  const raw = sseChunk("deepseek-v4.1-flash") + "data: [DONE]\n\n"
  const r = await servedGuard(site, streamResponse([raw]), "auto")
  assert.equal(r.verdict, "virtual")
  assert.equal(r.res.status, 200)
  assert.equal(await r.res.text(), raw)
})

test("JSON reply: swap is 503, alias is rewritten", async () => {
  const json = JSON.stringify({ id: "x", model: "hy4.1-flash-free", choices: [{ message: { content: "hi" } }] })
  const strict = await servedGuard(site, streamResponse([json], "application/json"), "hy4.1-flash")
  assert.equal(strict.verdict, "swapped")
  assert.equal(strict.res.status, 503)
  const aliased = await servedGuard(site, streamResponse([json], "application/json"), "hy4.1-flash", { allowAlias: true })
  assert.equal(aliased.verdict, "alias")
  const parsed = await aliased.res.json()
  assert.equal(parsed.model, "hy4.1-flash")
})

test("mid-stream model swap aborts the stream", async () => {
  const r = await servedGuard(site, streamResponse([sseChunk("hy4.1-flash", "ok"), sseChunk("glm-5.4", "bad")]), "hy4.1-flash")
  assert.equal(r.verdict, "same")
  await assert.rejects(() => r.res.text(), /glm-5\.4/)
})

test("worker.cjs writes structured JSON to TURING_OUT_FILE", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wb-worker-"))
  const outFile = join(dir, "out.json")
  try {
    const code = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["native/turing-sdk/worker.cjs", "probe"], {
        env: { ...process.env, TURING_SDK_DIR: "", TURING_OUT_FILE: outFile },
        stdio: "ignore",
      })
      child.on("error", reject)
      child.on("close", resolve)
    })
    assert.equal(code, 1)
    assert.equal(existsSync(outFile), true)
    const payload = JSON.parse(readFileSync(outFile, "utf8").trim())
    assert.equal(payload.ok, false)
    assert.equal(payload.reason, "no-dir")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("shimCandidatesForVariant strictly isolates cn and ai shim dirs", () => {
  const cnDirs = shimCandidatesForVariant("cn", {}, "/home/u")
  const aiDirs = shimCandidatesForVariant("ai", {}, "/home/u")
  assert.ok(cnDirs.some((d) => d.endsWith("opencode-workbuddy-auth-plus-shim")))
  assert.ok(aiDirs.some((d) => d.endsWith("opencode-workbuddy-auth-plus-ai-shim")))
  assert.ok(!aiDirs.some((d) => d.includes("magpie-workbuddy-turing-shim")))
  assert.ok(!aiDirs.some((d) => d.includes(".dsh")))
})

test("allowAlias accepts deepseek-v4.1-flash-free and generic <model>-free aliases", async () => {
  // deepseek-v4.1-flash -> deepseek-v4.1-flash-free (Issue #2)
  const dsStrict = await servedGuard(site, streamResponse([sseChunk("deepseek-v4.1-flash-free")]), "deepseek-v4.1-flash")
  assert.equal(dsStrict.verdict, "swapped")
  assert.equal(dsStrict.res.status, 503)

  const dsSse = await servedGuard(site, streamResponse([sseChunk("deepseek-v4.1-flash-free", "a") + "data: [DONE]\n\n"]), "deepseek-v4.1-flash", { allowAlias: true })
  assert.equal(dsSse.verdict, "alias")
  assert.equal(dsSse.res.status, 200)
  const dsText = await dsSse.res.text()
  assert.equal(dsText.includes("deepseek-v4.1-flash-free"), false)
  assert.equal(dsText.includes('"model":"deepseek-v4.1-flash"'), true)

  const dsJsonBody = JSON.stringify({ id: "x", model: "deepseek-v4.1-flash-free", choices: [{ message: { content: "hi" } }] })
  const dsJson = await servedGuard(site, streamResponse([dsJsonBody], "application/json"), "deepseek-v4.1-flash", { allowAlias: true })
  assert.equal(dsJson.verdict, "alias")
  assert.equal((await dsJson.res.json()).model, "deepseek-v4.1-flash")

  // generic future <model>-free alias
  const kimiStrict = await servedGuard(site, streamResponse([sseChunk("kimi-k3.2-flash-free")]), "kimi-k3.2-flash")
  assert.equal(kimiStrict.verdict, "swapped")
  assert.equal(kimiStrict.res.status, 503)

  const kimiAliased = await servedGuard(site, streamResponse([sseChunk("kimi-k3.2-flash-free") + "data: [DONE]\n\n"]), "kimi-k3.2-flash", { allowAlias: true })
  assert.equal(kimiAliased.verdict, "alias")
  const kimiText = await kimiAliased.res.text()
  assert.equal(kimiText.includes("kimi-k3.2-flash-free"), false)
  assert.equal(kimiText.includes('"model":"kimi-k3.2-flash"'), true)
})

test("allowAlias still blocks non-free suffixes, cross-model -free, reverse, and double -free", async () => {
  const cases = [
    ["deepseek-v4.1-flash", "deepseek-v4.1-flash-sg"],
    ["deepseek-v4.1-flash", "glm-5.4-free"],
    ["deepseek-v4.1-flash-free", "deepseek-v4.1-flash"],
    ["deepseek-v4.1-flash-free", "deepseek-v4.1-flash-free-free"],
  ]
  for (const [asked, served] of cases) {
    const r = await servedGuard(site, streamResponse([sseChunk(served)]), asked, { allowAlias: true })
    assert.equal(r.verdict, "swapped", `${asked} -> ${served}`)
    assert.equal(r.res.status, 503, `${asked} -> ${served}`)
  }
})

test("allowAlias accepts <model>-paid answered as base <model> (wscffaa#21)", async () => {
  for (const [asked, served] of [
    ["deepseek-v4.1-flash-paid", "deepseek-v4.1-flash"],
    ["hy4.1-flash-paid", "hy4.1-flash"],
  ]) {
    const strict = await servedGuard(site, streamResponse([sseChunk(served)]), asked)
    assert.equal(strict.verdict, "swapped", `strict ${asked} -> ${served}`)
    assert.equal(strict.res.status, 503)

    const sse = await servedGuard(site, streamResponse([sseChunk(served) + "data: [DONE]\n\n"]), asked, { allowAlias: true })
    assert.equal(sse.verdict, "alias", `sse ${asked} -> ${served}`)
    assert.equal(sse.res.status, 200)
    const text = await sse.res.text()
    assert.equal(text.includes(`"model":"${asked}"`), true)

    const jsonBody = JSON.stringify({ id: "x", model: served, choices: [{ message: { content: "ok" } }] })
    const json = await servedGuard(site, streamResponse([jsonBody], "application/json"), asked, { allowAlias: true })
    assert.equal(json.verdict, "alias", `json ${asked} -> ${served}`)
    assert.equal((await json.res.json()).model, asked)
  }
})

test("allowAlias never allows free->paid upgrades or cross-model -paid swaps", async () => {
  const cases = [
    ["deepseek-v4.1-flash", "deepseek-v4.1-flash-paid"],
    ["deepseek-v4.1-flash-paid", "deepseek-v4.1-flash-free"],
    ["deepseek-v4.1-flash-paid", "glm-5.4"],
  ]
  for (const [asked, served] of cases) {
    const r = await servedGuard(site, streamResponse([sseChunk(served)]), asked, { allowAlias: true })
    assert.equal(r.verdict, "swapped", `${asked} -> ${served}`)
    assert.equal(r.res.status, 503, `${asked} -> ${served}`)
  }
})
