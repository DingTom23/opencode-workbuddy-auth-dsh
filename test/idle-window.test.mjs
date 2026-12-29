import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { _internal } from "../index.mjs"

const { freeWindowOf, idleWindowOf, FREE_WINDOW_AI, KIMI_WINDOW_AI } = _internal

const now = Date.parse("2026-12-30T00:00:00.000Z")
const row = (hoursAgo, providerAccount, model, provider = "workbuddy-ai") => ({
  provider,
  providerAccount,
  model,
  t: new Date(now - hoursAgo * 3600_000).toISOString(),
  status: 200,
  in: 9_000_000,
  cache_read: 0,
  out: 0,
})

describe("idleWindowOf (upstream 0.2.93)", () => {
  it("keeps a 0-used card for an ended 5h kimi-k3.2-flash window", () => {
    const rows = [row(6, "me@example.com", "kimi-k3.2-flash")]
    assert.equal(freeWindowOf(rows, "me@example.com", now, KIMI_WINDOW_AI), null)
    const card = idleWindowOf(rows, "me@example.com", now, KIMI_WINDOW_AI)
    assert.equal(card.name, "kimi-k3.2-flash tokens (est.)")
    assert.equal(card.used, 0)
    assert.equal(card.amount, 0)
    assert.equal(card.aside, true)
    assert.equal(card.span, 18000)
    assert.equal(card.resetsAt, undefined)
  })

  it("keeps a 0-used card for an ended 24h deepseek-v4.1-flash window when alias was used in last day", () => {
    const rows = [
      row(25, "me@example.com", "deepseek-v4.1-flash"),
      row(20, "me@example.com", "deepseek-v4.1-flash-sg"),
    ]
    assert.equal(freeWindowOf(rows, "me@example.com", now, FREE_WINDOW_AI), null)
    const card = idleWindowOf(rows, "me@example.com", now, FREE_WINDOW_AI)
    assert.equal(card.name, "deepseek-v4.1-flash tokens (est.)")
    assert.equal(card.used, 0)
    assert.equal(card.amount, 0)
    assert.equal(card.aside, true)
    assert.equal(card.span, 86400)
    assert.equal(card.resetsAt, undefined)
  })

  it("returns null for stale (>24h), missing, or CN provider rows", () => {
    const rows = [
      row(30, "gone@example.com", "deepseek-v4.1-flash"),
      row(20, "cn@example.com", "deepseek-v4.1-flash", "workbuddy"),
    ]
    assert.equal(idleWindowOf(rows, "gone@example.com", now, FREE_WINDOW_AI), null)
    assert.equal(idleWindowOf(rows, "never@example.com", now, FREE_WINDOW_AI), null)
    assert.equal(idleWindowOf(rows, "cn@example.com", now, FREE_WINDOW_AI), null)
    assert.equal(idleWindowOf(null, "me@example.com", now, FREE_WINDOW_AI), null)
  })
})
