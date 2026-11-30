import { afterEach, describe, expect, it, vi } from 'vitest'
import { AttentionWebhook, resolveAttentionWebhook } from '../src/attention-webhook.js'
import type { Env } from '../src/env.js'
import type { AttentionDigest } from '../src/protocol.js'

const tenantId = 'a'.repeat(64)
const url = 'https://notifications.example/inbound'
const digest: AttentionDigest = { revision: 1, pendingApprovals: 1, pendingQuestions: 0, runningSessions: 1,
  completedUnread: 0, urgentKind: 'approval_needed', urgency: 'critical', updatedAt: 0 }

afterEach(() => vi.restoreAllMocks())

describe('optional single-tenant attention webhook', () => {
  it('requires an explicitly selected tenant and HTTPS without userinfo or fragment', () => {
    expect(resolveAttentionWebhook({} as Env)).toBeNull()
    expect(resolveAttentionWebhook({ DSH_SERVER_ATTENTION_WEBHOOK_URL: url } as Env)).toBeNull()
    for (const bad of ['http://notifications.example', 'https://u:p@notifications.example/', `${url}#fragment`, 'not-a-url']) {
      expect(resolveAttentionWebhook({ DSH_SERVER_ATTENTION_WEBHOOK_TENANT: tenantId, DSH_SERVER_ATTENTION_WEBHOOK_URL: bad } as Env)).toBeNull()
    }
    expect(resolveAttentionWebhook({ DSH_SERVER_ATTENTION_WEBHOOK_TENANT: tenantId, DSH_SERVER_ATTENTION_WEBHOOK_URL: url } as Env)).toEqual({ url, tenantId })
  })

  it('uses a fixed destination, upstream payload and no redirects; excludes other tenants', async () => {
    const spy = vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status: 204 }))
    const webhook = new AttentionWebhook({ url, tenantId }, spy as unknown as typeof fetch)
    expect(webhook.notify('foreign-tenant', 'same-host', 'foreign name', digest)).toBeUndefined()
    expect(spy).not.toHaveBeenCalled()
    expect(await webhook.notify(tenantId, 'same-host', 'local name', digest)).toBe(true)
    const [destination, options] = spy.mock.calls[0]!
    expect(destination).toBe(url)
    expect(options).toMatchObject({ method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/json' }, signal: expect.any(AbortSignal) })
    expect(JSON.parse(options.body as string)).toEqual({ event: 'host.attention.signal', hostId: 'same-host', hostName: 'local name', digest })
  })

  it('bounds concurrent requests, drops a busy Host, and never logs private failure context', async () => {
    const log = vi.spyOn(console, 'warn').mockImplementation(() => {})
    let release!: () => void
    const hold = new Promise<void>(resolve => { release = resolve })
    const spy = vi.fn(async () => { await hold; throw new Error('synthetic private context') })
    const webhook = new AttentionWebhook({ url, tenantId }, spy as typeof fetch)
    const first = webhook.notify(tenantId, 'a', 'name', digest)
    expect(webhook.notify(tenantId, 'a', 'name', digest)).toBeUndefined()
    const second = webhook.notify(tenantId, 'b', 'name', digest)
    expect(webhook.notify(tenantId, 'c', 'name', digest)).toBeUndefined()
    expect(spy).toHaveBeenCalledTimes(2)
    release()
    expect(await Promise.all([first, second])).toEqual([false, false])
    expect(webhook.notify(tenantId, 'd', 'name', digest)).toBeUndefined()
    expect(log.mock.calls).toEqual(Array(2).fill(['attention webhook delivery failed', { reason: 'network' }]))
  })
})
