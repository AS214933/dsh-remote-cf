import type { Env } from './env.js'
import type { AttentionDigest } from './protocol.js'

const TIMEOUT_MS = 4000
const MAX_IN_FLIGHT = 2
const INITIAL_BACKOFF_MS = 1000
const MAX_BACKOFF_MS = 60_000

/** One optional HTTPS destination for one explicitly configured tenant. */
export function resolveAttentionWebhook(env: Env): { url: string; tenantId: string } | null {
  const value = env.DSH_SERVER_ATTENTION_WEBHOOK_URL?.trim()
  const tenantId = env.DSH_SERVER_ATTENTION_WEBHOOK_TENANT?.trim()
  if (!value || !tenantId || !/^(?:legacy-owner|[a-f0-9]{64})$/.test(tenantId)) return null
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) return null
    return { url: url.href, tenantId }
  } catch { return null }
}

/**
 * Best-effort blind wake, with the upstream JSON shape (including host ID/name).
 * Digest validation/activation belongs to the authenticated socket. There is no
 * queue or retry timer: every send starts in its own DO event and is held with
 * waitUntil. A busy/backed-off destination drops the notification, never the socket.
 */
export class AttentionWebhook {
  private readonly active = new Set<string>()
  private consecutiveFailures = 0
  private backoffUntil = 0

  constructor(private readonly config: { url: string; tenantId: string }, private readonly fetcher: typeof fetch = fetch) {}

  notify(tenantId: string, hostId: string, hostName: string, digest: AttentionDigest): Promise<boolean> | undefined {
    if (tenantId !== this.config.tenantId || this.active.size >= MAX_IN_FLIGHT || this.active.has(hostId)
      || Date.now() < this.backoffUntil) return undefined
    this.active.add(hostId)
    return this.deliver(hostId, hostName, digest).finally(() => { this.active.delete(hostId) })
  }

  private async deliver(hostId: string, hostName: string, digest: AttentionDigest): Promise<boolean> {
    try {
      const response = await this.fetcher(this.config.url, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS), body: JSON.stringify({ event: 'host.attention.signal', hostId, hostName, digest }),
      })
      void response.body?.cancel().catch(() => {})
      if (response.ok) { this.consecutiveFailures = 0; this.backoffUntil = 0; return true }
      this.failed(response.status)
    } catch { this.failed() }
    return false
  }

  private failed(status?: number): void {
    const delay = Math.min(MAX_BACKOFF_MS, INITIAL_BACKOFF_MS * 2 ** Math.min(6, this.consecutiveFailures++))
    this.backoffUntil = Math.max(this.backoffUntil, Date.now() + delay)
    // Never log the destination, host ID/name, digest, or exception text.
    console.warn('attention webhook delivery failed', status === undefined ? { reason: 'network' } : { status })
  }
}
