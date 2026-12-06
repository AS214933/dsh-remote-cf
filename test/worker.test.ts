/**
 * Worker-level routing tests.
 *
 * The 418 default is a security property, not a cosmetic one: this deployment has no
 * public web surface, and a scanner must not be able to tell what is running here
 * from a status code. These tests pin that, plus the routes that must keep working.
 */
import { describe, expect, it, vi } from 'vitest'
import worker from '../src/worker.js'
import type { Env } from '../src/env.js'

const PUBLIC_URL = 'https://relay.example'

/** A minimal env: no Durable Object is reached by the paths under test. */
function makeEnv(overrides: Partial<Env> = {}): Env {
  const assets = { fetch: vi.fn(async () => new Response('asset', { status: 200 })) }
  return {
    DSH_SERVER_ACCOUNT: 'owner@example.com',
    DSH_SERVER_PASSWORD: 'password123',
    DSH_SERVER_PUBLIC_URL: PUBLIC_URL,
    SESSION_SECRET: 'session-secret-long-enough',
    ASSETS: assets as unknown as Fetcher,
    GATEWAY: { getByName: () => ({ fetch: async () => new Response('do') }) } as unknown as Env['GATEWAY'],
    ...overrides,
  }
}

async function get(path: string, env = makeEnv()): Promise<Response> {
  return worker.fetch(new Request(`${PUBLIC_URL}${path}`), env)
}

describe('default 418', () => {
  it('answers 418 at the root', async () => {
    const response = await get('/')
    expect(response.status).toBe(418)
  })

  it('answers 418 for common probe paths', async () => {
    for (const path of ['/.env', '/admin', '/wp-admin', '/wp-login.php', '/.git/config', '/phpmyadmin', '/backup.zip']) {
      const response = await get(path)
      expect(response.status, path).toBe(418)
    }
  })

  it('does not leak a stack, a UI, or an indexable page', async () => {
    const response = await get('/')
    // Plain text with no HTML: nothing to fingerprint, nothing to crawl.
    expect(response.headers.get('Content-Type')).toContain('text/plain')
    expect(response.headers.get('X-Robots-Tag')).toContain('noindex')
    expect(await response.text()).not.toContain('<')
  })

  it('never falls through to the asset handler by default', async () => {
    const env = makeEnv()
    await get('/anything', env)
    // Serving the SPA for unknown paths is what made the server look like it had a
    // web UI; it must not happen unless explicitly enabled.
    expect(env.ASSETS.fetch).not.toHaveBeenCalled()
  })

  it('serves the SPA at the root only when asked', async () => {
    const env = makeEnv({ DSH_SERVER_ROOT_PAGE: 'assets' })
    const response = await get('/', env)
    expect(response.status).toBe(200)
    expect(env.ASSETS.fetch).toHaveBeenCalledOnce()
  })
})

describe('routes that must keep working', () => {
  it('answers health checks', async () => {
    for (const path of ['/healthz', '/health', '/ready']) {
      const response = await get(path)
      expect(response.status, path).toBe(200)
      expect(await response.json()).toEqual({ status: 'ok' })
    }
  })

  it('does not report healthy with an invalid WebRTC timeout override', async () => {
    await expect(get('/healthz', makeEnv({ DSH_SERVER_WEBRTC_FALLBACK_TIMEOUT_MS: '0' })))
      .rejects.toThrow('Invalid DSH_SERVER_WEBRTC_FALLBACK_TIMEOUT_MS')
  })

  it('routes /api/* to the API, not to 418', async () => {
    const response = await get('/api/v1/nope')
    // Unknown API routes are a 404 from the API layer, never a teapot: a client
    // needs to tell "this endpoint does not exist" from "you are being probed".
    expect(response.status).toBe(404)
  })

  it('rejects a WebSocket upgrade attempt without the Upgrade header', async () => {
    const response = await get('/ws/v1/connect')
    expect(response.status).toBe(426)
  })

  it('rejects a WebSocket request carrying a query string', async () => {
    // The Upgrade header must be present, otherwise the 426 branch answers first and
    // the query-string rule is never reached.
    const response = await worker.fetch(
      new Request(`${PUBLIC_URL}/ws/v1/connect?token=abc`, {
        headers: { Upgrade: 'websocket' },
      }),
      makeEnv(),
    )
    expect(response.status).toBe(403)
  })

  it('rejects a foreign Origin', async () => {
    const response = await worker.fetch(
      new Request(`${PUBLIC_URL}/ws/v1/connect`, {
        headers: { Upgrade: 'websocket', Origin: 'https://evil.example' },
      }),
      makeEnv(),
    )
    expect(response.status).toBe(403)
  })
})

describe('strict REST request and response contract', () => {
  it('validates decoded field names and UTF-8 before reaching the refresh RPC', async () => {
    const refreshToken = vi.fn(async () => ({ ok: true, value: { accessToken: 'fixture', refreshToken: 'fixture' } }))
    const env = makeEnv({ GATEWAY: { getByName: () => ({ refreshToken }) } as unknown as Env['GATEWAY'] })
    const send = (body: BodyInit) => worker.fetch(new Request(`${PUBLIC_URL}/api/v1/auth/refresh`, {
      method: 'POST', headers: { 'Content-Type': 'application/json; charset=UTF-8' }, body,
    }), env)
    expect((await send('{"deviceId":"fixture","refreshToken":"one","\\u0072efreshToken":"two"}')).status).toBe(400)
    expect((await send(new Uint8Array([0x7b, 0x22, 0xc3, 0x28, 0x22, 0x7d]))).status).toBe(400)
    expect((await send(JSON.stringify({ deviceId: 'fixture', refreshToken: '测'.repeat(6000) }))).status).toBe(413)
    expect(refreshToken).not.toHaveBeenCalled()
    const valid = await send('{"deviceId":"fixture","refreshToken":"previous"}')
    expect(valid.status).toBe(200)
    expect(valid.headers.get('Cache-Control')).toBe('no-store')
    expect(refreshToken).toHaveBeenCalledTimes(1)
    expect(refreshToken).toHaveBeenCalledWith('fixture', 'previous')
  })

  it('adds PATCH only for explicitly allowlisted CORS clients', async () => {
    const target = `${PUBLIC_URL}/api/v1/account/devices/fixture`
    const env = makeEnv({ DSH_SERVER_ALLOWED_ORIGINS: 'https://app.example' })
    const send = (origin: string) => worker.fetch(new Request(target, { method: 'OPTIONS',
      headers: { Origin: origin, 'Access-Control-Request-Method': 'PATCH' },
    }), env)
    const allowed = await send('https://app.example')
    expect(allowed.status).toBe(204)
    expect(allowed.headers.get('Access-Control-Allow-Methods')).toContain('PATCH')
    expect((await send('https://foreign.example')).status).toBe(403)
  })
})

describe('connection setup uses one authenticated Gateway RPC per critical lookup', () => {
  it('preserves TURN response shape and forbids HTTP credential caching', async () => {
    const getIceServers = vi.fn(async () => ({ ok: true, value: [{ urls: 'turn:synthetic.example' }] }))
    const env = makeEnv({ GATEWAY: { getByName: () => ({ getIceServers }) } as unknown as Env['GATEWAY'] })
    const response = await worker.fetch(new Request(`${PUBLIC_URL}/api/v1/turn/credentials?connection_id=test-link`,
      { headers: { Authorization: 'Bearer synthetic-test-token' } }), env)
    expect(response.status).toBe(200)
    expect(response.headers.get('Cache-Control')).toBe('no-store')
    expect(await response.json()).toEqual({ iceServers: [{ urls: 'turn:synthetic.example' }] })
    expect(getIceServers).toHaveBeenCalledTimes(1)
    expect(getIceServers).toHaveBeenCalledWith('synthetic-test-token', 'test-link')
    getIceServers.mockResolvedValueOnce({ ok: false, code: 'CONNECTION_NOT_FOUND', status: 404 } as never)
    const denied = await worker.fetch(new Request(`${PUBLIC_URL}/api/v1/turn/credentials?connection_id=gone`,
      { headers: { Authorization: 'Bearer synthetic-test-token' } }), env)
    expect(denied.status).toBe(404)
  })

  it('gets pinned peer and presence through the same fresh authorization operation', async () => {
    const target = { tenantId: 'test-tenant', membershipId: 'account:test', deviceId: '00000000-0000-4000-8000-000000000001', role: 'host', name: 'test-host',
      platform: 'test', identityKey: 'a'.repeat(43), clientVersion: '0.6.3', harnessVersion: null, online: true, lastSeenAt: 123 }
    const getAuthorizedPeer = vi.fn(async () => ({ ok: true, value: target }))
    const env = makeEnv({ GATEWAY: { getByName: () => ({ getAuthorizedPeer }) } as unknown as Env['GATEWAY'] })
    for (const suffix of ['', '/presence']) {
      const response = await worker.fetch(new Request(`${PUBLIC_URL}/api/v1/devices/${target.deviceId}${suffix}`,
        { headers: { Authorization: 'Bearer synthetic-test-token' } }), env)
      expect(response.status).toBe(200)
      const data = await response.json() as Record<string, unknown>
      expect(data.online).toBe(true)
      if (suffix === '') expect(data.identityKey).toBe(target.identityKey)
      else expect(data).toEqual({ deviceId: target.deviceId, online: true, lastSeenAt: 123 })
    }
    expect(getAuthorizedPeer).toHaveBeenCalledTimes(2)
  })
})

describe('configuration guard', () => {
  it('refuses to serve with a short password', async () => {
    const env = makeEnv({ DSH_SERVER_PASSWORD: 'short' })
    await expect(get('/', env)).rejects.toThrow(/DSH_SERVER_PASSWORD/)
  })

  it('refuses to serve without an account', async () => {
    const env = makeEnv({ DSH_SERVER_ACCOUNT: '' })
    await expect(get('/', env)).rejects.toThrow(/DSH_SERVER_ACCOUNT/)
  })

  it('refuses a public URL with a path', async () => {
    const env = makeEnv({ DSH_SERVER_PUBLIC_URL: 'https://relay.example/sub' })
    await expect(get('/', env)).rejects.toThrow(/origin/)
  })
})

describe('register-owned-role', () => {
  it('refuses an unauthenticated claim', async () => {
    // The endpoint mints a device, so it must never work without a credential.
    const response = await worker.fetch(
      new Request(`${PUBLIC_URL}/api/v1/devices/register-owned-role`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ v: 1, device: {} }),
      }),
      makeEnv(),
    )
    expect(response.status).toBe(401)
  })

  it('is routed rather than answering 404 or 418', async () => {
    // A 404 here is what broke the UI: signing in succeeded, then the host picker
    // came up empty because the Host could never be claimed.
    const response = await worker.fetch(
      new Request(`${PUBLIC_URL}/api/v1/devices/register-owned-role`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ v: 1, device: {} }),
      }),
      makeEnv(),
    )
    expect(response.status).not.toBe(404)
    expect(response.status).not.toBe(418)
  })
})

describe('close code semantics', () => {
  it('uses 4003 for a replaced identity, 4001 for generic failures and 4009 for planned shutdown', async () => {
    // 4003 tells the client "another instance took over, do not reconnect" — the
    // reference uses it so two instances do not fight. Every other failure is
    // retryable and must stay 4001, or a replacement puts both ends in a loop.
    // A planned shutdown is a different event again: 4009 with the reason
    // 'server shutdown', so a restart is not classified as a heartbeat failure.
    const { CLOSE_CODE_REPLACED } = await import('../src/gateway.js')
    const { CONNECTION_FAILED_CLOSE_CODE, SERVER_SHUTDOWN_CLOSE_CODE } = await import('../src/protocol.js')
    expect(CLOSE_CODE_REPLACED).toBe(4003)
    expect(CONNECTION_FAILED_CLOSE_CODE).toBe(4001)
    expect(SERVER_SHUTDOWN_CLOSE_CODE).toBe(4009)
  })
})

describe('ceilings match the reference server', () => {
  it('caps peers and links at 256', async () => {
    // The reference caps both at 256. A higher local cap changes behaviour under load
    // and, on a metered platform, the bill.
    const { MAX_PEERS, MAX_LINKS } = await import('../src/gateway.js')
    expect(MAX_PEERS).toBe(256)
    expect(MAX_LINKS).toBe(256)
  })
})
