import { describe, expect, it, vi } from 'vitest'
import worker from '../src/worker.js'
import { signSession } from '../src/crypto.js'
import type { Env } from '../src/env.js'

const ORIGIN = 'https://relay.example'
const SECRET = 'tenant-worker-session-secret-long-enough'
const ISSUER = 'https://auth.example.com/oidc'
const A = { tenantId: 'a'.repeat(64), account: 'a@example.com', membershipId: 'account:tenant-a', issuer: ISSUER, subject: 'subject-a' }
const B = { tenantId: 'b'.repeat(64), account: 'b@example.com', membershipId: 'account:tenant-b', issuer: ISSUER, subject: 'subject-b' }
const HOST = '00000000-0000-4000-8000-000000000001'
const CLIENT = '00000000-0000-4000-8000-000000000002'
const B_ONLY = '00000000-0000-4000-8000-000000000003'
const key = (tenant: string, id: string) => JSON.stringify([tenant, id])
let sequence = 0

function fixture() {
  const tenants = new Map([A, B].map(principal => [principal.tenantId, { ...principal }]))
  const devices = new Map<string, Record<string, unknown>>()
  for (const principal of [A, B]) for (const [id, role] of [[HOST, 'host'], [CLIENT, 'client']] as const) {
    devices.set(key(principal.tenantId, id), { ...principal, deviceId: id, role, name: `${principal.subject}-${role}`,
      platform: 'test', identityKey: `${principal === A ? 'A' : 'B'}`.repeat(43), clientVersion: '1.0.0', harnessVersion: null,
      online: true, lastSeenAt: 123, revoked: false })
  }
  devices.set(key(B.tenantId, B_ONLY), { ...devices.get(key(B.tenantId, HOST)), deviceId: B_ONLY, name: 'b-only-host' })
  const tokenDevice = (token: string) => token === 'a-device-token' ? devices.get(key(A.tenantId, CLIENT))
    : token === 'b-device-token' ? devices.get(key(B.tenantId, CLIENT))
    // A Host's own token. Present so the rename tests can prove a Host may not
    // act on a peer: upstream answers 403 for this, not 401 or 200.
    : token === 'a-host-token' ? devices.get(key(A.tenantId, HOST))
    : null
  const stub = {
    getTenant: vi.fn(async (tenantId: string) => tenants.get(tenantId) ?? null),
    listDevices: vi.fn(async (tenantId: string) => [...devices.values()].filter(device => device.tenantId === tenantId)),
    getDevice: vi.fn(async (tenantId: string, deviceId: string) => devices.get(key(tenantId, deviceId)) ?? null),
    revokeDevice: vi.fn(async (tenantId: string, deviceId: string) => { devices.delete(key(tenantId, deviceId)) }),
    renameDevice: vi.fn(async (tenantId: string, deviceId: string, name: string) => { const device = devices.get(key(tenantId, deviceId)); if (device) device.name = name }),
    // Mirrors the upstream `PATCH /api/v1/account/devices/:id` rules (#637):
    // a device source must be `client`, the target must be a `host`, and the
    // tenant always comes from the authority — never from the arguments.
    renameDeviceAuthorized: vi.fn(async (
      authority: { kind: 'session'; tenantId: string } | { kind: 'device'; accessToken: string },
      targetId: string,
      name: string,
    ) => {
      let tenantId: string, sourceRole: string | null
      if (authority.kind === 'session') {
        if (!tenants.has(authority.tenantId)) return { ok: false as const, code: 'ACCOUNT_AUTH_REQUIRED', status: 401 }
        tenantId = authority.tenantId; sourceRole = null
      } else {
        const source = tokenDevice(authority.accessToken)
        if (!source) return { ok: false as const, code: 'AUTH_INVALID', status: 401 }
        tenantId = source.tenantId as string; sourceRole = source.role as string
      }
      // Device authority must be a paired client; a Host may not rename peers.
      if (sourceRole !== null && sourceRole !== 'client') return { ok: false as const, code: 'MEMBERSHIP_REQUIRED', status: 403 }
      // Role checks precede name validation, matching upstream ordering.
      const target = devices.get(key(tenantId, targetId))
      if (!target) return { ok: false as const, code: 'DEVICE_NOT_FOUND', status: 404 }
      if (target.role !== 'host') return { ok: false as const, code: 'MEMBERSHIP_REQUIRED', status: 403 }
      if (new TextEncoder().encode(name).byteLength > 128) return { ok: false as const, code: 'INVALID_MESSAGE', status: 400 }
      target.name = name
      return { ok: true as const, value: { name } }
    }),
    registerDevice: vi.fn(async (tenantId: string, input: Record<string, unknown>) => {
      expect(tenants.has(tenantId)).toBe(true)
      return { ok: true, value: { accessToken: 'synthetic-access', refreshToken: 'synthetic-refresh', accessTokenExpiresAt: Date.now() + 60_000, refreshTokenExpiresAt: Date.now() + 120_000 } }
    }),
    authenticateDevice: vi.fn(async (token: string) => { const device = tokenDevice(token); return device ? { ok: true, value: device } : { ok: false, code: 'AUTH_INVALID', status: 401 } }),
    getAuthorizedPeer: vi.fn(async (token: string, targetId: string) => {
      const source = tokenDevice(token)
      if (!source) return { ok: false, code: 'AUTH_INVALID', status: 401 }
      const target = devices.get(key(source.tenantId as string, targetId))
      if (!target) return { ok: false, code: 'DEVICE_NOT_FOUND', status: 404 }
      if (target.role === source.role) return { ok: false, code: 'MEMBERSHIP_REQUIRED', status: 403 }
      return { ok: true, value: target }
    }),
  }
  const env = { DSH_SERVER_ACCOUNT: 'owner@example.com', DSH_SERVER_PASSWORD: 'synthetic-password', DSH_SERVER_PUBLIC_URL: ORIGIN,
    SESSION_SECRET: SECRET, GATEWAY: { getByName: () => stub }, ASSETS: { fetch: vi.fn() } } as unknown as Env
  async function session(principal = A, overrides = {}) {
    return signSession(SECRET, { v: 2, ...principal, expiresAt: Date.now() + 60_000, ...overrides })
  }
  async function send(path: string, token: string, method = 'GET', body?: unknown) {
    return worker.fetch(new Request(`${ORIGIN}${path}`, { method, headers: { Authorization: `Bearer ${token}`,
      'CF-Connecting-IP': `198.51.100.${++sequence % 250 + 1}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) }), env)
  }
  return { env, devices, tenants, stub, session, send }
}

describe('Worker derives every account operation from authenticated tenant identity', () => {
  it('rejects tenantless legacy sessions and wrong issuer/subject before scoped operations', async () => {
    const f = fixture()
    const legacy = await signSession(SECRET, { account: A.account, expiresAt: Date.now() + 60_000 })
    expect((await f.send('/api/v1/account/devices', legacy)).status).toBe(401)
    expect(f.stub.getTenant).not.toHaveBeenCalled()
    expect((await f.send('/api/v1/account/devices', await f.session(A, { subject: B.subject }))).status).toBe(401)
    expect((await f.send('/api/v1/account/devices', await f.session(A, { issuer: 'https://other.example/oidc' }))).status).toBe(401)
    expect(f.stub.listDevices).not.toHaveBeenCalled()
  })

  it('lists only own account devices and ignores forged tenant/membership selectors', async () => {
    const f = fixture()
    const tokenA = await f.session(A), tokenB = await f.session(B)
    const a = await (await f.send(`/api/v1/account/devices?tenantId=${B.tenantId}&account=${B.account}`, tokenA)).json() as { items: Array<Record<string, unknown>> }
    const b = await (await f.send('/api/v1/account/devices', tokenB)).json() as { items: Array<Record<string, unknown>> }
    expect(a.items).toHaveLength(2); expect(b.items).toHaveLength(3)
    expect(a.items.every(device => device.membershipId === A.membershipId)).toBe(true)
    expect(a.items.map(device => device.name)).toEqual(['subject-a-host', 'subject-a-client'])
    expect(b.items.every(device => device.membershipId === B.membershipId)).toBe(true)
    expect(f.stub.listDevices).toHaveBeenNthCalledWith(1, A.tenantId)
    expect(f.stub.listDevices).toHaveBeenNthCalledWith(2, B.tenantId)
  })

  it('cannot target foreign-only devices or rename/revoke a same-ID foreign copy', async () => {
    const f = fixture(), token = await f.session(A)
    expect((await f.send(`/api/v1/account/devices/${B_ONLY}?tenantId=${B.tenantId}`, token, 'DELETE')).status).toBe(404)
    expect(f.stub.revokeDevice).not.toHaveBeenCalled()
    const rename = await f.send(`/api/v1/devices/${HOST}/name?tenantId=${B.tenantId}`, token, 'POST', { tenantId: B.tenantId, name: 'renamed-own-host' })
    expect(rename.status).toBe(200)
    expect(f.stub.renameDevice).toHaveBeenCalledWith(A.tenantId, HOST, 'renamed-own-host')
    expect(f.devices.get(key(A.tenantId, HOST))?.name).toBe('renamed-own-host')
    expect(f.devices.get(key(B.tenantId, HOST))?.name).toBe('subject-b-host')
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'DELETE')).status).toBe(200)
    expect(f.stub.revokeDevice).toHaveBeenCalledWith(A.tenantId, HOST)
    expect(f.devices.has(key(A.tenantId, HOST))).toBe(false)
    expect(f.devices.has(key(B.tenantId, HOST))).toBe(true)
  })

  it('registers only in session/device authority tenant even when the body forges another tenant', async () => {
    const f = fixture(), token = await f.session(A)
    const body = { v: 1, tenantId: B.tenantId, account: B.account, device: { deviceId: HOST, tenantId: B.tenantId,
      role: 'host', name: 'own host', platform: 'test', identityKey: 'A'.repeat(43), clientVersion: '1.0.0' } }
    expect((await f.send(`/api/v1/devices/register?tenantId=${B.tenantId}`, token, 'POST', body)).status).toBe(200)
    expect(f.stub.registerDevice.mock.calls[0]?.[0]).toBe(A.tenantId)
    expect(f.stub.registerDevice.mock.calls[0]?.[1]).not.toHaveProperty('tenantId')
    expect((await f.send('/api/v1/devices/register-owned-role', 'a-device-token', 'POST', body)).status).toBe(200)
    expect(f.stub.registerDevice.mock.calls[1]?.[0]).toBe(A.tenantId)
  })

  it('device descriptor/presence/list authority cannot select another tenant using target/query/header data', async () => {
    const f = fixture()
    const peer = await f.send(`/api/v1/devices/${HOST}?tenantId=${B.tenantId}`, 'a-device-token')
    expect(peer.status).toBe(200)
    const descriptor = await peer.json() as Record<string, unknown>
    expect(descriptor.name).toBe('subject-a-host'); expect(descriptor.membershipId).toBe(A.membershipId)
    expect(descriptor.identityKey).toBe('A'.repeat(43))
    expect((await f.send(`/api/v1/devices/${B_ONLY}/presence?tenantId=${B.tenantId}`, 'a-device-token')).status).toBe(404)
    const listing = await (await f.send(`/api/v1/devices?tenantId=${B.tenantId}`, 'a-device-token')).json() as { items: Array<Record<string, unknown>> }
    expect(listing.items).toHaveLength(1)
    expect(listing.items[0]?.name).toBe('subject-a-host')
    expect(listing.items[0]).not.toHaveProperty('identityKey')
    expect(f.stub.listDevices).toHaveBeenCalledWith(A.tenantId)
  })

  it('revalidates live registry membership instead of accepting a previously signed disabled tenant', async () => {
    const f = fixture(), token = await f.session(A)
    expect((await f.send('/api/v1/auth/me', token)).status).toBe(200)
    f.tenants.delete(A.tenantId)
    expect((await f.send('/api/v1/account/devices', token)).status).toBe(401)
    expect(f.stub.listDevices).not.toHaveBeenCalled()
  })

  // Upstream `9f8bb01b` (#637). The status codes below are copied from
  // apps/server/tests/server.test.ts so the two implementations cannot drift.
  it('renames a Host from an account session or a paired client device', async () => {
    const f = fixture()
    const viaClient = await f.send(`/api/v1/account/devices/${HOST}`, 'a-device-token', 'PATCH', { name: '  书房电脑  ' })
    expect(viaClient.status).toBe(200)
    // Returns `{ name }` only — the mobile client compares this object exactly.
    expect(await viaClient.json()).toEqual({ name: '书房电脑' })
    expect(f.devices.get(key(A.tenantId, HOST))?.name).toBe('书房电脑')

    const viaSession = await f.send(`/api/v1/account/devices/${HOST}`, await f.session(A), 'PATCH', { name: 'workstation' })
    expect(viaSession.status).toBe(200)
    expect(await viaSession.json()).toEqual({ name: 'workstation' })
    expect(f.devices.get(key(A.tenantId, HOST))?.name).toBe('workstation')
  })

  it('rejects a Host device token: only a client may rename a peer', async () => {
    const f = fixture()
    // Upstream asserts 403 for a Host token. The Worker cannot know the role
    // before the DO does, so the envelope carries it back as MEMBERSHIP_REQUIRED.
    const denied = await f.send(`/api/v1/account/devices/${HOST}`, 'a-host-token', 'PATCH', { name: 'nope' })
    expect(denied.status).toBe(403)
    const body = await denied.json() as { error: { code: string } }
    expect(body.error.code).toBe('MEMBERSHIP_REQUIRED')
    expect(f.devices.get(key(A.tenantId, HOST))?.name).toBe('subject-a-host')
  })

  it('rejects renames of a non-Host target and of foreign-tenant devices', async () => {
    const f = fixture(), token = await f.session(A)
    const clientTarget = await f.send(`/api/v1/account/devices/${CLIENT}`, token, 'PATCH', { name: 'phone' })
    expect(clientTarget.status).toBe(403)
    expect((await clientTarget.json() as { error: { code: string } }).error.code).toBe('MEMBERSHIP_REQUIRED')

    // Same id exists in tenant B; tenant A must never reach it.
    const foreign = await f.send(`/api/v1/account/devices/${B_ONLY}`, token, 'PATCH', { name: 'stolen' })
    expect(foreign.status).toBe(404)
    expect(f.devices.get(key(B.tenantId, B_ONLY))?.name).toBe('b-only-host')

    // Both tenants hold a device with the same id HOST. A token from B resolves
    // to B's copy, so it renames B's copy and leaves A's untouched — that is the
    // isolation invariant, not a 404: the id is genuinely B's own device.
    const crossToken = await f.send(`/api/v1/account/devices/${HOST}`, 'b-device-token', 'PATCH', { name: 'b-renamed' })
    expect(crossToken.status).toBe(200)
    expect(f.devices.get(key(B.tenantId, HOST))?.name).toBe('b-renamed')
    expect(f.devices.get(key(A.tenantId, HOST))?.name).toBe('subject-a-host')
    // And a target that exists only in B is unreachable from A's device token.
    const crossOnly = await f.send(`/api/v1/account/devices/${B_ONLY}`, 'a-device-token', 'PATCH', { name: 'stolen' })
    expect(crossOnly.status).toBe(404)
    expect(f.devices.get(key(B.tenantId, B_ONLY))?.name).toBe('b-only-host')
  })

  it('applies the UTF-8 byte limit after trimming, exactly like upstream', async () => {
    const f = fixture(), token = await f.session(A)
    // 43 CJK characters = 129 UTF-8 bytes > 128, so 400 even though length is 43.
    const tooLong = await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: '中'.repeat(43) })
    expect(tooLong.status).toBe(400)
    // 42 CJK characters = 126 bytes, legal.
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: '中'.repeat(42) })).status).toBe(200)
    // Surrounding whitespace is trimmed and does not count toward the bound.
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: `  ${'中'.repeat(42)}  ` })).status).toBe(200)
    // Whitespace-only and empty are refused rather than stored as ''.
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: '   ' })).status).toBe(400)
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: '' })).status).toBe(400)
    // Missing field and wrong type are 400, not a thrown TypeError.
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', {})).status).toBe(400)
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'PATCH', { name: 42 })).status).toBe(400)
  })

  it('keeps revoke account-only: a device token can neither DELETE nor rename across authority', async () => {
    const f = fixture(), token = await f.session(A)
    // A device token is not a session, so account-scoped DELETE stays 401.
    const denied = await f.send(`/api/v1/account/devices/${HOST}`, 'a-device-token', 'DELETE')
    expect(denied.status).toBe(401)
    expect(f.stub.revokeDevice).not.toHaveBeenCalled()
    // The account session still may, and it still works.
    expect((await f.send(`/api/v1/account/devices/${HOST}`, token, 'DELETE')).status).toBe(200)
    expect(f.stub.revokeDevice).toHaveBeenCalledWith(A.tenantId, HOST)
  })

  it('answers 404 rather than 500 for malformed target ids', async () => {
    const f = fixture(), token = await f.session(A)
    // '%ZZ' is not valid percent-encoding: decodeURIComponent throws URIError.
    expect((await f.send('/api/v1/account/devices/%ZZ', token, 'PATCH', { name: 'x' })).status).toBe(404)
    // An encoded slash must not smuggle a second path segment.
    expect((await f.send('/api/v1/account/devices/a%2Fb', token, 'PATCH', { name: 'x' })).status).toBe(404)
    expect(f.stub.renameDeviceAuthorized).not.toHaveBeenCalled()
  })

  it('requires an authority before touching the rename path', async () => {
    const f = fixture()
    expect((await f.send(`/api/v1/account/devices/${HOST}`, '', 'PATCH', { name: 'x' })).status).toBe(401)
    expect(f.stub.renameDeviceAuthorized).not.toHaveBeenCalled()
  })
})
