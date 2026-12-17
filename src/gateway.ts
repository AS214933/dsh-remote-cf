/**
 * The singleton Gateway holds tenant-scoped WebSockets, devices and links.
 *
 * Unlike the reference's long-lived process, this object can hibernate between
 * any two frames. Peers are restored in the constructor; each client's one link
 * (including handshake stage and replay counters) lives in its socket attachment.
 * No payload, ciphertext or credential is stored in the link snapshot.
 *
 * Frames are only ever interpreted in `awaiting_hello` or `authenticated`;
 * `closing` exists so a hello that loses the race against the handshake deadline
 * can never authenticate or replace a healthy socket.
 */
import { DurableObject } from 'cloudflare:workers'
import type { Env } from './env.js'
import { resolveFrameLimit, resolveTiming, resolveTurn, type TimingConfig, type TurnConfig } from './config.js'
import { AttentionWebhook, resolveAttentionWebhook } from './attention-webhook.js'
import { LIMITS, Store, StoreError, type TenantIdentity, type TenantPrincipal, type TokenRow } from './store.js'
import { err, fromThrown, ok, type Result } from './result.js'
import { deriveRefreshSuccessor, sha256Hex, randomToken } from './crypto.js'
import { TurnCredentialCache, type IceServer } from './turn.js'
import {
  ATTENTION_SIGNAL_CAPABILITY, CONNECTION_FAILED_CLOSE_CODE, FRAME_BUDGET, MAX_CONTROL_FRAME_BYTES,
  MAX_ICE_CANDIDATES_PER_CONNECTION, MAX_RELAY_FRAME_BYTES, TRANSPORT_NAMES,
  capabilityFor, createControlFrame, decodeControlFrame, encodeFrame, modernHost,
  parseAttentionSignal, parseConnectRequest, parseHello, parsePingPong, parseRelay, parseSecureHandshake,
  parseTarget, parseTransportSelected, ProtocolError, utf8Bytes, type AttentionDigest, type ControlFrame, type TransportName,
} from './protocol.js'

type ConnectionState = 'awaiting_hello' | 'authenticated' | 'closing' | 'closed'

interface DeviceCredentials {
  accessToken: string; refreshToken: string
  accessTokenExpiresAt: number; refreshTokenExpiresAt: number
}

/** Per-socket state, persisted through hibernation. Must stay under 16 KB. */
interface Attachment {
  state: ConnectionState
  deviceId?: string
  /** Trusted tenant from device-token authentication, never supplied by the wire. */
  tenantId?: string
  role?: 'host' | 'client'
  capabilities?: string[]
  version?: string
  lastPong?: number
  /** Stable identity of this authenticated socket, not the device identity. */
  sessionId?: string
  helloDeadline?: number
  nextPingAt?: number
  /** One logical link per client; hosting sockets do not carry all their clients. */
  link?: LinkSnapshot
  /** The previous single-nonce format remains readable after an in-place deployment. */
  nonce?: string
  pendingNonces?: string[]
  /** Drop only delayed frames from links that belonged to this exact socket. */
  droppedLinks?: { id: string; until: number }[]
  /** Frame budget window, reset per second. */
  windowStart?: number
  frames?: number
  bytes?: number
  droppedFrames?: number
  droppedBytes?: number
  /** Online-only summary; hibernation must not reset revision or rate limits. */
  attention?: { digest: AttentionDigest; tokens: number; lastRefillAt: number; alertActive: boolean }
}

function outstandingNonces(attachment: Attachment): string[] {
  return attachment.pendingNonces ?? (attachment.nonce === undefined ? [] : [attachment.nonce])
}

interface Link {
  tenantId: string
  id: string
  host: string
  client: string
  stage: 'pending' | 'accepted' | 'handshake' | 'ready'
  created: number
  /** Highest relay counter seen from each side, to reject replay/rewind. */
  counters: Map<string, number>
  preferredTransports: TransportName[]
  iceCandidates: number
}

interface LinkSnapshot extends Omit<Link, 'counters'> {
  counters: Array<[string, number]>
  hostSessionId: string
  clientSessionId: string
}

const WEBRTC_FALLBACK_TIMEOUT_MS = 12_000
const DIRECT_ONLY_FALLBACK_MS = 3_000
const DROPPED_LINK_TTL_MS = 300_000
const RETAINED_DROPPED_LINKS_PER_SOCKET = 32
const DROPPED_FRAME_BUDGET = { frames: 1024, bytes: 8 * MAX_RELAY_FRAME_BYTES }
const ATTENTION_BURST = 5
/**
 * Connection and link ceilings, matching the reference server exactly.
 *
 * These are not arbitrary: the reference caps both at 256, and exceeding the platform's
 * budget is silent until the bill arrives. Matching the reference also keeps behaviour
 * identical under load — a client that gets refused at 256 against the original will be
 * refused here too, rather than discovering a different failure mode later.
 */
export const MAX_PEERS = 256
export const MAX_LINKS = 256
export const MAX_TENANT_PEERS = 32
export const MAX_TENANT_LINKS = 16
const peerKey = (tenantId: string, deviceId: string): string => JSON.stringify([tenantId, deviceId])

/** Preserve the pre-tenant display membership handle for migrated owner devices. */
function legacyMembership(account: string): string {
  let hash = 0
  const source = `account:${account}`
  for (let i = 0; i < source.length; i++) hash = (Math.imul(hash, 31) + source.charCodeAt(i)) >>> 0
  return `account:${hash.toString(16).padStart(8, '0')}`
}
/** Drop a slow consumer past this much in flight, mirroring `bufferedAmount > 4 MiB`. */
const MAX_BUFFERED_BYTES = 4 * MAX_RELAY_FRAME_BYTES
const LINK_PENDING_TIMEOUT_MS = 30_000
/** Client-visible code for "another instance took over this identity". */
export const CLOSE_CODE_REPLACED = 4003

/**
 * Frames worth logging on arrival: a handful per connection, all during setup.
 *
 * Everything else is either the data plane (`relay`) or periodic (`ping`/`pong`), and
 * logging those would cost real money in Workers Logs while telling nothing new.
 */
const NEGOTIATION_FRAME_TYPES = new Set<string>([
  'hello', 'connect.request', 'connect.incoming', 'connect.accepted', 'connect.rejected',
  'secure.handshake', 'signal.offer', 'signal.answer', 'signal.ice',
  'transport.selected', 'connection.lease.request', 'connection.lease.ack',
  'connection.lease.close', 'error',
])
const SERVER_VERSION = 'cf/0.1.0'

export class Gateway extends DurableObject<Env> {
  private readonly timing: TimingConfig
  private readonly turn: TurnConfig | null
  private readonly store: Store
  private readonly turnCredentials: TurnCredentialCache
  private readonly frameLimit: number
  private readonly attentionWebhook: AttentionWebhook | null

  /** JSON [tenantId, deviceId] -> socket; restored only from tenant-bound attachments. */
  private readonly peers = new Map<string, WebSocket>()
  private readonly links = new Map<string, Link>()
  /** Only in-flight registrations need a generation guard; refresh rechecks its SQL row. */
  private readonly credentialEpoch = new Map<string, symbol>()
  /** Bytes queued but not yet flushed per socket, standing in for `bufferedAmount`. */
  private readonly pending = new WeakMap<WebSocket, number>()

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.timing = resolveTiming(env)
    this.turn = resolveTurn(env)
    this.turnCredentials = new TurnCredentialCache(env)
    this.frameLimit = resolveFrameLimit(env)
    const attention = resolveAttentionWebhook(env)
    this.attentionWebhook = attention === null ? null : new AttentionWebhook(attention)
    // The schema statements run once per object instance. The DO is a singleton,
    // so this happens once per cold start, not per request — re-running them on
    // every access was a needless source of SQLite lock contention.
    this.store = new Store(ctx.storage)
    this.store.ensureLegacyTenant(env.DSH_SERVER_ACCOUNT, legacyMembership(env.DSH_SERVER_ACCOUNT))
    this.restoreConnections()
  }

  private peer(tenantId: string, deviceId: string): WebSocket | undefined {
    return this.peers.get(peerKey(tenantId, deviceId))
  }

  /** Rebuild only explicitly tenant-bound attachments. Legacy sockets must re-hello. */
  private restoreConnections(): void {
    for (const socket of this.ctx.getWebSockets()) {
      const attachment = (socket.deserializeAttachment() ?? {}) as Attachment
      if (attachment.state !== 'authenticated') continue
      const { tenantId, deviceId } = attachment
      if (typeof tenantId !== 'string' || typeof deviceId !== 'string' || !attachment.sessionId
        || this.store.getTenant(tenantId) === null) {
        this.closeQuietly(socket, 'AUTH_INVALID')
        continue
      }
      const device = this.store.getDevice(tenantId, deviceId)
      const key = peerKey(tenantId, deviceId)
      if (device === null || device.revoked !== 0 || device.role !== attachment.role || this.peers.has(key) || this.peers.size >= MAX_PEERS
        || [...this.peers.values()].filter(peer => (peer.deserializeAttachment() as Attachment).tenantId === tenantId).length >= MAX_TENANT_PEERS) {
        this.closeQuietly(socket, 'AUTH_INVALID')
        continue
      }
      this.peers.set(key, socket)
    }
    for (const socket of this.peers.values()) {
      const attachment = socket.deserializeAttachment() as Attachment
      const saved = attachment.link
      if (attachment.role !== 'client' || saved === undefined) continue
      const host = typeof saved.tenantId === 'string' ? this.peer(saved.tenantId, saved.host) : undefined
      const hostAttachment = host?.deserializeAttachment() as Attachment | undefined
      if (saved.tenantId !== attachment.tenantId || saved.client !== attachment.deviceId
        || saved.clientSessionId !== attachment.sessionId || hostAttachment?.tenantId !== attachment.tenantId
        || hostAttachment?.role !== 'host' || hostAttachment.sessionId !== saved.hostSessionId
        || this.links.has(saved.id) || this.links.size >= MAX_LINKS
        || [...this.links.values()].filter(link => link.tenantId === saved.tenantId).length >= MAX_TENANT_LINKS) {
        delete attachment.link
        socket.serializeAttachment(attachment)
        continue
      }
      this.links.set(saved.id, { ...saved, counters: new Map(saved.counters) })
    }
  }

  /** Attach a bounded snapshot to the client before forwarding a state transition. */
  private saveLink(link: Link): void {
    const client = this.peer(link.tenantId, link.client)
    const host = this.peer(link.tenantId, link.host)
    if (client === undefined || host === undefined) return
    const attachment = client.deserializeAttachment() as Attachment
    const hostAttachment = host.deserializeAttachment() as Attachment
    if (attachment.sessionId === undefined || hostAttachment.sessionId === undefined
      || attachment.tenantId !== link.tenantId || hostAttachment.tenantId !== link.tenantId) return
    attachment.link = { ...link, counters: [...link.counters],
      hostSessionId: hostAttachment.sessionId, clientSessionId: attachment.sessionId }
    client.serializeAttachment(attachment)
  }

  private forgetLink(link: Link): void {
    this.links.delete(link.id)
    const now = Date.now()
    for (const deviceId of [link.host, link.client]) {
      const socket = this.peer(link.tenantId, deviceId)
      if (socket?.readyState !== WebSocket.OPEN) continue
      const attachment = socket.deserializeAttachment() as Attachment
      if (attachment.state !== 'authenticated') continue
      if (attachment.link?.id === link.id) delete attachment.link
      const retained = (attachment.droppedLinks ?? []).filter(entry => entry.until > now && entry.id !== link.id)
      attachment.droppedLinks = [...retained.slice(-(RETAINED_DROPPED_LINKS_PER_SOCKET - 1)),
        { id: link.id, until: now + DROPPED_LINK_TTL_MS }]
      socket.serializeAttachment(attachment)
    }
  }

  private isDroppedLinkFrame(attachment: Attachment, frame: ControlFrame, now: number): boolean {
    if (frame.type === 'hello' || frame.type === 'ping' || frame.type === 'pong' || frame.type === 'connect.request'
      || frame.type === 'host.attention.signal') return false
    const id = frame.payload.connectionId
    return typeof id === 'string' && !this.links.has(id)
      && (attachment.droppedLinks?.some(entry => entry.id === id && entry.until > now) ?? false)
  }

  // -------------------------------------------------------------------------
  // WebSocket entry
  // -------------------------------------------------------------------------

  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Expected Upgrade: websocket', { status: 426 })
    }
    if (this.ctx.getWebSockets().length >= MAX_PEERS) {
      return new Response('Too many connections', { status: 503 })
    }

    const pair = new WebSocketPair()
    // Both ends always exist; the index access needs the assertion because
    // noUncheckedIndexedAccess treats every array read as possibly undefined.
    const client = pair[0] as unknown as WebSocket
    const server = pair[1] as unknown as WebSocket

    // Hibernation API: the DO may be evicted while sockets stay connected, so all
    // per-connection state lives in the attachment.
    this.ctx.acceptWebSocket(server)
    const now = Date.now()
    server.serializeAttachment({
      state: 'awaiting_hello', helloDeadline: now + this.timing.helloTimeoutMs,
      windowStart: now, frames: 0, bytes: 0,
    } satisfies Attachment)

    // The hello deadline is enforced by an alarm rather than setTimeout: timers
    // block hibernation and do not survive eviction. Not awaited — a storage hiccup
    // must not fail the upgrade.
    void this.scheduleAlarm()

    return new Response(null, { status: 101, webSocket: client })
  }

  override async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer): Promise<void> {
    const attachment = (ws.deserializeAttachment() ?? { state: 'awaiting_hello' }) as Attachment
    if (attachment.state === 'closing' || attachment.state === 'closed') return
    if (attachment.state === 'awaiting_hello' && attachment.helloDeadline !== undefined
      && Date.now() >= attachment.helloDeadline) {
      this.fail(ws, 'AUTH_REQUIRED')
      return
    }
    if (typeof raw !== 'string') {
      // The protocol is text-only; a binary frame is a peer bug or an attack.
      this.fail(ws, 'INVALID_MESSAGE')
      return
    }
    if (raw.length > MAX_RELAY_FRAME_BYTES) {
      this.fail(ws, 'FRAME_TOO_LARGE')
      return
    }

    // Late messages from a known retired link have their own bounded lane.
    // The combined pre-decode ceiling still applies to every frame.
    const now = Date.now()
    if (now - (attachment.windowStart ?? 0) >= FRAME_BUDGET.windowMs) {
      attachment.windowStart = now
      attachment.frames = attachment.bytes = attachment.droppedFrames = attachment.droppedBytes = 0
    }
    const frameBytes = utf8Bytes(raw)
    if (frameBytes > MAX_RELAY_FRAME_BYTES) { this.fail(ws, 'FRAME_TOO_LARGE'); return }
    const frames = attachment.frames ?? 0, bytes = attachment.bytes ?? 0
    const droppedFrames = attachment.droppedFrames ?? 0, droppedBytes = attachment.droppedBytes ?? 0
    const droppedLimit = Math.max(DROPPED_FRAME_BUDGET.frames, this.frameLimit * 2)
    if (frames + droppedFrames + 1 > this.frameLimit + droppedLimit
      || bytes + droppedBytes + frameBytes > FRAME_BUDGET.bytes + DROPPED_FRAME_BUDGET.bytes) {
      this.fail(ws, 'RATE_LIMITED'); return
    }

    let frame: ControlFrame
    try {
      frame = decodeControlFrame(raw, frameBytes)
      // Negotiation frames only. `relay` is the data plane — a live session sends them
      // continuously — so logging each one would turn a working tunnel into a log
      // firehose, and `ping`/`pong` would add nothing but noise.
      if (NEGOTIATION_FRAME_TYPES.has(frame.type)) {
        console.warn('frame in', { type: frame.type, deviceId: attachment.deviceId })
      }
    } catch (error) {
      this.fail(ws, error instanceof ProtocolError ? error.code : 'INVALID_MESSAGE')
      return
    }

    const delayed = attachment.state === 'authenticated' && this.isDroppedLinkFrame(attachment, frame, now)
    if (delayed) {
      attachment.droppedFrames = droppedFrames + 1
      attachment.droppedBytes = droppedBytes + frameBytes
      if (attachment.droppedFrames > droppedLimit || attachment.droppedBytes > DROPPED_FRAME_BUDGET.bytes) {
        this.fail(ws, 'RATE_LIMITED'); return
      }
    } else {
      attachment.frames = frames + 1
      attachment.bytes = bytes + frameBytes
      if (attachment.frames > this.frameLimit || attachment.bytes > FRAME_BUDGET.bytes) {
        this.fail(ws, 'RATE_LIMITED'); return
      }
    }
    ws.serializeAttachment(attachment)

    if (attachment.state === 'awaiting_hello') {
      await this.handleHello(ws, attachment, frame)
      return
    }

    // Authenticated. Re-validate that this socket is still the registered peer:
    // a replaced connection must not keep acting on the old identity.
    const peer = attachment.deviceId === undefined || attachment.tenantId === undefined ? undefined : this.peer(attachment.tenantId, attachment.deviceId)
    if (attachment.deviceId === undefined || attachment.tenantId === undefined || peer !== ws || this.store.getTenant(attachment.tenantId) === null) {
      this.fail(ws, 'AUTH_INVALID')
      return
    }
    const device = this.store.getDevice(attachment.tenantId, attachment.deviceId)
    if (device === null || device.revoked !== 0 || device.role !== attachment.role) {
      this.fail(ws, 'AUTH_INVALID')
      return
    }

    if (delayed) return

    try {
      this.handleAuthenticated(ws, attachment as Required<Pick<Attachment, 'tenantId' | 'deviceId' | 'role' | 'capabilities' | 'version'>> & Attachment, frame)
    } catch (error) {
      const code = error instanceof ProtocolError || error instanceof StoreError ? error.code : 'INVALID_MESSAGE'
      this.failLinkOrPeer(ws, attachment, frame, code)
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
    if (attachment.tenantId !== undefined && attachment.deviceId !== undefined && this.peer(attachment.tenantId, attachment.deviceId) === ws) {
      this.dropPeer(attachment.tenantId, attachment.deviceId, 'CONNECTION_FAILED')
    }
    // The runtime completes the close handshake on its own (compat date >= 2026-04-07).
    void code
    void reason
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
    if (attachment.tenantId !== undefined && attachment.deviceId !== undefined && this.peer(attachment.tenantId, attachment.deviceId) === ws) {
      this.dropPeer(attachment.tenantId, attachment.deviceId, 'CONNECTION_FAILED')
    } else this.closeQuietly(ws, 'CONNECTION_FAILED')
  }

  // -------------------------------------------------------------------------
  // hello
  // -------------------------------------------------------------------------

  private async handleHello(ws: WebSocket, attachment: Attachment, frame: ControlFrame): Promise<void> {
    if (frame.type !== 'hello') {
      this.fail(ws, 'AUTH_REQUIRED')
      return
    }
    let hello
    try {
      hello = parseHello(frame.payload)
    } catch {
      this.fail(ws, 'INVALID_MESSAGE')
      return
    }
    if (!hello.protocols.includes(1)) {
      this.fail(ws, 'UNSUPPORTED_VERSION')
      return
    }

    // Authenticate the access token. The digest is SHA-256 over the raw token,
    // matching the reference implementation.
    //
    // Each rejection logs why, with the device id but never the token. Without this,
    // a client reporting only "AUTH_INVALID" leaves no way to tell an unregistered
    // device from a role mismatch from an expired token — and those need completely
    // different fixes.
    const digest = await sha256Hex(hello.accessToken)
    const token = this.store.findToken(digest)
    if (token === null || token.kind !== 'access') {
      console.warn('hello rejected: token not found', { deviceId: hello.deviceId, role: hello.role, kind: token?.kind })
      this.fail(ws, 'AUTH_INVALID')
      return
    }
    if (token.expires_at <= Date.now()) {
      console.warn('hello rejected: token expired', { deviceId: hello.deviceId })
      this.fail(ws, 'TOKEN_EXPIRED')
      return
    }
    if (token.device_id !== hello.deviceId) {
      console.warn('hello rejected: token belongs to another device', {
        helloDeviceId: hello.deviceId, tokenDeviceId: token.device_id,
      })
      this.fail(ws, 'AUTH_INVALID')
      return
    }

    const tenant = this.store.getTenant(token.tenant_id)
    if (tenant === null) { this.fail(ws, 'AUTH_INVALID'); return }
    const device = this.store.getDevice(token.tenant_id, hello.deviceId)
    if (device === null) {
      console.warn('hello rejected: device not registered', { deviceId: hello.deviceId, role: hello.role })
      this.fail(ws, 'AUTH_INVALID')
      return
    }
    if (device.revoked !== 0) {
      console.warn('hello rejected: device revoked', { deviceId: hello.deviceId })
      this.fail(ws, 'DEVICE_REVOKED')
      return
    }
    if (device.role !== hello.role) {
      console.warn('hello rejected: role mismatch', {
        deviceId: hello.deviceId, helloRole: hello.role, registeredRole: device.role,
      })
      this.fail(ws, 'AUTH_INVALID')
      return
    }

    // Hashing yields: re-read the attachment so an expired/closed hello cannot win.
    const latest = (ws.deserializeAttachment() ?? {}) as Attachment
    if (latest.state !== 'awaiting_hello') return
    if (latest.helloDeadline !== undefined && Date.now() >= latest.helloDeadline) {
      this.fail(ws, 'AUTH_REQUIRED')
      return
    }

    // Match the reference: close only the predecessor with 4003. A time-based
    // heuristic cannot identify an instance and makes two clients fight to reconnect.
    const previous = this.peer(tenant.tenantId, hello.deviceId)
    if (previous === undefined && [...this.peers.values()].filter(peer => (peer.deserializeAttachment() as Attachment).tenantId === tenant.tenantId).length >= MAX_TENANT_PEERS) {
      this.fail(ws, 'RATE_LIMITED'); return
    }
    if (previous !== undefined && previous !== ws) this.disconnect(tenant.tenantId, hello.deviceId, 'CONNECTION_REPLACED')

    attachment.state = 'authenticated'
    attachment.tenantId = tenant.tenantId
    attachment.deviceId = hello.deviceId
    attachment.role = hello.role
    const negotiated = this.negotiatedCapabilities(hello.capabilities)
    attachment.capabilities = negotiated
    attachment.version = hello.clientVersion ?? device.client_version
    attachment.lastPong = Date.now()
    attachment.nextPingAt = Date.now() + this.timing.heartbeatIntervalMs
    attachment.sessionId = crypto.randomUUID()
    delete attachment.helloDeadline
    ws.serializeAttachment(attachment)

    this.peers.set(peerKey(tenant.tenantId, hello.deviceId), ws)
    this.store.touchDevice(tenant.tenantId, hello.deviceId, hello.clientVersion, hello.harnessVersion)

    const webrtcEnabled = TRANSPORT_NAMES.some(transport => transport !== 'relay' && negotiated.includes(capabilityFor(transport)))
    this.send(ws, createControlFrame('hello.ack', {
      protocol: 1,
      serverVersion: SERVER_VERSION,
      connectionSessionId: crypto.randomUUID(),
      heartbeatIntervalMs: this.timing.heartbeatIntervalMs,
      maxControlFrameBytes: MAX_CONTROL_FRAME_BYTES,
      maxRelayFrameBytes: MAX_RELAY_FRAME_BYTES,
      capabilities: attachment.capabilities,
      webrtcEnabled,
      webrtcFallbackTimeoutMs: this.timing.webrtcFallbackTimeoutMs
        ?? (webrtcEnabled && !this.turnEnabled ? DIRECT_ONLY_FALLBACK_MS : WEBRTC_FALLBACK_TIMEOUT_MS),
    }))

    void this.scheduleAlarm()
  }

  private negotiatedCapabilities(offered: readonly string[]): string[] {
    return offered.filter(capability => this.turnEnabled || capability !== 'transport.turn')
  }

  private get turnEnabled(): boolean { return this.turn !== null }

  // -------------------------------------------------------------------------
  // authenticated frames
  // -------------------------------------------------------------------------

  private handleAuthenticated(
    ws: WebSocket,
    attachment: Attachment & { tenantId: string; deviceId: string; role: 'host' | 'client'; capabilities: string[]; version: string },
    frame: ControlFrame,
  ): void {
    if (frame.type === 'hello') throw new ProtocolError('INVALID_MESSAGE')

    if (frame.type === 'ping') {
      const { nonce } = parsePingPong(frame.payload)
      this.send(ws, createControlFrame('pong', { nonce }))
      return
    }
    if (frame.type === 'pong') {
      const { nonce } = parsePingPong(frame.payload)
      const pending = outstandingNonces(attachment)
      const index = pending.indexOf(nonce)
      if (index >= 0) {
        attachment.lastPong = Date.now()
        attachment.pendingNonces = pending.slice(index + 1)
        delete attachment.nonce
        ws.serializeAttachment(attachment)
      }
      return
    }

    if (frame.type === 'host.attention.signal') { this.handleAttention(ws, attachment, frame); return }
    if (frame.type === 'connect.request') { this.handleConnectRequest(ws, attachment, frame); return }

    // `connect.accepted` / `connect.rejected` answer a specific connection and carry
    // only `connectionId` — unlike every other link frame they have no
    // `targetDeviceId`, because the recipient is implied by who was asked. Handling
    // them before `parseTarget` is required, not a shortcut.
    if (frame.type === 'connect.accepted' || frame.type === 'connect.rejected') {
      this.handleConnectAnswer(attachment, frame)
      return
    }

    // Everything below is scoped to one existing link.
    const target = parseTarget(frame.payload)
    const link = this.links.get(target.connectionId)
    if (link === undefined || link.tenantId !== attachment.tenantId) throw new ProtocolError('CONNECTION_NOT_FOUND')
    if (attachment.deviceId !== link.host && attachment.deviceId !== link.client) {
      throw new ProtocolError('CONNECTION_NOT_FOUND')
    }
    const otherId = attachment.deviceId === link.host ? link.client : link.host
    const other = this.peer(link.tenantId, otherId)
    if (other === undefined) throw new ProtocolError('CONNECTION_FAILED')
    if (target.targetDeviceId !== otherId) throw new ProtocolError('INVALID_MESSAGE')

    if (link.stage === 'pending') throw new ProtocolError('CONNECTION_NOT_FOUND')

    if (frame.type === 'signal.offer' || frame.type === 'signal.answer' || frame.type === 'signal.ice') {
      this.forwardSignal(link, attachment, other, frame)
      return
    }
    if (frame.type === 'transport.selected') {
      this.forwardTransportSelected(link, attachment, other, frame)
      return
    }
    if (frame.type === 'secure.handshake') {
      const { step } = parseSecureHandshake(frame.payload)
      if (step === 1 && attachment.deviceId === link.client && link.stage === 'accepted') {
        link.stage = 'handshake'
        console.warn('link stage', { linkId: link.id, stage: link.stage })
      } else if (step === 2 && attachment.deviceId === link.host && link.stage === 'handshake') {
        link.stage = 'ready'
        console.warn('link stage', { linkId: link.id, stage: link.stage })
      } else {
        console.warn('handshake rejected', {
          linkId: link.id, step, stage: link.stage,
          from: attachment.deviceId === link.client ? 'client' : 'host',
        })
        throw new ProtocolError('INVALID_MESSAGE')
      }
      this.saveLink(link)
      this.send(other, frame)
      return
    }
    if (frame.type === 'relay') {
      const { counter } = parseRelay(frame.payload)
      if (link.stage !== 'ready') throw new ProtocolError('INVALID_MESSAGE')
      const last = link.counters.get(attachment.deviceId) ?? -1
      // Reject a rewound or replayed counter: the clients rely on this ordering.
      if (counter <= last) throw new ProtocolError('INVALID_MESSAGE')
      link.counters.set(attachment.deviceId, counter)
      this.saveLink(link)
      this.send(other, frame)
      return
    }
    if (frame.type === 'connection.lease.request' || frame.type === 'connection.lease.ack' || frame.type === 'connection.lease.close') {
      this.send(other, frame)
      return
    }
    throw new ProtocolError('INVALID_MESSAGE')
  }

  private handleAttention(
    ws: WebSocket,
    attachment: Attachment & { tenantId: string; deviceId: string; role: 'host' | 'client'; capabilities: string[] },
    frame: ControlFrame,
  ): void {
    if (attachment.role !== 'host') throw new ProtocolError('MEMBERSHIP_REQUIRED')
    if (!attachment.capabilities.includes(ATTENTION_SIGNAL_CAPABILITY)) throw new ProtocolError('CAPABILITY_NOT_SUPPORTED')
    const { digest } = parseAttentionSignal(frame.payload)
    const previous = attachment.attention
    if (previous !== undefined && previous.digest.revision >= digest.revision) return
    const now = Date.now()
    const tokens = previous === undefined ? ATTENTION_BURST
      : Math.min(ATTENTION_BURST, previous.tokens + Math.max(0, now - previous.lastRefillAt) / 1000)
    const clear = digest.urgentKind === 'clear'
    const priority = digest.urgency === 'critical' || clear
    const deliver = tokens >= 1 || priority
    const state = { digest, tokens: deliver ? Math.max(0, tokens - 1) : tokens, lastRefillAt: now,
      alertActive: previous?.alertActive ?? false }
    attachment.attention = state
    ws.serializeAttachment(attachment)
    if (!deliver || this.attentionWebhook === null || (clear ? !state.alertActive : digest.urgency === 'silent')) return
    const name = this.store.getDevice(attachment.tenantId, attachment.deviceId)?.name
    if (name === undefined) return
    const delivery = this.attentionWebhook.notify(attachment.tenantId, attachment.deviceId, name, digest)
    if (delivery === undefined) return
    // Track a started alert in the socket snapshot, not in a cross-tenant map.
    state.alertActive = !clear
    ws.serializeAttachment(attachment)
    this.ctx.waitUntil(delivery.then(() => undefined))
  }

  private attentionFields(tenantId: string, deviceId: string): { attentionDigest?: AttentionDigest } {
    const socket = this.peer(tenantId, deviceId)
    if (socket?.readyState !== WebSocket.OPEN) return {}
    const attachment = socket.deserializeAttachment() as Attachment
    return attachment.role === 'host' && attachment.attention !== undefined ? { attentionDigest: attachment.attention.digest } : {}
  }

  /**
   * Host's answer to a connect.request.
   *
   * Only the host may answer, and only while the link is still pending — otherwise
   * a client could accept its own request, or a stale answer could revive a link the
   * server already dropped.
   */
  private handleConnectAnswer(
    attachment: Attachment & { tenantId: string; deviceId: string; role: 'host' | 'client' },
    frame: ControlFrame,
  ): void {
    const connectionId = frame.payload.connectionId
    if (typeof connectionId !== 'string' || connectionId === '') throw new ProtocolError('INVALID_MESSAGE')
    const link = this.links.get(connectionId)
    if (link === undefined || link.tenantId !== attachment.tenantId) throw new ProtocolError('CONNECTION_NOT_FOUND')
    if (attachment.deviceId !== link.host) throw new ProtocolError('INVALID_MESSAGE')
    if (link.stage !== 'pending') throw new ProtocolError('INVALID_MESSAGE')

    const clientSocket = this.peer(link.tenantId, link.client)
    if (frame.type === 'connect.rejected') {
      this.forgetLink(link)
      if (clientSocket !== undefined) this.send(clientSocket, frame)
      return
    }
    link.stage = 'accepted'
    this.saveLink(link)
    console.warn('link stage', { linkId: link.id, stage: link.stage, transports: link.preferredTransports,
      elapsedMs: Date.now() - link.created })
    // Current clients start independent direct/TURN attempts only when the
    // Gateway advertises parallelConnections. This port has one control
    // socket per client; never forward a host-supplied negotiation hint.
    if (clientSocket !== undefined) this.send(clientSocket, createControlFrame('connect.accepted', { connectionId }))
    // Both endpoints are now authorized. Mint in parallel, before the client
    // creates its offer, so the Host's later lookup does not add another mint
    // round trip. Do not await this or gate signaling/hibernation on a timer.
    if (link.preferredTransports.some(transport => transport !== 'relay') && this.turnEnabled
      && this.turnLink(link.tenantId, link.client, link.id) === link) {
      this.ctx.waitUntil(Promise.all([
        this.turnCredentials.get(peerKey(link.tenantId, link.client)), this.turnCredentials.get(peerKey(link.tenantId, link.host)),
      ]).then(() => undefined))
    }
  }

  private handleConnectRequest(
    ws: WebSocket,
    attachment: Attachment & { tenantId: string; deviceId: string; role: 'host' | 'client'; capabilities: string[]; version: string },
    frame: ControlFrame,
  ): void {
    if (attachment.role !== 'client') throw new ProtocolError('MEMBERSHIP_REQUIRED')
    const request = parseConnectRequest(frame.payload)

    const hostSocket = this.peer(attachment.tenantId, request.hostDeviceId)
    const hostDevice = this.store.getDevice(attachment.tenantId, request.hostDeviceId)
    if (hostSocket?.readyState !== WebSocket.OPEN || hostDevice === null || hostDevice.role !== 'host' || hostDevice.revoked !== 0) {
      this.send(ws, createControlFrame('error', { code: 'HOST_OFFLINE', message: 'Host is offline.', retryable: true }))
      return
    }
    const hostAttachment = (hostSocket.deserializeAttachment() ?? {}) as Attachment
    if (Date.now() - (hostAttachment.lastPong ?? 0) > this.timing.heartbeatDisconnectMs) {
      this.dropPeer(attachment.tenantId, request.hostDeviceId, 'CONNECTION_FAILED')
      this.send(ws, createControlFrame('error', { code: 'HOST_OFFLINE', message: 'Host is offline.', retryable: true }))
      return
    }
    const hostCapabilities = hostAttachment.capabilities ?? []

    // Relay is the floor: without it there is no data path at all.
    if (!request.preferredTransports.includes('relay')
      || !attachment.capabilities.includes(capabilityFor('relay'))
      || !hostCapabilities.includes(capabilityFor('relay'))) {
      throw new ProtocolError('CAPABILITY_NOT_SUPPORTED')
    }

    // Coordinate only transports both peers actually advertised, so a Host never
    // sees a transport the server did not offer it.
    const preferredTransports = request.preferredTransports.filter(transport =>
      attachment.capabilities.includes(capabilityFor(transport))
      && hostCapabilities.includes(capabilityFor(transport)))
    if (preferredTransports.length === 0) throw new ProtocolError('CAPABILITY_NOT_SUPPORTED')

    // One link per client. For an *old* Host, one link per Host as well — those builds
    // cannot track more than one peer, so a second client would corrupt its state.
    //
    // `DSH_SERVER_ALLOW_CONCURRENT_HOSTS=1` lifts the per-Host limit regardless of
    // version. The gate exists for Hosts that predate concurrent-client support; an
    // operator who knows their Hosts are newer (or who is running a prerelease whose
    // version string sorts below the threshold) can turn it off instead of being stuck
    // with one device at a time.
    const hostVersion = hostAttachment.version ?? hostDevice.client_version
    const concurrentAllowed = this.env.DSH_SERVER_ALLOW_CONCURRENT_HOSTS === '1' || modernHost(hostVersion)
    const replaced: Link[] = []
    let globalSurvivors = 0, tenantSurvivors = 0
    for (const old of this.links.values()) {
      if (old.tenantId === attachment.tenantId && (old.client === attachment.deviceId || (old.host === request.hostDeviceId && !concurrentAllowed))) {
        replaced.push(old)
      } else {
        globalSurvivors++
        if (old.tenantId === attachment.tenantId) tenantSurvivors++
      }
    }
    if (globalSurvivors >= MAX_LINKS || tenantSurvivors >= MAX_TENANT_LINKS) throw new ProtocolError('RATE_LIMITED')
    for (const old of replaced) {
      console.warn('dropping link for a new connection', {
        linkId: old.id, host: old.host, client: old.client,
        reason: old.client === attachment.deviceId ? 'same client' : 'legacy host, one link only',
        hostVersion,
      })
      this.dropLink(old, 'CONNECTION_REPLACED')
    }

    const link: Link = {
      tenantId: attachment.tenantId,
      id: crypto.randomUUID(),
      host: request.hostDeviceId,
      client: attachment.deviceId,
      stage: 'pending',
      created: Date.now(),
      counters: new Map(),
      preferredTransports,
      iceCandidates: 0,
    }
    this.links.set(link.id, link)
    this.saveLink(link)
    void this.scheduleAlarm()

    this.send(hostSocket, createControlFrame('connect.incoming', {
      connectionId: link.id,
      clientDeviceId: attachment.deviceId,
      clientIdentityKey: this.store.getDevice(attachment.tenantId, attachment.deviceId)?.identity_key,
      authorization: 'account',
      preferredTransports: link.preferredTransports,
    }))
  }

  /**
   * Forward WebRTC signaling only while the link is still being established and
   * only for a negotiated non-relay transport. A relay-only link has no data plane
   * to coordinate, and a Host treats unsolicited signaling as a protocol
   * violation, so such frames are dropped for the client to time out and fall back.
   */
  /**
   * Forward the initiator's transport choice, gated exactly as the reference does.
   *
   * Three behaviours here are compatibility, not strictness:
   *
   * - Only the Client (initiator) may select. A Host may also announce its own choice
   *   once its data channel opens; clients ignore that, so dropping it here keeps the
   *   link alive instead of failing the handshake.
   * - `lan` degrades to `p2p` when the link never negotiated `transport.lan` (older
   *   peers). Without the downgrade an old client's `lan` would be refused outright.
   * - A `relay` selection is not sent to a Host older than the concurrency change,
   *   because that Host does not understand it and would treat it as a protocol error.
   */
  private forwardTransportSelected(
    link: Link,
    sender: Attachment & { tenantId: string; deviceId: string },
    other: WebSocket,
    frame: ControlFrame,
  ): void {
    if (sender.deviceId !== link.client) {
      // The reference documents this as compatibility: a Host announcing its own choice
      // after its data channel opens is ignored by clients, so dropping it here keeps the
      // link alive. Logged because a silently dropped selection looks like a stalled
      // handshake from the outside.
      console.warn('dropped transport.selected from the host', { linkId: link.id, stage: link.stage })
      return
    }
    if (link.stage !== 'accepted' && link.stage !== 'handshake') {
      console.warn('transport.selected outside the negotiating window', { linkId: link.id, stage: link.stage })
      throw new ProtocolError('INVALID_MESSAGE')
    }
    const { transport } = parseTransportSelected(frame.payload)
    const selected: TransportName = transport === 'lan'
      && !link.preferredTransports.includes('lan')
      && link.preferredTransports.includes('p2p')
      ? 'p2p'
      : transport
    if (!link.preferredTransports.includes(selected)) throw new ProtocolError('CAPABILITY_NOT_SUPPORTED')
    const otherAttachment = (other.deserializeAttachment() ?? {}) as Attachment
    if (selected === 'relay' && !modernHost(otherAttachment.version ?? '')) return
    this.send(other, selected === transport
      ? frame
      : createControlFrame('transport.selected', { ...frame.payload, transport: selected }))
  }

  private forwardSignal(
    link: Link, sender: Attachment & { tenantId: string; deviceId: string }, other: WebSocket, frame: ControlFrame,
  ): void {
    if (link.stage === 'ready') {
      console.warn('dropped signaling after the link became ready', { linkId: link.id, type: frame.type })
      return
    }
    if (!link.preferredTransports.some(transport => transport !== 'relay')) {
      console.warn('dropped signaling on a relay-only link', { linkId: link.id, type: frame.type })
      return
    }

    if (frame.type === 'signal.offer') {
      if (sender.deviceId !== link.client) throw new ProtocolError('INVALID_MESSAGE')
    } else if (frame.type === 'signal.answer') {
      if (sender.deviceId !== link.host) throw new ProtocolError('INVALID_MESSAGE')
    } else {
      if (++link.iceCandidates > MAX_ICE_CANDIDATES_PER_CONNECTION) throw new ProtocolError('INVALID_MESSAGE')
      this.saveLink(link)
    }
    this.send(other, frame)
  }

  // -------------------------------------------------------------------------
  // alarms: heartbeat + link cleanup. One chain drives everything.
  // -------------------------------------------------------------------------

  override async alarm(): Promise<void> {
    const now = Date.now()
    const { heartbeatDisconnectMs, heartbeatIntervalMs } = this.timing
    for (const socket of this.ctx.getWebSockets()) {
      const attachment = (socket.deserializeAttachment() ?? {}) as Attachment
      if (attachment.state === 'awaiting_hello' && (attachment.helloDeadline ?? 0) <= now) {
        this.fail(socket, 'AUTH_REQUIRED')
      }
    }
    for (const socket of this.peers.values()) {
      const attachment = (socket.deserializeAttachment() ?? {}) as Attachment
      if (!attachment.tenantId || !attachment.deviceId || this.store.getTenant(attachment.tenantId) === null) {
        this.fail(socket, 'AUTH_INVALID'); continue
      }
      if (now - (attachment.lastPong ?? 0) > heartbeatDisconnectMs) {
        this.dropPeer(attachment.tenantId, attachment.deviceId, 'CONNECTION_FAILED')
        continue
      }
      if (now < (attachment.nextPingAt ?? 0)) continue
      const nonce = crypto.randomUUID()
      attachment.pendingNonces = [...outstandingNonces(attachment).slice(-1), nonce]
      delete attachment.nonce
      attachment.nextPingAt = now + heartbeatIntervalMs
      socket.serializeAttachment(attachment)
      this.send(socket, createControlFrame('ping', { nonce }))
    }
    for (const link of [...this.links.values()]) {
      if (link.stage !== 'ready' && now - link.created >= LINK_PENDING_TIMEOUT_MS) {
        this.dropLink(link, 'CONNECTION_FAILED')
      }
    }
    await this.scheduleAlarm()
  }

  /** Serialize scheduling decisions; new arrivals must never postpone older deadlines. */
  private alarmScheduling: Promise<void> = Promise.resolve()

  private scheduleAlarm(): Promise<void> {
    const scheduled = this.alarmScheduling.then(async () => {
      const now = Date.now()
      let next = Number.POSITIVE_INFINITY
      for (const socket of this.ctx.getWebSockets()) {
        const attachment = (socket.deserializeAttachment() ?? {}) as Attachment
        if (attachment.state === 'awaiting_hello') {
          next = Math.min(next, attachment.helloDeadline ?? now)
        } else if (attachment.state === 'authenticated') {
          next = Math.min(next, attachment.nextPingAt ?? now + this.timing.heartbeatIntervalMs)
        }
      }
      for (const link of this.links.values()) {
        if (link.stage !== 'ready') next = Math.min(next, link.created + LINK_PENDING_TIMEOUT_MS)
      }
      if (!Number.isFinite(next)) return
      const current = await this.ctx.storage.getAlarm()
      const target = Math.max(now + 1, next)
      if (current === null || current <= now || target < current) {
        await this.ctx.storage.setAlarm(target)
      }
    })
    this.alarmScheduling = scheduled.catch(() => { /* next event retries scheduling */ })
    return this.alarmScheduling
  }

  // -------------------------------------------------------------------------
  // teardown helpers
  // -------------------------------------------------------------------------

  private dropPeer(tenantId: string, deviceId: string, code: string): void {
    const socket = this.peer(tenantId, deviceId)
    for (const link of [...this.links.values()]) {
      if (link.tenantId === tenantId && (link.host === deviceId || link.client === deviceId)) this.dropLink(link, code)
    }
    this.peers.delete(peerKey(tenantId, deviceId))
    if (socket !== undefined) this.closeQuietly(socket, code)
  }

  private disconnect(tenantId: string, deviceId: string, code: string): void { this.dropPeer(tenantId, deviceId, code) }

  private dropLink(link: Link, code: string): void {
    this.forgetLink(link)
    for (const id of [link.host, link.client]) {
      const socket = this.peer(link.tenantId, id)
      if (socket === undefined) continue
      const attachment = (socket.deserializeAttachment() ?? {}) as Attachment
      // Old hosts predate the connection-scoped error frame; only send it to
      // clients and modern hosts.
      if (attachment.role === 'client' || modernHost(attachment.version ?? '')) {
        this.send(socket, createControlFrame('error', { code, message: code, connectionId: link.id, retryable: true }))
      }
    }
  }

  private fail(ws: WebSocket, code: string): void {
    const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
    if (attachment.tenantId !== undefined && attachment.deviceId !== undefined && this.peer(attachment.tenantId, attachment.deviceId) === ws) {
      for (const link of [...this.links.values()]) {
        if (link.tenantId === attachment.tenantId && (link.host === attachment.deviceId || link.client === attachment.deviceId)) this.dropLink(link, code)
      }
      this.peers.delete(peerKey(attachment.tenantId, attachment.deviceId))
    }
    this.closeQuietly(ws, code, createControlFrame('error', { code, message: code, retryable: false }))
  }

  /**
   * A connection-scoped failure must not take down the host's other clients: if
   * the frame names a link this peer participates in, drop just that link.
   */
  private failLinkOrPeer(ws: WebSocket, attachment: Attachment, frame: ControlFrame, code: string): void {
    const connectionId = (frame.payload as { connectionId?: unknown }).connectionId
    if (typeof connectionId === 'string' && code !== 'RATE_LIMITED') {
      const link = this.links.get(connectionId)
      if (link !== undefined && link.tenantId === attachment.tenantId && (link.host === attachment.deviceId || link.client === attachment.deviceId)) {
        this.dropLink(link, code)
        return
      }
      this.send(ws, createControlFrame('error', { code, message: code, connectionId, retryable: false }))
      return
    }
    this.fail(ws, code)
  }

  /**
   * Close a socket, choosing the code by reason.
   *
   * The code is not cosmetic: 4003 means "another instance took over this identity",
   * and the client stops reconnecting on it — correct, because reconnecting would just
   * fight the newer instance. Every other reason is a failure the client should retry,
   * so it gets 4001. Sending 4001 for a replacement would put two instances in a
   * reconnect loop against each other.
   */
  private closeQuietly(ws: WebSocket, code: string, frame?: ControlFrame): void {
    try {
      const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
      attachment.state = 'closing'
      delete attachment.link
      ws.serializeAttachment(attachment)
      if (frame !== undefined) this.send(ws, frame)
      const closeCode = code === 'CONNECTION_REPLACED' ? CLOSE_CODE_REPLACED : CONNECTION_FAILED_CLOSE_CODE
      ws.close(closeCode, code)
    } catch {
      // Already closing; the runtime reaps it.
    }
  }

  /** Send with a bounded in-flight budget, standing in for `bufferedAmount`. */
  private send(ws: WebSocket, frame: ControlFrame): void {
    if (ws.readyState !== WebSocket.OPEN) return
    const payload = encodeFrame(frame)
    const queued = this.pending.get(ws) ?? 0
    if (queued + payload.length > MAX_BUFFERED_BYTES) {
      const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
      if (attachment.tenantId !== undefined && attachment.deviceId !== undefined && this.peer(attachment.tenantId, attachment.deviceId) === ws) {
        this.dropPeer(attachment.tenantId, attachment.deviceId, 'SLOW_CONSUMER')
      }
      return
    }
    try {
      ws.send(payload)
      this.pending.set(ws, queued + payload.length)
      // Reset once the write is observed as flushed. Workers has no completion
      // callback per send, so the budget decays on a short timer instead.
      setTimeout(() => {
        const remaining = Math.max(0, (this.pending.get(ws) ?? payload.length) - payload.length)
        this.pending.set(ws, remaining)
      }, 100)
    } catch {
      const attachment = (ws.deserializeAttachment() ?? {}) as Attachment
      if (attachment.tenantId !== undefined && attachment.deviceId !== undefined && this.peer(attachment.tenantId, attachment.deviceId) === ws) {
        this.dropPeer(attachment.tenantId, attachment.deviceId, 'CONNECTION_FAILED')
      }
    }
  }

  // -------------------------------------------------------------------------
  // RPC surface for the Worker (HTTP API lives outside, state lives here)
  // -------------------------------------------------------------------------

  /** Register a device and atomically replace its credential pair. */
  async registerDevice(tenantId: string, input: {
    deviceId: string; role: 'host' | 'client'; name: string; platform: string
    identityKey: string; clientVersion: string; harnessVersion?: string
  }, claimAccessToken?: string): Promise<Result<DeviceCredentials>> {
    const key = peerKey(tenantId, input.deviceId)
    let epoch: symbol | undefined
    try {
      if (this.store.getTenant(tenantId) === null) return err('AUTH_INVALID', 401)
      epoch = Symbol()
      this.credentialEpoch.set(key, epoch)
      const pair = { accessToken: randomToken(), refreshToken: randomToken() }
      const [digests, claimDigest] = await Promise.all([
        this.pairDigests(pair),
        claimAccessToken === undefined ? undefined : sha256Hex(claimAccessToken),
      ])
      if (this.credentialEpoch.get(key) !== epoch) return err('AUTH_INVALID', 401)
      const now = Date.now(), accessExpiresAt = now + LIMITS.accessTokenMs, refreshExpiresAt = now + LIMITS.refreshTokenMs
      // Recheck the source after all asynchronous work. The write below is
      // synchronous, so a revoke/refresh cannot race this authorization.
      if (claimDigest !== undefined) {
        const source = this.authenticateDigest(claimDigest)
        if (!source.ok) return source
        if (source.value.tenantId !== tenantId) return err('AUTH_INVALID', 401)
        if (source.value.deviceId === input.deviceId || source.value.role === input.role
          || source.value.identityKey === input.identityKey) return err('INVALID_MESSAGE', 409)
      }
      const { created } = this.store.registerWithTokens(tenantId, {
        device_id: input.deviceId, role: input.role, name: input.name, platform: input.platform,
        identity_key: input.identityKey, client_version: input.clientVersion, harness_version: input.harnessVersion ?? null,
      }, { ...digests, accessExpiresAt, refreshExpiresAt }, claimDigest === undefined)
      if (!created) this.dropPeer(tenantId, input.deviceId, 'AUTH_INVALID')
      this.turnCredentials.forget(key)
      return ok({ ...pair, accessTokenExpiresAt: accessExpiresAt, refreshTokenExpiresAt: refreshExpiresAt })
    } catch (error) { return fromThrown(error) }
    finally { if (epoch !== undefined && this.credentialEpoch.get(key) === epoch) this.credentialEpoch.delete(key) }
  }

  private async pairDigests(pair: Pick<DeviceCredentials, 'accessToken' | 'refreshToken'>) {
    const [accessDigest, refreshDigest] = await Promise.all([sha256Hex(pair.accessToken), sha256Hex(pair.refreshToken)])
    return { accessDigest, refreshDigest }
  }

  private checkedRefresh(digest: string, deviceId: string): TokenRow {
    const row = this.store.findToken(digest)
    if (row === null || row.kind !== 'refresh' || row.device_id !== deviceId
      || this.store.getTenant(row.tenant_id) === null) throw new StoreError('AUTH_INVALID', 401)
    const device = this.store.getDevice(row.tenant_id, deviceId)
    if (device === null) throw new StoreError('AUTH_INVALID', 401)
    if (device.revoked !== 0) throw new StoreError('DEVICE_REVOKED', 403)
    if (row.expires_at <= Date.now()) throw new StoreError('TOKEN_EXPIRED', 401)
    return row
  }

  /** Rotate once; a lost response can be recovered while its immediate successor is unused. */
  async refreshToken(deviceId: string, refreshToken: string): Promise<Result<DeviceCredentials>> {
    try {
      const digest = await sha256Hex(refreshToken)
      const first = this.checkedRefresh(digest, deviceId)
      if (first.used !== 0) return await this.recoverRefresh(digest, refreshToken, first)
      const tenantId = first.tenant_id, nonce = randomToken()
      const pair = await deriveRefreshSuccessor(refreshToken, tenantId, deviceId, nonce)
      const digests = await this.pairDigests(pair)
      // Crypto yields: revalidate the current token, tenant and device before any
      // write. If a concurrent request already committed, return its exact pair.
      const current = this.checkedRefresh(digest, deviceId)
      if (current.tenant_id !== tenantId) return err('AUTH_INVALID', 401)
      if (current.used !== 0) return await this.recoverRefresh(digest, refreshToken, current)
      const now = Date.now(), accessExpiresAt = now + LIMITS.accessTokenMs, refreshExpiresAt = now + LIMITS.refreshTokenMs
      this.store.rotateRefresh(digest, tenantId, deviceId, nonce, { ...digests, accessExpiresAt, refreshExpiresAt })
      return ok({ ...pair, accessTokenExpiresAt: accessExpiresAt, refreshTokenExpiresAt: refreshExpiresAt })
    } catch (error) { return fromThrown(error) }
  }

  private async recoverRefresh(digest: string, bearer: string, row: TokenRow): Promise<Result<DeviceCredentials>> {
    const { tenant_id: tenantId, device_id: deviceId, recovery_nonce: nonce,
      recovery_access_expires_at: accessExpiresAt, recovery_refresh_expires_at: refreshExpiresAt } = row
    // Pre-upgrade tombstones cannot recover a lost response. Reject without revoking.
    if (typeof nonce !== 'string' || typeof accessExpiresAt !== 'number' || typeof refreshExpiresAt !== 'number') return err('AUTH_INVALID', 401)
    const pair = await deriveRefreshSuccessor(bearer, tenantId, deviceId, nonce)
    const { accessDigest, refreshDigest } = await this.pairDigests(pair)
    const current = this.checkedRefresh(digest, deviceId)
    if (current.tenant_id !== tenantId || current.used === 0 || current.recovery_nonce !== nonce
      || current.recovery_access_expires_at !== accessExpiresAt || current.recovery_refresh_expires_at !== refreshExpiresAt) return err('AUTH_INVALID', 401)
    const next = this.store.findToken(refreshDigest)
    if (next === null || next.tenant_id !== tenantId || next.device_id !== deviceId || next.kind !== 'refresh'
      || next.expires_at !== refreshExpiresAt) return err('INTERNAL_ERROR', 503)
    if (next.used !== 0) return err('AUTH_INVALID', 401)
    if (next.expires_at <= Date.now()) return err('TOKEN_EXPIRED', 401)
    const access = this.store.findToken(accessDigest)
    if (access === null ? accessExpiresAt > Date.now() : access.tenant_id !== tenantId
      || access.device_id !== deviceId || access.kind !== 'access' || access.expires_at !== accessExpiresAt) return err('INTERNAL_ERROR', 503)
    return ok({ ...pair, accessTokenExpiresAt: accessExpiresAt, refreshTokenExpiresAt: refreshExpiresAt })
  }

  /** Synchronous so authorization can be checked again after an upstream await. */
  private authenticateDigest(digest: string): Result<{
    tenantId: string; account: string; membershipId: string
    deviceId: string; role: 'host' | 'client'; name: string; platform: string
    identityKey: string; clientVersion: string; harnessVersion: string | null
    revoked: boolean; lastSeenAt: number; online: boolean; attentionDigest?: AttentionDigest
  }> {
    const record = this.store.findToken(digest)
    if (record === null || record.kind !== 'access') return err('AUTH_INVALID', 401)
    if (record.expires_at <= Date.now()) return err('TOKEN_EXPIRED', 401)
    const tenant = this.store.getTenant(record.tenant_id)
    if (tenant === null) return err('AUTH_INVALID', 401)
    const device = this.store.getDevice(record.tenant_id, record.device_id)
    if (device === null) return err('DEVICE_NOT_FOUND', 404)
    if (device.revoked !== 0) return err('DEVICE_REVOKED', 403)
    return ok({
      tenantId: tenant.tenantId, account: tenant.account, membershipId: tenant.membershipId,
      deviceId: device.device_id, role: device.role, name: device.name, platform: device.platform,
      identityKey: device.identity_key, clientVersion: device.client_version,
      harnessVersion: device.harness_version, revoked: false, lastSeenAt: device.last_seen_at,
      online: this.peers.has(peerKey(tenant.tenantId, device.device_id)),
      ...this.attentionFields(tenant.tenantId, device.device_id),
    })
  }

  /** Validate a device access token and return presence in the same DO hop. */
  async authenticateDevice(accessToken: string) {
    try { return this.authenticateDigest(await sha256Hex(accessToken)) }
    catch (error) { return fromThrown(error) }
  }

  /** The mandatory peer/pinned-key lookup, with fresh auth in a single DO RPC. */
  async getAuthorizedPeer(accessToken: string, targetId: string) {
    try {
      const source = this.authenticateDigest(await sha256Hex(accessToken))
      if (!source.ok) return source
      const target = this.deviceSummary(source.value.tenantId, targetId)
      if (target === null) return err('DEVICE_NOT_FOUND', 404)
      if (source.value.role === target.role) return err('MEMBERSHIP_REQUIRED', 403)
      return ok(target)
    } catch (error) { return fromThrown(error) }
  }

  /** Keep auth, active-link checks and credential reuse inside one DO hop. */
  async getIceServers(accessToken: string, connectionId: string): Promise<Result<IceServer[]>> {
    try {
      const digest = await sha256Hex(accessToken)
      const source = this.authenticateDigest(digest)
      if (!source.ok) return source
      const link = this.turnLink(source.value.tenantId, source.value.deviceId, connectionId)
      if (link === undefined) return err('CONNECTION_NOT_FOUND', 404)
      const servers = await this.turnCredentials.get(peerKey(source.value.tenantId, source.value.deviceId))
      // Minting yields. A revoke, refresh, close, replacement or deadline may
      // have invalidated the caller meanwhile. No further await after this check.
      const current = this.authenticateDigest(digest)
      if (!current.ok) return current
      if (this.turnLink(current.value.tenantId, current.value.deviceId, connectionId) !== link) return err('CONNECTION_NOT_FOUND', 404)
      return ok(servers ?? [])
    } catch (error) { return fromThrown(error) }
  }

  /**
   * All active devices.
   *
   * `identityKey` is included here and filtered per endpoint by the Worker: the
   * single-peer response needs it (the client validates and pins it), the list
   * response must not carry it.
   */
  async listDevices(tenantId: string): Promise<Array<{
    tenantId: string; membershipId: string
    deviceId: string; role: string; name: string; platform: string; clientVersion: string
    identityKey: string; harnessVersion: string | null; lastSeenAt: number; online: boolean; attentionDigest?: AttentionDigest
  }>> {
    const principal = this.store.getTenant(tenantId)
    if (principal === null) return []
    return this.store.listDevices(tenantId).map(device => ({
      tenantId, membershipId: principal.membershipId,
      deviceId: device.device_id,
      role: device.role,
      name: device.name,
      platform: device.platform,
      clientVersion: device.client_version,
      identityKey: device.identity_key,
      harnessVersion: device.harness_version,
      lastSeenAt: device.last_seen_at,
      online: this.peers.has(peerKey(tenantId, device.device_id)),
      ...this.attentionFields(tenantId, device.device_id),
    }))
  }

  async getDevice(tenantId: string, deviceId: string) { return this.deviceSummary(tenantId, deviceId) }

  private deviceSummary(tenantId: string, deviceId: string) {
    const principal = this.store.getTenant(tenantId)
    if (principal === null) return null
    const device = this.store.getDevice(tenantId, deviceId)
    if (device === null || device.revoked !== 0) return null
    return {
      tenantId, membershipId: principal.membershipId,
      deviceId: device.device_id, role: device.role, name: device.name, platform: device.platform,
      identityKey: device.identity_key, clientVersion: device.client_version,
      harnessVersion: device.harness_version, lastSeenAt: device.last_seen_at,
      online: this.peers.has(peerKey(tenantId, device.device_id)),
      ...this.attentionFields(tenantId, device.device_id),
    }
  }

  async revokeDevice(tenantId: string, deviceId: string): Promise<void> {
    if (this.store.getTenant(tenantId) === null) return
    this.store.revokeDevice(tenantId, deviceId)
    const key = peerKey(tenantId, deviceId)
    this.credentialEpoch.delete(key)
    this.turnCredentials.forget(key)
    this.dropPeer(tenantId, deviceId, 'AUTH_INVALID')
  }

  /** Device authority can only rename a Host from its own tenant. */
  async renameDeviceAuthorized(authority: { kind: 'session'; tenantId: string } | { kind: 'device'; accessToken: string },
    targetId: string, name: string): Promise<Result<{ name: string }>> {
    try {
      let tenantId: string
      if (authority.kind === 'device') {
        const source = this.authenticateDigest(await sha256Hex(authority.accessToken))
        if (!source.ok) return source
        if (source.value.role !== 'client') return err('MEMBERSHIP_REQUIRED', 403)
        tenantId = source.value.tenantId
      } else {
        tenantId = authority.tenantId
        if (this.store.getTenant(tenantId) === null) return err('ACCOUNT_AUTH_REQUIRED', 401)
      }
      const target = this.deviceSummary(tenantId, targetId)
      if (target === null) return err('DEVICE_NOT_FOUND', 404)
      if (target.role !== 'host') return err('MEMBERSHIP_REQUIRED', 403)
      this.store.renameDevice(tenantId, targetId, name)
      return ok({ name })
    } catch (error) { return fromThrown(error) }
  }

  async renameDevice(tenantId: string, deviceId: string, name: string): Promise<void> {
    if (this.store.getTenant(tenantId) === null) return
    this.store.renameDevice(tenantId, deviceId, name)
  }

  /** Live negotiating links and WebRTC-capable ready links may obtain TURN. */
  private turnLink(tenantId: string, deviceId: string, connectionId: string): Link | undefined {
    const link = this.links.get(connectionId)
    if (this.store.getTenant(tenantId) === null || link === undefined || link.tenantId !== tenantId || (link.host !== deviceId && link.client !== deviceId)) return
    if (link.stage === 'pending') return
    if (link.stage === 'ready') {
      // Upgrades are negotiated inside the authenticated Noise tunnel. Do not
      // reopen control-channel signaling or grant TURN to relay-only links.
      if (!link.preferredTransports.some(transport => transport !== 'relay')) return
    } else if (Date.now() - link.created >= LINK_PENDING_TIMEOUT_MS) return
    for (const id of [link.host, link.client]) {
      const socket = this.peer(link.tenantId, id)
      if (socket?.readyState !== WebSocket.OPEN) return
      const attachment = socket.deserializeAttachment() as Attachment
      const device = this.store.getDevice(tenantId, id)
      if (attachment.tenantId !== tenantId || attachment.deviceId !== id || attachment.state !== 'authenticated'
        || device === null || device.revoked !== 0 || device.role !== attachment.role) return
    }
    return link
  }

  async authorizeTurn(tenantId: string, deviceId: string, connectionId: string): Promise<boolean> {
    return this.turnLink(tenantId, deviceId, connectionId) !== undefined
  }

  async resolveTenant(identity: TenantIdentity): Promise<Result<TenantPrincipal>> {
    try {
      const configuredMax = this.env.DSH_SERVER_MAX_TENANTS?.trim() ?? ''
      const parsedMax = configuredMax === '' ? 0 : /^\d+$/.test(configuredMax) ? Number(configuredMax) : Number.NaN
      if (!Number.isSafeInteger(parsedMax) || parsedMax < 0) throw new StoreError('TENANT_CONFIG_INVALID', 503)
      return ok(this.store.resolveTenant(identity, {
        maxTenants: parsedMax,
        ...(this.env.DSH_SERVER_LEGACY_OWNER_SUBJECT ? { legacyOwnerSubject: this.env.DSH_SERVER_LEGACY_OWNER_SUBJECT } : {}),
        ...(this.env.DSH_SERVER_LEGACY_OWNER_ISSUER ? { legacyOwnerIssuer: this.env.DSH_SERVER_LEGACY_OWNER_ISSUER } : {}),
        legacyAccount: this.env.DSH_SERVER_ACCOUNT,
        legacyMembershipId: legacyMembership(this.env.DSH_SERVER_ACCOUNT),
      }))
    } catch (error) { return fromThrown(error) }
  }

  async getTenant(tenantId: string): Promise<TenantPrincipal | null> { return this.store.getTenant(tenantId) }

  // --- lockout (kept here because SQLite is the only durable store) ---------

  async lockoutState(key: string, threshold: number, lockMs: number, streakMs: number): Promise<{
    locked: boolean; retryAfterMs: number
  }> {
    const now = Date.now()
    this.store.purgeExpiredLockouts(now, streakMs)
    const row = this.store.getLockout(key)
    if (row === null) return { locked: false, retryAfterMs: 0 }
    if (row.lockedUntil !== null) {
      return row.lockedUntil > now
        ? { locked: true, retryAfterMs: row.lockedUntil - now }
        : { locked: false, retryAfterMs: 0 }
    }
    // A streak older than the window is forgotten rather than resumed.
    if (now - row.firstFailureAt > streakMs) return { locked: false, retryAfterMs: 0 }
    void threshold
    void lockMs
    return { locked: false, retryAfterMs: 0 }
  }

  async recordFailure(
    key: string, threshold: number, lockMs: number, streakMs: number,
  ): Promise<{ locked: boolean; retryAfterMs: number }> {
    return this.store.recordFailure(key, Date.now(), threshold, lockMs, streakMs)
  }

  async clearFailures(key: string): Promise<void> { this.store.clearFailures(key) }

  // --- oauth sessions ------------------------------------------------------

  async createOAuthSession(input: { qrId: string; provider: string; expiresAt: number }): Promise<void> {
    this.store.createOAuthSession(input)
  }

  async getOAuthSession(qrId: string): Promise<{
    qrId: string; provider: string; status: string
    account: string | null; isAdmin: number | null; token: string | null; expiresAt: number
  } | null> {
    return this.store.getOAuthSession(qrId)
  }

  async completeOAuthSession(
    qrId: string, account: string, isAdmin: boolean, token: string,
  ): Promise<boolean> {
    return this.store.completeOAuthSession(qrId, account, isAdmin, token)
  }

  async takeOAuthToken(qrId: string): Promise<{ account: string; isAdmin: boolean; token: string } | null> {
    return this.store.takeOAuthToken(qrId)
  }

  async setOAuthPkce(qrId: string, verifier: string): Promise<boolean> {
    return this.store.setOAuthPkce(qrId, verifier)
  }

  async takeOAuthPkce(qrId: string): Promise<string | null> {
    return this.store.takeOAuthPkce(qrId)
  }
}
