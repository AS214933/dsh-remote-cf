/**
 * Wire protocol for the DSH Remote server, ported for Cloudflare Workers.
 *
 * This mirrors `@dsh-remote/protocol` for the subset this server actually needs:
 * the control frames it routes and the limits it enforces. The source package
 * pulls in Zod for full validation; here the frames are hand-validated because
 * Workers CPU time is billed and the shapes are small and fixed.
 *
 * Frames the server only forwards (signal.*, transport.selected, secure.handshake,
 * relay) are validated for routing fields, not for payload semantics — the server
 * never interprets their contents.
 */

export const PROTOCOL_VERSION = 1 as const

/** Per-frame ceiling for control frames. */
export const MAX_CONTROL_FRAME_BYTES = 64 * 1024
/** Per-frame ceiling for relay frames. Verified against Workers: 2 MiB passes. */
export const MAX_RELAY_FRAME_BYTES = 1024 * 1024

/** Frame budget per connection, mirroring the reference implementation. */
export const FRAME_BUDGET = { windowMs: 1000, frames: 512, bytes: 16 * MAX_RELAY_FRAME_BYTES } as const

export const MAX_ICE_CANDIDATES_PER_CONNECTION = 256

/**
 * Generic retryable control-close code.
 *
 * `4001` is the code for "this connection failed, try again": heartbeat expiry,
 * hello timeout, authorization failure, and every other close that is not a
 * replacement (`4003`) or a planned Server shutdown (`4009`).
 *
 * It must stay distinct from {@link SERVER_SHUTDOWN_CLOSE_CODE}. The two are
 * easy to conflate because `4001` is also *accepted* as a historical alias for
 * shutdown, but only when paired with the reason {@link SERVER_SHUTDOWN_CLOSE_REASON}.
 * Sending `4001` / `CONNECTION_FAILED` for a planned outage makes clients
 * classify it as a heartbeat failure rather than a retryable restart.
 */
export const CONNECTION_FAILED_CLOSE_CODE = 4001

/**
 * Close code a Server sends when shutting down for a planned restart.
 *
 * Pinned to the self-hosted `apps/server` value at upstream `201f1e6d`
 * (`SERVER_SHUTDOWN_CLOSE_CODE = 4009`). Deployments disagree on the code — the
 * hosted Server sends `4001` and reserves `4009` for heartbeat expiry — so the
 * reason string below is the semantic key and endpoints must classify on the
 * `(code, reason)` pair, never the code alone.
 */
export const SERVER_SHUTDOWN_CLOSE_CODE = 4009
/** Exact reason string paired with a planned Server shutdown. */
export const SERVER_SHUTDOWN_CLOSE_REASON = 'server shutdown'

/**
 * Every close code that may legitimately carry {@link SERVER_SHUTDOWN_CLOSE_REASON}.
 *
 * `1013` is the RFC 6455 "try again later" alias; `4001` is the hosted Server's
 * current shutdown code. Any of the three means the same thing *only* when the
 * reason matches — `4001` with any other reason stays a plain failure.
 */
export const SERVER_SHUTDOWN_CLOSE_CODES: readonly number[] = [4009, 4001, 1013]

/**
 * True only for an intentional, expected Server outage.
 *
 * Ported from upstream `close-semantics.ts` so the `(code, reason)` pairing is
 * decided in one place. The reason is trimmed before comparison, matching the
 * reference.
 */
export function isServerShutdownClose(code: number, reason?: string | null): boolean {
  const normalized = typeof reason === 'string' ? reason.trim() : ''
  return SERVER_SHUTDOWN_CLOSE_CODES.includes(code) && normalized === SERVER_SHUTDOWN_CLOSE_REASON
}

/** Control frame types the server understands. */
export const CONTROL_FRAME_TYPES = [
  'hello', 'hello.ack', 'connect.request', 'connect.incoming',
  'connect.accepted', 'connect.rejected', 'secure.handshake', 'relay',
  'signal.offer', 'signal.answer', 'signal.ice', 'transport.selected',
  'connection.lease.request', 'connection.lease.ack', 'connection.lease.close',
  // Zero-plaintext Host attention summary. Advertised only when both ends
  // negotiate `attention.signal.v1`; a Host that never offers the capability
  // is unaffected because the frame is simply never sent.
  'host.attention.signal',
  'ping', 'pong', 'error',
] as const

export type ControlFrameType = (typeof CONTROL_FRAME_TYPES)[number]

export interface ControlFrame<T = Record<string, unknown>> {
  v: typeof PROTOCOL_VERSION
  id: string
  type: ControlFrameType
  timestamp: number
  payload: T
}

/** Transport names the server negotiates, in preference order. */
export const TRANSPORT_NAMES = ['lan', 'p2p', 'turn', 'relay'] as const
export type TransportName = (typeof TRANSPORT_NAMES)[number]

const CAPABILITIES: Record<TransportName, string> = {
  lan: 'transport.lan', p2p: 'transport.p2p', turn: 'transport.turn', relay: 'transport.relay',
}

export function capabilityFor(transport: TransportName): string { return CAPABILITIES[transport] }

// ---------------------------------------------------------------------------
// Attention blind wake (`attention.signal.v1`)
//
// Mirrors `packages/protocol/src/attention.ts` at upstream 201f1e6d. The digest
// is the ONLY attention metadata permitted on the Control WebSocket, the device
// list/detail/presence responses and blind push payloads. Everything else in
// the Attention Inbox contract (`attention.inbox.v1`) stays inside the
// authenticated Noise tunnel and never reaches this server.
// ---------------------------------------------------------------------------

export const ATTENTION_SIGNAL_CAPABILITY = 'attention.signal.v1' as const

/** Per-counter ceiling; a larger count is a protocol violation, not a clamp. */
export const MAX_ATTENTION_COUNT = 99

/** 128-bit random lowercase hex opaque token; never a sessionId or free text. */
const ATTENTION_TOKEN = /^[a-f0-9]{32}$/

export const ATTENTION_URGENT_KINDS = [
  'approval_needed', 'question_needed', 'turn_completed', 'turn_failed', 'clear',
] as const
export type AttentionUrgentKind = (typeof ATTENTION_URGENT_KINDS)[number]

export const ATTENTION_URGENCIES = ['critical', 'normal', 'silent'] as const
export type AttentionUrgency = (typeof ATTENTION_URGENCIES)[number]

/**
 * Zero-plaintext summary. Every field is a bounded number or a fixed enum, so a
 * digest can carry counts but never a prompt, title, path or command.
 */
export interface AttentionDigest {
  revision: number
  pendingApprovals: number
  pendingQuestions: number
  runningSessions: number
  completedUnread: number
  urgentKind: AttentionUrgentKind | null
  urgency: AttentionUrgency
  attentionToken?: string
  updatedAt: number
}

export interface HostAttentionSignalPayload { digest: AttentionDigest }

/**
 * The digest field names, as they appear on the wire. Exported so a caller can
 * reject a stray key before/independently of parsing — the reference schema is
 * `.strict()`, and this server depends on that: a digest that silently carried
 * `prompt` would break the zero-plaintext guarantee while looking valid.
 */
export const ATTENTION_DIGEST_KEYS: readonly string[] = [
  'revision', 'pendingApprovals', 'pendingQuestions', 'runningSessions',
  'completedUnread', 'urgentKind', 'urgency', 'attentionToken', 'updatedAt',
] as const

function attentionCount(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > MAX_ATTENTION_COUNT) {
    fail('INVALID_MESSAGE')
  }
  return value
}

function nonNegativeSafeInt(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) fail('INVALID_MESSAGE')
  return value
}

/**
 * Validate one `AttentionDigest` and return a normalised copy.
 *
 * Strict on purpose: an unknown field is rejected rather than stripped. The
 * reference `attentionDigestSchema` is `.strict()`, and this is the frame that
 * proves the server is not relaying arbitrary Host text to every Client.
 */
export function parseAttentionDigest(input: unknown): AttentionDigest {
  const digest = record(input)
  for (const key of Object.keys(digest)) {
    if (!ATTENTION_DIGEST_KEYS.includes(key)) fail('INVALID_MESSAGE')
  }
  const urgentKind = digest.urgentKind
  if (urgentKind !== null && (typeof urgentKind !== 'string' || !(ATTENTION_URGENT_KINDS as readonly string[]).includes(urgentKind))) {
    fail('INVALID_MESSAGE')
  }
  const urgency = digest.urgency
  if (typeof urgency !== 'string' || !(ATTENTION_URGENCIES as readonly string[]).includes(urgency)) {
    fail('INVALID_MESSAGE')
  }
  // `undefined` must be distinguished from absent: an explicit `attentionToken:
  // undefined` cannot occur over JSON, but a caller passing a parsed object can.
  const attentionToken = digest.attentionToken
  if (attentionToken !== undefined) {
    if (typeof attentionToken !== 'string' || !ATTENTION_TOKEN.test(attentionToken)) fail('INVALID_MESSAGE')
  }
  return {
    revision: nonNegativeSafeInt(digest.revision),
    pendingApprovals: attentionCount(digest.pendingApprovals),
    pendingQuestions: attentionCount(digest.pendingQuestions),
    runningSessions: attentionCount(digest.runningSessions),
    completedUnread: attentionCount(digest.completedUnread),
    urgentKind: urgentKind as AttentionUrgentKind | null,
    urgency: urgency as AttentionUrgency,
    ...(typeof attentionToken === 'string' ? { attentionToken } : {}),
    updatedAt: nonNegativeSafeInt(digest.updatedAt),
  }
}

/**
 * Validate a `host.attention.signal` payload.
 *
 * The payload allows exactly one key, `digest` — no `connectionId`, no
 * `sessionId`, no free text. Anything else fails closed.
 */
export function parseAttentionSignal(payload: Record<string, unknown>): HostAttentionSignalPayload {
  const keys = Object.keys(payload)
  if (keys.length !== 1 || keys[0] !== 'digest') fail('INVALID_MESSAGE')
  if (!('digest' in payload)) fail('INVALID_MESSAGE')
  return { digest: parseAttentionDigest(payload.digest) }
}

/**
 * True when a capability list negotiates the attention signal.
 *
 * Kept here rather than in the gateway so the negotiation rule is testable
 * without a Durable Object, and so "offered but not known to this server" and
 * "known but not offered" stay distinguishable.
 */
export function supportsAttentionSignal(capabilities: readonly string[]): boolean {
  return capabilities.includes(ATTENTION_SIGNAL_CAPABILITY)
}

const KNOWN_TYPES = new Set<string>(CONTROL_FRAME_TYPES)

/** ULID or UUID, matching the reference `deviceIdSchema`. */
const DEVICE_ID = /^(?:[0-9A-HJKMNP-TV-Z]{26}|[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i
/** base64url, canonical (no padding). */
const BASE64URL = /^[A-Za-z0-9_-]+$/
/** base64url alphabet, used for the canonical trailing-bits check. */
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
/** Identity keys are 32-byte Ed25519/X25519 public keys in base64url. */
const IDENTITY_KEY = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/

/**
 * Canonical unpadded base64url, matching the reference `canonicalBase64UrlSchema`.
 *
 * Beyond the alphabet this rejects two classes of non-canonical encoding that a
 * plain regex accepts: a length of `4n+1` (impossible for whole bytes) and
 * trailing bits that are not zero — so `AAAB` and `AAA`-with-slop cannot both
 * decode to the same bytes. The bit arithmetic is copied from the reference on
 * purpose: re-encoding and comparing would accept the same set only if the
 * decoder agreed, and this must agree by construction.
 *
 * Wire compatibility: every conforming client already emits canonical base64url
 * (protocol §4.4), so this only refuses malformed input. It is a tightening of
 * an under-validated field, not a change to what a valid payload looks like.
 */
export function isCanonicalBase64url(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0) return false
  if (!BASE64URL.test(value)) return false
  const remainder = value.length % 4
  if (remainder === 1) return false
  if (remainder === 0) return true
  const last = BASE64URL_ALPHABET.indexOf(value[value.length - 1]!)
  if (last < 0) return false
  return remainder === 2 ? (last & 15) === 0 : (last & 3) === 0
}

export class ProtocolError extends Error {
  constructor(readonly code: string) { super(code) }
}

function fail(code: string): never { throw new ProtocolError(code) }

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) fail('INVALID_MESSAGE')
  return value as Record<string, unknown>
}

function str(value: unknown, code = 'INVALID_MESSAGE'): string {
  if (typeof value !== 'string' || value.length === 0) fail(code)
  return value
}

function boundedStr(value: unknown, max: number, code = 'INVALID_MESSAGE'): string {
  const result = str(value, code)
  if (result.length > max) fail(code)
  return result
}

/**
 * Canonical base64url for a Relay `ciphertext` or a `secure.handshake` `data`
 * field.
 *
 * These are the two fields the server forwards without understanding, so a
 * non-canonical encoding here would mean two different strings decode to the
 * same Noise bytes — an ambiguity the reference decoder also refuses.
 */
function canonicalBase64url(value: unknown, code = 'INVALID_MESSAGE'): string {
  if (!isCanonicalBase64url(value)) fail(code)
  return value
}

/**
 * Byte ceiling for one frame of a given type.
 *
 * The reference limits a Relay frame to 1 MiB and every other control frame to
 * 64 KiB (`assertControlFrameSize`). This server previously applied only the
 * 1 MiB ceiling to everything, so a 512 KiB `ping` was accepted. Applying the
 * per-type limit is a tightening that cannot reject a conforming client: the
 * only frames that legitimately exceed 64 KiB are `relay` frames, which are
 * exactly the ones the wider limit covers.
 *
 * `relay` is the sole data-plane frame; a live session sends them continuously,
 * and Noise transport messages can reach 65 535 bytes before fragmentation, so
 * the wider ceiling is required rather than generous.
 */
export function maxFrameBytesForType(type: string): number {
  return type === 'relay' ? MAX_RELAY_FRAME_BYTES : MAX_CONTROL_FRAME_BYTES
}

/**
 * Decode one control frame.
 *
 * `raw` must be the text exactly as received: re-serialising changes bytes, and a
 * duplicate-key payload must not be silently collapsed. Duplicate keys are
 * rejected here for the same reason the reference implementation guards them —
 * JSON parsers keep the last one, so a payload could mean two things.
 */
export function utf8Bytes(text: string): number {
  return /[^\x00-\x7f]/.test(text) ? new TextEncoder().encode(text).byteLength : text.length
}

export function decodeControlFrame(raw: string, size = utf8Bytes(raw)): ControlFrame {
  if (size > MAX_RELAY_FRAME_BYTES) fail('FRAME_TOO_LARGE')
  const envelope = parseWireJsonObject(raw)
  if (envelope.v !== PROTOCOL_VERSION) fail('UNSUPPORTED_VERSION')
  const type = str(envelope.type, 'INVALID_MESSAGE')
  if (!KNOWN_TYPES.has(type)) fail('INVALID_MESSAGE')
  // Checked after the type is known: the ceiling is per type, so an unknown type
  // is INVALID_MESSAGE regardless of how large it is.
  if (size > maxFrameBytesForType(type)) fail('FRAME_TOO_LARGE')
  const id = str(envelope.id)
  const timestamp = envelope.timestamp
  if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) fail('INVALID_MESSAGE')
  const payload = record(envelope.payload)
  return { v: PROTOCOL_VERSION, id, type: type as ControlFrameType, timestamp, payload }
}

/**
 * Detect duplicate keys in a JSON object/array document.
 *
 * A hand-rolled scanner rather than a parse-then-compare, because the duplicate
 * is gone after parsing. Only quoted strings at key positions count, so string
 * values containing `{` are not mistaken for structure.
 *
 * Keys are compared **after decoding their escape sequences**, matching the
 * reference `parseWireJson`. Comparing raw literals would miss
 * `{"a":1,"\u0061":2}`, which `JSON.parse` collapses to the single key `a` —
 * exactly the "one payload means two things" case this guard exists to reject.
 */
export function hasDuplicateKeys(raw: string): boolean {
  const stack: Array<Set<string> | undefined> = []
  for (let index = 0; index < raw.length; index++) {
    const char = raw[index]
    if (char === '{') { stack.push(new Set()); continue }
    if (char === '[') { stack.push(undefined); continue }
    if (char === '}' || char === ']') { stack.pop(); continue }
    if (char !== '"') continue
    const start = index++
    while (index < raw.length && raw[index] !== '"') {
      index += raw[index] === '\\' ? 2 : 1
    }
    const keys = stack.at(-1)
    if (keys === undefined) continue
    let next = index + 1
    while (next < raw.length && /[ \t\n\r]/.test(raw[next]!)) next++
    if (raw[next] !== ':') continue
    const key = decodeJsonKey(raw.slice(start, index + 1))
    if (key === undefined) fail('INVALID_MESSAGE')
    if (keys.has(key)) return true
    keys.add(key)
  }
  return false
}

/**
 * Shared wire-JSON entry point, reused by the Control WebSocket and by REST.
 *
 * The reference implementation routes both through one `parseWireJson()`
 * (`packages/protocol/src/wire-json.ts`), which rejects duplicate keys and
 * requires valid UTF-8. This server had the duplicate-key guard wired only into
 * `decodeControlFrame`, so the REST body reader (a plain `JSON.parse` in
 * `worker.ts`) still accepted `{"name":"a","name":"b"}`.
 *
 * Name to reuse from `worker.ts`: `parseWireJson`.
 *
 * Wire compatibility: every conforming client already sends duplicate-free JSON,
 * so this only refuses malformed input — no valid request changes behaviour.
 *
 * Callers pass text as received; the function never re-serialises.
 */
export function parseWireJson(raw: string): unknown {
  if (hasDuplicateKeys(raw)) fail('INVALID_MESSAGE')
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { fail('INVALID_MESSAGE') }
  return parsed
}

/**
 * Strict object form of {@link parseWireJson} for REST bodies.
 *
 * Rejects a top-level array or scalar, matching the reference body readers that
 * always expect an object. Duplicate keys are rejected before the value is used.
 */
export function parseWireJsonObject(raw: string): Record<string, unknown> {
  return record(parseWireJson(raw))
}

/**
 * Decode one JSON string literal into the key it denotes.
 *
 * Returns `undefined` for a literal `JSON.parse` cannot decode, so a malformed
 * key fails the frame rather than being compared in its escaped form.
 */
function decodeJsonKey(literal: string): string | undefined {
  try {
    const parsed: unknown = JSON.parse(literal)
    return typeof parsed === 'string' ? parsed : undefined
  } catch {
    return undefined
  }
}

export function createControlFrame<T>(type: ControlFrameType, payload: T): ControlFrame<T> {
  return {
    v: PROTOCOL_VERSION,
    id: cryptoRandomId(),
    type,
    timestamp: Date.now(),
    payload,
  }
}

/** Short random id, same shape as the reference implementation's. */
export function cryptoRandomId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

export function encodeFrame(frame: ControlFrame): string { return JSON.stringify(frame) }

// ---------------------------------------------------------------------------
// Payload accessors. The server only looks at routing fields; everything else
// is passed through untouched so a newer client is not broken by an older server.
// ---------------------------------------------------------------------------

export interface HelloPayload {
  role: 'host' | 'client'
  deviceId: string
  accessToken: string
  protocols: number[]
  capabilities: string[]
  clientVersion?: string
  harnessVersion?: string
}

export function parseHello(payload: Record<string, unknown>): HelloPayload {
  const role = payload.role
  if (role !== 'host' && role !== 'client') fail('INVALID_MESSAGE')
  const deviceId = str(payload.deviceId)
  if (!DEVICE_ID.test(deviceId)) fail('INVALID_MESSAGE')
  const accessToken = boundedStr(payload.accessToken, 4096)
  const protocols = payload.protocols
  if (!Array.isArray(protocols) || protocols.length === 0 || protocols.length > 16) fail('INVALID_MESSAGE')
  if (!protocols.every(p => typeof p === 'number' && Number.isInteger(p) && p >= 0)) fail('INVALID_MESSAGE')
  const capabilities = payload.capabilities
  if (!Array.isArray(capabilities) || capabilities.length > 64) fail('INVALID_MESSAGE')
  if (!capabilities.every(c => typeof c === 'string' && c.length > 0)) fail('INVALID_MESSAGE')
  const clientVersion = payload.clientVersion
  const harnessVersion = payload.harnessVersion
  return {
    role, deviceId, accessToken,
    protocols: protocols as number[],
    capabilities: capabilities as string[],
    ...(typeof clientVersion === 'string' ? { clientVersion: boundedStr(clientVersion, 128) } : {}),
    ...(typeof harnessVersion === 'string' ? { harnessVersion: boundedStr(harnessVersion, 128) } : {}),
  }
}

export interface ConnectRequestPayload { hostDeviceId: string; preferredTransports: TransportName[] }

export function parseConnectRequest(payload: Record<string, unknown>): ConnectRequestPayload {
  const hostDeviceId = str(payload.hostDeviceId)
  if (!DEVICE_ID.test(hostDeviceId)) fail('INVALID_MESSAGE')
  const raw = payload.preferredTransports
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > TRANSPORT_NAMES.length) fail('INVALID_MESSAGE')
  const preferredTransports: TransportName[] = []
  for (const entry of raw) {
    if (typeof entry !== 'string') fail('INVALID_MESSAGE')
    if (!(TRANSPORT_NAMES as readonly string[]).includes(entry)) fail('INVALID_MESSAGE')
    if (!preferredTransports.includes(entry as TransportName)) preferredTransports.push(entry as TransportName)
  }
  return { hostDeviceId, preferredTransports }
}

/** Routing fields shared by every frame that names a target. */
export function parseTarget(payload: Record<string, unknown>): { connectionId: string; targetDeviceId: string } {
  return {
    connectionId: boundedStr(payload.connectionId, 128),
    targetDeviceId: boundedStr(payload.targetDeviceId, 128),
  }
}

export function parseRelay(payload: Record<string, unknown>): { connectionId: string; targetDeviceId: string; counter: number } {
  const target = parseTarget(payload)
  const counter = payload.counter
  if (typeof counter !== 'number' || !Number.isSafeInteger(counter) || counter < 0) fail('INVALID_MESSAGE')
  // Canonical base64url, matching the reference `relayPayloadSchema`. This is the
  // field the relay-data frame decoder also enforces
  // (`parseRelayDataFrame` in `packages/protocol/src/index.ts`).
  canonicalBase64url(payload.ciphertext)
  return { ...target, counter }
}

export function parseSecureHandshake(payload: Record<string, unknown>): { connectionId: string; targetDeviceId: string; step: 1 | 2 } {
  const target = parseTarget(payload)
  const step = payload.step
  if (step !== 1 && step !== 2) fail('INVALID_MESSAGE')
  canonicalBase64url(payload.data)
  return { ...target, step }
}

export function parseTransportSelected(payload: Record<string, unknown>): { connectionId: string; targetDeviceId: string; transport: TransportName } {
  const target = parseTarget(payload)
  const transport = payload.transport
  if (typeof transport !== 'string' || !(TRANSPORT_NAMES as readonly string[]).includes(transport)) fail('INVALID_MESSAGE')
  return { ...target, transport: transport as TransportName }
}

export function parsePingPong(payload: Record<string, unknown>): { nonce: string } {
  return { nonce: boundedStr(payload.nonce, 512) }
}

/** Validate an identity key, used by device registration. */
export function isIdentityKey(value: unknown): value is string {
  return typeof value === 'string' && IDENTITY_KEY.test(value)
}

export function isDeviceId(value: unknown): value is string {
  return typeof value === 'string' && DEVICE_ID.test(value)
}

/**
 * `modernHost` gate: hosts at or above 0.2.15 support concurrent clients, so the server
 * must not drop their existing links when a new one is requested.
 *
 * The version may carry a prerelease tag (`0.2.1-rc.5`) or build metadata
 * (`0.2.15+build`). The reference regex only accepts `+metadata`, which makes every
 * prerelease build look like a legacy host — and a legacy host may hold only one link,
 * so a phone connecting kicks the desktop off with `CONNECTION_REPLACED`. Accepting the
 * prerelease suffix is what keeps a release candidate usable as a host.
 *
 * Comparison follows semver: a prerelease of `0.2.15` sorts *below* `0.2.15`, so
 * `0.2.15-rc.1` is not modern while `0.2.15` is.
 */
export function modernHost(version: string): boolean {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(version)
  if (!match) return false
  const major = Number(match[1])
  const minor = Number(match[2])
  const patch = Number(match[3])
  const prerelease = match[4]

  const threshold: [number, number, number] = [0, 2, 15]
  const actual: [number, number, number] = [major, minor, patch]
  for (let i = 0; i < 3; i += 1) {
    if (actual[i]! > threshold[i]!) return true
    if (actual[i]! < threshold[i]!) return false
  }
  // Equal core version: a prerelease is lower than the release it precedes.
  return prerelease === undefined
}
