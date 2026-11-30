/**
 * Protocol tests.
 *
 * These pin the wire contract the clients depend on: frame decoding, the limits
 * the server enforces, and the duplicate-key guard that stops one payload from
 * meaning two things.
 */
import { describe, expect, it } from 'vitest'
import {
  ATTENTION_DIGEST_KEYS, ATTENTION_SIGNAL_CAPABILITY, ATTENTION_URGENCIES,
  ATTENTION_URGENT_KINDS, CONNECTION_FAILED_CLOSE_CODE, CONTROL_FRAME_TYPES,
  MAX_ATTENTION_COUNT, MAX_CONTROL_FRAME_BYTES, MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION,
  SERVER_SHUTDOWN_CLOSE_CODE, SERVER_SHUTDOWN_CLOSE_CODES, SERVER_SHUTDOWN_CLOSE_REASON,
  createControlFrame, decodeControlFrame, hasDuplicateKeys, isCanonicalBase64url,
  isDeviceId, isIdentityKey, isServerShutdownClose, maxFrameBytesForType,
  modernHost, parseAttentionDigest, parseAttentionSignal, parseConnectRequest,
  parseHello, parseRelay, parseSecureHandshake, parseTransportSelected,
  parseWireJson, parseWireJsonObject, supportsAttentionSignal,
  ProtocolError,
} from '../src/protocol.js'

const DEVICE = '01ARZ3NDEKTSV4RRFFQ69G5FAV'
const IDENTITY = 'a'.repeat(42) + 'A'

/** A digest matching the upstream golden fixture's shape (protocol §attention). */
function digest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    revision: 7,
    pendingApprovals: 1,
    pendingQuestions: 0,
    runningSessions: 2,
    completedUnread: 1,
    urgentKind: 'approval_needed',
    urgency: 'critical',
    attentionToken: '0123456789abcdef0123456789abcdef',
    updatedAt: 1786000000000,
    ...overrides,
  }
}

function frame(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    v: 1, id: 'f1', type: 'ping', timestamp: 1, payload: { nonce: 'n' }, ...overrides,
  })
}

describe('decodeControlFrame', () => {
  it('decodes a well-formed frame', () => {
    const decoded = decodeControlFrame(frame())
    expect(decoded.v).toBe(PROTOCOL_VERSION)
    expect(decoded.type).toBe('ping')
    expect(decoded.payload).toEqual({ nonce: 'n' })
  })

  it('rejects a wrong protocol version', () => {
    expect(() => decodeControlFrame(frame({ v: 2 }))).toThrow(/UNSUPPORTED_VERSION/)
  })

  it('rejects an unknown frame type', () => {
    expect(() => decodeControlFrame(frame({ type: 'not.a.frame' }))).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects malformed JSON and non-object payloads', () => {
    expect(() => decodeControlFrame('not json')).toThrow(ProtocolError)
    expect(() => decodeControlFrame(frame({ payload: [] }))).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a frame over the relay frame ceiling', () => {
    const huge = JSON.stringify({ v: 1, id: 'x', type: 'ping', timestamp: 1, payload: { nonce: 'x'.repeat(MAX_RELAY_FRAME_BYTES) } })
    expect(() => decodeControlFrame(huge)).toThrow(/FRAME_TOO_LARGE/)
  })

  it('rejects duplicate keys so one payload cannot mean two things', () => {
    const duplicated = '{"v":1,"id":"a","type":"ping","timestamp":1,"payload":{"nonce":"x","nonce":"y"}}'
    expect(hasDuplicateKeys(duplicated)).toBe(true)
    expect(() => decodeControlFrame(duplicated)).toThrow(/INVALID_MESSAGE/)
  })

  it('does not mistake a brace inside a string for structure', () => {
    expect(hasDuplicateKeys(JSON.stringify({ a: '{not a key}', b: 1 }))).toBe(false)
  })
})

describe('parseHello', () => {
  const valid = {
    role: 'host', deviceId: DEVICE, accessToken: 'token', protocols: [1],
    capabilities: ['transport.relay'], clientVersion: '0.4.15',
  }

  it('accepts a valid hello', () => {
    expect(parseHello(valid)).toMatchObject({ role: 'host', deviceId: DEVICE })
  })

  it('rejects a bad role, device id or empty protocol list', () => {
    expect(() => parseHello({ ...valid, role: 'peer' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseHello({ ...valid, deviceId: 'nope' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseHello({ ...valid, protocols: [] })).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects non-string capabilities', () => {
    expect(() => parseHello({ ...valid, capabilities: [1] })).toThrow(/INVALID_MESSAGE/)
  })
})

describe('parseConnectRequest', () => {
  it('deduplicates preferred transports and keeps order', () => {
    const parsed = parseConnectRequest({ hostDeviceId: DEVICE, preferredTransports: ['relay', 'p2p', 'relay'] })
    expect(parsed.preferredTransports).toEqual(['relay', 'p2p'])
  })

  it('rejects an unknown transport and an empty list', () => {
    expect(() => parseConnectRequest({ hostDeviceId: DEVICE, preferredTransports: ['carrier-pigeon'] })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseConnectRequest({ hostDeviceId: DEVICE, preferredTransports: [] })).toThrow(/INVALID_MESSAGE/)
  })
})

describe('parseRelay', () => {
  const base = { connectionId: 'c1', targetDeviceId: DEVICE, counter: 1, ciphertext: 'AAAA' }

  it('accepts a valid relay payload', () => {
    expect(parseRelay(base)).toMatchObject({ connectionId: 'c1', counter: 1 })
  })

  it('rejects a negative or non-integer counter', () => {
    expect(() => parseRelay({ ...base, counter: -1 })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseRelay({ ...base, counter: 1.5 })).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a non-base64url ciphertext', () => {
    expect(() => parseRelay({ ...base, ciphertext: 'not base64!' })).toThrow(/INVALID_MESSAGE/)
  })
})

describe('parseTransportSelected', () => {
  it('accepts lan as a first-class transport', () => {
    expect(parseTransportSelected({ connectionId: 'c', targetDeviceId: DEVICE, transport: 'lan' }))
      .toMatchObject({ transport: 'lan' })
  })

  it('rejects an unknown transport', () => {
    expect(() => parseTransportSelected({ connectionId: 'c', targetDeviceId: DEVICE, transport: 'quic' }))
      .toThrow(/INVALID_MESSAGE/)
  })
})

describe('identifiers', () => {
  it('accepts ULID and UUID device ids and rejects others', () => {
    expect(isDeviceId(DEVICE)).toBe(true)
    expect(isDeviceId('3f2504e0-4f89-41d3-9a0c-0305e82c3301')).toBe(true)
    expect(isDeviceId('short')).toBe(false)
    expect(isDeviceId('')).toBe(false)
  })

  it('accepts a canonical identity key and rejects a wrong length', () => {
    expect(isIdentityKey(IDENTITY)).toBe(true)
    // The trailing character of a 32-byte base64url key is constrained: only the
    // values whose low bits are zero are canonical, so 'B' is not acceptable there.
    expect(isIdentityKey('a'.repeat(42) + 'B')).toBe(false)
    expect(isIdentityKey('a'.repeat(42) + 'I')).toBe(true)
    expect(isIdentityKey('a'.repeat(41))).toBe(false)
  })
})

describe('modernHost', () => {
  it('treats 0.2.15 and above as modern', () => {
    expect(modernHost('0.2.15')).toBe(true)
    expect(modernHost('0.3.0')).toBe(true)
    expect(modernHost('1.0.0')).toBe(true)
  })

  it('treats older and unparseable versions as legacy', () => {
    expect(modernHost('0.2.14')).toBe(false)
    expect(modernHost('garbage')).toBe(false)
  })
})

describe('createControlFrame', () => {
  it('stamps the protocol version and a timestamp', () => {
    const created = createControlFrame('pong', { nonce: 'n' })
    expect(created.v).toBe(PROTOCOL_VERSION)
    expect(created.type).toBe('pong')
    expect(typeof created.timestamp).toBe('number')
    expect(created.id.length).toBeGreaterThan(0)
  })
})

describe('frame ceilings', () => {
  it('control frames are smaller than relay frames', () => {
    expect(MAX_CONTROL_FRAME_BYTES).toBeLessThan(MAX_RELAY_FRAME_BYTES)
  })

  it('applies the narrow ceiling to control frames and the wide one to relay', () => {
    expect(maxFrameBytesForType('relay')).toBe(MAX_RELAY_FRAME_BYTES)
    for (const type of CONTROL_FRAME_TYPES) {
      if (type === 'relay') continue
      expect(maxFrameBytesForType(type)).toBe(MAX_CONTROL_FRAME_BYTES)
    }
    expect(maxFrameBytesForType('not.a.frame')).toBe(MAX_CONTROL_FRAME_BYTES)
  })

  it('rejects an oversized control frame and accepts an oversized relay frame', () => {
    // 80 KiB of payload: over the control ceiling, far under the relay ceiling.
    const oversized = (type: string) => JSON.stringify({
      v: 1, id: 'x', type, timestamp: 1,
      payload: type === 'relay'
        ? { connectionId: 'c', targetDeviceId: DEVICE, counter: 0, ciphertext: 'A'.repeat(80 * 1024) }
        : { nonce: 'x'.repeat(80 * 1024) },
    })
    expect(() => decodeControlFrame(oversized('ping'))).toThrow(/FRAME_TOO_LARGE/)
    // The relay frame still decodes: the wide ceiling applies to that type alone.
    expect(decodeControlFrame(oversized('relay')).type).toBe('relay')
  })

  it('rejects an oversized relay frame too', () => {
    const huge = JSON.stringify({
      v: 1, id: 'x', type: 'relay', timestamp: 1,
      payload: { connectionId: 'c', targetDeviceId: DEVICE, counter: 0, ciphertext: 'A'.repeat(MAX_RELAY_FRAME_BYTES) },
    })
    expect(() => decodeControlFrame(huge)).toThrow(/FRAME_TOO_LARGE/)
  })
})

describe('attention signal frame type', () => {
  it('is a known control frame type', () => {
    expect(CONTROL_FRAME_TYPES).toContain('host.attention.signal')
  })

  it('decodes as a negotiation frame under the control ceiling', () => {
    const raw = JSON.stringify(createControlFrame('host.attention.signal', { digest: digest() }))
    const decoded = decodeControlFrame(raw)
    expect(decoded.type).toBe('host.attention.signal')
    expect(maxFrameBytesForType(decoded.type)).toBe(MAX_CONTROL_FRAME_BYTES)
  })

  it('round-trips through parseAttentionSignal', () => {
    const raw = JSON.stringify(createControlFrame('host.attention.signal', { digest: digest() }))
    expect(parseAttentionSignal(decodeControlFrame(raw).payload).digest).toEqual(digest() as never)
  })
})

describe('attention capability negotiation', () => {
  it('pins the capability string', () => {
    expect(ATTENTION_SIGNAL_CAPABILITY).toBe('attention.signal.v1')
  })

  it('negotiates only when the peer offered it', () => {
    expect(supportsAttentionSignal([ATTENTION_SIGNAL_CAPABILITY])).toBe(true)
    expect(supportsAttentionSignal(['transport.relay', ATTENTION_SIGNAL_CAPABILITY])).toBe(true)
    // A Host that never offers the capability keeps the pre-attention behaviour:
    // the server must not start accepting the frame for it.
    expect(supportsAttentionSignal(['transport.relay'])).toBe(false)
    expect(supportsAttentionSignal([])).toBe(false)
    expect(supportsAttentionSignal(['attention.inbox.v1'])).toBe(false)
  })
})

describe('parseAttentionDigest', () => {
  it('accepts the full digest and omits an absent optional token', () => {
    expect(parseAttentionDigest(digest())).toEqual(digest())
    const withoutToken = digest()
    delete withoutToken.attentionToken
    expect(parseAttentionDigest(withoutToken)).not.toHaveProperty('attentionToken')
  })

  it('accepts every documented enum value', () => {
    for (const urgentKind of ATTENTION_URGENT_KINDS) {
      expect(parseAttentionDigest(digest({ urgentKind })).urgentKind).toBe(urgentKind)
    }
    expect(parseAttentionDigest(digest({ urgentKind: null })).urgentKind).toBeNull()
    for (const urgency of ATTENTION_URGENCIES) {
      expect(parseAttentionDigest(digest({ urgency })).urgency).toBe(urgency)
    }
  })

  it('accepts the inclusive count bounds', () => {
    expect(parseAttentionDigest(digest({ pendingApprovals: 0 })).pendingApprovals).toBe(0)
    expect(parseAttentionDigest(digest({ pendingApprovals: MAX_ATTENTION_COUNT })).pendingApprovals)
      .toBe(MAX_ATTENTION_COUNT)
    expect(parseAttentionDigest(digest({ revision: 0, updatedAt: 0 })))
      .toMatchObject({ revision: 0, updatedAt: 0 })
  })

  it('rejects counts outside 0..99', () => {
    expect(() => parseAttentionDigest(digest({ pendingApprovals: MAX_ATTENTION_COUNT + 1 })))
      .toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ completedUnread: -1 }))).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ runningSessions: 1.5 }))).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ pendingQuestions: '3' }))).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a negative or non-integer revision and updatedAt', () => {
    expect(() => parseAttentionDigest(digest({ revision: -1 }))).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ revision: 1.5 }))).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ updatedAt: -1 }))).toThrow(/INVALID_MESSAGE/)
  })

  it('fails closed on any extra field, so plaintext cannot ride along', () => {
    for (const key of ['prompt', 'title', 'sessionId', 'path', 'command', 'summary', 'sessionTitle']) {
      expect(() => parseAttentionDigest(digest({ [key]: 'leaked' }))).toThrow(/INVALID_MESSAGE/)
    }
  })

  it('rejects an unknown enum value', () => {
    expect(() => parseAttentionDigest(digest({ urgentKind: 'blocked' }))).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ urgency: 'urgent' }))).toThrow(/INVALID_MESSAGE/)
    // `urgentKind` is nullable but `urgency` is not.
    expect(() => parseAttentionDigest(digest({ urgency: null }))).toThrow(/INVALID_MESSAGE/)
  })

  it('requires every mandatory field', () => {
    for (const key of ATTENTION_DIGEST_KEYS) {
      if (key === 'attentionToken') continue
      const missing = digest()
      delete missing[key]
      expect(() => parseAttentionDigest(missing)).toThrow(/INVALID_MESSAGE/)
    }
  })

  it('rejects a non-opaque attention token', () => {
    expect(() => parseAttentionDigest(digest({ attentionToken: 'session-id-plaintext' })))
      .toThrow(/INVALID_MESSAGE/)
    // Uppercase hex is outside the lowercase-only pattern.
    expect(() => parseAttentionDigest(digest({ attentionToken: 'A'.repeat(32) })))
      .toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionDigest(digest({ attentionToken: '0123456789abcdef0123456789abcde' })))
      .toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a non-object digest', () => {
    for (const value of [null, undefined, [], 'digest', 7]) {
      expect(() => parseAttentionDigest(value)).toThrow(/INVALID_MESSAGE/)
    }
  })
})

describe('parseAttentionSignal', () => {
  it('accepts exactly one digest key', () => {
    expect(parseAttentionSignal({ digest: digest() }).digest.revision).toBe(7)
  })

  it('rejects any top-level field other than digest', () => {
    expect(() => parseAttentionSignal({ digest: digest(), sessionTitle: 'x' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionSignal({ digest: digest(), connectionId: 'c1' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionSignal({ digest: digest(), extra: 1 })).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects an empty payload', () => {
    expect(() => parseAttentionSignal({})).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a digest that is not an object', () => {
    expect(() => parseAttentionSignal({ digest: 'x' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseAttentionSignal({ digest: null })).toThrow(/INVALID_MESSAGE/)
  })
})

describe('isCanonicalBase64url', () => {
  it('accepts canonical unpadded encodings', () => {
    for (const value of ['AAAA', 'AAA', 'AA', 'AQIDBA', '-_-_']) {
      expect(isCanonicalBase64url(value)).toBe(true)
    }
  })

  it('rejects impossible lengths, padding and foreign alphabets', () => {
    for (const value of ['A', 'AAAAA', 'AA==', 'not base64!', '', 'AQID B']) {
      expect(isCanonicalBase64url(value)).toBe(false)
    }
  })

  it('rejects non-zero trailing bits', () => {
    // `AB`/`AAB` decode to the same bytes as `AA`/`AAA` under a permissive
    // decoder; the reference treats that as two encodings of one value.
    expect(isCanonicalBase64url('AB')).toBe(false)
    expect(isCanonicalBase64url('AAB')).toBe(false)
    expect(isCanonicalBase64url('AQIDBB')).toBe(false)
    expect(isCanonicalBase64url('__')).toBe(false)
    expect(isCanonicalBase64url('___')).toBe(false)
  })

  it('rejects non-strings', () => {
    for (const value of [null, undefined, 7, {}, []]) expect(isCanonicalBase64url(value)).toBe(false)
  })
})

describe('parseWireJson', () => {
  it('parses duplicate-free JSON', () => {
    expect(parseWireJson('{"a":1,"b":[true,null]}')).toEqual({ a: 1, b: [true, null] })
  })

  it('rejects duplicate keys at any depth', () => {
    expect(() => parseWireJson('{"a":1,"a":2}')).toThrow(/INVALID_MESSAGE/)
    expect(() => parseWireJson('{"outer":{"x":1,"x":2}}')).toThrow(/INVALID_MESSAGE/)
  })

  it('rejects a duplicate spelled with an escape sequence', () => {
    // `"\u0061"` decodes to `a`, so JSON.parse collapses both keys into one and
    // the payload would mean two things. Comparing raw literals misses this.
    expect(hasDuplicateKeys('{"a":1,"\\u0061":2}')).toBe(true)
    expect(() => parseWireJson('{"a":1,"\\u0061":2}')).toThrow(/INVALID_MESSAGE/)
    expect(() => decodeControlFrame(
      '{"v":1,"id":"a","type":"ping","timestamp":1,"payload":{"nonce":"x","\\u006eonce":"y"}}',
    )).toThrow(/INVALID_MESSAGE/)
  })

  it('does not treat distinct keys as duplicates after decoding', () => {
    expect(hasDuplicateKeys('{"a":1,"b":2}')).toBe(false)
    expect(parseWireJson('["same", "same", {"name":"ok"}]')).toEqual(['same', 'same', { name: 'ok' }])
    expect(hasDuplicateKeys('{"a":1,"A":2}')).toBe(false)
    // An escaped and an unescaped spelling of *different* keys stays distinct.
    expect(hasDuplicateKeys('{"a":1,"\\u0062":2}')).toBe(false)
  })

  it('rejects malformed JSON', () => {
    expect(() => parseWireJson('{')).toThrow(/INVALID_MESSAGE/)
    expect(() => parseWireJson('')).toThrow(/INVALID_MESSAGE/)
  })

  it('parseWireJsonObject additionally requires a top-level object', () => {
    expect(parseWireJsonObject('{"name":"ok"}')).toEqual({ name: 'ok' })
    expect(() => parseWireJsonObject('[1,2]')).toThrow(/INVALID_MESSAGE/)
    expect(() => parseWireJsonObject('"scalar"')).toThrow(/INVALID_MESSAGE/)
    expect(() => parseWireJsonObject('null')).toThrow(/INVALID_MESSAGE/)
  })
})

describe('close codes', () => {
  it('keeps the generic retryable code separate from planned shutdown', () => {
    // These were conflated before: 4001 carried the shutdown reason, so a
    // planned restart classified as a retryable heartbeat failure.
    expect(CONNECTION_FAILED_CLOSE_CODE).toBe(4001)
    expect(SERVER_SHUTDOWN_CLOSE_CODE).toBe(4009)
    expect(SERVER_SHUTDOWN_CLOSE_REASON).toBe('server shutdown')
    expect(CONNECTION_FAILED_CLOSE_CODE).not.toBe(SERVER_SHUTDOWN_CLOSE_CODE)
  })

  it('pins the shutdown code set and precedence', () => {
    expect(SERVER_SHUTDOWN_CLOSE_CODES).toEqual([4009, 4001, 1013])
  })

  it('classifies by the (code, reason) pair, never the code alone', () => {
    // The only combination that means "planned restart".
    for (const code of SERVER_SHUTDOWN_CLOSE_CODES) {
      expect(isServerShutdownClose(code, 'server shutdown')).toBe(true)
      expect(isServerShutdownClose(code, '  server shutdown  ')).toBe(true)
    }
    // 4001 apart from that exact reason stays an ordinary failure.
    expect(isServerShutdownClose(4001, 'CONNECTION_FAILED')).toBe(false)
    expect(isServerShutdownClose(4001, 'heartbeat timeout')).toBe(false)
    expect(isServerShutdownClose(4001, undefined)).toBe(false)
    expect(isServerShutdownClose(4001, null)).toBe(false)
    // The shutdown reason on an unrelated code is not a shutdown either.
    expect(isServerShutdownClose(1000, 'server shutdown')).toBe(false)
    expect(isServerShutdownClose(4003, 'server shutdown')).toBe(false)
    // 4009 is only a shutdown when the reason says so (hosted Server uses it
    // for heartbeat expiry).
    expect(isServerShutdownClose(4009, 'heartbeat timeout')).toBe(false)
  })
})

describe('canonical forwarded payloads', () => {
  it('parseRelay accepts canonical ciphertext', () => {
    expect(parseRelay({ connectionId: 'c1', targetDeviceId: DEVICE, counter: 0, ciphertext: 'AQIDBA' }))
      .toMatchObject({ connectionId: 'c1', counter: 0 })
  })

  it('parseRelay rejects non-canonical ciphertext', () => {
    for (const ciphertext of ['AQIDBB', 'AA==', 'not base64!', '']) {
      expect(() => parseRelay({ connectionId: 'c1', targetDeviceId: DEVICE, counter: 0, ciphertext }))
        .toThrow(/INVALID_MESSAGE/)
    }
  })

  it('parseSecureHandshake accepts canonical data and rejects non-canonical', () => {
    const base = { connectionId: 'c1', targetDeviceId: DEVICE, step: 1 }
    expect(parseSecureHandshake({ ...base, data: 'AQIDBA' })).toMatchObject({ step: 1 })
    expect(() => parseSecureHandshake({ ...base, data: 'AQIDBB' })).toThrow(/INVALID_MESSAGE/)
    expect(() => parseSecureHandshake({ ...base, step: 3, data: 'AQIDBA' })).toThrow(/INVALID_MESSAGE/)
  })
})
