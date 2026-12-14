import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import {
  LicenseVerifier,
  LicenseError,
  type LicenseClaims,
  CRELA_SDK_MARKER_PREFIX,
  deviceFingerprint,
  ageSignal,
  AGE_BRACKETS,
} from './index.js'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { promises as fs, writeFileSync, mkdirSync, readFileSync } from 'node:fs'
import { generateKeyPairSync, createSign, sign as cryptoSign } from 'node:crypto'

const TEST_MARKER = `${CRELA_SDK_MARKER_PREFIX}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`

interface TestKeys {
  privKey: import('node:crypto').KeyObject
  pubKeyHex: string
}

function generateKeys(): TestKeys {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const der = publicKey.export({ format: 'der', type: 'spki' }) as Buffer
  // letzte 32 bytes sind der raw key
  const rawPubKey = der.subarray(der.length - 32)
  return {
    privKey: privateKey,
    pubKeyHex: rawPubKey.toString('hex'),
  }
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function makeJwt(privKey: import('node:crypto').KeyObject, payload: Record<string, unknown>): string {
  const header = { alg: 'EdDSA', typ: 'JWT' }
  const headerB64 = base64UrlEncode(Buffer.from(JSON.stringify(header)))
  const payloadB64 = base64UrlEncode(Buffer.from(JSON.stringify(payload)))
  const signingInput = `${headerB64}.${payloadB64}`
  const sig = cryptoSign(null, Buffer.from(signingInput), privKey)
  const sigB64 = base64UrlEncode(sig)
  return `${headerB64}.${payloadB64}.${sigB64}`
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

function validPayload(tool: string): Record<string, unknown> {
  return {
    iss: 'crela.io',
    sub: 'license-uuid-123',
    tool,
    fp: 'test-fingerprint',
    iat: nowSeconds() - 60,
    exp: nowSeconds() + 3600,
    grace: 604800,
  }
}

let TMP: string

function clearEnv() {
  delete process.env.CRELA_LICENSE_JWT
  delete process.env.CRELA_DEV_MODE
}

/**
 * Prueft den stabilen Fehler-`code` statt des Meldungstexts. Der Text ist
 * Nutzer-UI und wurde beim Umstellen auf Englisch geaendert - Tests, die
 * daran haengen, brechen bei jeder Formulierung neu.
 */
function expectCode(fn: () => unknown, code: LicenseErrorCode) {
  try {
    fn()
  } catch (e) {
    expect(e).toBeInstanceOf(LicenseError)
    expect((e as LicenseError).code).toBe(code)
    return
  }
  throw new Error(`erwartete LicenseError mit code ${code}, aber nichts geworfen`)
}

describe('LicenseVerifier (SDK v3)', () => {
  beforeEach(async () => {
    TMP = join(tmpdir(), `crela-sdk-test-${Date.now()}-${Math.random()}`)
    await fs.mkdir(TMP, { recursive: true })
    clearEnv()
  })

  afterEach(async () => {
    clearEnv()
    try { await fs.rm(TMP, { recursive: true, force: true }) } catch { /* ignore */ }
  })

  it('exportiert den Marker-Prefix', () => {
    expect(CRELA_SDK_MARKER_PREFIX).toBe('CRELA_SDKv2_')
  })

  it('verlangt toolSlug und gueltigen markerToken', () => {
    const { pubKeyHex } = generateKeys()
    expect(() => new LicenseVerifier({ toolSlug: '', markerToken: TEST_MARKER, pubkeyHex: pubKeyHex }))
      .toThrow(LicenseError)
    expect(() => new LicenseVerifier({ toolSlug: 'x', markerToken: '', pubkeyHex: pubKeyHex }))
      .toThrow(LicenseError)
    expect(() => new LicenseVerifier({ toolSlug: 'x', markerToken: 'falsches-format', pubkeyHex: pubKeyHex }))
      .toThrow(LicenseError)
  })

  it('env_handoff: gueltiges JWT aus env-var liefert Claims', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const jwt = makeJwt(privKey, validPayload('my-tool'))
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      deviceFp: 'test-fingerprint',
    })
    const claims = v.verify()
    expect(claims.tool).toBe('my-tool')
    expect(claims.sub).toBe('license-uuid-123')
    expect(claims.isDev).toBe(false)
  })

  it('cache_file_fallback: liest JWT aus Cache wenn keine env-var', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const jwt = makeJwt(privKey, validPayload('my-tool'))
    const cachePath = join(TMP, 'my-tool.jwt')
    writeFileSync(cachePath, jwt)

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath,
      deviceFp: 'test-fingerprint',
    })
    const claims = v.verify()
    expect(claims.tool).toBe('my-tool')
  })

  it('wrong_tool_slug: JWT für falsches Tool schlägt fehl', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const jwt = makeJwt(privKey, validPayload('other-tool'))
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    expectCode(() => v.verify(), 'WRONG_TOOL')
  })

  it('expired_jwt: JWT weit über Skew abgelaufen schlägt fehl', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const payload = validPayload('my-tool')
    payload.exp = nowSeconds() - 1000
    const jwt = makeJwt(privKey, payload)
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    expectCode(() => v.verify(), 'EXPIRED')
  })

  it('expired_within_skew: 60s abgelaufen aber innerhalb Skew ist OK', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const payload = validPayload('my-tool')
    payload.exp = nowSeconds() - 60
    const jwt = makeJwt(privKey, payload)
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      deviceFp: 'test-fingerprint',
    })
    expect(() => v.verify()).not.toThrow()
  })

  it('invalid_signature: JWT mit anderem Key signiert schlägt fehl', () => {
    const { privKey } = generateKeys()
    const { pubKeyHex: wrongPubKey } = generateKeys()
    const jwt = makeJwt(privKey, validPayload('my-tool'))
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: wrongPubKey,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    expectCode(() => v.verify(), 'INVALID_SIGNATURE')
  })

  it('dev_mode: CRELA_DEV_MODE=1 ueberspringt Verifikation (nur mit allowDevMode)', () => {
    process.env.CRELA_DEV_MODE = '1'
    const { pubKeyHex } = generateKeys()

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      allowDevMode: true,
    })
    const claims = v.verify()
    expect(claims.isDev).toBe(true)
    expect(claims.tool).toBe('my-tool')
  })

  it('dev_mode_off_by_default: ohne allowDevMode wird CRELA_DEV_MODE ignoriert', () => {
    process.env.CRELA_DEV_MODE = '1'
    const { pubKeyHex } = generateKeys()

    // Convenience-/Default-Pfad: kein allowDevMode -> dev-mode aus.
    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    try {
      v.verify()
      expect.fail('should have thrown')
    } catch (e) {
      expect(e).toBeInstanceOf(LicenseError)
      expect((e as LicenseError).code).toBe('NOT_LAUNCHED_FROM_CRELA')
    }
  })

  it('no_jwt_anywhere: weder env noch Cache liefert NOT_LAUNCHED_FROM_CRELA', () => {
    const { pubKeyHex } = generateKeys()
    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    expectCode(() => v.verify(), 'NOT_LAUNCHED_FROM_CRELA')
  })

  it('empty_env: leerer env-var faellt auf Cache zurueck', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const jwt = makeJwt(privKey, validPayload('my-tool'))
    process.env.CRELA_LICENSE_JWT = ''
    const cachePath = join(TMP, 'my-tool.jwt')
    writeFileSync(cachePath, jwt)

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath,
      deviceFp: 'test-fingerprint',
    })
    expect(() => v.verify()).not.toThrow()
  })

  it('dev_mode_disallowed: allowDevMode=false sperrt CRELA_DEV_MODE', () => {
    process.env.CRELA_DEV_MODE = '1'
    const { pubKeyHex } = generateKeys()

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      allowDevMode: false,
    })
    try {
      v.verify()
      expect.fail('should have thrown')
    } catch (e) {
      expect(e).toBeInstanceOf(LicenseError)
      expect((e as LicenseError).code).toBe('NOT_LAUNCHED_FROM_CRELA')
    }
  })

  it('copied_token_other_device: fp-Mismatch wird abgelehnt (WRONG_DEVICE)', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const payload = validPayload('my-tool')
    payload.fp = 'device-A'
    const jwt = makeJwt(privKey, payload)
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      deviceFp: 'device-B', // App laeuft auf einer anderen Maschine
    })
    try {
      v.verify()
      expect.fail('should have thrown')
    } catch (e) {
      expect(e).toBeInstanceOf(LicenseError)
      expect((e as LicenseError).code).toBe('WRONG_DEVICE')
    }
  })

  it('matching_device_fp: gleicher fp geht durch', () => {
    const { privKey, pubKeyHex } = generateKeys()
    const payload = validPayload('my-tool')
    payload.fp = 'device-A'
    const jwt = makeJwt(privKey, payload)
    process.env.CRELA_LICENSE_JWT = jwt

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
      deviceFp: 'DEVICE-A', // case-insensitiver Vergleich
    })
    const claims = v.verify()
    expect(claims.fp).toBe('device-A')
  })

  it('malformed_jwt: kaputter Token schlaegt sauber fehl', () => {
    const { pubKeyHex } = generateKeys()
    process.env.CRELA_LICENSE_JWT = 'this.is.not-a-real-jwt!!'

    const v = new LicenseVerifier({
      toolSlug: 'my-tool',
      markerToken: TEST_MARKER,
      pubkeyHex: pubKeyHex,
      cachePath: join(TMP, 'nonexistent.jwt'),
    })
    try {
      v.verify()
      expect.fail('should have thrown')
    } catch (e) {
      expect(e).toBeInstanceOf(LicenseError)
      expect(['INVALID_JWT_FORMAT', 'INVALID_SIGNATURE']).toContain((e as LicenseError).code)
    }
  })
})

describe('deviceFingerprint', () => {
  // Liefert genau den Wert, an den der Launcher die Lizenz bindet (Vertrag Punkt 5).
  it('ist die Maschinen-ID, die auch die Prüfung nimmt', () => {
    const keys = generateKeys()
    const fp = deviceFingerprint()
    expect(fp.length).toBeGreaterThan(0)
    process.env.CRELA_LICENSE_JWT = makeJwt(keys.privKey, { ...validPayload('fp-tool'), fp })
    try {
      const v = new LicenseVerifier({ toolSlug: 'fp-tool', markerToken: TEST_MARKER, pubkeyHex: keys.pubKeyHex, cachePath: join(tmpdir(), 'crela-none.jwt') })
      expect(v.verify().fp).toBe(fp)
    } finally {
      delete process.env.CRELA_LICENSE_JWT
    }
  })
})

describe('gemeinsame Testfälle (shared/license.vectors.json)', () => {
  const vectors = JSON.parse(readFileSync(join(__dirname, '..', '..', '..', 'shared', 'license.vectors.json'), 'utf8')) as {
    pubkey_hex: string
    tool: string
    device_fp: string
    cases: { id: string; env: string | null; cache: string | null; expect: string; claims?: Record<string, unknown> }[]
  }

  for (const c of vectors.cases) {
    it(c.id, async () => {
      const dir = await fs.mkdtemp(join(tmpdir(), 'crela-license-vectors-'))
      const cachePath = join(dir, `${vectors.tool}.jwt`)
      try {
        if (c.cache !== null) writeFileSync(cachePath, c.cache)
        if (c.env === null) delete process.env.CRELA_LICENSE_JWT
        else process.env.CRELA_LICENSE_JWT = c.env
        const verifier = new LicenseVerifier({
          toolSlug: vectors.tool, markerToken: TEST_MARKER, pubkeyHex: vectors.pubkey_hex, cachePath, deviceFp: vectors.device_fp,
        })
        let result: string
        let claims: LicenseClaims | undefined
        try {
          claims = verifier.verify()
          result = 'ok'
        } catch (e) {
          result = e instanceof LicenseError ? e.code : `kein LicenseError: ${String(e)}`
        }
        expect(result).toBe(c.expect)
        if (c.claims) {
          const { isDev, ...rest } = claims!
          expect(isDev).toBe(false)
          expect(rest).toEqual(c.claims)
        }
      } finally {
        delete process.env.CRELA_LICENSE_JWT
        await fs.rm(dir, { recursive: true, force: true })
      }
    })
  }
})

describe('ageSignal (California Digital Age Assurance Act)', () => {
  // Gemeinsame Testvektoren mit dem Launcher und dem Rust-SDK.
  const vectors = JSON.parse(readFileSync(join(__dirname, '..', '..', '..', 'shared', 'age-signal.vectors.json'), 'utf8')) as {
    env: string
    brackets: string[]
    none: string
  }

  it('liefert die Altersgruppe, die der Launcher setzt', () => {
    expect(AGE_BRACKETS).toEqual(vectors.brackets)
    for (const bracket of AGE_BRACKETS) {
      expect(ageSignal({ [vectors.env]: bracket })).toBe(bracket)
    }
  })

  it('liefert null ohne Signal: "none", fehlende oder unbekannte Werte', () => {
    expect(ageSignal({ [vectors.env]: vectors.none })).toBeNull()
    expect(ageSignal({})).toBeNull()
    expect(ageSignal({ [vectors.env]: '21' })).toBeNull()
  })

  it('liest ohne Argument process.env', () => {
    const before = process.env.CRELA_AGE_SIGNAL
    process.env.CRELA_AGE_SIGNAL = '13-15'
    try {
      expect(ageSignal()).toBe('13-15')
    } finally {
      if (before === undefined) delete process.env.CRELA_AGE_SIGNAL
      else process.env.CRELA_AGE_SIGNAL = before
    }
  })
})
