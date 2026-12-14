/**
 * Crela License SDK - Node.js / Electron
 *
 * Required integration for tools on the Crela marketplace (paid and free).
 * The SDK reads a JWT signed by the Crela launcher, either from the
 * environment variable `CRELA_LICENSE_JWT` or from a shared cache file, and
 * verifies it offline against a compiled-in Ed25519 public key. No network
 * call happens.
 *
 * Typical use in an Electron `main.ts`:
 *
 *     import { verifyOrExit, CRELA_SDK_MARKER } from '@crela/license'
 *     verifyOrExit('my-tool', CRELA_SDK_MARKER)
 *
 * Marker and public key are usually injected through a bundler define at
 * build time, or read from a file generated during the build.
 */

import { promises as fs, readFileSync } from 'node:fs'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { homedir, platform } from 'node:os'
import { createRequire } from 'node:module'
import { createPublicKey, verify as cryptoVerify } from 'node:crypto'

/** Prefix of the v2 marker; the full token comes from the developer dashboard. */
export const CRELA_SDK_MARKER_PREFIX = 'CRELA_SDKv2_' as const

/**
 * The marker token is passed in by the tool code through the constructor, so
 * that the value ends up as a string literal in the bundle where the review
 * agent can find it. This constant is only for apps that injected the marker
 * at build time through a define.
 *
 * Example with esbuild:
 *   --define:CRELA_SDK_MARKER=\"$CRELA_SDK_MARKER\"
 */
declare const CRELA_SDK_MARKER: string | undefined
export const CRELA_SDK_MARKER_CONST: string | undefined =
  typeof CRELA_SDK_MARKER !== 'undefined' ? CRELA_SDK_MARKER : undefined

const SKEW_SECONDS = 300 // 5 Minuten Clock-Skew-Toleranz

export class LicenseError extends Error {
  constructor(public code: LicenseErrorCode, message: string) {
    super(message)
    this.name = 'LicenseError'
  }
}

export type LicenseErrorCode =
  | 'NOT_LAUNCHED_FROM_CRELA'
  | 'INVALID_JWT_FORMAT'
  | 'INVALID_SIGNATURE'
  | 'EXPIRED'
  | 'WRONG_TOOL'
  | 'WRONG_DEVICE'
  | 'MISSING_CLAIM'
  | 'INVALID_PUBKEY'
  | 'INVALID_MARKER'

export interface LicenseClaims {
  /** Licence id (UUID) */
  sub: string
  /** Tool-Slug */
  tool: string
  /** Device-Fingerprint */
  fp: string
  /** Unix timestamp, issued at */
  iat: number
  /** Unix timestamp, expires at */
  exp: number
  /** Grace period in seconds */
  grace: number
  /** True when CRELA_DEV_MODE=1 (verification skipped) */
  isDev: boolean
}

export interface VerifierOptions {
  /** Tool slug; must match the `tool` claim in the licence */
  toolSlug: string
  /** Marker token from the developer dashboard. Must start with CRELA_SDKv2_. */
  markerToken: string
  /** Ed25519 public key (32 bytes hex). Defaults to the BUILD_TIME_PUBKEY_HEX constant. */
  pubkeyHex?: string
  /** Override the cache path (default: <DATA_LOCAL>/crela/licenses/<slug>.jwt). */
  cachePath?: string
  /**
   * Allow dev mode (`CRELA_DEV_MODE=1`). Defaults to FALSE and has to be
   * enabled explicitly for local development. Shipped tools leave it off, so
   * that end users cannot bypass the licence check with an environment
   * variable.
   */
  allowDevMode?: boolean
  /**
   * Override the local device fingerprint (tests only). Production uses the
   * machine id (node-machine-id, original) - the same source the launcher
   * uses.
   */
  deviceFp?: string
}

/**
 * Production public key for Ed25519 JWT verification against crela.io.
 * Taken from the `x` field of the production CRELA_LICENSE_SIGNING_JWK,
 * base64url-decoded, as 32-byte hex. Used as the default and overridable
 * through a bundler define (CRELA_LICENSE_PUBKEY_HEX), e.g. for self-hosted
 * Crela instances.
 */
const PRODUCTION_PUBKEY_HEX = 'c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231'

declare const CRELA_LICENSE_PUBKEY_HEX: string | undefined
const BUILD_TIME_PUBKEY_HEX: string =
  typeof CRELA_LICENSE_PUBKEY_HEX !== 'undefined' && CRELA_LICENSE_PUBKEY_HEX.length === 64
    ? CRELA_LICENSE_PUBKEY_HEX
    : PRODUCTION_PUBKEY_HEX

export class LicenseVerifier {
  private readonly toolSlug: string
  private readonly pubkeyHex: string
  private readonly cachePath: string | undefined
  private readonly allowDevMode: boolean
  private readonly deviceFp: string | undefined

  constructor(opts: VerifierOptions) {
    if (!opts.toolSlug) throw new LicenseError('MISSING_CLAIM', 'toolSlug is required')
    if (!opts.markerToken || !opts.markerToken.startsWith(CRELA_SDK_MARKER_PREFIX)) {
      throw new LicenseError('INVALID_MARKER', `markerToken must start with "${CRELA_SDK_MARKER_PREFIX}"`)
    }
    this.toolSlug = opts.toolSlug
    this.pubkeyHex = opts.pubkeyHex ?? BUILD_TIME_PUBKEY_HEX
    this.cachePath = opts.cachePath
    this.allowDevMode = opts.allowDevMode ?? false
    this.deviceFp = opts.deviceFp
  }

  /**
   * Local device fingerprint. The source is node-machine-id (original) - the
   * MachineGuid / IOPlatformUUID / machine-id, exactly what the launcher
   * (machine-uid 0.5) writes into the licence. An override wins if set
   * (tests). Returns null when the id cannot be determined.
   */
  private resolveDeviceFp(): string | null {
    if (this.deviceFp !== undefined) return this.deviceFp
    return machineId()
  }

  verify(): LicenseClaims {
    if (this.allowDevMode && process.env.CRELA_DEV_MODE === '1') {
      return this.devClaims()
    }

    const token = this.resolveToken()
    const claims = this.verifyJwt(token)

    if (claims.tool !== this.toolSlug) {
      throw new LicenseError(
        'WRONG_TOOL',
        `Licence was issued for "${claims.tool}", expected "${this.toolSlug}"`,
      )
    }

    const now = nowSeconds()
    if (claims.exp + SKEW_SECONDS < now) {
      throw new LicenseError('EXPIRED', 'Licence has expired')
    }

    // Geraetebindung: der fp-Claim muss zur lokalen Maschine passen, sonst
    // laesst sich ein gueltiges Token einfach auf beliebig viele Rechner
    // kopieren. Quelle ist node-machine-id (original) - dieselbe ID, die der
    // Launcher (machine-uid) ins JWT schreibt. Fail-closed, wenn die ID nicht
    // ermittelbar ist (ein vom Launcher gestartetes Tool hat immer eine).
    const localFp = this.resolveDeviceFp()
    if (localFp === null || localFp.toLowerCase() !== claims.fp.toLowerCase()) {
      throw new LicenseError(
        'WRONG_DEVICE',
        'Licence is bound to a different device (it was copied from another machine)',
      )
    }

    return claims
  }

  /** On failure: message on stderr + process.exit(0xC1). */
  verifyOrExit(): LicenseClaims {
    try {
      return this.verify()
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      process.stderr.write(`crela-license: ${msg}\n`)
      process.stderr.write('Please start this app through the Crela launcher.\n')
      process.exit(0xc1)
    }
  }

  private resolveToken(): string {
    const envToken = process.env.CRELA_LICENSE_JWT
    if (envToken && envToken.length > 0) return envToken

    const cached = this.readCacheFile()
    if (cached) return cached

    throw new LicenseError(
      'NOT_LAUNCHED_FROM_CRELA',
      'No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.',
    )
  }

  private resolveCachePath(): string {
    if (this.cachePath) return this.cachePath
    return join(dataLocalDir(), 'crela', 'licenses', `${this.toolSlug}.jwt`)
  }

  private readCacheFile(): string | null {
    const path = this.resolveCachePath()
    if (!existsSync(path)) return null
    try {
      const raw = readFileSync(path, 'utf-8').trim()
      return raw.length > 0 ? raw : null
    } catch {
      return null
    }
  }

  private devClaims(): LicenseClaims {
    const now = nowSeconds()
    return {
      sub: 'dev-mode',
      tool: this.toolSlug,
      fp: 'dev-fingerprint',
      iat: now,
      exp: now + 86_400,
      grace: 86_400,
      isDev: true,
    }
  }

  private verifyJwt(token: string): LicenseClaims {
    if (!this.pubkeyHex || this.pubkeyHex.length !== 64) {
      throw new LicenseError('INVALID_PUBKEY', 'Ed25519 public key is missing or malformed')
    }

    const parts = token.split('.')
    if (parts.length !== 3) {
      throw new LicenseError('INVALID_JWT_FORMAT', 'Malformed licence token')
    }

    let payloadBytes: Buffer
    let sigBytes: Buffer
    try {
      payloadBytes = base64UrlDecode(parts[1])
      sigBytes = base64UrlDecode(parts[2])
    } catch {
      throw new LicenseError('INVALID_JWT_FORMAT', 'Licence token is not valid base64')
    }

    if (sigBytes.length !== 64) {
      throw new LicenseError('INVALID_JWT_FORMAT', `Licence signature has wrong length: ${sigBytes.length}`)
    }

    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`)
    const pubkey = ed25519PublicKey(this.pubkeyHex)

    const ok = cryptoVerify(null, signingInput, pubkey, sigBytes)
    if (!ok) {
      throw new LicenseError('INVALID_SIGNATURE', 'Licence signature could not be verified')
    }

    let parsed: unknown
    try {
      parsed = JSON.parse(payloadBytes.toString('utf-8'))
    } catch {
      throw new LicenseError('INVALID_JWT_FORMAT', 'Licence payload is not valid JSON')
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new LicenseError('INVALID_JWT_FORMAT', 'Licence payload is not a JSON object')
    }
    const raw = parsed as Record<string, unknown>

    const exp = unsignedInt(raw.exp)
    if (exp === null) {
      throw new LicenseError('MISSING_CLAIM', 'Licence claim "exp" is missing or not a non-negative integer')
    }
    return {
      sub: requireString(raw, 'sub'),
      tool: requireString(raw, 'tool'),
      fp: requireString(raw, 'fp'),
      iat: unsignedInt(raw.iat) ?? 0,
      exp,
      grace: unsignedInt(raw.grace) ?? 0,
      isDev: false,
    }
  }
}

/** Convenience: verifiziert und exitet bei Fehler. */
export function verifyOrExit(toolSlug: string, markerToken: string, pubkeyHex?: string): LicenseClaims {
  return new LicenseVerifier({ toolSlug, markerToken, pubkeyHex }).verifyOrExit()
}

/**
 * The device id the licence is bound to (the `fp` claim): MachineGuid on Windows, IOPlatformUUID on
 * macOS, machine-id on Linux. Empty string when the id cannot be read; the licence check then fails.
 */
export function deviceFingerprint(): string {
  return machineId() ?? ''
}

function machineId(): string | null {
  try {
    const mod = createRequire(import.meta.url)('node-machine-id') as {
      machineIdSync: (original?: boolean) => string
    }
    const id = mod.machineIdSync(true)
    return id && id.length > 0 ? id : null
  } catch {
    return null
  }
}

/** Age brackets of California's Digital Age Assurance Act (Civ. Code § 1798.501 (a)(2)). */
export const AGE_BRACKETS = ['under-13', '13-15', '16-17', '18-plus'] as const
export type AgeBracket = (typeof AGE_BRACKETS)[number]

/**
 * Age signal from the Crela Launcher (California Digital Age Assurance Act, in force from
 * January 1, 2027). The launcher asks the operating system for the age bracket of the device's
 * primary user and hands the latest answer to your tool at every start in `CRELA_AGE_SIGNAL`.
 * Call this when your tool starts. Returns null when there is no signal: the operating system
 * gave none (Linux, Windows without the age API, no age on the account), or the tool was not
 * started by the launcher.
 */
export function ageSignal(env: NodeJS.ProcessEnv = process.env): AgeBracket | null {
  const value = env.CRELA_AGE_SIGNAL
  return AGE_BRACKETS.find(b => b === value) ?? null
}

/** Strict base64url without padding (contract point 3); anything else is a malformed token. */
function base64UrlDecode(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not base64url')
  return Buffer.from(s, 'base64url')
}

function ed25519PublicKey(hex: string): import('node:crypto').KeyObject {
  // SubjectPublicKeyInfo DER prefix fuer Ed25519: 302a300506032b6570032100
  const prefix = Buffer.from('302a300506032b6570032100', 'hex')
  const keyBytes = Buffer.from(hex, 'hex')
  const spki = Buffer.concat([prefix, keyBytes])
  return createPublicKey({ key: spki, format: 'der', type: 'spki' })
}

function dataLocalDir(): string {
  const p = platform()
  if (p === 'win32') {
    return process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local')
  }
  if (p === 'darwin') {
    return join(homedir(), 'Library', 'Application Support')
  }
  return process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share')
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

function requireString(o: Record<string, unknown>, key: string): string {
  const v = o[key]
  if (typeof v !== 'string' || v.length === 0) {
    throw new LicenseError('MISSING_CLAIM', `Licence claim "${key}" is missing or not a string`)
  }
  return v
}

function unsignedInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null
}
