/*!
 * Copyright (c) 2025 Digital Credentials Consortium (Typescript conversion).
 * Copyright (c) 2021 Digital Bazaar, Inc. All rights reserved.
 */
import {
  AbstractKeyPair,
  type GenerateKeyPairOptions,
  type IJSONWebKeyDocument,
  type IJSONWebPublicKey,
  type IKeyPair,
  type IKeyPairCore,
  type IMultikeyDocument,
  type IMultikeyPair,
  type IOKPPublicJWK,
  type IOKPSecretJWK,
  type IPublicKey,
  type IPublicMultikey,
  type ISigner,
  type IVerificationKeyPair2018,
  type IVerificationKeyPair2020,
  type IVerificationResult,
  type IVerifier
} from '@interop/data-integrity-core'
import {
  decodeMultikey,
  MultikeyCodec
} from '@interop/data-integrity-core/multihash'

import { base58btc, base64url } from './baseX.js'
import ed25519 from './ed25519.js'

const SUITE_ID = 'Ed25519VerificationKey2020'
// multibase base58-btc header
const MULTIBASE_BASE58BTC_HEADER = 'z'
// multicodec ed25519-pub header as varint
const MULTICODEC_ED25519_PUB_HEADER = new Uint8Array([0xed, 0x01])
// multicodec ed25519-priv header as varint
const MULTICODEC_ED25519_PRIV_HEADER = new Uint8Array([0x80, 0x26])
const MULTIKEY_CONTEXT_V1_URL = 'https://w3id.org/security/multikey/v1'

// for ed25519 keys, @see https://www.w3.org/TR/cid-1.0/#Multikey
const MULTIBASE_MULTIKEY_PREFIX = 'z6Mk'

/**
 * Options for {@link Ed25519VerificationKey.export}.
 */
interface MultikeyExportOptions {
  publicKey?: boolean
  secretKey?: boolean
  includeContext?: boolean
  canonicalize?: boolean
}

export class Ed25519VerificationKey extends AbstractKeyPair {
  static SUITE_CONTEXT: string =
    'https://w3id.org/security/suites/ed25519-2020/v1'

  /**
   * The `@context` URLs that `fromKeyDocument` accepts: the
   * Ed25519VerificationKey2020 suite context and the Multikey context. A key
   * exported via `export()` carries the Multikey context, so both must be
   * recognized when re-importing a dereferenced verification method.
   */
  static SUITE_CONTEXTS: string[] = [
    'https://w3id.org/security/suites/ed25519-2020/v1',
    MULTIKEY_CONTEXT_V1_URL
  ]

  static suite: string = SUITE_ID
  // Used by `@interop/did-io` and `@interop/did-method-key` drivers
  //   for registering supported methods via `use()`
  static multibaseHeader: string = MULTIBASE_MULTIKEY_PREFIX

  publicKeyMultibase: string
  privateKeyMultibase?: string

  /**
   * An implementation of the Ed25519VerificationKey2020 spec, for use with
   * Linked Data Proofs.
   *
   * @see https://w3c-ccg.github.io/lds-ed25519-2020/#ed25519verificationkey2020
   * @see https://github.com/digitalbazaar/jsonld-signatures
   *
   * @param {object} options - Options hashmap.
   * @param {string} options.controller - Controller DID or document url.
   * @param {string} [options.id] - The key ID. If not provided, will be
   *   composed of controller and key fingerprint as hash fragment.
   * @param {string} options.publicKeyMultibase - Multibase encoded public key
   *   with a multicodec ed25519-pub varint header [0xed, 0x01].
   * @param {string} [options.privateKeyMultibase] - Multibase private key
   *   with a multicodec ed25519-priv varint header [0x80, 0x26].
   * @param {string} [options.revoked] - Timestamp of when the key has been
   *   revoked, in RFC3339 format. If not present, the key itself is considered
   *   not revoked. Note that this mechanism is slightly different than DID
   *   Document key revocation, where a DID controller can revoke a key from
   *   that DID by removing it from the DID Document.
   */
  constructor({
    id,
    controller,
    revoked,
    publicKeyMultibase,
    privateKeyMultibase
  }: IVerificationKeyPair2020 = {}) {
    super({ id, controller, revoked })
    this.type = SUITE_ID
    if (!publicKeyMultibase) {
      throw new TypeError('The "publicKeyMultibase" property is required.')
    }

    if (!_isValidKeyHeader(publicKeyMultibase, MultikeyCodec.ED25519_PUB)) {
      throw new TypeError(
        '"publicKeyMultibase" has invalid header bytes: ' +
          `"${publicKeyMultibase}".`
      )
    }

    if (
      privateKeyMultibase &&
      !_isValidKeyHeader(privateKeyMultibase, MultikeyCodec.ED25519_PRIV)
    ) {
      throw new Error('"privateKeyMultibase" has invalid header bytes.')
    }

    // assign valid key values
    this.publicKeyMultibase = publicKeyMultibase
    this.privateKeyMultibase = privateKeyMultibase

    // set key identifier if controller is provided
    if (controller && this.controller && !this.id) {
      this.id = `${this.controller}#${this.fingerprint()}`
    }
  }

  /**
   * Imports a key pair from an externally fetched verification method document,
   * optionally checking it for revocation and a recognized `@context`.
   *
   * Overrides the base implementation so that either the
   * Ed25519VerificationKey2020 suite context or the Multikey context (which
   * `export()` emits) satisfies the context check.
   *
   * @param options {object} - Options hashmap.
   * @param options.document {IKeyPairCore} - Externally fetched key document.
   * @param [options.checkContext=true] {boolean} - Whether to require a
   *   recognized `@context` on the document.
   * @param [options.checkRevoked=true] {boolean} - Whether to throw if the
   *   document carries a `revoked` timestamp.
   *
   * @returns {Promise<Ed25519VerificationKey>} An Ed25519 Key Pair.
   */
  static async fromKeyDocument({
    document,
    checkContext = true,
    checkRevoked = true
  }: {
    document: IKeyPairCore
    checkContext?: boolean
    checkRevoked?: boolean
  }): Promise<Ed25519VerificationKey> {
    if (checkContext) {
      const documentContexts = Array.isArray(document['@context'])
        ? document['@context']
        : [document['@context']]
      const hasSuiteContext = Ed25519VerificationKey.SUITE_CONTEXTS.some(
        suiteContext => documentContexts.includes(suiteContext)
      )
      if (!hasSuiteContext) {
        throw new Error(
          'Key document does not contain a required context, one of: ' +
            `"${Ed25519VerificationKey.SUITE_CONTEXTS.join('", "')}".`
        )
      }
    }
    if (checkRevoked && (document.revoked ?? '') !== '') {
      throw new Error(
        `Key has been revoked since: "${document.revoked ?? ''}".`
      )
    }
    return Ed25519VerificationKey.from(document as IKeyPair | IPublicKey)
  }

  /**
   * Creates an Ed25519 Key Pair from an existing serialized key pair.
   *
   * @param {object} options - Key pair options (see constructor).
   * @example
   * > const keyPair = await Ed25519VerificationKey.from({
   * controller: 'did:ex:1234',
   * type: 'Ed25519VerificationKey2020',
   * publicKeyMultibase,
   * privateKeyMultibase
   * });
   *
   * @returns {Promise<Ed25519VerificationKey>} An Ed25519 Key Pair.
   */
  static async from(
    options: IKeyPair | IPublicKey
  ): Promise<Ed25519VerificationKey> {
    if (options.type === 'Multikey') {
      return Ed25519VerificationKey.fromMultikey(options as IMultikeyDocument)
    }
    if (options.type === 'Ed25519VerificationKey2018') {
      return Ed25519VerificationKey.fromEd25519VerificationKey2018({
        keyPair: options as IVerificationKeyPair2018
      })
    }
    if (options.type === 'JsonWebKey') {
      return Ed25519VerificationKey.fromJsonWebKey(
        options as IJSONWebKeyDocument
      )
    }
    return new Ed25519VerificationKey(options as IVerificationKeyPair2020)
  }

  /**
   * Creates a key pair instance from a Multikey verification method.
   *
   * @see https://www.w3.org/TR/cid-1.0/#Multikey
   *
   * @param options {IMultikeyDocument} - A Multikey-typed key document.
   * @param [options.id] {string}
   * @param [options.controller] {string}
   * @param [options.publicKeyMultibase] {string}
   * @param [options.secretKeyMultibase] {string}
   * @param [options.revoked] {string}
   *
   * @returns {Ed25519VerificationKey}
   */
  static fromMultikey(options: IMultikeyDocument): Ed25519VerificationKey {
    const { id, controller, publicKeyMultibase, revoked } = options
    if (!_isValidKeyHeader(publicKeyMultibase, MultikeyCodec.ED25519_PUB)) {
      throw new TypeError(
        '"publicKeyMultibase" has invalid header bytes: ' +
          `"${publicKeyMultibase}".`
      )
    }

    let privateKeyMultibase: string | undefined
    if ('secretKeyMultibase' in options) {
      const { secretKeyMultibase } = options
      let secretBytes: Uint8Array
      try {
        ;({ keyBytes: secretBytes } = decodeMultikey({
          multikey: secretKeyMultibase,
          expectedCodec: MultikeyCodec.ED25519_PRIV
        }))
      } catch (err: any) {
        throw new Error('"secretKeyMultibase" has invalid header bytes.', {
          cause: err
        })
      }

      if (secretBytes.length === 32) {
        // Canonical 32-byte Multikey secret (seed only). Re-concatenate with the
        // public key bytes to rebuild the 64-byte seed||pub buffer that the sign
        // path requires.
        const { keyBytes: publicKeyBytes } = decodeMultikey({
          multikey: publicKeyMultibase,
          expectedCodec: MultikeyCodec.ED25519_PUB
        })
        const combinedBytes = new Uint8Array(64)
        combinedBytes.set(secretBytes)
        combinedBytes.set(publicKeyBytes, 32)
        privateKeyMultibase = _encodeMbKey(
          MULTICODEC_ED25519_PRIV_HEADER,
          combinedBytes
        )
      } else {
        // Legacy 64-byte Multikey secret (seed||pub) -- pass through as-is.
        // decodeMultikey only accepts 32 or 64 bytes for this codec, so this
        // branch is exactly the 64-byte case.
        privateKeyMultibase = secretKeyMultibase
      }
    }

    return new Ed25519VerificationKey({
      id,
      controller,
      revoked,
      publicKeyMultibase,
      privateKeyMultibase
    })
  }

  /**
   * Instance creation method for backwards compatibility with the
   * `Ed25519VerificationKey2018` key suite.
   *
   * @see https://github.com/digitalbazaar/ed25519-verification-key-2018
   * @typedef {object} Ed25519VerificationKey2018
   * @param {Ed25519VerificationKey2018} keyPair - Ed25519 2018 suite key pair.
   *
   * @returns {Ed25519VerificationKey} - 2020 suite instance.
   */
  static fromEd25519VerificationKey2018({
    keyPair
  }: {
    keyPair: IVerificationKeyPair2018
  }): Ed25519VerificationKey {
    if (!keyPair.publicKeyBase58) {
      throw new Error('keyPair.publicKeyBase58 property is required.')
    }
    const publicKeyMultibase = _encodeMbKey(
      MULTICODEC_ED25519_PUB_HEADER,
      base58btc.decode(keyPair.publicKeyBase58)
    )
    const newKeyPair = new Ed25519VerificationKey({
      id: keyPair.id,
      controller: keyPair.controller,
      publicKeyMultibase
    })

    if (keyPair.privateKeyBase58) {
      newKeyPair.privateKeyMultibase = _encodeMbKey(
        MULTICODEC_ED25519_PRIV_HEADER,
        base58btc.decode(keyPair.privateKeyBase58)
      )
    }

    return newKeyPair
  }

  /**
   * Creates a key pair instance from a CID-spec `JsonWebKey` document.
   * Accepts a public-only verification method (`IJSONWebPublicKey`) -- the
   * common case for DID document VMs -- or a full pair (`IJsonWebKeyPair`,
   * which adds `secretKeyJwk`).
   *
   * @see https://www.w3.org/TR/cid-1.0/#JsonWebKey
   *
   * @param options {IJSONWebKeyDocument} - A `type: 'JsonWebKey'` document.
   *
   * @returns {Promise<Ed25519VerificationKey>} Resolves with key pair.
   */
  static async fromJsonWebKey(
    options: IJSONWebKeyDocument
  ): Promise<Ed25519VerificationKey> {
    const { id, type, controller, publicKeyJwk } = options
    if (type !== 'JsonWebKey') {
      throw new TypeError(`Invalid key type: "${type}".`)
    }
    // narrow publicKeyJwk (IPublicJwk = IEcPublicJwk | IOKPPublicJWK |
    // IRsaPublicJwk) to IOKPPublicJWK via kty/crv checks
    if (publicKeyJwk.kty !== 'OKP') {
      throw new TypeError('publicKeyJwk "kty" is required to be "OKP".')
    }
    if (publicKeyJwk.crv !== 'Ed25519') {
      throw new TypeError('publicKeyJwk "crv" is required to be "Ed25519".')
    }
    const publicKeyBytes = base64url.decode(publicKeyJwk.x)
    const publicKeyMultibase = _encodeMbKey(
      MULTICODEC_ED25519_PUB_HEADER,
      publicKeyBytes
    )

    const inputKeyDocument: IVerificationKeyPair2020 = {
      id,
      controller,
      publicKeyMultibase
    }
    if ('secretKeyJwk' in options) {
      // narrow ISecretJwk to IOKPSecretJWK
      const { secretKeyJwk } = options
      if (secretKeyJwk.kty !== 'OKP') {
        throw new TypeError('secretKeyJwk "kty" is required to be "OKP".')
      }
      if (secretKeyJwk.crv !== 'Ed25519') {
        throw new TypeError('secretKeyJwk "crv" is required to be "Ed25519".')
      }
      const privateKeyBytes = base64url.decode(secretKeyJwk.d)

      // Concat the private and public key bytes
      const combinedPrivatePublicBytes = new Uint8Array(
        privateKeyBytes.length + publicKeyBytes.length
      )
      combinedPrivatePublicBytes.set(privateKeyBytes)
      combinedPrivatePublicBytes.set(publicKeyBytes, privateKeyBytes.length)

      inputKeyDocument.privateKeyMultibase = _encodeMbKey(
        MULTICODEC_ED25519_PRIV_HEADER,
        combinedPrivatePublicBytes
      )
    }

    return Ed25519VerificationKey.from(inputKeyDocument)
  }

  /**
   * Generates a KeyPair with an optional deterministic seed.
   *
   * @param {object} [options={}] - Options hashmap.
   * @param {Uint8Array} [options.seed] - A 32-byte seed for a deterministic
   *   key. It is used directly as the Ed25519 private seed, with no key
   *   derivation. Do not reuse one seed across algorithms or parameter sets.
   *   Derive a separate seed for each. An X25519 key converted from this key
   *   with `fromEd25519()` is tied to the same seed. The `@interop` did CLI
   *   shows caller-side derivation (HKDF-SHA256 per algorithm). Any other
   *   length or type throws a `TypeError`.
   *
   * @returns {Promise<Ed25519VerificationKey>} Resolves with generated
   *   public/private key pair.
   */
  static async generate({
    seed,
    ...keyPairOptions
  }: GenerateKeyPairOptions = {}): Promise<Ed25519VerificationKey> {
    let keyObject
    if (seed !== undefined) {
      if (!(seed instanceof Uint8Array)) {
        throw new TypeError('"seed" must be a Uint8Array.')
      }
      if (seed.length !== 32) {
        throw new TypeError('Secret key seed must be 32 bytes.')
      }
      keyObject = await ed25519.generateKeyPairFromSeed(seed)
    } else {
      keyObject = await ed25519.generateKeyPair()
    }
    const publicKeyMultibase = _encodeMbKey(
      MULTICODEC_ED25519_PUB_HEADER,
      keyObject.publicKey
    )

    const privateKeyMultibase = _encodeMbKey(
      MULTICODEC_ED25519_PRIV_HEADER,
      keyObject.secretKey
    )

    return new Ed25519VerificationKey({
      publicKeyMultibase,
      privateKeyMultibase,
      ...keyPairOptions
    })
  }

  /**
   * Creates an instance of Ed25519VerificationKey from a key fingerprint.
   *
   * @param {object} options - Options hashmap.
   * @param {string} options.fingerprint - Multibase encoded key fingerprint.
   *
   * @returns {Ed25519VerificationKey} Returns key pair instance (with
   *   public key only).
   */
  static fromFingerprint({
    fingerprint
  }: {
    fingerprint: string
  }): Ed25519VerificationKey {
    return new Ed25519VerificationKey({ publicKeyMultibase: fingerprint })
  }

  /**
   * @returns {Uint8Array} Public key bytes.
   */
  get _publicKeyBuffer(): Uint8Array | undefined {
    if (!this.publicKeyMultibase) {
      return
    }
    const { keyBytes } = decodeMultikey({
      multikey: this.publicKeyMultibase,
      expectedCodec: MultikeyCodec.ED25519_PUB
    })

    return keyBytes
  }

  /**
   * @returns {Uint8Array} Private key bytes.
   */
  get _privateKeyBuffer(): Uint8Array | undefined {
    if (!this.privateKeyMultibase) {
      return
    }
    const { keyBytes } = decodeMultikey({
      multikey: this.privateKeyMultibase,
      expectedCodec: MultikeyCodec.ED25519_PRIV
    })

    return keyBytes
  }

  /**
   * Generates and returns a multiformats encoded
   * ed25519 public key fingerprint (for use with cryptonyms, for example).
   *
   * @see https://github.com/multiformats/multicodec
   *
   * @returns {string} The fingerprint.
   */
  fingerprint(): string {
    return this.publicKeyMultibase
  }

  /**
   * Exports this key pair as a Multikey (the default serialization).
   *
   * Per the Multikey spec, `publicKeyMultibase` is always emitted -- the
   * `publicKey` option is accepted for backwards-compat with callers that
   * still pass it, but the field is included regardless.
   *
   * @param {object} [options={}] - Options hashmap.
   * @param {boolean} [options.publicKey] - Accepted but ignored;
   *   `publicKeyMultibase` is always included.
   * @param {boolean} [options.secretKey] - Export secret key material too?
   * @param {boolean} [options.includeContext] - Include JSON-LD context?
   * @param {boolean} [options.canonicalize] - Emit the canonical 32-byte seed
   *   as `secretKeyMultibase` instead of the 64-byte `seed||pub` legacy form.
   *   Defaults to `false` to match `@digitalbazaar/ed25519-multikey`.
   *
   * @returns {Promise<IMultikeyDocument>} `IPublicMultikey` (default) or
   *   `IMultikeyPair` (when `secretKey: true`).
   */
  export(
    options: MultikeyExportOptions & { secretKey: true }
  ): Promise<IMultikeyPair>
  export(
    options?: MultikeyExportOptions & { secretKey?: false }
  ): Promise<IPublicMultikey>
  async export({
    secretKey = false,
    includeContext = true,
    canonicalize = false
  }: MultikeyExportOptions = {}): Promise<IMultikeyDocument> {
    const publicShape: IPublicMultikey = {
      type: 'Multikey',
      publicKeyMultibase: this.publicKeyMultibase
    }
    if (this.id != null) {
      publicShape.id = this.id
    }
    if (includeContext) {
      publicShape['@context'] = MULTIKEY_CONTEXT_V1_URL
    }
    if (this.controller) {
      publicShape.controller = this.controller
    }
    if (this.revoked) {
      publicShape.revoked = this.revoked
    }

    if (secretKey && this._privateKeyBuffer) {
      // By default, emit the 64-byte `seed||pub` legacy form (matching
      // `@digitalbazaar/ed25519-multikey`). When `canonicalize` is true, emit
      // the canonical 32-byte seed (first half of the internal buffer).
      const secretBytes = canonicalize
        ? this._privateKeyBuffer.slice(0, 32)
        : this._privateKeyBuffer
      return {
        ...publicShape,
        secretKeyMultibase: _encodeMbKey(
          MULTICODEC_ED25519_PRIV_HEADER,
          secretBytes
        )
      } satisfies IMultikeyPair
    }
    return publicShape
  }

  /**
   * Exports the serialized representation of the KeyPair in
   * Ed25519VerificationKey2020 format.
   *
   * @param {object} [options={}] - Options hashmap.
   * @param {boolean} [options.publicKey] - Export public key material?
   * @param {boolean} [options.privateKey] - Export private key material?
   * @param {boolean} [options.includeContext] - Include JSON-LD context?
   *
   * @returns {IVerificationKeyPair2020} A plain js object ready for
   *   serialization, for use in DIDs, Linked Data Proofs, etc.
   */
  toVerificationKey2020({
    publicKey = false,
    privateKey = false,
    includeContext = false
  }: {
    publicKey?: boolean
    privateKey?: boolean
    includeContext?: boolean
  } = {}): IVerificationKeyPair2020 {
    if (!(publicKey || privateKey)) {
      throw new TypeError(
        'Export requires specifying either "publicKey" or "privateKey".'
      )
    }
    const exportedKey: IVerificationKeyPair2020 = {
      id: this.id,
      type: this.type
    }
    if (includeContext) {
      exportedKey['@context'] = Ed25519VerificationKey.SUITE_CONTEXT
    }
    if (this.controller) {
      exportedKey.controller = this.controller
    }
    if (publicKey) {
      exportedKey.publicKeyMultibase = this.publicKeyMultibase
    }
    if (privateKey) {
      exportedKey.privateKeyMultibase = this.privateKeyMultibase
    }
    if (this.revoked) {
      exportedKey.revoked = this.revoked
    }
    return exportedKey
  }

  /**
   * Returns the JWK representation of this key pair.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc8037
   *
   * @param {object} [options={}] - Options hashmap.
   * @param {boolean} [options.publicKey] - Include public key?
   * @param {boolean} [options.privateKey] - Include private key?
   *
   * @returns {{kty: string, crv: string, x: string, d: string}} JWK
   *   representation.
   */
  toJwk(options: { publicKey?: boolean; privateKey: true }): IOKPSecretJWK
  toJwk(options?: { publicKey?: boolean; privateKey?: false }): IOKPPublicJWK
  toJwk({
    publicKey = true,
    privateKey = false
  }: { publicKey?: boolean; privateKey?: boolean } = {}):
    IOKPPublicJWK | IOKPSecretJWK {
    if (!(publicKey || privateKey)) {
      throw new TypeError('Either a "publicKey" or a "privateKey" is required.')
    }
    if (!this._publicKeyBuffer) {
      throw new TypeError('Public key buffer is not set.')
    }
    // RFC 8037 requires `x` in every Ed25519 JWK, including secret-form, so
    // we emit it regardless of the `publicKey` flag.
    const x = base64url.encode(this._publicKeyBuffer)
    if (privateKey && this._privateKeyBuffer) {
      // the private key buffer is a concatenation of <priv key bytes><pub key bytes>
      // however, the JWK wants just the private key
      const d = base64url.encode(
        this._privateKeyBuffer.slice(
          0,
          this._privateKeyBuffer.length - this._publicKeyBuffer.length
        )
      )
      return { kty: 'OKP', crv: 'Ed25519', x, d } satisfies IOKPSecretJWK
    }
    return { kty: 'OKP', crv: 'Ed25519', x } satisfies IOKPPublicJWK
  }

  /**
   * @see https://datatracker.ietf.org/doc/html/rfc8037#appendix-A.3
   *
   * @returns {Promise<string>} JWK Thumbprint.
   */
  async jwkThumbprint(): Promise<string> {
    if (!this._publicKeyBuffer) {
      throw new TypeError('Public key buffer is not set.')
    }
    const publicKey = base64url.encode(this._publicKeyBuffer)
    const serialized = `{"crv":"Ed25519","kty":"OKP","x":"${publicKey}"}`
    const data = new TextEncoder().encode(serialized)
    return base64url.encode(new Uint8Array(await ed25519.sha256digest(data)))
  }

  /**
   * Returns the CID-spec `JsonWebKey` verification-method representation of
   * this key pair (public material only).
   *
   * @see https://www.w3.org/TR/cid-1.0/#JsonWebKey
   *
   * @returns {Promise<IJSONWebPublicKey>} JsonWebKey verification method.
   */
  async toJsonWebKey(): Promise<IJSONWebPublicKey> {
    const serialized: IJSONWebPublicKey = {
      '@context': 'https://www.w3.org/ns/cid/v1',
      type: 'JsonWebKey',
      publicKeyJwk: this.toJwk({ publicKey: true })
    }
    if (this.controller) {
      serialized.controller = this.controller
      serialized.id = `${this.controller}#${await this.jwkThumbprint()}`
    }

    return serialized
  }

  /**
   * Tests whether the fingerprint was generated from a given key pair.
   *
   * @example
   * > edKeyPair.verifyFingerprint({fingerprint: 'z6Mk2S2Q...6MkaFJewa'});
   * {verified: true};
   *
   * @param {object} options - Options hashmap.
   * @param {string} options.fingerprint - A public key fingerprint.
   *
   * @returns {{valid: boolean, error: *}} Result of verification.
   */
  verifyFingerprint({
    fingerprint
  }: {
    fingerprint: string
  }): IVerificationResult {
    // fingerprint should have multibase base58-btc header
    if (fingerprint[0] !== MULTIBASE_BASE58BTC_HEADER) {
      return {
        error: new Error('"fingerprint" must be a multibase encoded string.'),
        verified: false
      } as IVerificationResult
    }
    if (!this._publicKeyBuffer) {
      throw new TypeError('Public key buffer is not set.')
    }

    let fingerprintKeyBytes: Uint8Array
    try {
      ;({ keyBytes: fingerprintKeyBytes } = decodeMultikey({
        multikey: fingerprint,
        expectedCodec: MultikeyCodec.ED25519_PUB
      }))
    } catch (err: any) {
      return {
        error: new Error(
          'Invalid fingerprint encoding (expecting 0xed01 byte prefix).',
          { cause: err }
        ),
        verified: false
      } as IVerificationResult
    }

    const verified = _isEqualBuffer(this._publicKeyBuffer, fingerprintKeyBytes)
    if (!verified) {
      return {
        error: new Error(
          'Invalid fingerprint encoding (expecting 0xed01 byte prefix).'
        ),
        verified: false
      } as IVerificationResult
    }
    return { verified } as IVerificationResult
  }

  /**
   * Returns a signer named by the key pair's `id`. Throws when no `id` is set.
   * To sign as the key's own `did:key`, use {@link didKeySigner} instead of
   * setting `id` and `controller` by hand.
   *
   * @returns {ISigner} The signer, named by the key pair's `id`.
   */
  signer(): ISigner {
    if (!this.id) {
      throw new Error('A signer() requires a key id to be set.')
    }
    return this._signerWithId(this.id)
  }

  /**
   * Returns a signer for this key identified under the key's own `did:key`,
   * whatever `id` and `controller` the key pair itself carries: the signer's
   * `id` is `did:key:<publicKeyMultibase>#<publicKeyMultibase>`. The key pair
   * is not modified, so a key loaded under another DID's verification method
   * can still sign as its bare did:key (a did:webvh update key, a wallet
   * record signer, a test fixture), and a key generated from a seed needs no
   * id set before it can sign.
   *
   * @returns {ISigner} The signer, named by the key's did:key.
   */
  didKeySigner(): ISigner {
    const fingerprint = this.fingerprint()
    return this._signerWithId(`did:key:${fingerprint}#${fingerprint}`)
  }

  private _signerWithId(id: string): ISigner {
    const privateKeyBuffer = this._privateKeyBuffer
    return {
      algorithm: 'Ed25519',
      async sign({ data }) {
        if (!privateKeyBuffer) {
          throw new Error('A private key is not available for signing.')
        }
        return ed25519.sign(privateKeyBuffer, data)
      },
      id
    }
  }

  verifier(): IVerifier {
    const publicKeyBuffer = this._publicKeyBuffer

    return {
      algorithm: 'Ed25519',
      async verify({ data, signature }) {
        if (!publicKeyBuffer) {
          throw new Error('A public key is not available for verifying.')
        }
        return ed25519.verify(publicKeyBuffer, data, signature)
      },
      id: this.id
    }
  }
}

// check to ensure that two buffers are byte-for-byte equal
// WARNING: this function must only be used to check public information as
//          timing attacks can be used for non-constant time checks on
//          secret information.
function _isEqualBuffer(buf1: Uint8Array, buf2: Uint8Array): boolean {
  if (buf1.length !== buf2.length) {
    return false
  }
  for (let i = 0; i < buf1.length; i++) {
    if (buf1[i] !== buf2[i]) {
      return false
    }
  }
  return true
}

// check a multibase key for an expected multicodec codec and key length
function _isValidKeyHeader(
  multibaseKey: string,
  expectedCodec: MultikeyCodec
): boolean {
  if (typeof multibaseKey !== 'string') {
    return false
  }

  try {
    decodeMultikey({ multikey: multibaseKey, expectedCodec })
    return true
  } catch {
    return false
  }
}

// encode a multibase base58-btc multicodec key
function _encodeMbKey(header: Uint8Array, key: Uint8Array): string {
  const mbKey = new Uint8Array(header.length + key.length)

  mbKey.set(header)
  mbKey.set(key, header.length)

  return MULTIBASE_BASE58BTC_HEADER + base58btc.encode(mbKey)
}
