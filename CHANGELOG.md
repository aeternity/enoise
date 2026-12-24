# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- Hybrid post-quantum Noise (PQNoise) handshakes, combining the classical DH
  operations with ML-KEM encapsulation in the same handshake and symmetric
  state, following the hybrid construction of Clatter 2.3.0 and the KEM token
  model of the Post Quantum Noise paper. The twelve interactive hybrid
  patterns `hybridNN`, `hybridNK`, `hybridNX`, `hybridKN`, `hybridKK`,
  `hybridKX`, `hybridXN`, `hybridXK`, `hybridXX`, `hybridIN`, `hybridIK` and
  `hybridIX` are supported with the same KEM for ephemeral and static
  operations. Protocol names follow Clatter's hybrid convention, e.g.
  `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_BLAKE2s`. These are experimental
  herrie-specific protocol names, not part of the standard Noise
  specification, and require OTP 28.1 or newer with OpenSSL 3.5 or newer.
- `herrie_kem`, wrapping ML-KEM key generation, encapsulation and
  decapsulation (`mlkem768`, `mlkem1024`) the way `herrie_crypto` wraps the
  DH functions. Hybrid protocols are only available when the required KEM is
  present in `crypto:supports(kems)`.
- New key types in `herrie_keypair`: the KEM types `mlkem768`/`mlkem1024` and
  the composite type `{hybrid, DH, KEM}`, whose public key is the DH public
  key followed by the KEM public key in Clatter wire order, with accessors
  `dh_part/1` and `kem_part/1` and a `pklen/1` length lookup covering all key
  types.
- The KEM tokens `ekem` and `skem` in `herrie_hs_state`, implementing the
  exact symmetric-state transitions of the pinned Clatter 2.3.0 hybrid
  handshake: `ekem` sends the ciphertext in clear with `MixHash`/`MixKey`,
  `skem` processes the ciphertext with the encrypted-token rule followed by
  `MixKeyAndHash`. ML-KEM uses implicit rejection, so a tampered ciphertext
  fails the handshake at the next decryption step.
- Protocol-name parsing for hybrid names in `herrie_protocol`, with the
  `hybrid` prefix recognised before the base pattern, exact DH/KEM/cipher/
  hash validation without atom creation, the `DH+EKEM+SKEM` form explicitly
  rejected, and the `X25519` spelling from Clatter's documentation accepted
  as a parse-time alias of the canonical `25519` form.
- Clatter 2.3.0 exchange vectors (`test/herrie_clatter_vectors.erl`)
  extracted from the pinned Clatter 2.3.0 release, replayed by
  `herrie_clatter_vectors_tests`: the recorded initiator messages of all
  twelve hybrid patterns are consumed by a herrie responder, and for the
  patterns whose initiator sends no KEM tokens (`hybridNN`, `hybridKN`,
  `hybridXN`, `hybridIN`) herrie replays the full transcript as initiator
  with byte-identical messages and the recorded handshake hash.
- Hybrid handshake test coverage over every supported profile: the
  round-trip, message-size and malformed-input tests run each pattern
  against all DH functions offered by `crypto:supports(curves)`
  (`25519`, `448`, `BP384`, `BP512`, `P384`, `P521`) combined with both
  ML-KEM-768 and ML-KEM-1024.

## [1.1.0]
### Changed
  Made '448' the default curve.
### Added
- Four named-curve DH functions as herrie-specific extensions, selected through
  the protocol name: `BP384` and `BP512` (Brainpool, RFC 5639) and `P384` and
  `P521` (NIST P-curves). None of them is a defined Noise DH function. Each is
  only available when its curve is present in `crypto:supports(curves)`.
- `herrie_crypto:ecdh_curve/1`, mapping a Noise DH function onto the curve
  name used by OTP's `crypto` module.
- Public-key validation for the named-curve functions: remote keys must have
  exactly `dhpklen` bytes, start with `0x04` (uncompressed), and lie on the
  curve. An invalid key makes the handshake return
  `{error, {bad_data, {invalid_public_key, Token}}}`.
- Secret-key validation in `herrie_keypair:new/3`: imported secrets must have
  the exact private key length for every DH function. For the named-curve
  functions the secret must also satisfy `1 <= d < q`, otherwise
  `{invalid_secret_key, Type}` is raised. OpenSSL does not reject out-of-range
  scalars.
- Fixed ECDH test vectors for the four curves, cross-checked against the
  OpenSSL CLI.

## [1.0.1]
### Added
- herrie_crypto:dhpklen/1 to prepare for curves which have a different key length compared
  to the output length.
### Changed
- Prevent atom exhaustion by using list_to_existing_atom to derive the protocol from a
  name.

## [1.0.0]
### Added
- herrie_crypto:hash/2 and herrie_crypto:hmac/3 now take iodata() as input and prevent copying of data.
- herrie_crypto:wrap/1 to normalize/wrap raw keys into zero-arity functions.
### Changed
- Redacted sensitive data in connection process to prevent leaking of secrets.
- Clear finilized handshake secrets from record to prevent leaking of secrets.
- herrie_crypto:hmac/3 now uses crypto:mac/4 for all supported hashes, including blake2.
- The secret key in #kp record from herrie_keypair is now retrieved by calling a zero-arity function.
- The ck (chain) key in #noise_ss record from herrie_sym_state is now retrieved by calling a zero-arity function.
- The cipher key in #noise_cs record from herrie_cipher_state is now retrieved by calling a zero-arity function.
- herrie_cipher_state:key/1 and herrie_sym_state:ck/1 are no longer exported in production builds (test-only).

## [1.0.0]
### Added
- herrie_encrypt_with_ad_iolist, which prevents extra copying of ciphertext and tags
### Changed
- Changed all module names from enoise_ to herrie_ to be able to release on hex with fixes.
- Fixed AESGCM rekey

## [Unreleased]
### Added
- Support for 448 DH function and Blake2s hash function.
- Support for one-way patterns: `n`, `k`, and `x`.
- Support for deferred patterns: `nk1`, `nx1`, `x1n`, `x1k`, `xk1`, `x1k1`,
  `x1x`, `xx1`, `x1x1`, `k1n`, `k1k`, `kk1`, `k1k1`, `k1x`, `kx1`, `k1x1`,
  `i1n`, `i1k`, `ik1`, `i1k1`, `i1x`, `ix1`, and `i1x1`
### Changed
- Using `crypto` over `enacl` (and removing a call to `get_stacktrace/1`) makes `enoise`
  up to date for (at least) OTP-27.
- Added test dependency `eqwalizer_support` to enable checking types with Eqwalizer.
### Removed
- The dependency on `enacl` is not needed anymore, OTP's `crypto` library now cover all
  necessary operations.

## [1.2.0] - 2021-10-28
### Added
### Changed
- Use the new AEAD crypto interface introduced in OTP 22. This makes `enoise` OPT 24 compatible
  but it also means it no longer works on OTP 21 and earlier. You can't win them all.
- Fixed ChaChaPoly20 rekey
### Removed

## [1.1.0] - 2020-09-24
### Added
Include [Cacaphony](https://github.com/centromere/cacophony) test vectors.
### Changed
Updated `enacl` to version [1.1.1](https://github.com/jlouis/enacl/releases/tag/v1.1.1).
Fixed some imprecise type specifications.
### Removed

## [1.0.1] - 2018-12-21
### Added
### Changed
Improved argument checks and error handling in handshake (in particular related to empty
hand shake messages).
### Removed

## [1.0] - 2018-10-09
Initial version the following map describe what is supported:
```
#{ hs_pattern => [nn, kn, nk, kk, nx, kx, xn, in, xk, ik, xx, ix]
 , hash       => [blake2b, sha256, sha512]
 , cipher     => ['ChaChaPoly', 'AESGCM']
 , dh         => [dh25519] }
```

[Unreleased]: https://github.com/aeternity/aesophia_cli/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/aeternity/aesophia_cli/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/aeternity/aesophia_cli/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/aeternity/aesophia_cli/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/aeternity/enoise/releases/tag/v1.0.0
