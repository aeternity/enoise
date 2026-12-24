herrie
=====

Herrie — [Noise Protocol](https://noiseprotocol.org/) Framework for Erlang/BEAM

`herrie` provides a generic handshake mechanism, that can be used in a couple
of different ways. There is also a plain `gen_tcp`-wrapper, where you can
"upgrade" a TCP socket to a Noise socket and use it in much the same way as you
would use `gen_tcp`.

Herrie is derived from the original [enoise](https://github.com/aeternity/enoise)
project, developed by the aeternity developers. The original implementation is
Copyright (c) 2018, aeternity developers and is distributed under the ISC License.
Herrie is independently maintained and includes subsequent modifications and
improvements.

Interactive handshake
---------------------

When using `herrie` to do an interactive handshake, `herrie` will only take
care of message composition/decompositiona and encryption/decryption - i.e. the
user has to do the actual sending and receiving.

An example of the interactive handshake can be seen in the `noise_interactive`
test in `test/herrie_tests.erl`.

Generic handshake
-----------------

There is also the option to use an automated handshake procedure. If provided
with a generic _Communication state_ that describe how data is sent and
received, the handshake procedure is done automatically. The result of a
successful handshake is two Cipher states that can be used to encrypt/decrypt a
RX channel and a TX channel respectively.

The provided `gen_tcp`-wrapper is implemented using the generic handshake, see
`src/herrie.erl`.

Diffie-Hellman functions
------------------------

The DH function is part of the protocol name, e.g.
`Noise_XX_25519_ChaChaPoly_SHA512`. herrie supports the Noise-standard
functions `25519` (X25519) and `448` (X448), where `25519` is the default.

In addition, herrie defines four named-curve DH functions of its own:
`BP384` and `BP512` (Brainpool, [RFC 5639](https://www.rfc-editor.org/rfc/rfc5639))
and `P384` and `P521` (NIST P-curves, [NIST SP 800-186](https://csrc.nist.gov/publications/detail/sp/800-186/final)),
e.g. `Noise_XX_BP512_ChaChaPoly_SHA512`. None of these four is a defined
Noise DH function; they are herrie-specific extensions, so both peers must
run herrie or a compatible implementation. Each is only available when its
curve is present in `crypto:supports(curves)` of the linked OpenSSL.

Public keys of all four are uncompressed points (`0x04 || X || Y`), and the
DH output is the X coordinate of the shared point, both fixed width and
big-endian. Unlike `25519` and `448`, the encoded public key is longer than
the DH output, which is why `herrie_crypto:dhpklen/1` (public key length,
used when parsing messages) and `herrie_crypto:dhlen/1` (DH output length,
mixed into the key schedule) are separate functions. DHLEN is at least 32
for every supported function.

| Name | Curve | Public key (`dhpklen`) | DH output (`dhlen`) | Private key |
| --- | --- | --- | --- | --- |
| `25519` | X25519 | 32 B | 32 B | 32 B |
| `448` | X448 | 56 B | 56 B | 56 B |
| `BP384` | brainpoolP384r1 | 97 B | 48 B | 48 B |
| `BP512` | brainpoolP512r1 | 129 B | 64 B | 64 B |
| `P384` | secp384r1 | 97 B | 48 B | 48 B |
| `P521` | secp521r1 | 133 B | 66 B | 66 B |

Use a 512-bit hash (`SHA512` or `BLAKE2b`) with the four named curves, the
same way the Noise specification pairs `448` with a 512-bit hash. The
protocol name identifies the exact functions used with a key; never reuse a
name for a different curve or encoding.

Note that RFC 5639 is an Informational (Independent Submission) document and
states that not every Brainpool parameter was generated in a verifiably
pseudo-random way, and that P-384 and P-521 come from NIST, which some users
specifically want to avoid. These curves add no quantum resistance. Timing
side-channel behaviour has not been verified; herrie relies on the OpenSSL
implementation of the curves.

Hybrid post-quantum handshakes (PQNoise)
----------------------------------------

herrie implements hybrid Post-Quantum Noise, combining the classical DH
operations with ML-KEM encapsulation in the same handshake and symmetric
state. This follows the hybrid construction of
[Clatter](https://github.com/jmlepisto/clatter) (pinned release 2.3.0) and
the KEM token model of the
[Post Quantum Noise paper](https://www.cryptojedi.org/papers/pqnoise-20220519.pdf).

The protocol names use Clatter's hybrid convention:

    Noise_hybrid<pattern>_<DH>+<KEM>_<cipher>_<hash>

e.g. `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_BLAKE2s`. Note that `25519`
is the spelling the pinned Clatter 2.3.0 X25519 implementation generates in
protocol names; herrie writes that form and accepts the `X25519` spelling
used in Clatter's documentation as a parse-time alias. The three-algorithm
form (`DH+EKEM+SKEM`) is reserved and rejected.

The twelve interactive hybrid patterns `hybridNN`, `hybridNK`, `hybridNX`,
`hybridKN`, `hybridKK`, `hybridKX`, `hybridXN`, `hybridXK`, `hybridXX`,
`hybridIN`, `hybridIK` and `hybridIX` are supported, with the same KEM for
ephemeral (`ekem`) and static (`skem`) operations. The `e` and `s` tokens
carry the DH public key followed by the KEM public key (for `s` as two
sequential encrypted components); `ekem` sends the KEM ciphertext in clear
and `skem` sends it through the encrypted-token rule.

ML-KEM is provided by OTP's `crypto` application when it is linked against
OpenSSL 3.5 or newer (FIPS 203: ML-KEM-768 and ML-KEM-1024). The hybrid
protocols are only reported as supported when the required KEM is present
in `crypto:supports(kems)`, so herrie requires OTP 28.1 or newer for them.

None of this is part of the standard Noise specification. These are
experimental herrie protocol names behind a documented, herrie-specific
extension; both peers must implement the same hybrid construction, and the
wire format is subject to change until the interoperability tests against
the pinned Clatter 2.3.0 release (see `test/herrie_clatter_vectors.erl`)
have fully passed for all twelve patterns. In particular, the exact
`ekem`/`skem` symmetric-state
transitions and the `s`-token component ordering follow the pinned Clatter
implementation, and a pure PQNoise mode without DH is not implemented.

Security considerations
-----------------------

To minimize the risk of accidental exposure of raw key material in crash dumps,
process inspection (`sys:get_status/1`), or tracing if a process fails mid-handshake,
processes performing Noise handshakes or handling secret keys should set:

```erlang
process_flag(sensitive, true)
```

Build
-----

    $ rebar3 compile

Test
----

    $ rebar3 eunit

Typecheck
---------

    $ rebar3 dialyzer
    $ elp --eqwalize-all --rebar
