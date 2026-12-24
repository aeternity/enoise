%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module implementing crypto primitives needed by Noise protocol
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(herrie_crypto).

-include("herrie.hrl").

-export([ wrap/1
        , decrypt/5
        , dh/3
        , dhlen/1
        , dhpklen/1
        , ecdh_curve/1
        , encrypt/5
        , encrypt_iolist/5
        , hash/2
        , hashlen/1
        , hkdf/3
        , hmac/3
        , pad/3
        , rekey/2
        ]).

-define(MAC_LEN, 16).
-type key() :: binary().
-type key_fun() :: fun( () -> key() ).
-export_type([key/0, key_fun/0]).

%% @doc Normalize a key into its wrapped representation.
%%
%% Binary keys are wrapped in a zero-arity function to reduce the risk of
%% accidental disclosure of key material through logs, crash reports,
%% tracing, debugging output, or casual inspection of process state.
%%
%% Wrapping does not provide security or confidentiality guarantees. The key
%% remains accessible to code that holds the wrapped value and can invoke
%% the function. To minimize accidental exposure, raw key binaries should
%% be handled for as short a time as possible and preferably in processes
%% with `process_flag(sensitive, true)` set.
%%
%% Already wrapped keys are returned unchanged. The atoms `empty` and
%% `undefined` are preserved.
-spec wrap(undefined | empty | key() | key_fun()) -> undefined | empty | key_fun().
wrap(K) when is_binary(K) ->
    fun() -> K end;
wrap(F) when is_function(F, 0) -> F;
wrap(empty) -> empty;
wrap(undefined) -> undefined.

%% @doc Perform a Diffie-Hellman calculation with the secret key from `Key1'
%% and the public key from `Key2' with algorithm `Algo'.
-spec dh(Algo :: herrie_hs_state:noise_dh(),
         Key1:: herrie_keypair:keypair(), Key2 :: herrie_keypair:keypair()) -> binary().
dh(Type, Key1, Key2) when Type =:= dh25519; Type =:= dh448 ->
    dh_(ecdh_curve(Type), herrie_keypair:pubkey(Key2), herrie_keypair:seckey(Key1));
dh(Type, Key1, Key2) when Type =:= dhbp384; Type =:= dhbp512;
                          Type =:= dhp384;   Type =:= dhp521 ->
    Pub = herrie_keypair:pubkey(Key2),
    validate_pubkey(Type, Pub),
    dh_(ecdh_curve(Type), Pub, herrie_keypair:seckey(Key1));
dh(Type, _Key1, _Key2) ->
    error({unsupported_diffie_hellman, Type}).

%% @doc Map a Noise DH function name onto the curve/algorithm name used by
%% OTP's `crypto' module.
-spec ecdh_curve(DH :: herrie_hs_state:noise_dh()) -> crypto:ec_named_curve().
ecdh_curve(dh25519) -> x25519;
ecdh_curve(dh448)   -> x448;
ecdh_curve(dhbp384) -> brainpoolP384r1;
ecdh_curve(dhbp512) -> brainpoolP512r1;
ecdh_curve(dhp384)  -> secp384r1;
ecdh_curve(dhp521)  -> secp521r1.

%% Remote public keys of the named-curve DH functions are uncompressed
%% points, `0x04 || X || Y'. Points of another length, compressed points
%% (`0x02'/`0x03') and off-curve points are rejected. Off-curve points are
%% rejected by `crypto:compute_key/4', which raises on them.
validate_pubkey(Type, Pub) ->
    case byte_size(Pub) =:= dhpklen(Type) of
        true ->
            case Pub of
                <<4:8, _/binary>> -> ok;
                _ -> error({invalid_public_key, Type})
            end;
        false ->
            error({invalid_public_key, Type})
    end.

dh_(DHType, OtherPub, MyPriv) ->
    crypto:compute_key(ecdh, OtherPub, MyPriv, DHType).

-spec hmac(Hash :: herrie_sym_state:noise_hash(),
           Key :: binary(), Data :: iodata()) -> binary().
hmac(Hash, Key, Data)
  when Hash =:= sha512; Hash =:= sha256; Hash =:= blake2s; Hash =:= blake2b ->
    crypto:mac(hmac, Hash, Key, Data);
hmac(Hash, _Key, _Data) ->
    error({hash_not_implemented_yet, Hash}).

-spec hkdf(Hash :: herrie_sym_state:noise_hash(),
           Key :: binary(), Data :: iodata()) -> [binary()].
hkdf(Hash, Key, Data) ->
    TempKey = hmac(Hash, Key, Data),
    Output1 = hmac(Hash, TempKey, [1]),
    Output2 = hmac(Hash, TempKey, [Output1, 2]),
    Output3 = hmac(Hash, TempKey, [Output2, 3]),
    [Output1, Output2, Output3].

-spec rekey(Cipher :: herrie_cipher_state:noise_cipher(), Key :: binary()) -> binary().
rekey(Cipher, K0) ->
    <<K:32/binary, _/binary>> = encrypt(Cipher, K0, ?MAX_NONCE, <<>>, <<0:(32*8)>>),
    K.

-spec encrypt(Cipher :: herrie_cipher_state:noise_cipher(), Key :: binary(),
              Nonce :: non_neg_integer(), Ad :: binary(), PlainText :: binary()) -> binary().
encrypt(Cipher, K, N, Ad, PlainText) ->
    {CText, CTag} = crypto:crypto_one_time_aead(cipher(Cipher), K, nonce(Cipher, N), PlainText, Ad, true),
    <<CText/binary, CTag/binary>>.

-spec encrypt_iolist(Cipher :: herrie_cipher_state:noise_cipher(), Key :: binary(),
                     Nonce :: non_neg_integer(), Ad :: binary(), PlainText :: iodata()) -> iolist().
encrypt_iolist(Cipher, K, N, Ad, PlainText) ->
    tuple_to_list(
      crypto:crypto_one_time_aead(cipher(Cipher), K, nonce(Cipher, N), PlainText, Ad, true)).

-spec decrypt(Cipher ::herrie_cipher_state:noise_cipher(), Key :: binary(),
              Nonce :: non_neg_integer(), AD :: binary(),
              CipherText :: binary()) -> binary() | {error, term()}.
%% A ciphertext shorter than the authentication tag cannot decrypt;
%% return a structured error instead of crashing on the binary match.
decrypt(_Cipher, _K, _N, _Ad, CipherText) when byte_size(CipherText) < ?MAC_LEN ->
    {error, decrypt_failed};
decrypt(Cipher, K, N, Ad, CipherText0) ->
    CTLen = byte_size(CipherText0) - ?MAC_LEN,
    <<CText:CTLen/binary, MAC:?MAC_LEN/binary>> = CipherText0,
    case crypto:crypto_one_time_aead(cipher(Cipher), K, nonce(Cipher, N), CText, Ad, MAC, false) of
        error -> {error, decrypt_failed};
        Data  -> Data
    end.

nonce('ChaChaPoly', N) -> <<0:32, N:64/little-unsigned-integer>>;
nonce('AESGCM', N)     -> <<0:32, N:64/big-unsigned-integer>>.

cipher('ChaChaPoly') -> chacha20_poly1305;
cipher('AESGCM')     -> aes_256_gcm.

-spec hash(Hash :: herrie_sym_state:noise_hash(), Data :: iodata()) -> binary().
hash(Hash, Data)
  when Hash =:= sha512; Hash =:= sha256; Hash =:= blake2s; Hash =:= blake2b ->
    crypto:hash(Hash, Data);
hash(Hash, _Data) ->
    error({hash_not_implemented_yet, Hash}).

-spec pad(Data :: binary(), MinSize :: non_neg_integer(),
          PadByte :: byte()) -> binary().
pad(Data, MinSize, _PadByte) when byte_size(Data) >= MinSize ->
    Data;
pad(Data, MinSize, PadByte) when PadByte >= 0, PadByte =< 255 ->
    Padding = binary:copy(<<PadByte:8>>, MinSize - byte_size(Data)),
    <<Data/binary, Padding/binary>>.

-spec hashlen(Hash :: herrie_sym_state:noise_hash()) -> non_neg_integer().
hashlen(sha256)  -> 32;
hashlen(sha512)  -> 64;
hashlen(blake2s) -> 32;
hashlen(blake2b) -> 64.

%% @doc Length in bytes of the output of the DH function `DH', the value
%% that is mixed into the key schedule (DHLEN in the Noise specification).
-spec dhlen(DH :: herrie_hs_state:noise_dh()) -> non_neg_integer().
dhlen(dh25519) -> 32;
dhlen(dh448)   -> 56;
dhlen(dhbp384) -> 48;
dhlen(dhbp512) -> 64;
dhlen(dhp384)  -> 48;
dhlen(dhp521)  -> 66.

%% @doc Length in bytes of an encoded public key of the DH function `DH',
%% as it is sent on the wire. For the dh25519 and dh448 functions this
%% equals `dhlen/1'; for other curves the two may differ.
-spec dhpklen(DH :: herrie_hs_state:noise_dh()) -> non_neg_integer().
dhpklen(dh25519) -> 32;
dhpklen(dh448)   -> 56;
dhpklen(dhbp384) -> 97;
dhpklen(dhbp512) -> 129;
dhpklen(dhp384)  -> 97;
dhpklen(dhp521)  -> 133.

