%%% ------------------------------------------------------------------
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module wrapping the KEM functions used by hybrid PQNoise
%%%
%%% The KEM interface mirrors what `herrie_crypto' does for the DH
%%% functions. ML-KEM as defined by FIPS 203 is exposed by OTP's
%%% `crypto' module when it is linked against OpenSSL 3.5 or newer.
%%% Hybrid PQNoise protocols are only reported as supported when the
%%% required KEM is available.
%%%
%%% The KEM output (shared secret) is consumed immediately by the
%%% symmetric-state transition of the calling handshake operation and
%%% is never stored beyond it.
%%%
%%% @end ------------------------------------------------------------------

-module(herrie_kem).

-export([ ciphertext_len/1
        , decapsulate/3
        , encapsulate/2
        , generate_keypair/1
        , output_len/1
        , public_key_len/1
        , secret_len/1
        , supported/0
        ]).

-type kem() :: mlkem768 | mlkem1024.

-export_type([kem/0]).

%% The ML-KEM functions of `crypto' only exist from OTP 28.1. Dialyzer
%% is only exercised on the OTP 29 CI job, where the PLT knows them;
%% on older releases the calls below would be reported as missing and
%% yield impossible success typings. `?OTP_RELEASE' is major-only, so
%% the suppressions cover the whole pre-29 numbering line.
-if(?OTP_RELEASE < 29).
-dialyzer({nowarn_function, generate_keypair/1}).
-dialyzer({nowarn_function, encapsulate/2}).
-dialyzer({nowarn_function, decapsulate/3}).
-dialyzer({nowarn_function, supported/0}).
-endif.

%% @doc Generate a new KEM key pair of type `Kem'.
%%
%% Returns the public key and the secret key wrapped in a zero-arity
%% function, like `herrie_keypair' does for DH keys.
-spec generate_keypair(Kem :: kem()) -> {Pub :: binary(), Sec :: herrie_crypto:key_fun()}.
generate_keypair(Kem) when Kem =:= mlkem768; Kem =:= mlkem1024 ->
    {Pub, Priv} = crypto:generate_key(Kem, []),
    {Pub, fun() -> Priv end}.

%% @doc Encapsulate a shared secret to the public key `Pub'.
%%
%% Returns the encapsulated shared secret and the ciphertext to send
%% to the holder of the corresponding private key.
-spec encapsulate(Kem :: kem(), Pub :: binary()) -> {Output :: binary(), Ciphertext :: binary()}.
encapsulate(Kem, Pub) when Kem =:= mlkem768; Kem =:= mlkem1024 ->
    {Output, Ciphertext} = crypto:encapsulate_key(Kem, Pub),
    {Output, Ciphertext}.

%% @doc Decapsulate `Ciphertext' using the private key `Priv'.
%%
%% The private key is the unwrapped secret, like the `Sec' argument of
%% `herrie_crypto:dh/3'.
%%
%% ML-KEM uses implicit rejection: a tampered ciphertext does not
%% produce an error, but a pseudorandom output that differs from the
%% encapsulated secret. A handshake using a tampered ciphertext
%% therefore fails at the next decryption operation, not here.
-spec decapsulate(Kem :: kem(), Priv :: binary(), Ciphertext :: binary()) ->
        Output :: binary().
decapsulate(Kem, Priv, Ciphertext) when Kem =:= mlkem768; Kem =:= mlkem1024 ->
    crypto:decapsulate_key(Kem, Priv, Ciphertext).

%% The sizes are the FIPS 203 values.
-spec public_key_len(Kem :: kem()) -> pos_integer().
public_key_len(mlkem768)  -> 1184;
public_key_len(mlkem1024) -> 1568.

-spec ciphertext_len(Kem :: kem()) -> pos_integer().
ciphertext_len(mlkem768)  -> 1088;
ciphertext_len(mlkem1024) -> 1568.

-spec output_len(Kem :: kem()) -> 32.
output_len(_Kem) ->
    32.

%% The FIPS 203 private key sizes.
-spec secret_len(Kem :: kem()) -> pos_integer().
secret_len(mlkem768)  -> 2400;
secret_len(mlkem1024) -> 3168.

%% @doc The KEMs supported by the linked `crypto' library.
%%
%% The `kems' property of `crypto:supports/1' was introduced in OTP
%% 28.1; on older releases no KEM is available.
-spec supported() -> [kem()].
supported() ->
    try crypto:supports(kems) of
        Available ->
            [Kem || Kem <- [mlkem768, mlkem1024], lists:member(Kem, Available)]
    catch
        error:function_clause -> []
    end.
