%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module is an abstract data type for a key pair.
%%%
%%% A key pair is either a classical DH key pair, a KEM key pair
%%% (`mlkem768', `mlkem1024') or a composite hybrid key pair
%%% `{hybrid, DH, KEM}' holding one DH and one KEM key pair. For a
%%% composite key pair `pubkey/1' returns the DH public key followed by
%%% the KEM public key, matching the Clatter wire order.
%%%
%%% @end ------------------------------------------------------------------

-module(herrie_keypair).

-export([ dh_part/1
        , key_type/1
        , kem_part/1
        , new/1
        , new/2
        , new/3
        , pklen/1
        , pubkey/1
        , seckey/1
        ]).

-type kem_type() :: mlkem768 | mlkem1024.
-type dh_type()  :: dh25519 | dh448 | dhbp384 | dhbp512 | dhp384 | dhp521.
-type key_type() :: dh_type() | kem_type() | {hybrid, dh_type(), kem_type()}.

-record(kp, { type     :: key_type()
            , sec      :: undefined | herrie_crypto:key_fun()
            , pub      :: binary()
            , kem_sec  :: undefined | herrie_crypto:key_fun()
            , kem_pub  :: undefined | binary() }).

%% Abstract keypair holding a secret key/public key pair and its type.
-opaque keypair() :: #kp{}.

%% Dialyzer runs at full strength on OTP 29; older PLTs have no
%% ML-KEM API, so the KEM clauses of `pubkey_from_secret/2' look
%% unreachable and their `crypto' calls missing.
-if(?OTP_RELEASE < 29).
-dialyzer({nowarn_function, pubkey_from_secret/2}).
-endif.

-export_type([keypair/0, key_type/0]).

%% @doc Generate a new keypair of type `Type'.
-spec new(Type :: key_type()) -> keypair().
new(Type) ->
    new_key_pair(Type).

%% @doc Create a new keypair of type `Type'. If `Public' is `undefined'
%% it will be computed from the `Secret' (using the curve/algorithm
%% indicated by `Type').
-spec new(Type :: key_type(),
          Secret :: binary() | undefined,
          Public :: binary() | undefined) -> keypair().
new(Type, Secret, undefined) ->
    case valid_secret(Type, Secret) of
        true  -> new(Type, Secret, pubkey_from_secret(Type, Secret));
        false -> error({invalid_secret_key, Type})
    end;
new({hybrid, _DH, _KEM} = Type, Secret, Public) ->
    case valid_secret(Type, Secret) andalso valid_pubkey(Type, Public) of
        true  -> hybrid_new(Type, Secret, Public);
        false -> import_error(Type, Secret)
    end;
new(Type, Secret, Public) ->
    case valid_secret(Type, Secret) andalso valid_pubkey(Type, Public) of
        true  -> #kp{ type = Type
                    , sec = herrie_crypto:wrap(Secret)
                    , pub = Public
                    , kem_sec = undefined
                    , kem_pub = undefined };
        false -> import_error(Type, Secret)
    end.

%% The secret of a composite hybrid key pair is the DH secret followed by
%% the KEM secret; the public key is the DH public key followed by the
%% KEM public key, in Clatter wire order.
hybrid_new({hybrid, DH, KEM} = Type, Secret, Public) ->
    DHLen    = herrie_crypto:dhlen(DH),
    KEMSecLn = herrie_kem:secret_len(KEM),
    DHPubLn  = herrie_crypto:dhpklen(DH),
    KEMPubLn = herrie_kem:public_key_len(KEM),
    <<DHSec:DHLen/binary, KEMSec:KEMSecLn/binary>> = Secret,
    <<DHPub:DHPubLn/binary, KEMPub:KEMPubLn/binary>> = Public,
    #kp{ type     = Type
       , sec      = herrie_crypto:wrap(DHSec)
       , pub      = DHPub
       , kem_sec  = herrie_crypto:wrap(KEMSec)
       , kem_pub  = KEMPub }.

%% @doc Define a "public only" keypair - holding just a public key and
%% `undefined' for secret key.
-spec new(Type :: key_type(), Public :: binary()) -> keypair().
new({hybrid, DH, KEM} = Type, Public) ->
    case valid_pubkey(Type, Public) of
        true  ->
            %% The composite public key is the DH public key followed by
            %% the KEM public key, in Clatter wire order.
            DHPubLn  = herrie_crypto:dhpklen(DH),
            KEMPubLn = herrie_kem:public_key_len(KEM),
            <<DHPub:DHPubLn/binary, KEMPub:KEMPubLn/binary>> = Public,
            #kp{ type = Type, sec = undefined, pub = DHPub, kem_pub = KEMPub };
        false -> error({invalid_public_key, Type})
    end;
new(Type, Public) ->
    case valid_pubkey(Type, Public) of
        true  -> #kp{ type = Type, sec = undefined, pub = Public };
        false -> error({invalid_public_key, Type})
    end.

%% @doc Accessor function - return the key type of the key pair.
-spec key_type(KeyPair :: keypair()) -> key_type().
key_type(#kp{ type = T }) ->
    T.

%% @doc Accessor function - return the public key of the key pair.
%%
%% For a composite hybrid key pair the DH public key and the KEM public
%% key are returned concatenated, in Clatter wire order.
-spec pubkey(KeyPair :: keypair()) -> binary().
pubkey(#kp{ pub = P, kem_pub = undefined }) ->
    P;
pubkey(#kp{ pub = P, kem_pub = K }) ->
    <<P/binary, K/binary>>.

%% @doc Accessor function - return the secret key of the key pair.
%%
%% For a composite hybrid key pair the DH secret and KEM secret are
%% returned concatenated, in Clatter wire order.
%% This function will throw an error if the key pair is "public only".
-spec seckey(KeyPair :: keypair()) -> binary().
seckey(#kp{ sec = undefined }) ->
    error(keypair_is_public_only);
seckey(#kp{ sec = S, kem_sec = K }) when is_function(K, 0) ->
    <<(S())/binary, (K())/binary>>;
seckey(#kp{ sec = S }) ->
    S().

%% @doc Return the DH component of a key pair as a key pair.
%%
%% For a composite hybrid key pair this is the DH part. For a classical
%% DH key pair the key pair itself is returned. KEM key pairs have no
%% DH component.
-spec dh_part(KeyPair :: keypair()) -> keypair().
dh_part(KP = #kp{ type = {hybrid, DH, _KEM} }) ->
    #kp{ type = DH, sec = KP#kp.sec, pub = KP#kp.pub };
dh_part(KP = #kp{ type = Type }) when is_atom(Type) ->
    KP.

%% @doc Return the KEM component of a key pair as a key pair.
%%
%% For a composite hybrid key pair this is the KEM part. For a pure KEM
%% key pair the key pair itself is returned. DH key pairs have no KEM
%% component.
-spec kem_part(KeyPair :: keypair()) -> keypair().
kem_part(KP = #kp{ type = {hybrid, _DH, KEM} }) ->
    #kp{ type = KEM, sec = KP#kp.kem_sec, pub = KP#kp.kem_pub };
kem_part(KP = #kp{ type = Type }) when Type =:= mlkem768; Type =:= mlkem1024 ->
    KP.

%% @doc The wire length of the public key of key type `Type'.
%%
%% For a composite hybrid key type this is the sum of the DH and the
%% KEM public key lengths.
-spec pklen(Type :: key_type()) -> pos_integer().
pklen({hybrid, DH, KEM}) ->
    herrie_crypto:dhpklen(DH) + herrie_kem:public_key_len(KEM);
pklen(Type) when Type =:= mlkem768; Type =:= mlkem1024 ->
    herrie_kem:public_key_len(Type);
pklen(Type) ->
    herrie_crypto:dhpklen(Type).

%% -- Local functions --------------------------------------------------------

new_key_pair(Type) when Type == dh25519; Type == dh448;
                        Type == dhbp384; Type == dhbp512;
                        Type == dhp384; Type == dhp521 ->
    {Pub, Sec} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(Type)),
    #kp{ type = Type, sec = fun() -> Sec end, pub = Pub };
new_key_pair(Type) when Type =:= mlkem768; Type =:= mlkem1024 ->
    {Pub, Sec} = herrie_kem:generate_keypair(Type),
    #kp{ type = Type, sec = Sec, pub = Pub };
new_key_pair({hybrid, DH, KEM}) ->
    DHKP = new_key_pair(DH),
    {KEMPub, KEMSec} = herrie_kem:generate_keypair(KEM),
    #kp{ type     = {hybrid, DH, KEM}
       , sec      = DHKP#kp.sec
       , pub      = DHKP#kp.pub
       , kem_sec  = KEMSec
       , kem_pub  = KEMPub };
new_key_pair(Type) ->
    error({unsupported_key_type, Type}).

pubkey_from_secret(Type, Secret) when Type == dh25519; Type == dh448;
                                      Type == dhbp384; Type == dhbp512;
                                      Type == dhp384; Type == dhp521 ->
    {Public, Secret} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(Type), Secret),
    Public;
pubkey_from_secret({hybrid, DH, KEM}, Secret) ->
    DHLen = herrie_crypto:dhlen(DH),
    <<DHSec:DHLen/binary, KEMSec/binary>> = Secret,
    DHPub  = pubkey_from_secret(DH, DHSec),
    KEMPub = pubkey_from_secret(KEM, KEMSec),
    <<DHPub/binary, KEMPub/binary>>;
pubkey_from_secret(Type, Secret) when Type =:= mlkem768; Type =:= mlkem1024 ->
    {Pub, _Sec} = crypto:generate_key(Type, [], Secret),
    Pub.

%% Imported secrets must have the exact private key length of the DH
%% function. For the named-curve functions the secret must also lie in
%% [1, q - 1]; OpenSSL does not reject out-of-range scalars, so the check
%% is done here. X25519 and X448 accept any byte string of the right
%% length as secret, the curve implementation clamps it. Imported KEM
%% secrets must have the exact FIPS 203 private key length.
valid_secret({hybrid, DH, KEM}, Secret) ->
    DHLen  = herrie_crypto:dhlen(DH),
    SecLen = herrie_kem:secret_len(KEM),
    case Secret of
        <<_:(DHLen + SecLen)/binary>> -> valid_secret(DH, binary:part(Secret, 0, DHLen));
        _ -> false
    end;
valid_secret(Type, Secret) when Type =:= mlkem768; Type =:= mlkem1024 ->
    byte_size(Secret) =:= herrie_kem:secret_len(Type);
valid_secret(Type, Secret) when Type == dhbp384; Type == dhbp512;
                                Type == dhp384;   Type == dhp521 ->
    D = binary:decode_unsigned(Secret),
    byte_size(Secret) =:= herrie_crypto:dhlen(Type)
        andalso D > 0
        andalso D < order(Type);
valid_secret(Type, Secret) when Type == dh25519; Type == dh448 ->
    byte_size(Secret) =:= herrie_crypto:dhlen(Type).

%% Public keys must have the exact wire length of the key type. For a
%% composite hybrid key type the wire length is the sum of the DH and
%% the KEM public key lengths.
valid_pubkey(Type, Pub) ->
    byte_size(Pub) =:= pklen(Type).

%% An imported key pair must report the component that failed
%% validation: the secret key when it is invalid, the public key
%% otherwise.
import_error(Type, Secret) ->
    case valid_secret(Type, Secret) of
        true  -> error({invalid_public_key, Type});
        false -> error({invalid_secret_key, Type})
    end.

order(Type) ->
    {_, _, _, OrderBin, _Cofactor} = crypto:ec_curve(herrie_crypto:ecdh_curve(Type)),
    binary:decode_unsigned(OrderBin).
