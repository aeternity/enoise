%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_keypair_tests).

-include_lib("eunit/include/eunit.hrl").

secret_range_test_() ->
    [ {atom_to_list(DH), fun() -> secret_range(DH) end}
      || DH <- test_utils:named_curve_dhs() ].

%% An imported secret must have the exact private key length of the curve
%% and lie in [1, q - 1]. OpenSSL does not reject out-of-range scalars, so
%% herrie has to do it.
secret_range(DH) ->
    Len = herrie_crypto:dhlen(DH),
    Q   = curve_order(DH),

    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, <<0:Len/unit:8>>, undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, fixed_width(binary:encode_unsigned(Q), Len), undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, fixed_width(binary:encode_unsigned(Q + 1), Len), undefined)),
    ?assertError({invalid_secret_key, DH},
                 herrie_keypair:new(DH, <<1, 2, 3>>, undefined)),

    Qm1 = fixed_width(binary:encode_unsigned(Q - 1), Len),
    KP  = herrie_keypair:new(DH, Qm1, undefined),
    ?assertEqual(herrie_crypto:dhpklen(DH), byte_size(herrie_keypair:pubkey(KP))),

    %% An imported public key must have the exact public key length.
    ?assertError({invalid_public_key, DH},
                 herrie_keypair:new(DH, Qm1, <<1, 2, 3>>)),
    {Pub, Sec} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(DH)),
    Imported   = herrie_keypair:new(DH, Sec, undefined),
    ?assertEqual(Pub, herrie_keypair:pubkey(Imported)),
    ?assertEqual(Pub, herrie_keypair:pubkey(herrie_keypair:new(DH, Sec, Pub))),

    ok.

%% The exact private key length is required for every DH function.
secret_length_test_() ->
    [ ?_test(begin
                 Len = herrie_crypto:dhlen(DH),
                 Sec = <<0:Len/unit:8, 16#AA:8>>,
                 ?assertError({invalid_secret_key, DH},
                              herrie_keypair:new(DH, Sec, undefined)),
                 {Pub, Valid} = crypto:generate_key(ecdh, herrie_crypto:ecdh_curve(DH)),
                 ?assertEqual(Pub, herrie_keypair:pubkey(herrie_keypair:new(DH, Valid, undefined)))
             end)
        || DH <- [dh25519, dh448 | test_utils:named_curve_dhs()] ].

curve_order(DH) ->
    {_, _, _, OrderBin, _Cofactor} = crypto:ec_curve(herrie_crypto:ecdh_curve(DH)),
    binary:decode_unsigned(OrderBin).

fixed_width(Bin, Len) when byte_size(Bin) < Len ->
    Pad = Len - byte_size(Bin),
    <<0:Pad/unit:8, Bin/binary>>;
fixed_width(Bin, _) ->
    Bin.

%% -- Hybrid KEM and composite keys -------------------------------------------

kem_keypair_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {atom_to_list(Kem), fun() -> kem_keypair(Kem) end}
                || Kem <- herrie_kem:supported() ]
    end.

kem_keypair(Kem) ->
    KP = herrie_keypair:new(Kem),
    ?assertEqual(Kem, herrie_keypair:key_type(KP)),
    ?assertEqual(herrie_kem:public_key_len(Kem),
                 byte_size(herrie_keypair:pubkey(KP))),
    ?assertEqual(herrie_kem:public_key_len(Kem),
                 herrie_keypair:pklen(Kem)),
    ?assertEqual(KP, herrie_keypair:kem_part(KP)),

    %% Imported secrets must have the exact private key length.
    Sec = herrie_keypair:seckey(KP),
    ?assertError({invalid_secret_key, Kem},
                 herrie_keypair:new(Kem, binary:part(Sec, 0, byte_size(Sec) - 1),
                                    undefined)),
    Imported = herrie_keypair:new(Kem, Sec, herrie_keypair:pubkey(KP)),
    ?assertEqual(herrie_keypair:pubkey(KP), herrie_keypair:pubkey(Imported)),

    %% An imported public key must have the exact public key length,
    %% even when the secret key is valid.
    ?assertError({invalid_public_key, Kem},
                 herrie_keypair:new(Kem, Sec, <<1, 2, 3>>)),

    %% Public-only keys must have the exact public key length.
    ?assertError({invalid_public_key, Kem},
                 herrie_keypair:new(Kem, binary:part(herrie_keypair:pubkey(KP), 0, 32))),
    ok.

hybrid_keypair_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {"mlkem768", fun() -> hybrid_keypair(dh25519, mlkem768) end} ]
    end.

hybrid_keypair(DH, KEM) ->
    KT = {hybrid, DH, KEM},
    KP = herrie_keypair:new(KT),
    ?assertEqual(KT, herrie_keypair:key_type(KP)),

    %% pubkey/1 returns the DH public key followed by the KEM public
    %% key, in Clatter wire order.
    DHKP = herrie_keypair:dh_part(KP),
    KEMKP = herrie_keypair:kem_part(KP),
    ?assertEqual(DH, herrie_keypair:key_type(DHKP)),
    ?assertEqual(KEM, herrie_keypair:key_type(KEMKP)),
    ?assertEqual(herrie_keypair:pubkey(KP),
                 <<(herrie_keypair:pubkey(DHKP))/binary,
                   (herrie_keypair:pubkey(KEMKP))/binary>>),
    ?assertEqual(herrie_crypto:dhpklen(DH) + herrie_kem:public_key_len(KEM),
                 herrie_keypair:pklen(KT)),
    ?assertEqual(herrie_keypair:pubkey(KP),
                 herrie_keypair:pubkey(herrie_keypair:new(
                                         KT, herrie_keypair:pubkey(KP)))),

    %% Imported secrets must have the exact composite private key length.
    DHSec = herrie_keypair:seckey(DHKP),
    KEMSec = herrie_keypair:seckey(KEMKP),
    Sec = <<DHSec/binary, KEMSec/binary>>,
    ?assertEqual(Sec, herrie_keypair:seckey(KP)),
    Imported = herrie_keypair:new(KT, Sec, herrie_keypair:pubkey(KP)),
    ?assertEqual(herrie_keypair:pubkey(KP), herrie_keypair:pubkey(Imported)),
    ?assertError({invalid_secret_key, KT},
                 herrie_keypair:new(KT, binary:part(Sec, 0, byte_size(Sec) - 1),
                                    herrie_keypair:pubkey(KP))),

    %% An imported public key must have the exact composite public key
    %% length, even when the secret key is valid.
    ?assertError({invalid_public_key, KT},
                 herrie_keypair:new(KT, Sec,
                                    binary:part(herrie_keypair:pubkey(KP), 0, 32))),

    %% The DH component of a composite key works as a classical DH key.
    Shared = herrie_crypto:dh(DH, DHKP, herrie_keypair:new(DH, herrie_keypair:pubkey(DHKP))),
    ?assertEqual(Shared, herrie_crypto:dh(DH, DHKP, DHKP)),
    ok.
