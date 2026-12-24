%%%-------------------------------------------------------------------
%%% @copyright (C) 2026, herrie developers
%%%-------------------------------------------------------------------

-module(herrie_kem_tests).

-include_lib("eunit/include/eunit.hrl").

%% The tests only run when the linked `crypto' library exposes ML-KEM.
kem_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        Kems -> [ {atom_to_list(Kem), fun() -> kem_suite(Kem) end} || Kem <- Kems ]
    end.

kem_suite(Kem) ->
    agreement(Kem),
    sizes(Kem),
    implicit_rejection(Kem).

agreement(Kem) ->
    {Pub, Sec} = herrie_kem:generate_keypair(Kem),
    {S1, Ct} = herrie_kem:encapsulate(Kem, Pub),
    S2 = herrie_kem:decapsulate(Kem, Sec(), Ct),
    ?assertEqual(S1, S2).

sizes(Kem) ->
    {Pub, Sec} = herrie_kem:generate_keypair(Kem),
    {S, Ct} = herrie_kem:encapsulate(Kem, Pub),
    ?assertEqual(herrie_kem:public_key_len(Kem), byte_size(Pub)),
    ?assertEqual(herrie_kem:ciphertext_len(Kem), byte_size(Ct)),
    ?assertEqual(herrie_kem:output_len(Kem), byte_size(S)),
    ?assertEqual(herrie_kem:secret_len(Kem), byte_size(Sec())),
    ?assertEqual(herrie_kem:public_key_len(Kem),
                 herrie_keypair:pklen(Kem)).

%% ML-KEM uses implicit rejection: a tampered ciphertext does not make
%% decapsulation fail, it yields a different pseudorandom output.
implicit_rejection(Kem) ->
    {Pub, Sec} = herrie_kem:generate_keypair(Kem),
    {S1, Ct0} = herrie_kem:encapsulate(Kem, Pub),
    Ct1 = flip_bit(Ct0),
    S2 = herrie_kem:decapsulate(Kem, Sec(), Ct1),
    ?assertNotEqual(S1, S2).

flip_bit(Bin) ->
    N = byte_size(Bin) - 1,
    <<Front:N/binary, Last:8>> = Bin,
    <<Front:N/binary, (Last bxor 1):8>>.
