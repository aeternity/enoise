%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_protocol_tests).

-include_lib("eunit/include/eunit.hrl").

name_test() ->
    roundtrip("Noise_XK_25519_ChaChaPoly_SHA512"),
    roundtrip("Noise_NN_25519_AESGCM_BLAKE2b").

name_named_curves_test_() ->
    [ {atom_to_list(DH), fun() -> roundtrip(named_curve_name(DH)) end}
      || DH <- test_utils:named_curve_dhs() ].

name_unknown_dh_test() ->
    Name = "Noise_XX_BP513_ChaChaPoly_SHA512",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

%% Parsing random bad names must not create new atoms.
name_atom_count_test() ->
    Before = erlang:system_info(atom_count),
    lists:foreach(
      fun(_) ->
              Name = "Noise_XX_BAD" ++ integer_to_list(rand:uniform(16#FFFFFFFF)) ++
                     "_ChaChaPoly_SHA512",
              catch herrie_protocol:from_name(Name)
      end, lists:seq(1, 1000)),
    ?assertEqual(Before, erlang:system_info(atom_count)).

named_curve_name(DH) ->
    "Noise_XX_" ++ test_utils:curve_dh_name(DH) ++ "_ChaChaPoly_SHA512".

name2_test() ->
    Name = "Noise_NXpsk2_25519_AESGCM_SHA512",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

name_pattern_test() ->
    Pat = "XKfallback+psk0",
    ExpectedProtocol = xk_fallback_psk0, % define here, so the atom exists.
    Protocol = herrie_protocol:from_name_pattern(Pat),
    ?assertEqual(ExpectedProtocol, Protocol),
    RoundPat = herrie_protocol:to_name_pattern(Protocol),
    ?assertEqual(Pat, RoundPat).

roundtrip(Name) ->
    ExpectedName = iolist_to_binary(Name),
    ?assertMatch(ExpectedName, herrie_protocol:to_name(herrie_protocol:from_name(Name))).

%% -- Hybrid PQNoise ----------------------------------------------------------

%% The exact Clatter 2.3.0 hybrid pattern tables, transcribed from the
%% `noise_hybrid_*` definitions in `handshakepattern.rs`. These are
%% normative for the herrie/Clatter interoperability target.
clatter_hybrid_patterns() ->
    [ {hybridNN, {[], [{out, [e]}, {in, [ekem, e, ee]}]}}
    , {hybridNK, {[{in, [s]}], [{out, [skem, e, es]}, {in, [ekem, e, ee]}]}}
    , {hybridNX, {[], [{out, [e]}, {in, [ekem, e, ee, s, es]}, {out, [skem]}]}}
    , {hybridKN, {[{out, [s]}], [{out, [e]}, {in, [ekem, skem, e, ee, se]}]}}
    , {hybridKK, {[{out, [s]}, {in, [s]}],
                  [{out, [skem, e, es, ss]}, {in, [ekem, skem, e, ee, se]}]}}
    , {hybridKX, {[{out, [s]}],
                  [{out, [e]}, {in, [ekem, skem, e, ee, se, s, es]}, {out, [skem]}]}}
    , {hybridXN, {[], [{out, [e]}, {in, [ekem, e, ee]}, {out, [s, se]}, {in, [skem]}]}}
    , {hybridXK, {[{in, [s]}],
                  [{out, [skem, e, es]}, {in, [ekem, e, ee]}, {out, [s, se]}, {in, [skem]}]}}
    , {hybridXX, {[], [{out, [e]}, {in, [ekem, e, ee, s, es]},
                       {out, [skem, s, se]}, {in, [skem]}]}}
    , {hybridIN, {[], [{out, [e, s]}, {in, [ekem, skem, e, ee, se]}]}}
    , {hybridIK, {[{in, [s]}],
                  [{out, [skem, e, es, s, ss]}, {in, [ekem, skem, e, ee, se]}]}}
    , {hybridIX, {[], [{out, [e, s]},
                       {in, [ekem, skem, e, ee, se, s, es]}, {out, [skem]}]}}
    ].

pattern_table_hybrid_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {atom_to_list(P),
                 fun() ->
                         {Pre, Msgs} = herrie_protocol:protocol(P),
                         {ExpectedPre, ExpectedMsgs} =
                             proplists:get_value(P, clatter_hybrid_patterns()),
                         ?assertEqual(ExpectedPre, Pre),
                         ?assertEqual(ExpectedMsgs, Msgs)
                 end}
                || P <- hybrid_pattern_atoms() ]
    end.

hybrid_pattern_atoms() ->
    [ P || {P, _} <- clatter_hybrid_patterns() ].

%% Both roles must see the same token sequences, mirrored.
pattern_table_hybrid_roles_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {atom_to_list(P),
                 fun() ->
                         Protocol = hybrid_protocol(P),
                         I = herrie_protocol:msgs(initiator, Protocol),
                         R = herrie_protocol:msgs(responder, Protocol),
                         ?assertEqual(I, lists:map(fun flip_msg/1, R)),
                         ?assertEqual(herrie_protocol:pre_msgs(initiator, Protocol),
                                      lists:map(fun flip_msg/1,
                                                herrie_protocol:pre_msgs(responder, Protocol)))
                 end}
                || P <- hybrid_pattern_atoms() ]
    end.

flip_msg({in, Msg})  -> {out, Msg};
flip_msg({out, Msg}) -> {in, Msg}.

hybrid_protocol(P) ->
    herrie_protocol:from_name("Noise_" ++ atom_to_list(P) ++ "_" ++ hybrid_profile()).

hybrid_profile() ->
    "25519+MLKEM768_ChaChaPoly_BLAKE2s".



%% The canonical hybrid name round-trips exactly. `25519' is the
%% spelling the pinned Clatter 2.3.0 X25519 implementation generates.
name_hybrid_roundtrip_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Name = "Noise_hybridXX_" ++ hybrid_profile(),
            roundtrip(Name),
            Name1024 = "Noise_hybridXX_25519+MLKEM1024_ChaChaPoly_BLAKE2s",
            case lists:member(mlkem1024, herrie_kem:supported()) of
                true  -> roundtrip(Name1024);
                false -> ?assertError({unsupported_protocol, _},
                                      herrie_protocol:from_name(Name1024))
            end
    end.

%% The `X25519' spelling used in Clatter's documentation is accepted as
%% an alias at parse time, but `to_name/1' writes the canonical `25519'
%% form.
name_hybrid_x25519_alias_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Protocol = herrie_protocol:from_name(
                         "Noise_hybridXX_X25519+MLKEM768_ChaChaPoly_BLAKE2s"),
            ?assertEqual(dh25519, herrie_protocol:dh(Protocol)),
            ?assertEqual(iolist_to_binary("Noise_hybridXX_" ++ hybrid_profile()),
                         herrie_protocol:to_name(Protocol))
    end.

name_hybrid_three_algorithms_rejected_test() ->
    Name = "Noise_hybridXX_25519+MLKEM768+MLKEM1024_ChaChaPoly_BLAKE2s",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

name_hybrid_unknown_kem_test() ->
    Name = "Noise_hybridXX_25519+MLKEM999_ChaChaPoly_BLAKE2s",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

name_hybrid_unknown_pattern_test() ->
    Name = "Noise_hybridZZ_25519+MLKEM768_ChaChaPoly_BLAKE2s",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

name_hybrid_unknown_cipher_test() ->
    Name = "Noise_hybridXX_25519+MLKEM768_SalsaPoly_BLAKE2s",
    ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name)).

%% Parsing random bad hybrid names must not create new atoms.
name_hybrid_atom_count_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Before = erlang:system_info(atom_count),
            lists:foreach(
              fun(_) ->
                      Name = "Noise_hybrid" ++ integer_to_list(rand:uniform(16#FFFFFFFF)) ++
                             "_25519+MLKEM768_ChaChaPoly_BLAKE2s",
                      catch herrie_protocol:from_name(Name),
                      Name2 = "Noise_hybridXX_25519+BAD" ++
                              integer_to_list(rand:uniform(16#FFFFFFFF)) ++
                              "_ChaChaPoly_BLAKE2s",
                      catch herrie_protocol:from_name(Name2)
              end, lists:seq(1, 1000)),
            ?assertEqual(Before, erlang:system_info(atom_count))
    end.

%% A hybrid protocol reports hybrid mode, the composite key type and
%% the KEM; a classical protocol reports classic mode and its DH.
mode_key_type_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            H = herrie_protocol:from_name("Noise_hybridXX_" ++ hybrid_profile()),
            ?assertEqual(hybrid, herrie_protocol:mode(H)),
            ?assertEqual(mlkem768, herrie_protocol:kem(H)),
            ?assertEqual({hybrid, dh25519, mlkem768}, herrie_protocol:key_type(H)),
            C = herrie_protocol:from_name("Noise_XX_25519_ChaChaPoly_BLAKE2s"),
            ?assertEqual(classic, herrie_protocol:mode(C)),
            ?assertEqual(undefined, herrie_protocol:kem(C)),
            ?assertEqual(dh25519, herrie_protocol:key_type(C))
    end.

%% Capability gate: when ML-KEM is unavailable, hybrid protocols are
%% not listed as supported and their names are rejected.
hybrid_capability_gate_test() ->
    case herrie_kem:supported() of
        [] ->
            Patterns = maps:get(hs_pattern, herrie_protocol:supported()),
            ?assertNot(lists:member(hybridXX, Patterns)),
            Name = "Noise_hybridXX_25519+MLKEM768_ChaChaPoly_BLAKE2s",
            ?assertError({unsupported_protocol, Name}, herrie_protocol:from_name(Name));
        _  ->
            Patterns = maps:get(hs_pattern, herrie_protocol:supported()),
            ?assert(lists:member(hybridXX, Patterns))
    end.

%% A classical peer name and a hybrid peer name are different
%% protocols; a classical name must never parse as hybrid and vice
%% versa.
cross_mode_names_test() ->
    C = herrie_protocol:from_name("Noise_NN_25519_ChaChaPoly_BLAKE2s"),
    ?assertEqual(classic, herrie_protocol:mode(C)),
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            H = herrie_protocol:from_name("Noise_hybridNN_" ++ hybrid_profile()),
            ?assertNotEqual(herrie_protocol:to_name(C), herrie_protocol:to_name(H))
    end.
