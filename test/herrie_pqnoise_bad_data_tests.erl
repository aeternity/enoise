%%%-------------------------------------------------------------------
%%% @copyright (C) 2026, herrie developers
%%%-------------------------------------------------------------------
%%
%% Malformed-input and binding tests for hybrid PQNoise handshakes.
%%
%%%-------------------------------------------------------------------

-module(herrie_pqnoise_bad_data_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DEFAULT_PROFILE, "25519+MLKEM768_ChaChaPoly_BLAKE2s").

%% Same profile matrix as `herrie_pqnoise_tests'.
profiles() ->
    Supported = herrie_protocol:supported(),
    [ {Dh, Kem} || Dh <- maps:get(dh, Supported),
                   Kem <- maps:get(kem, Supported) ].

dh_name(dh25519) -> "25519";
dh_name(dh448)   -> "448";
dh_name(dhbp384) -> "BP384";
dh_name(dhbp512) -> "BP512";
dh_name(dhp384)  -> "P384";
dh_name(dhp521)  -> "P521".

kem_name(mlkem768)  -> "MLKEM768";
kem_name(mlkem1024) -> "MLKEM1024".

profile_name({Dh, Kem}) ->
    dh_name(Dh) ++ "+" ++ kem_name(Kem) ++ "_ChaChaPoly_BLAKE2s".

hybrid_protocol(Pattern) ->
    herrie_protocol:from_name("Noise_" ++ atom_to_list(Pattern) ++ "_"
                              ++ ?DEFAULT_PROFILE).

hybrid_protocol(Pattern, Profile) ->
    herrie_protocol:from_name("Noise_" ++ atom_to_list(Pattern) ++ "_"
                              ++ profile_name(Profile)).

hybrid_test_() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ {"truncated " ++ atom_to_list(P) ++ " " ++ profile_name(Pr),
                 fun() -> truncated_tokens(P, Pr) end}
                || P <- [hybridNN, hybridXX, hybridIK], Pr <- profiles() ]
    end.

%% Truncated `e', `s', `ekem' and `skem' token data must return
%% structured errors and never crash.
truncated_tokens(Pattern, Profile) ->
    Protocol = hybrid_protocol(Pattern, Profile),
    KT = herrie_protocol:key_type(Protocol),
    InitS = herrie_keypair:new(KT),
    RespS = herrie_keypair:new(KT),
    {ok, I} = herrie_hs_state:init(Protocol, initiator, <<>>,
                                   {InitS, undefined, resp_key(Protocol, initiator, KT, RespS), undefined}),
    {ok, R} = herrie_hs_state:init(Protocol, responder, <<>>,
                                   {RespS, undefined, resp_key(Protocol, responder, KT, InitS), undefined}),

    {ok, I1, Msg1} = herrie_hs_state:write_message(I, <<"m1">>),
    {ok, R1, <<"m1">>} = herrie_hs_state:read_message(R, Msg1),

    %% Truncate the responder's reply at every possible position and
    %% feed it to the initiator; every truncation must give a structured
    %% error.
    {ok, _I2, Msg2} = herrie_hs_state:write_message(R1, <<"m2">>),
    lists:foreach(
      fun(Len) ->
              Trunc = binary:part(Msg2, 0, Len),
              Result = herrie_hs_state:read_message(I1, Trunc),
              ?assertMatch({error, _}, Result)
      end, lists:seq(0, byte_size(Msg2) - 1)),
    ok.

resp_key(Protocol, Role, KT, PeerS) ->
    case lists:member({in, [s]}, herrie_protocol:pre_msgs(Role, Protocol)) of
        true  -> herrie_keypair:new(KT, herrie_keypair:pubkey(PeerS));
        false -> undefined
    end.

%% A tampered `ekem' ciphertext does not fail at decapsulation (ML-KEM
%% implicit rejection); the handshake must fail at the next decryption
%% step instead.
ekem_binding_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Protocol = hybrid_protocol(hybridNN),
            {ok, I} = herrie_hs_state:init(Protocol, initiator, <<>>, {undefined, undefined, undefined, undefined}),
            {ok, R} = herrie_hs_state:init(Protocol, responder, <<>>, {undefined, undefined, undefined, undefined}),
            {ok, I1, Msg1} = herrie_hs_state:write_message(I, <<"m1">>),
            {ok, R1, <<"m1">>} = herrie_hs_state:read_message(R, Msg1),
            {ok, _I2, Msg2} = herrie_hs_state:write_message(R1, <<"m2">>),
            %% The `ekem' ciphertext is sent in clear at the start of
            %% the second hybridNN message.
            Tampered = flip_bit(Msg2, 0),
            ?assertMatch({error, _}, herrie_hs_state:read_message(I1, Tampered))
    end.

flip_bit(Bin, Offset) ->
    <<Front:Offset/binary, Byte:8, Rest/binary>> = Bin,
    <<Front:Offset/binary, (Byte bxor 1):8, Rest/binary>>.

%% A hybrid responder must reject a classical peer's message instead of
%% accidentally completing the handshake.
cross_mode_rejection_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Hybrid = hybrid_protocol(hybridNN),
            Classic = herrie_protocol:from_name("Noise_NN_25519_ChaChaPoly_BLAKE2s"),
            {ok, I} = herrie_hs_state:init(Classic, initiator, <<>>,
                                           {undefined, undefined, undefined, undefined}),
            {ok, R} = herrie_hs_state:init(Hybrid, responder, <<>>,
                                           {undefined, undefined, undefined, undefined}),
            {ok, _I1, Msg1} = herrie_hs_state:write_message(I, <<"m1">>),
            ?assertMatch({error, _}, herrie_hs_state:read_message(R, Msg1))
    end.

%% Static keys of the wrong type for the protocol are rejected when the
%% handshake starts.
wrong_key_type_test() ->
    case herrie_kem:supported() of
        [] -> ok;
        _  ->
            Protocol = hybrid_protocol(hybridXX),
            ClassicKey = herrie_keypair:new(dh25519),
            ?assertMatch({error, _},
                         herrie_hs_state:init(Protocol, initiator, <<>>,
                                              {ClassicKey, undefined, undefined, undefined}))
    end.
