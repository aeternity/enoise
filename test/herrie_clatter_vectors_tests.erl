%%%-------------------------------------------------------------------
%%% @copyright (C) 2026, herrie developers
%%%-------------------------------------------------------------------
%%
%% Clatter-to-herrie interoperability replay tests.
%%
%% Consumes the exchange vectors in `herrie_clatter_vectors', which
%% were extracted from the pinned Clatter 2.3.0 release, and replays
%% them into herrie. The tests skip cleanly when the linked `crypto'
%% library has no KEM support, as the hybrid protocols are then not
%% available (OTP 27 and older).
%%
%% What the replays prove:
%%
%% - Responder replay (all patterns): herrie's read path (token
%%   layouts, key mixing, DH/KEM shared-secret handling and payload
%%   decryption) processes byte-for-byte the exact messages Clatter's
%%   write path produced. Initiator messages are replayed until
%%   herrie's first own message; later recorded initiator messages of
%%   multi-message patterns depend on the responder's KEM
%%   encapsulation randomness and are therefore not reproducible.
%%
%% - Initiator replay (patterns whose initiator messages contain no
%%   KEM tokens: hybridNN, hybridKN, hybridXN, hybridIN): herrie plays
%%   the initiator with the recorded static and ephemeral keys. Its
%%   written messages must be byte-identical to the recorded
%%   initiator messages, every recorded responder message must
%%   decrypt to the recorded payload, and the final handshake hash
%%   must equal the recorded one.
%%
%% Full-transcript hash comparison is impossible in the general case:
%% ML-KEM encapsulation randomness cannot be injected through the OTP
%% crypto API, so a peer whose messages contain a KEM encapsulation
%% necessarily derives different key material than the recording run.
%%
%%%-------------------------------------------------------------------

-module(herrie_clatter_vectors_tests).

-include_lib("eunit/include/eunit.hrl").

vectors_test_() ->
    case herrie_kem:supported() of
        [] ->
            [];
        _ ->
            Responder =
                [ {lists:append(["responder replay: ", binary_to_list(P)]),
                   fun() -> replay_as_responder(Fixture) end}
                  || Fixture <- herrie_clatter_vectors:fixtures(),
                     P <- [maps:get(pattern, Fixture)] ],
            Initiator =
                [ {lists:append(["initiator replay: ", binary_to_list(P)]),
                   fun() -> replay_as_initiator(Fixture) end}
                  || Fixture <- herrie_clatter_vectors:fixtures(),
                     P <- [maps:get(pattern, Fixture)],
                     lists:member(P, initiator_replayable()) ],
            Responder ++ Initiator
    end.

%% Patterns whose initiator messages contain no KEM tokens, so the
%% initiator's bytes are fully reproducible from the recorded keys
%% (see the module header).
initiator_replayable() ->
    [<<"hybridNN">>, <<"hybridKN">>, <<"hybridXN">>, <<"hybridIN">>].

key(Fixture, Name) ->
    hex_to_bin(maps:get(Name, maps:get(keys, Fixture))).

%% Replay the recorded initiator messages into a herrie responder
%% holding the recorded static keys. Every recorded entry corresponds
%% to exactly one herrie operation: initiator entries are read (their
%% payloads must match exactly), the first responder entry is written
%% with herrie's own randomness, and the replay stops there because
%% later recorded initiator messages depend on that randomness.
replay_as_responder(Fixture) ->
    Protocol = herrie_protocol:from_name(maps:get(protocol_name, Fixture)),
    KT = herrie_protocol:key_type(Protocol),

    {DHPub, DHSec}   = {key(Fixture, responder_static_dh_pub),
                        key(Fixture, responder_static_dh_priv)},
    {KEMPub, KEMSec} = {key(Fixture, responder_static_kem_pub),
                        key(Fixture, responder_static_kem_priv)},
    Static = herrie_keypair:new(KT, <<DHSec/binary, KEMSec/binary>>,
                               <<DHPub/binary, KEMPub/binary>>),

    PeerStatic = herrie_keypair:new(KT, <<(key(Fixture, initiator_static_dh_pub))/binary,
                                          (key(Fixture, initiator_static_kem_pub))/binary>>),
    PeerKey = case lists:member({in, [s]},
                                 herrie_protocol:pre_msgs(responder, Protocol)) of
                  true  -> PeerStatic;
                  false -> undefined
              end,

    {ok, HS0} = herrie_hs_state:init(Protocol, responder, <<>>,
                                     {Static, undefined, PeerKey, undefined}),

    drive_responder(HS0, messages(Fixture)),
    ok.

drive_responder(HS, [#{sender := Sender, payload := Payload, ciphertext := CT} | Rest]) ->
    case herrie_hs_state:next_message(HS) of
        in ->
            ?assertEqual(<<"initiator">>, Sender),
            {ok, HS1, Plain} = herrie_hs_state:read_message(HS, b64_decode(CT)),
            ?assertEqual(b64_decode(Payload), Plain),
            drive_responder(HS1, Rest);
        out ->
            ?assertEqual(<<"responder">>, Sender),
            {ok, _HS1, _} = herrie_hs_state:write_message(HS, own_payload()),
            ok;
        done ->
            erlang:error({unexpected_message, Sender})
    end;
drive_responder(HS, []) ->
    ?assertEqual(done, herrie_hs_state:next_message(HS)),
    {ok, _} = herrie_hs_state:finalize(HS),
    ok.

%% Replay the transcript as herrie initiator, using the recorded static
%% and ephemeral keys. Herrie's own messages must be byte-identical to
%% the recorded ones, the recorded responder messages must decrypt to
%% the recorded payloads, and the handshake hash must equal the
%% recorded one.
replay_as_initiator(Fixture) ->
    Protocol = herrie_protocol:from_name(maps:get(protocol_name, Fixture)),
    KT = herrie_protocol:key_type(Protocol),

    {DHPub, DHSec}   = {key(Fixture, initiator_static_dh_pub),
                        key(Fixture, initiator_static_dh_priv)},
    {KEMPub, KEMSec} = {key(Fixture, initiator_static_kem_pub),
                        key(Fixture, initiator_static_kem_priv)},
    Static = herrie_keypair:new(KT, <<DHSec/binary, KEMSec/binary>>,
                               <<DHPub/binary, KEMPub/binary>>),

    {EDHPub, EDHSec}     = {key(Fixture, initiator_ephemeral_dh_pub),
                            key(Fixture, initiator_ephemeral_dh_priv)},
    {EKEMPub, EKEMSec}   = {key(Fixture, initiator_ephemeral_kem_pub),
                            key(Fixture, initiator_ephemeral_kem_priv)},
    Ephemeral = herrie_keypair:new(KT, <<EDHSec/binary, EKEMSec/binary>>,
                                  <<EDHPub/binary, EKEMPub/binary>>),

    {RDHPub, RDHSec}   = {key(Fixture, responder_static_dh_pub),
                          key(Fixture, responder_static_dh_priv)},
    RKEMPub = key(Fixture, responder_static_kem_pub),
    RKEMSec = key(Fixture, responder_static_kem_priv),
    RespStatic = herrie_keypair:new(KT, <<RDHSec/binary, RKEMSec/binary>>,
                                   <<RDHPub/binary, RKEMPub/binary>>),
    RespKey = case lists:member({in, [s]},
                                 herrie_protocol:pre_msgs(initiator, Protocol)) of
                  true  -> RespStatic;
                  false -> undefined
              end,

    {ok, HS0} = herrie_hs_state:init(Protocol, initiator, <<>>,
                                     {Static, Ephemeral, RespKey, undefined}),

    HS1 = drive_initiator(HS0, messages(Fixture)),
    ?assertEqual(done, herrie_hs_state:next_message(HS1)),
    {ok, #{ hs_hash := Hash }} = herrie_hs_state:finalize(HS1),
    ?assertEqual(hex_to_bin(maps:get(handshake_hash, Fixture)), Hash),
    ok.

drive_initiator(HS, [#{sender := Sender, payload := Payload, ciphertext := CT} | Rest]) ->
    case herrie_hs_state:next_message(HS) of
        out ->
            ?assertEqual(<<"initiator">>, Sender),
            {ok, HS1, Out} = herrie_hs_state:write_message(HS, b64_decode(Payload)),
            ?assertEqual(b64_decode(CT), Out),
            drive_initiator(HS1, Rest);
        in ->
            ?assertEqual(<<"responder">>, Sender),
            {ok, HS1, Plain} = herrie_hs_state:read_message(HS, b64_decode(CT)),
            ?assertEqual(b64_decode(Payload), Plain),
            drive_initiator(HS1, Rest);
        done ->
            erlang:error({unexpected_message, Sender})
    end;
drive_initiator(HS, []) ->
    HS.

own_payload() ->
    <<"herrie replay payload">>.

messages(Fixture) ->
    maps:get(messages, Fixture).

hex_to_bin(Hex) ->
    << <<(binary_to_integer(HB, 16))>> || <<HB:2/binary>> <= Hex >>.

b64_decode(B64) ->
    base64:decode(B64).
