%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module encapsulating a Noise handshake state
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(herrie_hs_state).

-export([ finalize/1
        , init/4
        , next_message/1
        , read_message/2
        , remote_keys/1
        , write_message/2]).

-include("herrie.hrl").

-type noise_role()  :: initiator | responder.
-type noise_dh()    :: dh25519 | dh448 | dhbp384 | dhbp512 | dhp384 | dhp521.
-type noise_token() :: s | e | ee | ss | es | se | ekem | skem.
-type noise_split_state() :: #{ rx := herrie_cipher_state:state(),
                                tx := herrie_cipher_state:state(),
                                hs_hash := binary(),
                                final_state => state() }.

-type optional_keypair() :: undefined | herrie_keypair:keypair().
-type initial_keys() :: {optional_keypair(), optional_keypair(), optional_keypair(), optional_keypair()}.

-record(noise_hs, { ss                :: herrie_sym_state:state() | undefined
                  , s                 :: optional_keypair()
                  , e                 :: optional_keypair()
                  , rs                :: optional_keypair()
                  , re                :: optional_keypair()
                  , role = initiator  :: noise_role()
                  , dh = dh25519      :: noise_dh()
                  , ktype = dh25519   :: herrie_keypair:key_type()
                  , kem               :: undefined | herrie_kem:kem()
                  , msgs = []         :: [herrie_protocol:noise_msg()] }).

-opaque state() :: #noise_hs{}.
-export_type([noise_dh/0, noise_role/0, noise_split_state/0, noise_token/0, state/0]).

-spec init(Protocol :: herrie_protocol:protocol(), Role :: noise_role(),
           Prologue :: binary(), Keys :: initial_keys()) -> {ok, state()} | {error, term()}.
init(Protocol, Role, Prologue, {S, E, RS, RE}) ->
    SS0 = herrie_sym_state:init(Protocol),
    SS1 = herrie_sym_state:mix_hash(SS0, Prologue),
    HS = #noise_hs{ ss = SS1
                  , s = S, e = E, rs = RS, re = RE
                  , role = Role
                  , dh = herrie_protocol:dh(Protocol)
                  , ktype = herrie_protocol:key_type(Protocol)
                  , kem = herrie_protocol:kem(Protocol)
                  , msgs = herrie_protocol:msgs(Role, Protocol) },
    case validate_keys(HS) of
        ok ->
            PreMsgs = herrie_protocol:pre_msgs(Role, Protocol),
            pre_mix(PreMsgs, HS);
        Err = {error, _} ->
            Err
    end.

%% Pre-message public keys are public-only key pairs of the protocol's
%% key type. Keys of the wrong type for the protocol, or with a public
%% key of the wrong length, are rejected when the handshake starts.
validate_keys(HS = #noise_hs{ ktype = KT }) ->
    lists:foldl(
      fun(undefined, Acc) -> Acc;
         (KP, ok) ->
              case herrie_keypair:key_type(KP) of
                  KT -> check_pubkey(KP, KT);
                  _  -> {error, {invalid_key_type, herrie_keypair:key_type(KP)}}
              end;
         (_, Acc = {error, _}) -> Acc
      end, ok, [HS#noise_hs.s, HS#noise_hs.e, HS#noise_hs.rs, HS#noise_hs.re]).

check_pubkey(KP, KT) ->
    case byte_size(herrie_keypair:pubkey(KP)) =:= herrie_keypair:pklen(KT) of
        true  -> ok;
        false -> {error, {invalid_public_key, KT}}
    end.

pre_mix([], HS) -> {ok, HS};
pre_mix([{out, [s]} | Msgs], HS = #noise_hs{ s = S }) when S /= undefined ->
    pre_mix(Msgs, mix_pubkey(HS, S));
pre_mix([{out, [e]} | Msgs], HS = #noise_hs{ e = E }) when E /= undefined ->
    pre_mix(Msgs, mix_pubkey(HS, E));
pre_mix([{in, [s]} | Msgs], HS = #noise_hs{ rs = RS }) when RS /= undefined ->
    pre_mix(Msgs, mix_pubkey(HS, RS));
pre_mix([{in, [e]} | Msgs], HS = #noise_hs{ re = RE }) when RE /= undefined ->
    pre_mix(Msgs, mix_pubkey(HS, RE));
pre_mix(_Msg, _HS) ->
    {error, invalid_noise_setup}.

%% Mix a pre-message public key into the handshake hash. For a composite
%% hybrid key the DH public key and the KEM public key are hashed as two
%% separate operations, in DH-then-KEM order, matching the Clatter
%% hybrid construction.
mix_pubkey(HS, KP) ->
    case herrie_keypair:key_type(KP) of
        {hybrid, _DH, _KEM} ->
            DHPub  = herrie_keypair:pubkey(herrie_keypair:dh_part(KP)),
            KEMPub = herrie_keypair:pubkey(herrie_keypair:kem_part(KP)),
            mix_hash(mix_hash(HS, DHPub), KEMPub);
        _ ->
            mix_hash(HS, herrie_keypair:pubkey(KP))
    end.

-spec finalize(HS :: state()) -> {ok, noise_split_state()} | {error, term()}.
finalize(HS = #noise_hs{ msgs = [], ss = SS, role = Role }) when SS =/= undefined ->
    {C1, C2} = herrie_sym_state:split(SS),
    HSHash   = herrie_sym_state:h(SS),
    FinalHS  = HS#noise_hs{ ss = undefined
                          , s = undefined
                          , e = undefined
                          , rs = undefined
                          , re = undefined },
    Final    = #{ hs_hash => HSHash, final_state => FinalHS },
    case Role of
        initiator -> {ok, Final#{ tx => C1, rx => C2 }};
        responder -> {ok, Final#{ rx => C1, tx => C2 }}
    end;
finalize(_) ->
    error({bad_state, finalize}).

-spec next_message(HS :: state()) -> in | out | done.
next_message(#noise_hs{ msgs = [{Dir, _} | _] }) -> Dir;
next_message(#noise_hs{ }) -> done.

-spec write_message(HS :: state(), PayLoad :: binary()) ->
        {ok, state(), binary()} | {error, term()}.
write_message(HS = #noise_hs{ msgs = [{out, Msg} | Msgs] }, PayLoad) ->
    case write_message(HS#noise_hs{ msgs = Msgs }, Msg, <<>>) of
        {ok, HS1, MsgBuf1} ->
            {ok, HS2, MsgBuf2} = encrypt_and_hash(HS1, PayLoad),
            MsgBuf = <<MsgBuf1/binary, MsgBuf2/binary>>,
            {ok, HS2, MsgBuf};
        Err = {error, _} ->
            Err
    end.

-spec read_message(HS :: state(), Message :: binary()) ->
        {ok, state(), binary()} | {error, term()}.
read_message(HS = #noise_hs{ msgs = [{in, Msg} | Msgs] }, Message) ->
    case read_message(HS#noise_hs{ msgs = Msgs }, Msg, Message) of
        {ok, HS1, RestBuf1}  -> decrypt_and_hash(HS1, RestBuf1);
        Err = {error, _} -> Err
    end.

-spec remote_keys(HS :: state()) -> optional_keypair().
remote_keys(#noise_hs{ rs = RS }) ->
    RS.

write_message(HS, [], MsgBuf) ->
    {ok, HS, MsgBuf};
write_message(HS, [Token | Tokens], MsgBuf0) ->
    case write_token(HS, Token) of
        {ok, HS1, MsgBuf1} ->
            write_message(HS1, Tokens, <<MsgBuf0/binary, MsgBuf1/binary>>);
        Err = {error, _} ->
            Err
    end.

read_message(HS, [], Data) ->
    {ok, HS, Data};
read_message(HS, [Token | Tokens], Data0) ->
    case read_token(HS, Token, Data0) of
        {ok, HS1, Data1} -> read_message(HS1, Tokens, Data1);
        Err = {error, _} -> Err
    end.

write_token(HS = #noise_hs{ e = undefined }, e) ->
    E = new_key_pair(HS),
    write_e(HS#noise_hs{ e = E }, E);
%% Should only apply during test - TODO: secure this
write_token(HS = #noise_hs{ e = E }, e) ->
    write_e(HS, E);
write_token(HS = #noise_hs{ s = S }, s) ->
    write_s(HS, S);
write_token(HS = #noise_hs{ re = RE }, ekem) ->
    case RE of
        undefined ->
            {error, {bad_data, {missing_key, ekem}}};
        _ ->
            Kem = kem(HS),
            KEMREPub = herrie_keypair:pubkey(herrie_keypair:kem_part(RE)),
            {Secret, CipherText} = herrie_kem:encapsulate(Kem, KEMREPub),
            %% Clatter hybrid `ekem': send the KEM ciphertext in clear,
            %% MixHash the ciphertext, then MixKey the encapsulated
            %% secret.
            {ok, mix_key(mix_hash(HS, CipherText), Secret), CipherText}
    end;
write_token(HS = #noise_hs{ rs = RS }, skem) ->
    case RS of
        undefined ->
            {error, {bad_data, {missing_key, skem}}};
        _ ->
            Kem = kem(HS),
            KEMRSPub = herrie_keypair:pubkey(herrie_keypair:kem_part(RS)),
            {Secret, CipherText} = herrie_kem:encapsulate(Kem, KEMRSPub),
            %% Clatter hybrid `skem': process the ciphertext with the
            %% encrypted-token rule (EncryptAndHash passes the
            %% ciphertext through unchanged when there is no key yet),
            %% then MixKeyAndHash the encapsulated secret.
            {ok, HS1, EncCipherText} = encrypt_and_hash(HS, CipherText),
            {ok, mix_key_and_hash(HS1, Secret), EncCipherText}
    end;
write_token(HS, Token) ->
    {K1, K2} = dh_token(HS, Token),
    case dh(HS, K1, K2) of
        {ok, Shared} ->
            {ok, mix_key(HS, Shared), <<>>};
        {error, _} ->
            {error, {bad_data, {invalid_public_key, Token}}}
    end.

%% For a composite hybrid ephemeral key the DH public key is hashed
%% first and the KEM public key second, and both are sent concatenated
%% in that order, matching the Clatter wire format.
write_e(HS, E) ->
    case herrie_keypair:key_type(E) of
        {hybrid, _DH, _KEM} ->
            DHPub  = herrie_keypair:pubkey(herrie_keypair:dh_part(E)),
            KEMPub = herrie_keypair:pubkey(herrie_keypair:kem_part(E)),
            {ok, mix_hash(mix_hash(HS, DHPub), KEMPub), <<DHPub/binary, KEMPub/binary>>};
        _ ->
            PubE = herrie_keypair:pubkey(E),
            {ok, mix_hash(HS, PubE), PubE}
    end.

%% For a composite hybrid static key the DH public key and the KEM
%% public key are processed as two sequential EncryptAndHash operations
%% (one per component, in DH-then-KEM order, with sequential cipher
%% nonces), not as one encrypted concatenation, matching the Clatter
%% wire format.
write_s(HS, S) ->
    case herrie_keypair:key_type(S) of
        {hybrid, _DH, _KEM} ->
            DHPub  = herrie_keypair:pubkey(herrie_keypair:dh_part(S)),
            KEMPub = herrie_keypair:pubkey(herrie_keypair:kem_part(S)),
            {ok, HS1, DHCipherText} = encrypt_and_hash(HS, DHPub),
            {ok, HS2, KEMCipherText} = encrypt_and_hash(HS1, KEMPub),
            {ok, HS2, <<DHCipherText/binary, KEMCipherText/binary>>};
        _ ->
            {ok, HS1, Msg} = encrypt_and_hash(HS, herrie_keypair:pubkey(S)),
            {ok, HS1, Msg}
    end.

read_token(HS = #noise_hs{ re = undefined, ktype = KT }, e, Data0) ->
    Len = herrie_keypair:pklen(KT),
    case Data0 of
        <<REPUB:Len/binary, Data1/binary>> ->
            RE = herrie_keypair:new(KT, REPUB),
            {ok, mix_read_pubkey(HS#noise_hs{ re = RE }, KT, REPUB), Data1};
        _ ->
            {error, {bad_data, {failed_to_read_token, e, Len}}}
    end;
read_token(HS = #noise_hs{ rs = undefined, ktype = KT }, s, Data0) ->
    read_s(HS, KT, Data0);
read_token(HS = #noise_hs{ e = E }, ekem, Data0) ->
    case E of
        undefined ->
            {error, {bad_data, {missing_key, ekem}}};
        _ ->
            Kem   = kem(HS),
            CtLen = herrie_kem:ciphertext_len(Kem),
            case Data0 of
                <<CipherText:CtLen/binary, Data1/binary>> ->
                    Sec = herrie_keypair:seckey(herrie_keypair:kem_part(E)),
                    Secret = herrie_kem:decapsulate(Kem, Sec, CipherText),
                    %% Clatter hybrid `ekem': MixHash the ciphertext,
                    %% then MixKey the encapsulated secret. ML-KEM uses
                    %% implicit rejection, so a tampered ciphertext
                    %% yields a different secret and the handshake
                    %% fails at the next decryption.
                    {ok, mix_key(mix_hash(HS, CipherText), Secret), Data1};
                _ ->
                    {error, {bad_data, {failed_to_read_token, ekem, CtLen}}}
            end
    end;
read_token(HS = #noise_hs{ s = S }, skem, Data0) ->
    case S of
        undefined ->
            {error, {bad_data, {missing_key, skem}}};
        _ ->
            Kem   = kem(HS),
            CtLen = herrie_kem:ciphertext_len(Kem),
            Len   = ct_read_len(HS, CtLen),
            case Data0 of
                <<EncCipherText:Len/binary, Data1/binary>> ->
                    case decrypt_and_hash(HS, EncCipherText) of
                        {ok, HS1, CipherText} ->
                            Sec = herrie_keypair:seckey(herrie_keypair:kem_part(S)),
                            Secret = herrie_kem:decapsulate(Kem, Sec, CipherText),
                            {ok, mix_key_and_hash(HS1, Secret), Data1};
                        Err = {error, _} ->
                            Err
                    end;
                _ ->
                    {error, {bad_data, {failed_to_read_token, skem, Len}}}
            end
    end;
read_token(HS, Token, Data) ->
    {K1, K2} = dh_token(HS, Token),
    case dh(HS, K1, K2) of
        {ok, Shared} ->
            {ok, mix_key(HS, Shared), Data};
        {error, _} ->
            {error, {bad_data, {invalid_public_key, Token}}}
    end.

%% The DH public key and the KEM public key of a received composite
%% public key are hashed as two separate operations, in DH-then-KEM
%% order, matching the Clatter wire format.
mix_read_pubkey(HS, {hybrid, DH, _KEM}, Pub) ->
    DHLen = herrie_crypto:dhpklen(DH),
    <<DHPub:DHLen/binary, KEMPub/binary>> = Pub,
    mix_hash(mix_hash(HS, DHPub), KEMPub);
mix_read_pubkey(HS, _KT, Pub) ->
    mix_hash(HS, Pub).

%% The static token processes the DH and KEM public keys of a composite
%% static key as two sequential DecryptAndHash operations, in
%% DH-then-KEM order, matching the Clatter wire format.
read_s(HS = #noise_hs{ ktype = {hybrid, DH, KEM} }, _KT, Data0) ->
    Tag   = case has_key(HS) of true -> 16; false -> 0 end,
    DHLn  = herrie_crypto:dhpklen(DH) + Tag,
    KEMLn = herrie_kem:public_key_len(KEM) + Tag,
    Total = DHLn + KEMLn,
    case Data0 of
        <<Temp:Total/binary, Data1/binary>> ->
            <<DHTemp:DHLn/binary, KEMTemp:KEMLn/binary>> = Temp,
            case decrypt_and_hash(HS, DHTemp) of
                {ok, HS1, DHPub} ->
                    case decrypt_and_hash(HS1, KEMTemp) of
                        {ok, HS2, KEMPub} ->
                            RS = herrie_keypair:new(HS#noise_hs.ktype,
                                                    <<DHPub/binary, KEMPub/binary>>),
                            {ok, HS2#noise_hs{ rs = RS }, Data1};
                        Err = {error, _} ->
                            Err
                    end;
                Err = {error, _} ->
                    Err
            end;
        _ ->
            {error, {bad_data, {failed_to_read_token, s, Total}}}
    end;
read_s(HS = #noise_hs{ ktype = KT }, _KT, Data0) ->
    Len = case has_key(HS) of
        true  -> herrie_keypair:pklen(KT) + 16;
        false -> herrie_keypair:pklen(KT)
    end,
    case Data0 of
        <<Temp:Len/binary, Data1/binary>> ->
            case decrypt_and_hash(HS, Temp) of
                {ok, HS1, RSPub} ->
                    RS = herrie_keypair:new(KT, RSPub),
                    {ok, HS1#noise_hs{ rs = RS }, Data1};
                Err = {error, _} ->
                    Err
            end;
        _ ->
            {error, {bad_data, {failed_to_read_token, s, Len}}}
    end.

ct_read_len(HS, CtLen) ->
    case has_key(HS) of
        true  -> CtLen + 16;
        false -> CtLen
    end.

dh_token(#noise_hs{ e = E, re = RE }                  , ee) -> {E, RE};
dh_token(#noise_hs{ e = E, rs = RS, role = initiator }, es) -> {E, RS};
dh_token(#noise_hs{ s = S, re = RE, role = responder }, es) -> {S, RE};
dh_token(#noise_hs{ s = S, re = RE, role = initiator }, se) -> {S, RE};
dh_token(#noise_hs{ e = E, rs = RS, role = responder }, se) -> {E, RS};
dh_token(#noise_hs{ s = S, rs = RS }                  , ss) -> {S, RS}.

%% Local wrappers
new_key_pair(#noise_hs{ ktype = KT }) ->
    herrie_keypair:new(KT).

kem(#noise_hs{ kem = Kem }) ->
    Kem.

dh(#noise_hs{ dh = DH }, Key1, Key2) ->
    try
        %% The DH tokens operate on the DH components of the key pairs;
        %% for classical key pairs `dh_part/1' is the identity.
        {ok, herrie_crypto:dh(DH, herrie_keypair:dh_part(Key1),
                              herrie_keypair:dh_part(Key2))}
    catch
        error:_ -> {error, invalid_public_key}
    end.

has_key(#noise_hs{ ss = SS }) ->
    CS = herrie_sym_state:cipher_state(SS),
    herrie_cipher_state:has_key(CS).

mix_key(HS = #noise_hs{ ss = SS0 }, Data) ->
    HS#noise_hs{ ss = herrie_sym_state:mix_key(SS0, Data) }.

mix_key_and_hash(HS = #noise_hs{ ss = SS0 }, Data) ->
    HS#noise_hs{ ss = herrie_sym_state:mix_key_and_hash(SS0, Data) }.

mix_hash(HS = #noise_hs{ ss = SS0 }, Data) ->
    HS#noise_hs{ ss = herrie_sym_state:mix_hash(SS0, Data) }.

encrypt_and_hash(HS = #noise_hs{ ss = SS0 }, PlainText) ->
    {ok, SS1, CipherText} = herrie_sym_state:encrypt_and_hash(SS0, PlainText),
    {ok, HS#noise_hs{ ss = SS1 }, CipherText}.

decrypt_and_hash(HS = #noise_hs{ ss = SS0 }, CipherText) ->
    case herrie_sym_state:decrypt_and_hash(SS0, CipherText) of
        {ok, SS1, PlainText} ->
            {ok, HS#noise_hs{ ss = SS1 }, PlainText};

        {error, Reason} ->
            {error, Reason}
    end.

