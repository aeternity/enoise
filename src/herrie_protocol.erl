%%% ------------------------------------------------------------------
%%% @copyright 2018, Aeternity Anstalt
%%% @copyright 2026, herrie developers
%%%
%%% @doc Module defining Noise protocol configurations
%%%
%%% @end
%%% ------------------------------------------------------------------

-module(herrie_protocol).

-export([ cipher/1
        , dh/1
        , from_name/1
        , hash/1
        , key_type/1
        , kem/1
        , mode/1
        , msgs/2
        , pattern/1
        , pre_msgs/2
        , supported/0
        , to_name/1, to_name/4]).

-ifdef(TEST).
-compile([export_all, nowarn_export_all]).
-endif.

-type noise_pattern() :: n | k | x | nn | nk | nk1 | nx | nx1 | xn | x1n | xk
                       | x1k | xk1 | x1k1 | xx | x1x | xx1 | x1x1 | kn | k1n
                       | kk | k1k | kk1 | k1k1 | kx | k1x | kx1 | k1x1
                       | in | i1n | ik | i1k | ik1 | i1k1 | ix | i1x | ix1 | i1x1
                       | hybridNN | hybridNK | hybridNX | hybridKN | hybridKK
                       | hybridKX | hybridXN | hybridXK | hybridXX | hybridIN
                       | hybridIK | hybridIX.

-type mode() :: classic | hybrid.

-type noise_msg() :: {in | out, [herrie_hs_state:noise_token()]}.

-record(noise_protocol,
        { hs_pattern = nn           :: noise_pattern()
        , mode       = classic      :: mode()
        , dh         = dh448        :: herrie_hs_state:noise_dh()
        , kem                       :: undefined | herrie_kem:kem()
        , cipher     = 'ChaChaPoly' :: herrie_cipher_state:noise_cipher()
        , hash       = blake2b      :: herrie_sym_state:noise_hash()
        }).

-opaque protocol() :: #noise_protocol{}.

-export_type([noise_msg/0, noise_pattern/0, protocol/0]).

%% Dialyzer runs at full strength on OTP 29; on older releases the
%% PLT has no ML-KEM API, so `herrie_kem:supported/0' appears never to
%% return and the hybrid branches in `from_name/5' and
%% `hybrid_patterns/0' look unreachable.
-if(?OTP_RELEASE < 29).
-dialyzer({nowarn_function, from_name/5}).
-dialyzer({nowarn_function, hybrid_patterns/0}).
-endif.

-spec cipher(Protocol :: protocol()) -> herrie_cipher_state:noise_cipher().
cipher(#noise_protocol{ cipher = Cipher }) ->
    Cipher.

-spec dh(Protocol :: protocol()) -> herrie_hs_state:noise_dh().
dh(#noise_protocol{ dh = Dh }) ->
    Dh.

%% @doc The key type used by `Protocol': the DH function for classical
%% protocols and the `{hybrid, DH, KEM}' composite type for hybrid
%% protocols.
-spec key_type(Protocol :: protocol()) -> herrie_keypair:key_type().
key_type(#noise_protocol{ mode = classic, dh = Dh }) ->
    Dh;
key_type(#noise_protocol{ mode = hybrid, dh = Dh, kem = Kem }) ->
    {hybrid, Dh, Kem}.

-spec kem(Protocol :: protocol()) -> undefined | herrie_kem:kem().
kem(#noise_protocol{ kem = Kem }) ->
    Kem.

-spec mode(Protocol :: protocol()) -> mode().
mode(#noise_protocol{ mode = Mode }) ->
    Mode.

-spec hash(Protocol :: protocol()) -> herrie_sym_state:noise_hash().
hash(#noise_protocol{ hash = Hash }) ->
    Hash.

-spec pattern(Protocol :: protocol()) -> noise_pattern().
pattern(#noise_protocol{ hs_pattern = Pattern }) ->
    Pattern.

-spec to_name(Protocol :: protocol()) -> binary().
to_name(Protocol = #noise_protocol{ hs_pattern = Pattern, mode = Mode, dh = Dh
                                  , kem = Kem, cipher = Cipher, hash = Hash }) ->
    case supported_pattern(Pattern) andalso supported_dh(Dh) andalso
        supported_cipher(Cipher) andalso supported_hash(Hash) andalso
        (Mode =:= classic orelse supported_kem(Kem)) of
        true  -> to_name(Mode, Pattern, Dh, Kem, Cipher, Hash);
        false -> error({protocol_not_recognized, Protocol})
    end.

to_name(classic, Pattern, Dh, _Kem, Cipher, Hash) ->
    list_to_binary(lists:join("_", ["Noise", to_name_pattern(Pattern), to_name_dh(Dh),
                                    to_name_cipher(Cipher), to_name_hash(Hash)]));
to_name(hybrid, Pattern, Dh, Kem, Cipher, Hash) ->
    list_to_binary(lists:join("_", ["Noise", to_name_pattern(Pattern),
                                    to_name_dh(Dh) ++ "+" ++ to_name_kem(Kem),
                                    to_name_cipher(Cipher), to_name_hash(Hash)])).

-spec from_name(Name :: string() | binary()) -> protocol().
from_name(Bin) when is_binary(Bin) -> from_name(binary_to_list(Bin));
from_name(String) ->
    try
        case string:lexemes(String, "_") of
            ["Noise", PatStr, AlgsStr, CipStr, HashStr] ->
                from_name(String, PatStr, AlgsStr, CipStr, HashStr);
            _ ->
                error({unsupported_protocol, String})
        end
    catch
        error:badarg -> error({unsupported_protocol, String})
    end.

%% Hybrid protocols are recognised by the `hybrid' prefix of the pattern
%% section before the rest of the name is parsed. The algorithm section
%% must be exactly `DH+KEM': the `DH+EKEM+SKEM' form is reserved and
%% explicitly rejected, it must not be misparsed as a DH name plus an
%% unknown suffix.
from_name(String, "hybrid" ++ _ = PatStr, AlgsStr, CipStr, HashStr) ->
    case string:split(AlgsStr, "+", all) of
        [DhStr, KemStr] ->
            Pattern = hybrid_pattern(PatStr),
            Dh      = hybrid_dh(DhStr),
            Kem     = hybrid_kem(KemStr),
            Cipher  = from_name_cipher(CipStr),
            Hash    = from_name_hash(HashStr),
            case supported_pattern(Pattern) andalso supported_dh(Dh) andalso
                 supported_kem(Kem) andalso
                 supported_cipher(Cipher) andalso supported_hash(Hash) of
                true  -> #noise_protocol{ hs_pattern = Pattern, mode = hybrid
                                        , dh = Dh, kem = Kem
                                        , cipher = Cipher, hash = Hash };
                false -> error({unsupported_protocol, String})
            end;
        _ ->
            error({unsupported_protocol, String})
    end;
from_name(String, PatStr, DhStr, CipStr, HashStr) ->
    Pattern = from_name_pattern(PatStr),
    Dh      = from_name_dh(DhStr),
    Cipher  = from_name_cipher(CipStr),
    Hash    = from_name_hash(HashStr),
    case supported_pattern(Pattern) andalso supported_dh(Dh) andalso
         supported_cipher(Cipher) andalso supported_hash(Hash) of
        true  -> #noise_protocol{ hs_pattern = Pattern, mode = classic, dh = Dh
                                  , cipher = Cipher, hash = Hash };
        false -> error({unsupported_protocol, String})
    end.

-spec msgs(Role :: herrie_hs_state:noise_role(), Protocol :: protocol()) -> [noise_msg()].
msgs(Role, #noise_protocol{ hs_pattern = Pattern }) ->
    {_Pre, Msgs} = protocol(Pattern),
    role_adapt(Role, Msgs).

-spec pre_msgs(Role :: herrie_hs_state:noise_role(), Protocol :: protocol()) -> [noise_msg()].
pre_msgs(Role, #noise_protocol{ hs_pattern = Pattern }) ->
    {PreMsgs, _Msgs} = protocol(Pattern),
    role_adapt(Role, PreMsgs).

-spec role_adapt(Role :: herrie_hs_state:noise_role(), [noise_msg()]) -> [noise_msg()].
role_adapt(initiator, Msgs) ->
    Msgs;
role_adapt(responder, Msgs) ->
    Flip = fun({in, Msg}) -> {out, Msg}; ({out, Msg}) -> {in, Msg} end,
    lists:map(Flip, Msgs).

-spec protocol(Pattern :: noise_pattern()) -> {[noise_msg()], [noise_msg()]}.
protocol(n) -> {[{in, [s]}], [{out, [e, es]}]};
protocol(k) -> {[{out, [s]}, {in, [s]}], [{out, [e, es, ss]}]};
protocol(x) -> {[{in, [s]}], [{out, [e, es, s, ss]}]};

protocol(nn) -> {[], [{out, [e]}, {in, [e, ee]}]};

protocol(nk)  -> {[{in, [s]}], [{out, [e, es]}, {in, [e, ee]}]};
protocol(nk1) -> {[{in, [s]}], [{out, [e]}, {in, [e, ee, es]}]};

protocol(nx)  -> {[], [{out, [e]}, {in, [e, ee, s, es]}]};
protocol(nx1) -> {[], [{out, [e]}, {in, [e, ee, s]}, {out, [es]}]};

protocol(xn)  -> {[], [{out, [e]}, {in, [e, ee]}, {out, [s, se]}]};
protocol(x1n) -> {[], [{out, [e]}, {in, [e, ee]}, {out, [s]}, {in, [se]}]};

protocol(xk)   -> {[{in, [s]}], [{out, [e, es]}, {in, [e, ee]}, {out, [s, se]}]};
protocol(x1k)  -> {[{in, [s]}], [{out, [e, es]}, {in, [e, ee]}, {out, [s]}, {in, [se]}]};
protocol(xk1)  -> {[{in, [s]}], [{out, [e]}, {in, [e, ee, es]}, {out, [s, se]}]};
protocol(x1k1) -> {[{in, [s]}], [{out, [e]}, {in, [e, ee, es]}, {out, [s]}, {in, [se]}]};

protocol(xx)   -> {[], [{out, [e]}, {in, [e, ee, s, es]}, {out, [s, se]}]};
protocol(x1x)  -> {[], [{out, [e]}, {in, [e, ee, s, es]}, {out, [s]}, {in, [se]}]};
protocol(xx1)  -> {[], [{out, [e]}, {in, [e, ee, s]}, {out, [es, s, se]}]};
protocol(x1x1) -> {[], [{out, [e]}, {in, [e, ee, s]}, {out, [es, s]}, {in, [se]}]};

protocol(kn)  -> {[{out, [s]}], [{out, [e]}, {in, [e, ee, se]}]};
protocol(k1n) -> {[{out, [s]}], [{out, [e]}, {in, [e, ee]}, {out, [se]}]};

protocol(kk)   -> {[{out, [s]}, {in, [s]}], [{out, [e, es, ss]}, {in, [e, ee, se]}]};
protocol(k1k)  -> {[{out, [s]}, {in, [s]}], [{out, [e, es]}, {in, [e, ee]}, {out, [se]}]};
protocol(kk1)  -> {[{out, [s]}, {in, [s]}], [{out, [e]}, {in, [e, ee, se, es]}]};
protocol(k1k1) -> {[{out, [s]}, {in, [s]}], [{out, [e]}, {in, [e, ee, es]}, {out, [se]}]};

protocol(kx)   -> {[{out, [s]}], [{out, [e]}, {in, [e, ee, se, s, es]}]};
protocol(k1x)  -> {[{out, [s]}], [{out, [e]}, {in, [e, ee, s, es]}, {out, [se]}]};
protocol(kx1)  -> {[{out, [s]}], [{out, [e]}, {in, [e, ee, se, s]}, {out, [es]}]};
protocol(k1x1) -> {[{out, [s]}], [{out, [e]}, {in, [e, ee, s]}, {out, [se, es]}]};

protocol(in)  -> {[], [{out, [e, s]}, {in, [e, ee, se]}]};
protocol(i1n) -> {[], [{out, [e, s]}, {in, [e, ee]}, {out, [se]}]};

protocol(ik)   -> {[{in, [s]}], [{out, [e, es, s, ss]}, {in, [e, ee, se]}]};
protocol(i1k)  -> {[{in, [s]}], [{out, [e, es, s]}, {in, [e, ee]}, {out, [se]}]};
protocol(ik1)  -> {[{in, [s]}], [{out, [e, s]}, {in, [e, ee, se, es]}]};
protocol(i1k1) -> {[{in, [s]}], [{out, [e, s]}, {in, [e, ee, es]}, {out, [se]}]};

protocol(ix)   -> {[], [{out, [e, s]}, {in, [e, ee, se, s, es]}]};
protocol(i1x)  -> {[], [{out, [e, s]}, {in, [e, ee, s, es]}, {out, [se]}]};
protocol(ix1)  -> {[], [{out, [e, s]}, {in, [e, ee, se, s]}, {out, [es]}]};
protocol(i1x1) -> {[], [{out, [e, s]}, {in, [e, ee, s]}, {out, [se, es]}]};

%% Hybrid (DH + KEM) patterns. Transcribed from the Clatter 2.3.0
%% `noise_hybrid_*` definitions in `handshakepattern.rs`; the sequences
%% are normative for the herrie/Clatter interoperability target and are
%% asserted exactly in the test suite. Within a message `ekem' always
%% precedes `skem', which always precedes all public keys and the
%% payload.
protocol(hybridNN) -> {[], [{out, [e]}, {in, [ekem, e, ee]}]};
protocol(hybridNK) -> {[{in, [s]}], [{out, [skem, e, es]}, {in, [ekem, e, ee]}]};
protocol(hybridNX) -> {[], [{out, [e]}, {in, [ekem, e, ee, s, es]}, {out, [skem]}]};
protocol(hybridKN) -> {[{out, [s]}], [{out, [e]}, {in, [ekem, skem, e, ee, se]}]};
protocol(hybridKK) -> {[{out, [s]}, {in, [s]}], [{out, [skem, e, es, ss]}, {in, [ekem, skem, e, ee, se]}]};
protocol(hybridKX) -> {[{out, [s]}], [{out, [e]}, {in, [ekem, skem, e, ee, se, s, es]}, {out, [skem]}]};
protocol(hybridXN) -> {[], [{out, [e]}, {in, [ekem, e, ee]}, {out, [s, se]}, {in, [skem]}]};
protocol(hybridXK) -> {[{in, [s]}], [{out, [skem, e, es]}, {in, [ekem, e, ee]}, {out, [s, se]}, {in, [skem]}]};
protocol(hybridXX) -> {[], [{out, [e]}, {in, [ekem, e, ee, s, es]}, {out, [skem, s, se]}, {in, [skem]}]};
protocol(hybridIN) -> {[], [{out, [e, s]}, {in, [ekem, skem, e, ee, se]}]};
protocol(hybridIK) -> {[{in, [s]}], [{out, [skem, e, es, s, ss]}, {in, [ekem, skem, e, ee, se]}]};
protocol(hybridIX) -> {[], [{out, [e, s]}, {in, [ekem, skem, e, ee, se, s, es]}, {out, [skem]}]}.

supported_pattern(P) ->
    lists:member(P, maps:get(hs_pattern, supported())).

supported_hash(Hash) ->
    lists:member(Hash, maps:get(hash, supported())).

supported_cipher(Cipher) ->
    lists:member(Cipher, maps:get(cipher, supported())).

supported_dh(Dh) ->
    lists:member(Dh, maps:get(dh, supported())).

supported_kem(Kem) ->
    lists:member(Kem, maps:get(kem, supported())).

-spec supported() -> map().
supported() ->
    #{ hs_pattern => [ n, k, x
                     , nn
                     , nk, nk1
                     , nx, nx1
                     , xn, x1n
                     , xk, x1k, xk1, x1k1
                     , xx, x1x, xx1, x1x1
                     , kn, k1n
                     , kk, k1k, kk1, k1k1
                     , kx, k1x, kx1, k1x1
                     , in, i1n
                     , ik, i1k, ik1, i1k1
                     , ix, i1x, ix1, i1x1
                     ] ++ hybrid_patterns()
     , hash       => [blake2s, blake2b, sha256, sha512]
     , cipher     => ['ChaChaPoly', 'AESGCM']
     , dh         => supported_dh()
     , kem        => herrie_kem:supported()
     }.

%% The hybrid patterns are herrie-specific extensions, included only
%% when the required KEM is available in the linked OpenSSL.
hybrid_patterns() ->
    case herrie_kem:supported() of
        [] -> [];
        _  -> [ hybridNN, hybridNK, hybridNX, hybridKN, hybridKK, hybridKX
              , hybridXN, hybridXK, hybridXX, hybridIN, hybridIK, hybridIX ]
    end.

%% The dh25519 and dh448 functions are always supported. The named-curve
%% functions are herrie-specific extensions, each included only when its
%% curve is available in the linked OpenSSL.
supported_dh() ->
    Base = [dh25519, dh448],
    Optional = [{dhbp384, brainpoolP384r1},
                {dhbp512, brainpoolP512r1},
                {dhp384,  secp384r1},
                {dhp521,  secp521r1}],
    SupportedCurves = crypto:supports(curves),
    Base ++ [DH || {DH, Curve} <- Optional, lists:member(Curve, SupportedCurves)].

%% @doc Build a classic (non-hybrid) protocol name from its components.
%%
%% Convenience for tests and tools that need a name without going
%% through a `protocol()' record.
-spec to_name(Pattern :: atom(), Dh :: atom(), Cipher :: atom(), Hash :: atom()) ->
        binary().
to_name(Pattern, Dh, Cipher, Hash) ->
    list_to_binary(lists:join("_", ["Noise", to_name_pattern(Pattern), to_name_dh(Dh),
                                    to_name_cipher(Cipher), to_name_hash(Hash)])).

to_name_pattern(hybridNN) -> "hybridNN";
to_name_pattern(hybridNK) -> "hybridNK";
to_name_pattern(hybridNX) -> "hybridNX";
to_name_pattern(hybridKN) -> "hybridKN";
to_name_pattern(hybridKK) -> "hybridKK";
to_name_pattern(hybridKX) -> "hybridKX";
to_name_pattern(hybridXN) -> "hybridXN";
to_name_pattern(hybridXK) -> "hybridXK";
to_name_pattern(hybridXX) -> "hybridXX";
to_name_pattern(hybridIN) -> "hybridIN";
to_name_pattern(hybridIK) -> "hybridIK";
to_name_pattern(hybridIX) -> "hybridIX";
to_name_pattern(Atom) ->
    [Simple | Rest] = string:lexemes(atom_to_list(Atom), "_"),
    lists:flatten(string:uppercase(Simple) ++ lists:join("+", Rest)).

from_name_pattern(String) ->
    [Init | Mods] = string:lexemes(String, "+"),
    {Simple, Rest} = lists:splitwith(fun is_alnum_upper/1, Init),
    Name = string:lowercase(Simple) ++ case Rest of
                                           "" -> "";
                                           _  -> "_" ++ string:join([Rest | Mods], "_")
                                       end,
    list_to_existing_atom(Name).

is_alnum_upper(C) -> (C >= $A andalso C =< $Z) orelse (C >= $0 andalso C =< $9).

to_name_dh(dh25519) -> "25519";
to_name_dh(dh448)   -> "448";
to_name_dh(dhbp384) -> "BP384";
to_name_dh(dhbp512) -> "BP512";
to_name_dh(dhp384)  -> "P384";
to_name_dh(dhp521)  -> "P521".

from_name_dh(Dh) -> list_to_existing_atom("dh" ++ string:lowercase(Dh)).

to_name_kem(mlkem768)  -> "MLKEM768";
to_name_kem(mlkem1024) -> "MLKEM1024".

%% The DH section of a hybrid name is parsed without creating atoms
%% from untrusted input. `25519' is the spelling the pinned Clatter
%% 2.3.0 X25519 implementation generates in protocol names; the
%% `X25519' spelling used in Clatter's documentation is accepted as an
%% alias at parse time, but `to_name/1' always writes the canonical
%% `25519' form. The protocol name is part of the handshake hash, so
%% both peers must agree on the exact bytes.
hybrid_dh("25519")  -> dh25519;
hybrid_dh("X25519") -> dh25519;
hybrid_dh(Dh)       -> from_name_dh(Dh).

%% Hybrid pattern names are matched as exact strings, so parsing never
%% creates atoms from untrusted input.
hybrid_pattern("hybridNN") -> hybridNN;
hybrid_pattern("hybridNK") -> hybridNK;
hybrid_pattern("hybridNX") -> hybridNX;
hybrid_pattern("hybridKN") -> hybridKN;
hybrid_pattern("hybridKK") -> hybridKK;
hybrid_pattern("hybridKX") -> hybridKX;
hybrid_pattern("hybridXN") -> hybridXN;
hybrid_pattern("hybridXK") -> hybridXK;
hybrid_pattern("hybridXX") -> hybridXX;
hybrid_pattern("hybridIN") -> hybridIN;
hybrid_pattern("hybridIK") -> hybridIK;
hybrid_pattern("hybridIX") -> hybridIX;
hybrid_pattern(_Pat)       -> error(badarg).

hybrid_kem("MLKEM768")  -> mlkem768;
hybrid_kem("MLKEM1024") -> mlkem1024;
hybrid_kem(_Kem)        -> error(badarg).

to_name_cipher(Cipher) -> atom_to_list(Cipher).

from_name_cipher(Cipher) -> list_to_existing_atom(Cipher).

to_name_hash(sha256)  -> "SHA256";
to_name_hash(sha512)  -> "SHA512";
to_name_hash(blake2s) -> "BLAKE2s";
to_name_hash(blake2b) -> "BLAKE2b".

from_name_hash(Hash) -> list_to_existing_atom(string:lowercase(Hash)).
