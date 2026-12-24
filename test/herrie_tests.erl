%%%-------------------------------------------------------------------
%%% @copyright (C) 2018, Aeternity Anstalt
%%%-------------------------------------------------------------------

-module(herrie_tests).

-include_lib("eunit/include/eunit.hrl").

noise_interactive_test_() ->
    %% Test vectors from https://raw.githubusercontent.com/rweather/noise-c/master/tests/vector/noise-c-basic.txt
    {setup,
        fun() -> test_utils:noise_test_vectors() end,
        fun(_X) -> ok end,
        fun(Tests) ->
            [ {maps:get(protocol_name, T), fun() -> noise_interactive(T) end}
              || T <- test_utils:noise_test_filter(Tests) ]
        end
    }.

noise_interactive(V = #{ protocol_name := Name }) ->
    Protocol = herrie_protocol:from_name(Name),

    FixK = fun(undefined) -> undefined;
              (Bin) -> test_utils:hex_str_to_bin("0x" ++ binary_to_list(Bin)) end,

    Init = #{ prologue => FixK(maps:get(init_prologue, V, <<>>))
            , e        => FixK(maps:get(init_ephemeral, V, undefined))
            , s        => FixK(maps:get(init_static, V, undefined))
            , rs       => FixK(maps:get(init_remote_static, V, undefined)) },
    Resp = #{ prologue => FixK(maps:get(resp_prologue, V, <<>>))
            , e        => FixK(maps:get(resp_ephemeral, V, undefined))
            , s        => FixK(maps:get(resp_static, V, undefined))
            , rs       => FixK(maps:get(resp_remote_static, V, undefined)) },
    Messages = maps:get(messages, V),
    HandshakeHash = maps:get(handshake_hash, V),

    noise_interactive(Name, Protocol, Init, Resp, Messages, FixK(HandshakeHash)),

    ok.

noise_interactive(_Name, Protocol, Init, Resp, Messages, HSHash) ->
    DH = herrie_protocol:dh(Protocol),
    SecK = fun(undefined) -> undefined; (Sec) -> herrie_keypair:new(DH, Sec, undefined) end,

    HSInit = fun(#{ e := E, s := S, rs := RS, prologue := PL }, R) ->
                Opts = [{noise, Protocol}, {s, SecK(S)}, {e, SecK(E)}, {rs, RS}, {prologue, PL}],
                herrie:handshake(Opts, R)
             end,
    {ok, InitHS} = HSInit(Init, initiator),
    {ok, RespHS} = HSInit(Resp, responder),

    noise_interactive(Messages, InitHS, RespHS, HSHash).

noise_interactive([#{ payload := PL0, ciphertext := CT0 } | Msgs], SendHS, RecvHS, HSHash) ->
    PL = test_utils:hex_str_to_bin("0x" ++ binary_to_list(PL0)),
    CT = test_utils:hex_str_to_bin("0x" ++ binary_to_list(CT0)),
    case herrie_hs_state:next_message(SendHS) of
        out ->
            {ok, send, Message, SendHS1} = herrie:step_handshake(SendHS, {send, PL}),
            ?assertEqual(CT, Message),
            {ok, rcvd, PL1, RecvHS1} = herrie:step_handshake(RecvHS, {rcvd, Message}),
            ?assertEqual(PL, PL1),
            noise_interactive(Msgs, RecvHS1, SendHS1, HSHash);
        done ->
            {ok, done, #{ rx := RX1, tx := TX1, hs_hash := HSHash1 }} = herrie:step_handshake(SendHS, done),
            {ok, done, #{ rx := RX2, tx := TX2, hs_hash := HSHash2 }} = herrie:step_handshake(RecvHS, done),
            ?assertEqual(RX1, TX2), ?assertEqual(RX2, TX1),
            ?assertEqual(HSHash, HSHash1), ?assertEqual(HSHash, HSHash2)
    end.

noise_dh25519_test_() ->
    %% Test vectors from https://raw.githubusercontent.com/rweather/noise-c/master/tests/vector/noise-c-basic.txt
    {setup,
        fun() -> setup_dh25519() end,
        fun(_X) -> ok end,
        fun({Tests, SKP, CKP}) ->
            [ {T, fun() -> noise_test(T, SKP, CKP) end} || T <- Tests ]
        end
    }.

noise_monitor_test_() ->
    {setup,
        fun() -> setup_dh25519() end,
        fun(_X) -> ok end,
        fun({Tests, SKP, CKP}) ->
                [ {T, fun() -> noise_monitor_test(T, SKP, CKP) end} || T <- Tests ]
        end
    }.

setup_dh25519() ->
    %% Generate a static key-pair for Client and Server
    SrvKeyPair = herrie_keypair:new(dh25519),
    CliKeyPair = herrie_keypair:new(dh25519),

    #{ hs_pattern := Ps0, hash := Hs, cipher := Cs } = herrie_protocol:supported(),
    %% The hybrid PQNoise patterns are exercised in herrie_pqnoise_tests;
    %% they use a different name and key layout than the classical ones.
    Ps = [ P || P <- Ps0, not is_hybrid_pattern(P) ],
    Configurations = [ herrie_protocol:to_name(P, dh25519, C, H)
                       || P <- Ps, C <- Cs, H <- Hs ],
    %% Configurations = [ herrie_protocol:to_name(xk, dh25519, 'ChaChaPoly', blake2b) ],
    {Configurations, SrvKeyPair, CliKeyPair}.

%% Full handshakes over every supported pattern with both ciphers and the
%% 512-bit hashes, for each of the named-curve DH functions.
noise_dh_named_curves_test_() ->
    [ {atom_to_list(DH),
       {setup,
        fun() -> setup_dh(DH) end,
        fun(_X) -> ok end,
        fun({Tests, SKP, CKP}) ->
            [ {T, fun() -> noise_test(T, SKP, CKP) end} || T <- Tests ]
        end}}
      || DH <- test_utils:named_curve_dhs() ].

setup_dh(DH) ->
    SrvKeyPair = herrie_keypair:new(DH),
    CliKeyPair = herrie_keypair:new(DH),

    #{ hs_pattern := Ps0, cipher := Cs } = herrie_protocol:supported(),
    Ps = [ P || P <- Ps0, not is_hybrid_pattern(P) ],
    Configurations = [ herrie_protocol:to_name(P, DH, C, H)
                       || P <- Ps, C <- Cs, H <- [sha512, blake2b] ],
    {Configurations, SrvKeyPair, CliKeyPair}.

is_hybrid_pattern(P) ->
    case atom_to_list(P) of
        "hybrid" ++ _ -> true;
        _             -> false
    end.

noise_test(Conf, SKP, CKP) ->
    #{econn := EConn, echo_srv := EchoSrv, res := Res} = noise_test_run(Conf, SKP, CKP),
    herrie:close(EConn),
    herrie_utils:echo_srv_stop(EchoSrv),
    ?assertMatch(ok, Res).

noise_test_run(Conf, SKP, CKP) ->
    {Pid, MRef} = spawn_monitor_proxy(
                    fun() -> noise_test_run_(Conf, SKP, CKP) end),
    receive
        {Pid, {Res, #{} = Info}} ->
            Info#{proxy => Pid, proxy_mref => MRef, res => Res}
    after 500 ->
            erlang:error(timeout)
    end.

spawn_monitor_proxy(F) ->
    Me = self(),
    spawn_monitor(fun() ->
                          MRef = erlang:monitor(process, Me),
                          Res = F(),
                          Me ! {self(), Res},
                          proxy_loop(Me, MRef)
                  end).

proxy_loop(Parent, MRef) ->
    receive
        {Parent, Ref, F} when is_function(F, 0) ->
            Parent ! {Ref, F()},
            proxy_loop(Parent, MRef);
        {'DOWN', MRef, process, Parent, _} ->
            done
    end.

proxy_exec(P, F) when is_function(F, 0) ->
    R = erlang:monitor(process, P),
    P ! {self(), R, F},
    receive
        {R, Res} ->
            Res;
        {'DOWN', R, _, _, Reason} ->
            erlang:error(Reason)
    after 5000 ->
            erlang:error(timeout)
    end.

noise_test_run_(Conf, SKP, CKP) ->
    Protocol = herrie_protocol:from_name(Conf),
    Port     = 4556,

    SrvOpts = [{echos, 2}, {cpub, herrie_keypair:pubkey(CKP)}],
    EchoSrv = herrie_utils:echo_srv_start(Port, Protocol, SKP, SrvOpts),

    {ok, TcpSock} = gen_tcp:connect("localhost", Port, [{active, once}, binary, {reuseaddr, true}], 100),

    Opts = [{noise, Protocol}, {s, CKP}]
             ++ [{rs, herrie_keypair:pubkey(SKP)} || herrie_utils:need_rs(initiator, Conf) ],

    {ok, EConn, _} = herrie:connect(TcpSock, Opts),

    Resources = #{ econn => EConn, tcp_sock => TcpSock, echo_srv => EchoSrv },

    case echo_send(Resources, <<"Hello World!">>) of
      {ok, _} ->
        echo_send(Resources, <<"Goodbye!">>);
      Err ->
        Err
    end.

echo_send(Resources = #{econn := EConn}, Msg) ->
    herrie:set_active(EConn, once),
    ok = herrie:send(EConn, Msg),
    receive
        {noise, _, Msg} -> {ok, Resources}
        after 100 -> {{error, timeout}, Resources}
    end.

noise_monitor_test(Conf, SKP, CKP) ->
    #{ econn := {herrie, EConnPid}
     , proxy := Proxy
     , tcp_sock := _TcpSock
     , res := Res } = noise_test_run(Conf, SKP, CKP),
    try proxy_exec(Proxy, fun() -> exit(normal) end)
    catch
        error:normal ->
            assert_not_alive(50, EConnPid)
    end,
    ?assertMatch(ok, Res).

assert_not_alive(N, EConnPid) when N < 0 ->
    ?assertMatch(false, is_process_alive(EConnPid));
assert_not_alive(N, EConnPid) ->
    case is_process_alive(EConnPid) of
        false -> ok;
        true  -> timer:sleep(5), assert_not_alive(N - 5, EConnPid)
    end.

%% Talks to local echo-server (noise-c)
%% client_test() ->
%%     TestProtocol = herrie_protocol:from_name("Noise_XK_25519_ChaChaPoly_BLAKE2b"),
%%     ClientPrivKey = <<64,168,119,119,151,194,94,141,86,245,144,220,78,53,243,231,168,216,66,199,49,148,202,117,98,40,61,109,170,37,133,122>>,
%%     ClientPubKey  = <<115,39,86,77,44,85,192,176,202,11,4,6,194,144,127,123, 34,67,62,180,190,232,251,5,216,168,192,190,134,65,13,64>>,
%%     ServerPubKey  = <<112,91,141,253,183,66,217,102,211,40,13,249,238,51,77,114,163,159,32,1,162,219,76,106,89,164,34,71,149,2,103,59>>,

%%     {ok, TcpSock} = gen_tcp:connect("localhost", 7890, [{active, once}, binary, {reuseaddr, true}], 1000),
%%     gen_tcp:send(TcpSock, <<0,8,0,0,3>>), %% "Noise_XK_25519_ChaChaPoly_Blake2b"

%%     Opts = [ {noise, TestProtocol}
%%            , {s, herrie_keypair:new(dh25519, ClientPrivKey, ClientPubKey)}
%%            , {rs, herrie_keypair:new(dh25519, ServerPubKey)}
%%            , {prologue, <<0,8,0,0,3>>}],

%%     {ok, EConn} = herrie:connect(TcpSock, Opts),
%%     ok = herrie:send(EConn, <<"ok\n">>),
%%     receive
%%         {noise, EConn, <<"ok\n">>} -> ok
%%     after 1000 -> error(timeout) end,
%%     %% {ok, <<"ok\n">>} = herrie:recv(EConn, 3, 1000),
%%     herrie:close(EConn).


%% Expects a call-in from a local echo-client (noise-c)
%% server_test_() ->
%%     {timeout, 20, fun() ->
%%     TestProtocol = herrie_protocol:from_name("Noise_XK_25519_ChaChaPoly_Blake2b"),

%%     ServerPrivKey = <<200,81,196,192,228,196,182,200,181,83,169,255,242,54,99,113,8,49,129,92,225,220,99,50,93,96,253,250,116,196,137,103>>,
%%     ServerPubKey  = <<112,91,141,253,183,66,217,102,211,40,13,249,238,51,77,114,163,159,32,1,162,219,76,106,89,164,34,71,149,2,103,59>>,

%%     Opts = [ {noise, TestProtocol}
%%            , {s, herrie_keypair:new(dh25519, ServerPrivKey, ServerPubKey)}
%%            , {prologue, <<0,8,0,0,3>>}],

%%     {ok, LSock} = gen_tcp:listen(7891, [{reuseaddr, true}, binary]),

%%     {ok, TcpSock} = gen_tcp:accept(LSock, 10000),

%%     receive {tcp, TcpSock, <<0,8,0,0,3>>} -> ok
%%     after 1000 -> error(timeout) end,

%%     {ok, EConn} = herrie:accept(TcpSock, Opts),

%%     {EConn1, Msg} = herrie:recv(EConn),
%%     EConn2 = herrie:send(EConn1, Msg),

%%     herrie:close(EConn2)
%%     end}.



