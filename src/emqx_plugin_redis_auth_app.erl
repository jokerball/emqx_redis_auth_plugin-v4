%%--------------------------------------------------------------------
%% EMQX 4.4 Redis authentication plugin - application callback.
%%--------------------------------------------------------------------

-module(emqx_plugin_redis_auth_app).

-behaviour(application).

-emqx_plugin(auth).

-export([start/2, stop/1]).

start(_StartType, _StartArgs) ->
    {ok, Sup} = emqx_plugin_redis_auth_sup:start_link(),
    case emqx_plugin_redis_auth:startup_check() of
        ok ->
            emqx_plugin_redis_auth:load(application:get_all_env()),
            {ok, Sup};
        failover ->
            %% Redis is unreachable after the configured retries: do not
            %% register the authentication hook. A separate process unloads
            %% this plugin and enables the fallback auth plugin, so that we
            %% never block or deadlock EMQX startup from inside start/2.
            _ = spawn(fun() -> emqx_plugin_redis_auth:failover_to_http() end),
            {ok, Sup}
    end.

stop(_State) ->
    emqx_plugin_redis_auth:unload().
