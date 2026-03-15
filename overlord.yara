rule Overlord
{
    meta:
        description = "Overlord RAT"
        author = "Sensei Whou"
        date = "15/03/2026"
    strings:
        $agent1 = "overlord-client"
        $agent2 = "overlord-client/cmd/agent"
        $wire = "overlord-client/cmd/agent/wire"
        $config = "overlord-client/cmd/agent/config"
        $runtime = "!overlord-client/cmd/agent/runtime"
        $capture = "!overlord-client/cmd/agent/capture"
        $plugins = "!overlord-client/cmd/agent/plugins"
        $console = "!overlord-client/cmd/agent/console"
        $handlers = "overlord-client/cmd/agent/handlers"
        $keylogger = "#overlord-client/cmd/agent/keylogger"
    condition:
        uint16(0) == 0x5A4D and
        2 of ($agent1, $agent2, $wire, $config, $runtime, $capture, $plugins, $console, $handlers, $keylogger)
}