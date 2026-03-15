rule Cold
{
    meta:
        description = "Cold C++ Loader/Stealer/RAT"
        author = "Sensei Whou"
        date = "15/03/2026"
    strings:
        $log_file = "gcold_debug.log"
        $mutex = "ColdMutex"
        $startup = "ColdStartup"
        $tag = "ColdTag"
        $under = "_Cold"
        $path = "\\Cold"
        $desktop = "ColdDesktop"
        $wallpaper = "cold_wallpaper_bmp"
        $bsod = "ColdFakeBsodClass"
        $client = "ColdClient/1.0"
        $msgpack = ".P6AXPEAVClient@net@cold@@AEAVMsgpackReader@msgpack@2@@Z"
    condition:
        uint16(0) == 0x5A4D and
        2 of ($log_file, $mutex, $startup, $tag, $under, $path, $desktop, $wallpaper, $bsod, $client, $msgpack)
}