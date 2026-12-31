#include "xxdebugscript/xxdebugscript_die.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct die_connection {
    const char *format, *category, *name;
    xxdebugscript_die_route route;
    const char *major, *info_prefix;
    uint8_t unversioned_only;
    uint8_t pe32_only;
} die_connection;

#define DOS_SFX(name, file, arg, opts) \
    {"MSDOS", "sfx", name, .route = {.script = "MSDOS/" file ".ds", .runner = XXDEBUGSCRIPT_DIE_DOS_SFX, .argument = arg, .options = opts}}
#define WIN_UI(category, name, file) \
    {"PE", category, name, .route = {.script = "PE/" file ".ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_UI}}

/* Use names from the DiE database. Keep variant-specific paths explicit. */
static const die_connection connections[] = {
    {"COM", "packer", "Six-2-Four", .route = {.script = "COM/packer_624.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "UPX", .route = {.script = "COM/packer_UPX_com.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "aPACK", .route = {.script = "COM/packer_aPACK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "AVPACK", .route = {.script = "COM/packer_AVPACK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "COMPACK", .route = {.script = "COM/packer_COMPACK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "Diet", .route = {.script = "COM/packer_Diet.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "ELITE", .route = {.script = "COM/packer_ELITE.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "PKLITE", .route = {.script = "COM/packer_PKLITE.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "SHRINK", .route = {.script = "COM/packer_SHRINK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "TPACK", .route = {.script = "COM/packer_TPACK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "X-PACK", .route = {.script = "COM/packer_X-PACK.ds", .output_name = "unpacked.com"}},
    {"COM", "packer", "XPACK/LZCOM", .route = {.script = "COM/packer_X-PACK.ds", .output_name = "unpacked.com"}},
    {"MSDOS", "packer", "DIET", .route = {.script = "COM/packer_Diet.ds", .output_name = "unpacked.com"},
        .info_prefix = "COM payload"},
    {"MSDOS", "packer", "EPACK",
        .route = {.script = "COM/packer_EPACK.ds", .output_name = "unpacked.com", .runner = XXDEBUGSCRIPT_DIE_DOS_FILE},
        .info_prefix = "COM payload"},
    {"MSDOS", "packer", "TinyProg", .route = {.script = "COM/packer_TinyProg.ds", .output_name = "unpacked.com"},
        .info_prefix = "COM payload"},
    {"MSDOS", "packer", "UCEXE", .route = {.script = "COM/packer_UCEXE.ds", .output_name = "unpacked.com"},
        .info_prefix = "COM payload"},
    {"MSDOS", "protector", "JAM", .route = {.script = "COM/packer_JAM.ds", .output_name = "unpacked.com"},
        .info_prefix = "COM payload"},
    {"MSDOS", "protector", "Pksmart", .route = {.script = "COM/packer_PKSMART.ds", .output_name = "unpacked.com"},
        .info_prefix = "COM payload"},
    {"MSDOS", "protector", "Cruncher",
        .route = {.script = "COM/packer_CRUNCH.ds", .output_name = "unpacked.com", .runner = XXDEBUGSCRIPT_DIE_DOS_FILE},
        .info_prefix = "COM payload"},
    {"MSDOS", "protector", "Cruncher",
        .route = {.script = "MSDOS/packer_CRUNCH.ds", .output_name = "unpacked.exe", .runner = XXDEBUGSCRIPT_DIE_DOS_FILE},
        .info_prefix = "MZ payload"},
    {"MSDOS", "packer", "UPX", .route = {.script = "MSDOS/packer_UPX_msdos.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "AINEXE", .route = {.script = "MSDOS/packer_AINEXE.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "aPACK", .route = {.script = "MSDOS/packer_aPACK.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "AVPACK", .route = {.script = "MSDOS/packer_AVPACK.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "DIET", .route = {.script = "MSDOS/packer_DIET.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "EPACK",
        .route = {.script = "MSDOS/packer_EPACK.ds", .output_name = "unpacked.exe", .runner = XXDEBUGSCRIPT_DIE_DOS_FILE}},
    {"MSDOS", "packer", "ExeLITE", .route = {.script = "MSDOS/packer_ELITE.ds", .output_name = "unpacked.exe"}, .major = "2.00S"},
    {"MSDOS", "packer", "LGLZ", .route = {.script = "MSDOS/packer_LGLZ.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "LZEXE", .route = {.script = "MSDOS/packer_LZEXE.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "Pack", .route = {.script = "MSDOS/packer_Pack.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "PKLITE", .route = {.script = "MSDOS/packer_PKLITE.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "PRO-PACK", .route = {.script = "MSDOS/packer_PRO-PACK.ds", .output_name = "unpacked.exe"},
        .major = "2.13"},
    {"MSDOS", "packer", "RERP", .route = {.script = "MSDOS/packer_RERP.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "RJcrush", .route = {.script = "MSDOS/packer_RJcrush.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "TinyProg", .route = {.script = "MSDOS/packer_TinyProg.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "UCEXE", .route = {.script = "MSDOS/packer_UCEXE.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "WWPACK", .route = {.script = "MSDOS/packer_WWPACK.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "packer", "XPACK", .route = {.script = "MSDOS/packer_XPACK.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "protector", "JAM", .route = {.script = "MSDOS/protector_JAM.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "protector", "MEGALITE", .route = {.script = "MSDOS/protector_MEGALITE.ds", .output_name = "unpacked.exe"}},
    {"MSDOS", "protector", "Pksmart", .route = {.script = "MSDOS/protector_Pksmart.ds", .output_name = "unpacked.exe"}},
    DOS_SFX("ACE SFX", "sfx_ACE", NULL, "CONFIRM=true"),
    {"MSDOS", "sfx", "Compaq SoftPaq",
        .route = {.script = "MSDOS/sfx_Compaq_SoftPaq.ds",
                  .runner = XXDEBUGSCRIPT_DIE_DOS_SCRIPT, .options = "ACCEPT_LICENSE=true"}},
    DOS_SFX("AIN SFX", "sfx_AIN", NULL, "CONFIRM=true"),
    DOS_SFX("ARJ", "sfx_ARJ", "-y", NULL),
    DOS_SFX("BSN SFX", "sfx_BSN", NULL, NULL),
    DOS_SFX("CHZ SFX (ChSFX)", "sfx_ChSFX", NULL, "CONFIRM=true"),
    DOS_SFX("LHarc SFX", "sfx_LHarc", NULL, "CONFIRM=true"),
    DOS_SFX("PKZIP-SFX", "sfx_PKZIP-SFX", NULL, NULL),
    DOS_SFX("PKZIP mini-sfx", "sfx_PKZIP-SFX", NULL, NULL),
    DOS_SFX("RTPatch SFX", "sfx_RTPatch_SFX", NULL, NULL),
    DOS_SFX("Squeeze It", "sfx_Squeeze", "x", NULL),
    {"MSDOS", "sfx", "SWAG Disk Update", .route = {.script = "MSDOS/sfx_SWAG.ds", .runner = XXDEBUGSCRIPT_DIE_DOS_SCRIPT}},
    {"MSDOS", "sfx", "ARC SFX",
        .route = {.script = "MSDOS/sfx_NoGate_PAK.ds", .runner = XXDEBUGSCRIPT_DIE_DOS_SFX, .options = "CONFIRM=true"},
        .info_prefix = "1988-89 by NoGate Consulting"},
    {"MSDOS", "sfx", "PKSFX", .route = {.script = "MSDOS/sfx_PKARC.ds", .runner = XXDEBUGSCRIPT_DIE_DOS_SFX},
        .info_prefix = "ARC"},
    {"ELF", "packer", "UPX", .route = {.script = "ELF/packer_UPX_linux.ds", .output_name = "unpacked.elf"}},
    {"MACH", "packer", "UPX", .route = {.script = "MACH/packer_UPX_macos.ds", .output_name = "unpacked.macho"}},
    {"NE", "sfx", "SBX", .route = {.script = "NE/sfx_SBX.ds", .runner = XXDEBUGSCRIPT_DIE_WIN16_SCRIPT, .argument = "-e"}},
    {"NE", "installer", "ARC v2", .route = {.script = "NE/installer_ARC_v2.ds", .runner = XXDEBUGSCRIPT_DIE_WIN16_SCRIPT},
        .info_prefix = "F-MACROW"},
    {"NE", "installer", "InstallShield",
        .route = {.script = "NE/installer_InstallShield_3_SFX.ds", .runner = XXDEBUGSCRIPT_DIE_WIN16_SCRIPT}, .major = "3"},
    {"NE", "installer", "Knowledge Dynamics RED",
        .route = {.script = "NE/installer_RED_WWF_In_Your_House.ds", .runner = XXDEBUGSCRIPT_DIE_WIN16_SCRIPT}, .major = "1",
        .info_prefix = "WWF In Your House"},
    {"PE", "packer", "UPX", .route = {.script = "PE/packer_UPX_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "AHpacker", .route = {.script = "PE/packer_AHpacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "ASDPack", .route = {.script = "PE/packer_ASDPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "Backdoor PE Compress Protector",
        .route = {.script = "PE/packer_BCPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "ASPack",
        .route = {.script = "PE/packer_ASPack_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    {"PE", "packer", "BeRoEXEPacker", .route = {.script = "PE/packer_BeRoEXEPacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "ExE Pack", .route = {.script = "PE/packer_ExE_Pack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "FSG",
        .route = {.script = "PE/packer_FSG_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    {"PE", "packer", "hmimys", .route = {.script = "PE/packer_hmimys_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "JDPack", .route = {.script = "PE/packer_JDPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "kkrunchy", .route = {.script = "PE/packer_kkrunchy_win.ds", .output_name = "unpacked.exe"},
        .pe32_only = 1},
    {"PE", "packer", "MEW", .route = {.script = "PE/packer_MEW_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "mPack", .route = {.script = "PE/packer_mPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "MPRESS",
        .route = {.script = "PE/packer_MPRESS_dotnet.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .info_prefix = ".NET"},
    {"PE", "packer", "MPRESS", .route = {.script = "PE/packer_MPRESS_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "JExeCompressor",
        .route = {.script = "PE/packer_JExeCompressor_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    {"PE", "packer", "NakedPacker", .route = {.script = "PE/packer_NakedPacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "NeoLite", .route = {.script = "PE/packer_NeoLite_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "nPack", .route = {.script = "PE/packer_nPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "NsPack",
        .route = {.script = "PE/packer_NsPack_dotnet.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .info_prefix = ".NET"},
    {"PE", "packer", "NsPack", .route = {.script = "PE/packer_NsPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Packman", .route = {.script = "PE/packer_Packman_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PECompact",
        .route = {.script = "PE/packer_PECompact_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 3}},
    {"PE", "packer", "Petite", .route = {.script = "PE/packer_Petite_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PeX", .route = {.script = "PE/packer_PeX_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "RLPack",
        .route = {.script = "PE/packer_RLPack_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 2}},
    {"PE", "packer", "Simple Pack", .route = {.script = "PE/packer_Simple_Pack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "(Win)Upack", .route = {.script = "PE/packer_WinUpack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "WWPack32", .route = {.script = "PE/packer_WWPack32_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "yzPack", .route = {.script = "PE/packer_yzPack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "ANDpakk", .route = {.script = "PE/packer_ANDpakk2_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "ASmdead", .route = {.script = "PE/packer_ASmdead_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Chameleos", .route = {.script = "PE/packer_Chameleos_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Eronana", .route = {.script = "PE/packer_Eronana_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Fatpack", .route = {.script = "PE/packer_Fatpack_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Packed-Infected-PE",
        .route = {.script = "PE/packer_Packed_Infected_PE_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PE File Packer", .route = {.script = "PE/packer_PE_File_Packer_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PE Packer by levanvn",
        .route = {.script = "PE/packer_PE_Packer_levanvn_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PE Runtime Packer",
        .route = {.script = "PE/packer_PE_Runtime_Packer_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "pinkie-pie", .route = {.script = "PE/packer_pinkie_pie_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "QingQiz", .route = {.script = "PE/packer_QingQiz_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "AlushPacker", .route = {.script = "PE/packer_AlushPacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "TinyLoad", .route = {.script = "PE/packer_TinyLoad_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "troglodyte9", .route = {.script = "PE/packer_troglodyte9_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "Uchiha", .route = {.script = "PE/packer_Uchiha_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "xor_packer", .route = {.script = "PE/packer_xor_packer_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "cryptor", "RCryptor", .route = {.script = "PE/packer_RCryptor_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "cryptor", "AverCryptor", .route = {.script = "PE/cryptor_AverCryptor_win.ds", .output_name = "unpacked.exe"},
        .info_prefix = "TEA section loader"},
    {"PE", "cryptor", "ExeSax", .route = {.script = "PE/packer_ExeSax_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "cryptor", "Anslym Crypter", .route = {.script = "PE/protector_AnslymPacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "Break-Into-Pattern", .route = {.script = "PE/packer_BIP_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "Pohernah", .route = {.script = "PE/packer_Pohernah_win.ds", .output_name = "unpacked.exe"},
        .info_prefix = "TEA section loader"},
    {"PE", "protector", "Confuser",
        .route = {.script = "PE/protector_Confuser_unpack_dotnet.ds", .output_name = "unpacked/unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked"},
        .major = "1.9", .info_prefix = "Compressor"},
    {"PE", "protector", "LoGiC.NET", .route = {.script = "PE/protector_LoGiC.NET_dotnet.ds", .output_name = "deobfuscated.exe"},
        .major = "1.5", .info_prefix = "Full protection, MD5 overlay"},
    {"PE", "protector", "LoGiC.NET", .route = {.script = "PE/protector_LoGiC.NET_dotnet.ds", .output_name = "deobfuscated.exe"},
        .info_prefix = "String encryption: additive UTF16"},
    {"PE", "protector", "ConfuserEx",
        .route = {.script = "PE/protector_ConfuserEx_unpack_dotnet.ds", .output_name = "unpacked/unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked"},
        .info_prefix = "Compressor loader"},
    {"PE", "protector", "ConfuserEx", .route = {.script = "PE/obfuscator_ConfuserEx_dotnet.ds", .output_name = "unpacked.exe"},
        .info_prefix = "Normal string constants"},
    {"PE", "protector", "Phoenix", .route = {.script = "PE/obfuscator_PhoenixProtector_dotnet.ds", .output_name = "unpacked.exe"},
        .major = "1.7"},
    {"PE", "library", "Costura.Fody",
        .route = {.script = "PE/packer_Costura_dotnet.ds",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked_costura"}},
    {"PE", "packer", "DotNetCompressor",
        .route = {.script = "PE/packer_DotNetCompressor_dotnet.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", ".NET single-file bundle",
        .route = {.script = "PE/packer_DotNetSingleFile.ds",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked_bundle"},
        .info_prefix = "Manifest 6.0"},
    {"PE", "library", "LibZ",
        .route = {.script = "PE/packer_LibZ_dotnet.ds", .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked_libz"},
        .info_prefix = "Dependency embedding"},
    {"PE", "packer", ".NETZ", .route = {.script = "PE/packer_NETZ_dotnet.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "ID Application Protector (NoNamePacker)",
        .route = {.script = "PE/packer_NoNamePacker_win.ds", .output_name = "unpacked.exe"}, .major = "1.2"},
    {"PE", "packer", "Origami", .route = {.script = "PE/packer_Origami_dotnet.ds", .output_name = "unpacked.exe"}},
    {"PE", "packer", "PE-PACK", .route = {.script = "PE/packer_PE-PACK_win.ds", .output_name = "unpacked.exe"}, .major = "1.0"},
    {"PE", "packer", "PKLITE32", .route = {.script = "PE/packer_PKLite32_win.ds", .output_name = "unpacked.exe"}, .major = "1.1"},
    {"PE", "packer", "Sixxpack", .route = {.script = "PE/packer_Sixxpack_dotnet.ds", .output_name = "unpacked.exe"},
        .major = "2.2"},
    {"PE", "protector", "BitMono", .route = {.script = "PE/protector_BitMono_dotnet.ds", .output_name = "deobfuscated.dll"},
        .info_prefix = "CallToCalli"},
    {"PE", "protector", "CliSecure", .route = {.script = "PE/protector_CliSecure_dotnet.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "Cloak", .route = {.script = "PE/protector_Cloak_dotnet.ds", .output_name = "deobfuscated.dll"},
        .info_prefix = "Int Encryption"},
    {"PE", "protector", "CodeVeil", .route = {.script = "PE/protector_CodeVeil_dotnet.ds", .output_name = "unpacked.exe"},
        .major = "1.2"},
    {"PE", "protector", "DNGuard", .route = {.script = "PE/protector_DNGuard_dotnet.ds", .output_name = "unpacked.exe"},
        .info_prefix = "HVM method table"},
    {"PE", "protector", "Maxtocode", .route = {.script = "PE/protector_Maxtocode_dotnet.ds", .output_name = "unpacked.exe"},
        .major = "3"},
    {"PE", "protector", "MurkyStrings",
        .route = {.script = "PE/protector_MurkyStrings_dotnet.ds", .output_name = "deobfuscated.dll"},
        .info_prefix = "replace[simple]"},
    {"PE", "protector", "Noisette", .route = {.script = "PE/protector_Noisette_dotnet.ds", .output_name = "deobfuscated.exe"},
        .info_prefix = "Constant outlining"},
    {"PE", "protector", "Obfuscar", .route = {.script = "PE/protector_Obfuscar_dotnet.ds", .output_name = "deobfuscated.dll"},
        .info_prefix = "String hiding"},
    {"PE", "protector", "Obfy", .route = {.script = "PE/protector_Obfy_dotnet.ds", .output_name = "deobfuscated.dll"},
        .info_prefix = "XOR strings"},
    {"PE", "protector", ".NET Reactor",
        .route = {.script = "PE/protector_Reactor_dotnet.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .output_directory = "unpacked_dependencies", .priority = 1},
        .major = "2"},
    {"PE", "protector", "Skater", .route = {.script = "PE/protector_Skater_dotnet.ds", .output_name = "unpacked.exe"},
        .major = "2"},
    {"PE", "protector", "Smart Assembly",
        .route = {.script = "PE/protector_Smart_Assembly_dotnet.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "ACProtect", .route = {.script = "PE/protector_ACProtect_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "ASProtect", .route = {.script = "PE/packer_ASProtect_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "NTkrnl Protector",
        .route = {.script = "PE/protector_NTkrnl_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    {"PE", "protector", "Obsidium",
        .route = {.script = "PE/protector_Obsidium_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    /* The script handles the unversioned 1.90/1.91c/2.00 four-section
     * Armadillo layout; versioned "(3.X-9.X)/(6.X-9.X)" later layouts stay
     * on the generic strategy instead of being sent to this script. */
    {"PE", "protector", "Armadillo",
        .route = {.script = "PE/protector_Armadillo_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .unversioned_only = 1},
    /* Dedicated scripts for the two versioned Enigma samples (DIE reports
     * both as Enigma 1.52 with distinct build timestamps). Other versioned
     * Enigma detections stay on the generic strategy. */
    {"PE", "protector", "Enigma",
        .route = {.script = "PE/protector_Enigma155_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .major = "1.52 build 2008.11.28"},
    {"PE", "protector", "Enigma",
        .route = {.script = "PE/protector_Enigma168_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .major = "1.52 build 2009.7.25"},
    /* Versioned Enigma 8.20 PE64 family (DIE reports unversioned
     * "Protector: Enigma"): route x64 inputs here so the PE32-only 1.12
     * script is not selected for these samples. */
    {"PE64", "protector", "Enigma",
        .route = {.script = "PE/protector_Enigma820_win.ds", .output_name = "rebuilt.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    /* The script handles the unversioned Enigma Protector 1.12 loader family;
     * other versioned Enigma detections stay on the generic strategy instead. */
    {"PE", "protector", "Enigma",
        .route = {.script = "PE/protector_Enigma_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .unversioned_only = 1},
    {"PE", "protector", "PESpin", .route = {.script = "PE/protector_PESpin_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "HidePE",
        .route = {.script = "PE/protector_HidePE_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1}},
    {"PE", "protector", "AnslymPacker", .route = {.script = "PE/protector_AnslymPacker_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "EazFuscator",
        .route = {.script = "PE/protector_Eazfuscator_dotnet.ds", .output_name = "deobfuscated.exe"}},
    {"PE", "protector", "Oreans CodeVirtualizer",
        .route = {.script = "PE/protector_Oreans_CodeVirtualizer_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "obfuscator", "OLLVM", .route = {.script = "PE/obfuscator_OLLVM_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "obfuscator", "xVMP", .route = {.script = "PE/obfuscator_xVMP_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "obfuscator", "binprotect", .route = {.script = "PE/obfuscator_binprotect_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "protector", "Alcatraz", .route = {.script = "PE/protector_Alcatraz_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "obfuscator", "PERSES", .route = {.script = "PE/obfuscator_PERSES_win.ds", .output_name = "rebuilt.exe"}},
    {"PE", "obfuscator", "es3n1n/obfuscator", .route = {.script = "PE/obfuscator_es3n1n_win.ds", .output_name = "rebuilt.exe"}},
    /* VMProtect intentionally has no DIE route: no owned fixture/profile has
     * independent fresh-load behavioral evidence. Use only the explicit
     * external-evidence-v1 manual script; see docs/vmprotect-research.md. */
    {"PE", "protector", "ExeFog", .route = {.script = "PE/protector_EXEFog_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "eXPressor", .route = {.script = "PE/protector_eXPressor_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "Fish PE", .route = {.script = "PE/packer_Fish_PE_Packer_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "FishPE Shield", .route = {.script = "PE/packer_Fish_PE_Packer_win.ds", .output_name = "unpacked.exe"},
        .info_prefix = "FishPE loader"},
    {"PE", "protector", "DotFix NiceProtect",
        .route = {.script = "PE/packer_NiceProtect_win.ds", .output_name = "unpacked.exe",
                  .runner = XXDEBUGSCRIPT_DIE_DEBUGGER, .priority = 1},
        .info_prefix = "Dotfix loader"},
    {"PE", "packer", "Unnamed Scrambler", .route = {.script = "PE/packer_UnnamedScrambler_win.ds", .output_name = "unpacked.exe"},
        .info_prefix = "Delphi RCDATA loader"},
    {"PE", "packer", "AHpacker", .route = {.script = "PE/packer_AHpacker_win.ds", .output_name = "unpacked.exe"}, .major = "0.1"},
    {"PE", "protector", "QuickPack NT", .route = {.script = "PE/protector_QuickPack_NT_win.ds", .output_name = "unpacked.exe"}},
    {"PE", "protector", "REVProt", .route = {.script = "PE/protector_REVProt_win.ds", .output_name = "unpacked.exe"}},
    WIN_UI("installer", "ClickTeam", "installer_ClickTeam"),
    WIN_UI("installer", "CreateInstall", "installer_CreateInstall"),
    WIN_UI("installer", "DeskSoft", "installer_DeskSoft"),
    WIN_UI("installer", "Gentee Installer", "installer_Gentee_Installer"),
    WIN_UI("installer", "Inno Setup Module", "installer_Inno_Setup"),
    WIN_UI("installer", "Inno Setup", "installer_Inno_Setup"),
    {"PE", "installer", "InstallShield",
        .route = {.script = "PE/installer_InstallShield_12.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_UI}, .major = "12"},
    {"PE", "installer", "InstallShield",
        .route = {.script = "PE/installer_InstallShield_12.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_UI},
        .info_prefix = "Disk1 SFX"},
    {"PE", "installer", "Eschalon Installer",
        .route = {.script = "PE/sfx_Eschalon_EPSF.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, .argument = "/DUMP"},
        .major = "3"},
    {"PE", "installer", "Eschalon Installer",
        .route = {.script = "PE/sfx_Eschalon_EPSF.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, .argument = "/DUMP"},
        .info_prefix = "EPSF 3 project"},
    {"PE", "sfx", "Compaq SoftPaq",
        .route = {.script = "PE/sfx_Compaq_SoftPaq_win.ds",
                  .runner = XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, .options = "ACCEPT_LICENSE=true"}},
    {"PE", "installer", "Vise", .route = {.script = "PE/sfx_Vise_QuickTime.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT},
        .info_prefix = "QuickTime"},
    WIN_UI("installer", "Nullsoft Scriptable Install System", "installer_Nullsoft_Scriptable_Install_System"),
    {"PE", "installer", "PackageForTheWeb",
        .route = {.script = "PE/installer_PackageForTheWeb_NHL99.ds", .runner = XXDEBUGSCRIPT_DIE_WINDOWS_UI},
        .info_prefix = "NHL 99 Roster Update II"},
    WIN_UI("installer", "Pantaray QSetup", "installer_Pantaray_QSetup"),
    WIN_UI("installer", "Setup Factory", "installer_Setup_Factory"),
    WIN_UI("installer", "Smart Install Maker", "installer_Smart_Install_Maker"),
    WIN_UI("sfx", "7-Zip", "sfx_7z"),
    WIN_UI("sfx", "IExpress", "sfx_IExpress"),
    WIN_UI("sfx", "INFTool", "sfx_INFTool"),
    WIN_UI("sfx", "PowerArchiver SFX Maker", "sfx_PowerArchiver_SFX_Maker"),
    WIN_UI("sfx", "PowerArchiver Workshop", "sfx_PowerArchiver_Workshop"),
    WIN_UI("sfx", "WinImage", "sfx_WinImage"),
    WIN_UI("sfx", "WinRAR", "sfx_WinRAR"),
    WIN_UI("sfx", "ZipCentral SFX-32", "sfx_ZipCentral_SFX"),
};

#undef DOS_SFX
#undef WIN_UI

static const xxdebugscript_die_route freebsd_upx = {.script = "ELF/packer_UPX_freebsd.ds", .output_name = "unpacked.elf"};
static const xxdebugscript_die_route shared_upx = {.script = "ELF/packer_UPX_linux_so.ds", .output_name = "unpacked.so"};

static int equal(const char *left, const char *right)
{
    while (*left && tolower((unsigned char)*left) == tolower((unsigned char)*right)) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static int starts_with(const char *text, const char *prefix)
{
    if (!text) return 0;
    while (*prefix) {
        if (tolower((unsigned char)*text++) != tolower((unsigned char)*prefix++)) return 0;
    }
    return 1;
}

const xxdebugscript_die_route *xxdebugscript_die_lookup_result(
    const char *format, const char *category, const char *name, const char *version,
    const char *info, xxdebugscript_die_variant variant)
{
    if (!format || !name) return NULL;
    int pe64 = equal(format, "PE64");
    if (equal(format, "PE32") || pe64) format = "PE";
    if (equal(format, "ELF32") || equal(format, "ELF64")) format = "ELF";
    if (equal(format, "Mach-O32") || equal(format, "Mach-O64")) format = "MACH";
    for (size_t i = 0; i < sizeof(connections) / sizeof(*connections); ++i) {
        const die_connection *entry = &connections[i];
        if (pe64 && entry->pe32_only) continue;
        if (equal(entry->format, "PE64")) {
            if (!pe64) continue;
        } else if (!equal(format, entry->format)) continue;
        if (!equal(name, entry->name) || (category && !equal(category, entry->category))) continue;
        if (entry->major && (!starts_with(version, entry->major) ||
            isdigit((unsigned char)version[strlen(entry->major)]))) continue;
        if (entry->unversioned_only && version != NULL) continue;
        if (entry->info_prefix && !starts_with(info, entry->info_prefix)) continue;
        if ((equal(name, "Inno Setup Module") || equal(name, "Inno Setup")) &&
            starts_with(info, "uninstall")) continue;
        if (equal(format, "ELF") && variant == XXDEBUGSCRIPT_DIE_FREEBSD) return &freebsd_upx;
        if (equal(format, "ELF") && variant == XXDEBUGSCRIPT_DIE_ELF_SHARED) return &shared_upx;
        return &entry->route;
    }
    return NULL;
}

const xxdebugscript_die_route *xxdebugscript_die_lookup(
    const char *format, const char *category, const char *name, xxdebugscript_die_variant variant)
{
    return xxdebugscript_die_lookup_result(format, category, name, NULL, NULL, variant);
}

static int copy_field(char *out, size_t capacity, const char *begin, const char *end)
{
    while (begin < end && isspace((unsigned char)*begin)) ++begin;
    while (end > begin && isspace((unsigned char)end[-1])) --end;
    size_t count = (size_t)(end - begin);
    if (!count || count >= capacity) return 0;
    memcpy(out, begin, count);
    out[count] = 0;
    return 1;
}

const xxdebugscript_die_route *xxdebugscript_die_lookup_text(
    const char *detection, xxdebugscript_die_variant variant)
{
    char format[16], category[32], name[128], version[128], info[256];
    const char *colon = detection ? strchr(detection, ':') : NULL;
    if (!colon || !copy_field(format, sizeof(format), detection, colon)) return NULL;
    const char *begin = colon + 1;
    while (isspace((unsigned char)*begin)) ++begin;
    const char *separator = begin + strcspn(begin, ":([\r\n");
    if (*separator != ':') separator = NULL;
    if (separator && !copy_field(category, sizeof(category), begin, separator)) return NULL;
    if (separator) begin = separator + 1;
    while (isspace((unsigned char)*begin)) ++begin;
    const char *end = begin + strcspn(begin, "\r\n");
    while (end > begin && isspace((unsigned char)end[-1])) --end;
    const char *options = NULL;
    if (end > begin && end[-1] == ']') {
        const char *open = memchr(begin, '[', (size_t)(end - begin));
        if (open && copy_field(info, sizeof(info), open + 1, end - 1)) {
            options = info;
            end = open;
        }
    }
    const char *type = separator ? category : NULL;
    const xxdebugscript_die_route *route = NULL;
    if (copy_field(name, sizeof(name), begin, end))
        route = xxdebugscript_die_lookup_result(format, type, name, NULL, options, variant);
    if (route) return route;

    while (end > begin && isspace((unsigned char)end[-1])) --end;
    if (end == begin || end[-1] != ')') return NULL;
    unsigned depth = 1;
    const char *open = end - 1;
    while (open > begin && depth) {
        --open;
        if (*open == ')') ++depth;
        if (*open == '(') --depth;
    }
    if (depth || !copy_field(name, sizeof(name), begin, open) ||
        !copy_field(version, sizeof(version), open + 1, end - 1)) return NULL;
    return xxdebugscript_die_lookup_result(format, type, name, version, options, variant);
}
