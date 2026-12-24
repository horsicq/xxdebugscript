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
} die_connection;

#define DOS_SFX(name, file, arg, options) \
    {"MSDOS", "sfx", name, {"MSDOS/" file ".ds", NULL, XXDEBUGSCRIPT_DIE_DOS_SFX, arg, options}}
#define WIN_UI(category, name, file) \
    {"PE", category, name, {"PE/" file ".ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_UI, NULL, NULL}}

/* Use names from the DiE database. Keep variant-specific paths explicit. */
static const die_connection connections[] = {
    {"COM", "packer", "Six-2-Four", {"COM/packer_624.ds", "unpacked.com"}},
    {"COM", "packer", "UPX", {"COM/packer_UPX_com.ds", "unpacked.com"}},
    {"COM", "packer", "aPACK", {"COM/packer_aPACK.ds", "unpacked.com"}},
    {"COM", "packer", "AVPACK", {"COM/packer_AVPACK.ds", "unpacked.com"}},
    {"COM", "packer", "COMPACK", {"COM/packer_COMPACK.ds", "unpacked.com"}},
    {"COM", "packer", "Diet", {"COM/packer_Diet.ds", "unpacked.com"}},
    {"COM", "packer", "ELITE", {"COM/packer_ELITE.ds", "unpacked.com"}},
    {"COM", "packer", "PKLITE", {"COM/packer_PKLITE.ds", "unpacked.com"}},
    {"COM", "packer", "SHRINK", {"COM/packer_SHRINK.ds", "unpacked.com"}},
    {"COM", "packer", "TPACK", {"COM/packer_TPACK.ds", "unpacked.com"}},
    {"COM", "packer", "X-PACK", {"COM/packer_X-PACK.ds", "unpacked.com"}},
    {"COM", "packer", "XPACK/LZCOM", {"COM/packer_X-PACK.ds", "unpacked.com"}},
    {"MSDOS", "packer", "DIET", {"COM/packer_Diet.ds", "unpacked.com"}, NULL, "COM payload"},
    {"MSDOS", "packer", "EPACK", {"COM/packer_EPACK.ds", "unpacked.com", XXDEBUGSCRIPT_DIE_DOS_FILE}, NULL, "COM payload"},
    {"MSDOS", "packer", "TinyProg", {"COM/packer_TinyProg.ds", "unpacked.com"}, NULL, "COM payload"},
    {"MSDOS", "packer", "UCEXE", {"COM/packer_UCEXE.ds", "unpacked.com"}, NULL, "COM payload"},
    {"MSDOS", "protector", "JAM", {"COM/packer_JAM.ds", "unpacked.com"}, NULL, "COM payload"},
    {"MSDOS", "protector", "Pksmart", {"COM/packer_PKSMART.ds", "unpacked.com"}, NULL, "COM payload"},
    {"MSDOS", "protector", "Cruncher", {"COM/packer_CRUNCH.ds", "unpacked.com", XXDEBUGSCRIPT_DIE_DOS_FILE}, NULL, "COM payload"},
    {"MSDOS", "protector", "Cruncher", {"MSDOS/packer_CRUNCH.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DOS_FILE}, NULL, "MZ payload"},
    {"MSDOS", "packer", "UPX", {"MSDOS/packer_UPX_msdos.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "AINEXE", {"MSDOS/packer_AINEXE.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "aPACK", {"MSDOS/packer_aPACK.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "AVPACK", {"MSDOS/packer_AVPACK.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "DIET", {"MSDOS/packer_DIET.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "EPACK", {"MSDOS/packer_EPACK.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DOS_FILE}},
    {"MSDOS", "packer", "ExeLITE", {"MSDOS/packer_ELITE.ds", "unpacked.exe"}, "2.00S"},
    {"MSDOS", "packer", "LGLZ", {"MSDOS/packer_LGLZ.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "LZEXE", {"MSDOS/packer_LZEXE.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "Pack", {"MSDOS/packer_Pack.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "PKLITE", {"MSDOS/packer_PKLITE.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "PRO-PACK", {"MSDOS/packer_PRO-PACK.ds", "unpacked.exe"}, "2.13"},
    {"MSDOS", "packer", "RERP", {"MSDOS/packer_RERP.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "RJcrush", {"MSDOS/packer_RJcrush.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "TinyProg", {"MSDOS/packer_TinyProg.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "UCEXE", {"MSDOS/packer_UCEXE.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "WWPACK", {"MSDOS/packer_WWPACK.ds", "unpacked.exe"}},
    {"MSDOS", "packer", "XPACK", {"MSDOS/packer_XPACK.ds", "unpacked.exe"}},
    {"MSDOS", "protector", "JAM", {"MSDOS/protector_JAM.ds", "unpacked.exe"}},
    {"MSDOS", "protector", "MEGALITE", {"MSDOS/protector_MEGALITE.ds", "unpacked.exe"}},
    {"MSDOS", "protector", "Pksmart", {"MSDOS/protector_Pksmart.ds", "unpacked.exe"}},
    DOS_SFX("ACE SFX", "sfx_ACE", NULL, "CONFIRM=true"),
    {"MSDOS", "sfx", "Compaq SoftPaq", {"MSDOS/sfx_Compaq_SoftPaq.ds", NULL, XXDEBUGSCRIPT_DIE_DOS_SCRIPT, NULL, "ACCEPT_LICENSE=true"}},
    DOS_SFX("AIN SFX", "sfx_AIN", NULL, "CONFIRM=true"),
    DOS_SFX("ARJ", "sfx_ARJ", "-y", NULL),
    DOS_SFX("BSN SFX", "sfx_BSN", NULL, NULL),
    DOS_SFX("CHZ SFX (ChSFX)", "sfx_ChSFX", NULL, "CONFIRM=true"),
    DOS_SFX("LHarc SFX", "sfx_LHarc", NULL, "CONFIRM=true"),
    DOS_SFX("PKZIP-SFX", "sfx_PKZIP-SFX", NULL, NULL),
    DOS_SFX("PKZIP mini-sfx", "sfx_PKZIP-SFX", NULL, NULL),
    DOS_SFX("RTPatch SFX", "sfx_RTPatch_SFX", NULL, NULL),
    DOS_SFX("Squeeze It", "sfx_Squeeze", "x", NULL),
    {"MSDOS", "sfx", "SWAG Disk Update", {"MSDOS/sfx_SWAG.ds", NULL, XXDEBUGSCRIPT_DIE_DOS_SCRIPT, NULL, NULL}},
    {"MSDOS", "sfx", "ARC SFX", {"MSDOS/sfx_NoGate_PAK.ds", NULL, XXDEBUGSCRIPT_DIE_DOS_SFX, NULL, "CONFIRM=true"},
        NULL, "1988-89 by NoGate Consulting"},
    {"MSDOS", "sfx", "PKSFX", {"MSDOS/sfx_PKARC.ds", NULL, XXDEBUGSCRIPT_DIE_DOS_SFX, NULL, NULL},
        NULL, "ARC"},
    {"ELF", "packer", "UPX", {"ELF/packer_UPX_linux.ds", "unpacked.elf"}},
    {"MACH", "packer", "UPX", {"MACH/packer_UPX_macos.ds", "unpacked.macho"}},
    {"NE", "sfx", "SBX", {"NE/sfx_SBX.ds", NULL, XXDEBUGSCRIPT_DIE_WIN16_SCRIPT, "-e", NULL}},
    {"NE", "installer", "ARC v2", {"NE/installer_ARC_v2.ds", NULL, XXDEBUGSCRIPT_DIE_WIN16_SCRIPT, NULL, NULL},
        NULL, "F-MACROW"},
    {"NE", "installer", "InstallShield", {"NE/installer_InstallShield_3_SFX.ds", NULL, XXDEBUGSCRIPT_DIE_WIN16_SCRIPT, NULL, NULL}, "3", NULL},
    {"NE", "installer", "Knowledge Dynamics RED", {"NE/installer_RED_WWF_In_Your_House.ds", NULL, XXDEBUGSCRIPT_DIE_WIN16_SCRIPT, NULL, NULL},
        "1", "WWF In Your House"},
    {"PE", "packer", "UPX", {"PE/packer_UPX_win.ds", "unpacked.exe"}},
    {"PE", "packer", "AHpacker", {"PE/packer_AHpacker_win.ds", "unpacked.exe"}},
    {"PE", "packer", "ASDPack", {"PE/packer_ASDPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "ASPack", {"PE/packer_ASPack_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    {"PE", "packer", "BeRoEXEPacker", {"PE/packer_BeRoEXEPacker_win.ds", "unpacked.exe"}},
    {"PE", "packer", "ExE Pack", {"PE/packer_ExE_Pack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "FSG", {"PE/packer_FSG_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    {"PE", "packer", "hmimys", {"PE/packer_hmimys_win.ds", "unpacked.exe"}},
    {"PE", "packer", "JDPack", {"PE/packer_JDPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "kkrunchy", {"PE/packer_kkrunchy_win.ds", "unpacked.exe"}},
    {"PE", "packer", "MEW", {"PE/packer_MEW_win.ds", "unpacked.exe"}},
    {"PE", "packer", "mPack", {"PE/packer_mPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "MPRESS", {"PE/packer_MPRESS_dotnet.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, NULL, ".NET"},
    {"PE", "packer", "MPRESS", {"PE/packer_MPRESS_win.ds", "unpacked.exe"}},
    {"PE", "packer", "JExeCompressor", {"PE/packer_JExeCompressor_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    {"PE", "packer", "NakedPacker", {"PE/packer_NakedPacker_win.ds", "unpacked.exe"}},
    {"PE", "packer", "NeoLite", {"PE/packer_NeoLite_win.ds", "unpacked.exe"}},
    {"PE", "packer", "nPack", {"PE/packer_nPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "NsPack", {"PE/packer_NsPack_dotnet.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, NULL, ".NET"},
    {"PE", "packer", "NsPack", {"PE/packer_NsPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Packman", {"PE/packer_Packman_win.ds", "unpacked.exe"}},
    {"PE", "packer", "PECompact", {"PE/packer_PECompact_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 3}},
    {"PE", "packer", "Petite", {"PE/packer_Petite_win.ds", "unpacked.exe"}},
    {"PE", "packer", "PeX", {"PE/packer_PeX_win.ds", "unpacked.exe"}},
    {"PE", "packer", "RLPack", {"PE/packer_RLPack_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 2}},
    {"PE", "packer", "Simple Pack", {"PE/packer_Simple_Pack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "(Win)Upack", {"PE/packer_WinUpack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "WWPack32", {"PE/packer_WWPack32_win.ds", "unpacked.exe"}},
    {"PE", "packer", "yzPack", {"PE/packer_yzPack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "ANDpakk", {"PE/packer_ANDpakk2_win.ds", "unpacked.exe"}},
    {"PE", "packer", "ASmdead", {"PE/packer_ASmdead_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Chameleos", {"PE/packer_Chameleos_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Eronana", {"PE/packer_Eronana_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Fatpack", {"PE/packer_Fatpack_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Packed-Infected-PE", {"PE/packer_Packed_Infected_PE_win.ds", "unpacked.exe"}},
    {"PE", "packer", "PE File Packer", {"PE/packer_PE_File_Packer_win.ds", "unpacked.exe"}},
    {"PE", "packer", "PE Packer by levanvn", {"PE/packer_PE_Packer_levanvn_win.ds", "unpacked.exe"}},
    {"PE", "packer", "PE Runtime Packer", {"PE/packer_PE_Runtime_Packer_win.ds", "unpacked.exe"}},
    {"PE", "packer", "pinkie-pie", {"PE/packer_pinkie_pie_win.ds", "unpacked.exe"}},
    {"PE", "packer", "QingQiz", {"PE/packer_QingQiz_win.ds", "unpacked.exe"}},
    {"PE", "packer", "AlushPacker", {"PE/packer_AlushPacker_win.ds", "unpacked.exe"}},
    {"PE", "packer", "TinyLoad", {"PE/packer_TinyLoad_win.ds", "unpacked.exe"}},
    {"PE", "packer", "troglodyte9", {"PE/packer_troglodyte9_win.ds", "unpacked.exe"}},
    {"PE", "packer", "Uchiha", {"PE/packer_Uchiha_win.ds", "unpacked.exe"}},
    {"PE", "packer", "xor_packer", {"PE/packer_xor_packer_win.ds", "unpacked.exe"}},
    {"PE", "cryptor", "RCryptor", {"PE/packer_RCryptor_win.ds", "unpacked.exe"}},
    {"PE", "cryptor", "AverCryptor", {"PE/cryptor_AverCryptor_win.ds", "unpacked.exe"}, NULL, "TEA section loader"},
    {"PE", "cryptor", "ExeSax", {"PE/packer_ExeSax_win.ds", "unpacked.exe"}},
    {"PE", "cryptor", "Anslym Crypter", {"PE/protector_AnslymPacker_win.ds", "unpacked.exe"}},
    {"PE", "protector", "Break-Into-Pattern", {"PE/packer_BIP_win.ds", "unpacked.exe"}},
    {"PE", "protector", "Pohernah", {"PE/packer_Pohernah_win.ds", "unpacked.exe"}, NULL, "TEA section loader"},
    {"PE", "protector", "Confuser", {"PE/protector_Confuser_unpack_dotnet.ds", "unpacked/unpacked.exe",
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked"}, "1.9", "Compressor"},
    {"PE", "protector", "LoGiC.NET", {"PE/protector_LoGiC.NET_dotnet.ds", "deobfuscated.exe"}, "1.5", "Full protection, MD5 overlay"},
    {"PE", "protector", "LoGiC.NET", {"PE/protector_LoGiC.NET_dotnet.ds", "deobfuscated.exe"}, NULL, "String encryption: additive UTF16"},
    {"PE", "protector", "ConfuserEx", {"PE/protector_ConfuserEx_unpack_dotnet.ds", "unpacked/unpacked.exe",
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked"}, NULL, "Compressor loader"},
    {"PE", "protector", "ConfuserEx", {"PE/obfuscator_ConfuserEx_dotnet.ds", "unpacked.exe"}, NULL, "Normal string constants"},
    {"PE", "protector", "Phoenix", {"PE/obfuscator_PhoenixProtector_dotnet.ds", "unpacked.exe"}, "1.7"},
    {"PE", "library", "Costura.Fody", {"PE/packer_Costura_dotnet.ds", NULL,
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked_costura"}},
    {"PE", "packer", "DotNetCompressor", {"PE/packer_DotNetCompressor_dotnet.ds", "unpacked.exe"}},
    {"PE", "packer", ".NET single-file bundle", {"PE/packer_DotNetSingleFile.ds", NULL,
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked_bundle"}, NULL, "Manifest 6.0"},
    {"PE", "library", "LibZ", {"PE/packer_LibZ_dotnet.ds", NULL,
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked_libz"}, NULL, "Dependency embedding"},
    {"PE", "packer", ".NETZ", {"PE/packer_NETZ_dotnet.ds", "unpacked.exe"}},
    {"PE", "protector", "ID Application Protector (NoNamePacker)", {"PE/packer_NoNamePacker_win.ds", "unpacked.exe"}, "1.2"},
    {"PE", "packer", "Origami", {"PE/packer_Origami_dotnet.ds", "unpacked.exe"}},
    {"PE", "packer", "PE-PACK", {"PE/packer_PE-PACK_win.ds", "unpacked.exe"}, "1.0"},
    {"PE", "packer", "PKLITE32", {"PE/packer_PKLite32_win.ds", "unpacked.exe"}, "1.1"},
    {"PE", "packer", "Sixxpack", {"PE/packer_Sixxpack_dotnet.ds", "unpacked.exe"}, "2.2"},
    {"PE", "protector", "BitMono", {"PE/protector_BitMono_dotnet.ds", "deobfuscated.dll"}, NULL, "CallToCalli"},
    {"PE", "protector", "CliSecure", {"PE/protector_CliSecure_dotnet.ds", "unpacked.exe"}},
    {"PE", "protector", "Cloak", {"PE/protector_Cloak_dotnet.ds", "deobfuscated.dll"}, NULL, "Int Encryption"},
    {"PE", "protector", "CodeVeil", {"PE/protector_CodeVeil_dotnet.ds", "unpacked.exe"}, "1.2"},
    {"PE", "protector", "DNGuard", {"PE/protector_DNGuard_dotnet.ds", "unpacked.exe"}, NULL, "HVM method table"},
    {"PE", "protector", "Maxtocode", {"PE/protector_Maxtocode_dotnet.ds", "unpacked.exe"}, "3"},
    {"PE", "protector", "MurkyStrings", {"PE/protector_MurkyStrings_dotnet.ds", "deobfuscated.dll"}, NULL, "replace[simple]"},
    {"PE", "protector", "Noisette", {"PE/protector_Noisette_dotnet.ds", "deobfuscated.exe"}, NULL, "Constant outlining"},
    {"PE", "protector", "Obfuscar", {"PE/protector_Obfuscar_dotnet.ds", "deobfuscated.dll"}, NULL, "String hiding"},
    {"PE", "protector", "Obfy", {"PE/protector_Obfy_dotnet.ds", "deobfuscated.dll"}, NULL, "XOR strings"},
    {"PE", "protector", ".NET Reactor", {"PE/protector_Reactor_dotnet.ds", "unpacked.exe",
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, "unpacked_dependencies", 1}, "2"},
    {"PE", "protector", "Skater", {"PE/protector_Skater_dotnet.ds", "unpacked.exe"}, "2"},
    {"PE", "protector", "Smart Assembly", {"PE/protector_Smart_Assembly_dotnet.ds", "unpacked.exe"}},
    {"PE", "protector", "ACProtect", {"PE/protector_ACProtect_win.ds", "unpacked.exe"}},
    {"PE", "protector", "ASProtect", {"PE/packer_ASProtect_win.ds", "unpacked.exe"}},
    {"PE", "protector", "NTkrnl Protector",
        {"PE/protector_NTkrnl_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    {"PE", "protector", "Obsidium",
        {"PE/protector_Obsidium_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    /* The script handles the unversioned 1.90/1.91c/2.00 four-section
     * Armadillo layout; versioned "(3.X-9.X)/(6.X-9.X)" later layouts stay
     * on the generic strategy instead of being sent to this script. */
    {"PE", "protector", "Armadillo",
        {"PE/protector_Armadillo_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, NULL, NULL, 1},
    /* Dedicated scripts for the two versioned Enigma samples (DIE reports
     * both as Enigma 1.52 with distinct build timestamps). Other versioned
     * Enigma detections stay on the generic strategy. */
    {"PE", "protector", "Enigma",
        {"PE/protector_Enigma155_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, "1.52 build 2008.11.28"},
    {"PE", "protector", "Enigma",
        {"PE/protector_Enigma168_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, "1.52 build 2009.7.25"},
    /* Versioned Enigma 8.20 PE64 family (DIE reports unversioned
     * "Protector: Enigma"): route x64 inputs here so the PE32-only 1.12
     * script is not selected for these samples. */
    {"PE64", "protector", "Enigma",
        {"PE/protector_Enigma820_win.ds", "rebuilt.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    /* The script handles the unversioned Enigma Protector 1.12 loader family;
     * other versioned Enigma detections stay on the generic strategy instead. */
    {"PE", "protector", "Enigma",
        {"PE/protector_Enigma_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, NULL, NULL, 1},
    {"PE", "protector", "PESpin", {"PE/protector_PESpin_win.ds", "unpacked.exe"}},
    {"PE", "protector", "HidePE", {"PE/protector_HidePE_win.ds", "unpacked.exe", XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}},
    {"PE", "protector", "AnslymPacker", {"PE/protector_AnslymPacker_win.ds", "unpacked.exe"}},
    {"PE", "protector", "EazFuscator", {"PE/protector_Eazfuscator_dotnet.ds", "deobfuscated.exe"}},
    {"PE", "protector", "Oreans CodeVirtualizer", {"PE/protector_Oreans_CodeVirtualizer_win.ds", "rebuilt.exe"}},
    {"PE", "obfuscator", "OLLVM", {"PE/obfuscator_OLLVM_win.ds", "rebuilt.exe"}},
    {"PE", "obfuscator", "xVMP", {"PE/obfuscator_xVMP_win.ds", "rebuilt.exe"}},
    {"PE", "obfuscator", "binprotect", {"PE/obfuscator_binprotect_win.ds", "rebuilt.exe"}},
    {"PE", "protector", "Alcatraz", {"PE/protector_Alcatraz_win.ds", "rebuilt.exe"}},
    {"PE", "obfuscator", "PERSES", {"PE/obfuscator_PERSES_win.ds", "rebuilt.exe"}},
    {"PE", "obfuscator", "es3n1n/obfuscator", {"PE/obfuscator_es3n1n_win.ds", "rebuilt.exe"}},
    {"PE", "protector", "VMProtect", {"PE/protector_VMProtect_win_auto.ds", "unpacked.exe"}},
    {"PE", "protector", "ExeFog", {"PE/protector_EXEFog_win.ds", "unpacked.exe"}},
    {"PE", "protector", "eXPressor", {"PE/protector_eXPressor_win.ds", "unpacked.exe"}},
    {"PE", "protector", "Fish PE", {"PE/packer_Fish_PE_Packer_win.ds", "unpacked.exe"}},
    {"PE", "protector", "FishPE Shield", {"PE/packer_Fish_PE_Packer_win.ds", "unpacked.exe"}, NULL, "FishPE loader"},
    {"PE", "protector", "DotFix NiceProtect", {"PE/packer_NiceProtect_win.ds", "unpacked.exe",
        XXDEBUGSCRIPT_DIE_DEBUGGER, NULL, NULL, NULL, 1}, NULL, "Dotfix loader"},
    {"PE", "packer", "Unnamed Scrambler", {"PE/packer_UnnamedScrambler_win.ds", "unpacked.exe"}, NULL, "Delphi RCDATA loader"},
    {"PE", "packer", "AHpacker", {"PE/packer_AHpacker_win.ds", "unpacked.exe"}, "0.1"},
    {"PE", "protector", "QuickPack NT", {"PE/protector_QuickPack_NT_win.ds", "unpacked.exe"}},
    {"PE", "protector", "REVProt", {"PE/protector_REVProt_win.ds", "unpacked.exe"}},
    WIN_UI("installer", "ClickTeam", "installer_ClickTeam"),
    WIN_UI("installer", "CreateInstall", "installer_CreateInstall"),
    WIN_UI("installer", "DeskSoft", "installer_DeskSoft"),
    WIN_UI("installer", "Gentee Installer", "installer_Gentee_Installer"),
    WIN_UI("installer", "Inno Setup Module", "installer_Inno_Setup"),
    WIN_UI("installer", "Inno Setup", "installer_Inno_Setup"),
    {"PE", "installer", "InstallShield", {"PE/installer_InstallShield_12.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_UI, NULL, NULL}, "12", NULL},
    {"PE", "installer", "InstallShield", {"PE/installer_InstallShield_12.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_UI}, NULL, "Disk1 SFX"},
    {"PE", "installer", "Eschalon Installer", {"PE/sfx_Eschalon_EPSF.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, "/DUMP", NULL}, "3", NULL},
    {"PE", "installer", "Eschalon Installer", {"PE/sfx_Eschalon_EPSF.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, "/DUMP"}, NULL, "EPSF 3 project"},
    {"PE", "sfx", "Compaq SoftPaq", {"PE/sfx_Compaq_SoftPaq_win.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, NULL, "ACCEPT_LICENSE=true"}},
    {"PE", "installer", "Vise", {"PE/sfx_Vise_QuickTime.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT, NULL, NULL}, NULL, "QuickTime"},
    WIN_UI("installer", "Nullsoft Scriptable Install System", "installer_Nullsoft_Scriptable_Install_System"),
    {"PE", "installer", "PackageForTheWeb", {"PE/installer_PackageForTheWeb_NHL99.ds", NULL, XXDEBUGSCRIPT_DIE_WINDOWS_UI, NULL, NULL},
        NULL, "NHL 99 Roster Update II"},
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

static const xxdebugscript_die_route freebsd_upx = {"ELF/packer_UPX_freebsd.ds", "unpacked.elf"};
static const xxdebugscript_die_route shared_upx = {"ELF/packer_UPX_linux_so.ds", "unpacked.so"};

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
