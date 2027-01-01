/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* xxdebug-script: native debugging or direct emulator scripting. */
#include <xxdebugscript/xxdebugscript.h>
#if XXDEBUGSCRIPT_WITH_XXDEBUG
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#endif
#if XXDEBUGSCRIPT_WITH_XXEMUL
#include <xxdebugscript/xxdebugscript_xxemul.h>
#endif
#include <inttypes.h>
#include <errno.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#endif
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static void usage(FILE *out)
{
    fputs("usage: xxdebug-script [--emul|--debug-emul|--native] [--format F] [--capture]\n"
          "             [--image-base ADDRESS] [--options 'NAME=value; ...']\n"
          "             [--native-dll NAME ...] (emulators; explicit --format pe32|pe64)\n"
          "             [--activation-context] (default EXE context; same engine/format limits)\n"
          "             [--windows-dep auto|off|on] (emulated Windows: run code from data pages)\n"
          "             [--script FILE] TARGET [args...]\n"
          "--telemetry FILE writes JSON Lines to a new file with --emul --script.\n"
          "--emul uses xxemul directly; --debug-emul uses xxdebug's emulator backend.\n"
          "Managed formats via xxdebug emulation: dex, apk, cil.\n"
          "8-bit formats: cpm-z80, cpm-8080, cbm-prg, s19-6800, s19-6809.\n"
          "Mach-O CPU selection: macho-i386, macho-arm, macho-x64, macho-arm64, macho-arm64e.\n"
          "--native uses the host xxdebug backend.\n", out);
}

static int parse_format(const char *text, xxdebugscript_format *format)
{
    static const char *const names[] = {"auto", "com", "mz", "pe32", "pe64", "elf32", "elf64", "macho32", "macho64",
                                       "hunk", "lx", "ne", "dos-exe", "prg", "macho-i386", "macho-arm", "macho-x64",
                                       "macho-arm64", "macho-arm64e", "cbm-prg", "s19-6800", "s19-6809", "cpm-z80", "cpm-8080", "dex", "apk", "cil"};
    size_t i;
    if (!strcmp(text, "amiga")) text = "hunk";
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (!strcmp(text, names[i])) { *format = (xxdebugscript_format)i; return 1; }
    }
    return 0;
}

static int auto_trace(const xxdebugscript_target *target, const char *path,
                      xxdebugscript_format format, xxdebugscript_launch_flags flags,
                      int argc, const char *const *argv, uint64_t image_base)
{
    xxdebugscript_launch_options options = {0};
    const xxdebugscript_target_ops *ops = target->ops;
    xxdebugscript_status status;
    options.path = path;
    options.format = format;
    options.flags = flags;
    options.argc = argc;
    options.argv = argv;
    options.image_base = image_base;
    status = ops->launch(target->context, &options);
    if (status != XXDEBUGSCRIPT_OK) goto failed;
    for (;;) {
        xxdebugscript_event event;
        status = ops->wait_event(target->context, &event);
        if (status != XXDEBUGSCRIPT_OK) goto failed;
        switch (event.kind) {
            case XXDEBUGSCRIPT_EVENT_OUTPUT:
                if (event.text_size) fwrite(event.text, 1, event.text_size, event.stream == 2 ? stderr : stdout);
                fflush(event.stream == 2 ? stderr : stdout);
                break;
            case XXDEBUGSCRIPT_EVENT_CREATED:
                printf("[created] base=0x%" PRIx64 " entry=0x%" PRIx64 " mode=%u\n",
                       event.image_base, event.entry, event.mode);
                break;
            case XXDEBUGSCRIPT_EVENT_EXCEPTION:
                fprintf(stderr, "[exception] %s at 0x%" PRIx64 "\n", event.text ? event.text : "target fault", event.address);
                ops->terminate(target->context, 1);
                return 1;
            case XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED:
                printf("[input required] address=0x%" PRIx64 "\n",event.address);
                return 2;
            case XXDEBUGSCRIPT_EVENT_EXITED:
                printf("[exited] code=%" PRId64 "\n", event.exit_code);
                return 0;
            default: break;
        }
        status = ops->resume(target->context, 0);
        if (status != XXDEBUGSCRIPT_OK) goto failed;
    }
failed:
    fprintf(stderr, "target operation failed (%d)%s%s\n", status,
            ops->status_string ? ": " : "", ops->status_string ? ops->status_string(status) : "");
    return 1;
}

#if XXDEBUGSCRIPT_WITH_XXEMUL
static FILE *open_telemetry(const char *path)
{
#ifdef _WIN32
    int fd = _open(path, _O_WRONLY | _O_BINARY | _O_CREAT | _O_EXCL, _S_IREAD | _S_IWRITE);
    if (fd < 0) return NULL;
    FILE *stream = _fdopen(fd, "wb");
    if (!stream) _close(fd);
    return stream;
#else
    return fopen(path, "wbx");
#endif
}
#endif

int main(int argc, char **argv)
{
    xxdebugscript_target target = {0};
    xxdebugscript_format format = XXDEBUGSCRIPT_FORMAT_AUTO;
    xxdebugscript_launch_flags flags = 0;
    const char *script_path = NULL;
    const char *telemetry_path = NULL;
    FILE *telemetry = NULL;
    const char *options_text = NULL;
    const char *engine_name = NULL;
    int use_emul = 0, use_native = 0, use_debug_emul = 0, i, result = 1;
    uint64_t image_base = 0;
    const char *native_dlls[16];size_t native_dll_count=0u;
    int activation_context=0;
    xxdebugscript_status status = XXDEBUGSCRIPT_E_UNSUPPORTED;
#if XXDEBUGSCRIPT_WITH_XXEMUL
    xxemul *configured_emulator=NULL;
#endif
#if XXDEBUGSCRIPT_WITH_XXDEBUG
    xxdebug *debugger = NULL;
    const xxdebug_backend *backend = NULL;
#endif
    for (i = 1; i < argc && argv[i][0] == '-'; ++i) {
        if (!strcmp(argv[i], "--help")) { usage(stdout); return 0; }
        if (!strcmp(argv[i], "--emul")) use_emul = 1;
        else if (!strcmp(argv[i], "--debug-emul")) use_debug_emul = 1;
        else if (!strcmp(argv[i], "--native")) use_native = 1;
        else if (!strcmp(argv[i], "--telemetry") && !telemetry_path && i + 1 < argc) telemetry_path = argv[++i];
        else if(!strcmp(argv[i],"--activation-context"))activation_context=1;
        else if(!strcmp(argv[i],"--native-dll")&&i+1<argc){
            if(native_dll_count==16u){fputs("at most16 native DLL names are supported\n",stderr);return 2;}
            native_dlls[native_dll_count++]=argv[++i];
        }
        else if (!strcmp(argv[i], "--image-base") && i + 1 < argc) {
            char *end;
            const char *value = argv[++i];
            unsigned long long parsed;
            errno = 0;
            parsed = strtoull(value, &end, 0);
            if (!*value || *value == '-' || *end || errno == ERANGE) {
                fputs("invalid image base\n", stderr); return 2;
            }
            image_base = (uint64_t)parsed;
        }
        else if (!strcmp(argv[i], "--capture")) flags |= XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT;
        else if (!strcmp(argv[i], "--windows-dep") && i + 1 < argc) {
            const char *mode = argv[++i];
            flags &= ~(XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF | XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON);
            if (!strcmp(mode, "off")) flags |= XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF;
            else if (!strcmp(mode, "on")) flags |= XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON;
            else if (strcmp(mode, "auto")) { fputs("--windows-dep expects auto, off or on\n", stderr); return 2; }
        }
        else if (!strcmp(argv[i], "--format") && i + 1 < argc) {
            if (!parse_format(argv[++i], &format)) { fputs("invalid image format\n", stderr); return 2; }
        } else if (!strcmp(argv[i], "--script") && i + 1 < argc) script_path = argv[++i];
        else if (!strcmp(argv[i], "--options") && i + 1 < argc) options_text = argv[++i];
        else if (!strcmp(argv[i], "--")) { ++i; break; }
        else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
    }
    if (i >= argc || use_emul + use_native + use_debug_emul > 1) { usage(stderr); return 2; }
    if(native_dll_count&&(!use_emul&&!use_debug_emul)){
        fputs("--native-dll requires --emul or --debug-emul\n",stderr);return 2;
    }
    if(native_dll_count&&format!=XXDEBUGSCRIPT_FORMAT_PE32&&format!=XXDEBUGSCRIPT_FORMAT_PE64){
        fputs("--native-dll requires explicit --format pe32 or pe64\n",stderr);return 2;
    }
    if(activation_context&&(!use_emul&&!use_debug_emul)){
        fputs("--activation-context requires --emul or --debug-emul\n",stderr);return 2;
    }
    if(activation_context&&format!=XXDEBUGSCRIPT_FORMAT_PE32&&format!=XXDEBUGSCRIPT_FORMAT_PE64){
        fputs("--activation-context requires explicit --format pe32 or pe64\n",stderr);return 2;
    }
    if (options_text && !script_path) { fputs("--options requires --script\n", stderr); return 2; }
    if (xxdebugscript_format_is_managed(format)) {
        if (use_native || image_base || !XXDEBUGSCRIPT_WITH_XXDEBUG) {
            fputs("Managed formats require xxdebug emulation without image rebasing.\n", stderr);
            return 2;
        }
        use_debug_emul = 1;
    }
    if (telemetry_path && (!XXDEBUGSCRIPT_WITH_XXEMUL || !use_emul || use_debug_emul || !script_path)) {
        fputs("--telemetry requires a direct --emul --script run\n", stderr);
        return 2;
    }
#if XXDEBUGSCRIPT_WITH_XXDEBUG
    if (use_debug_emul) backend = xxdebug_backend_emul();
    else if (!use_emul) backend = xxdebug_backend_native();
    if (use_emul && !XXDEBUGSCRIPT_WITH_XXEMUL) backend = xxdebug_backend_emul();
    if (!backend && !use_native && !XXDEBUGSCRIPT_WITH_XXEMUL) backend = xxdebug_backend_emul();
    if (backend) {
        xxdebug_status debug_status = xxdebug_create(backend, NULL, &debugger);
        if (debug_status != XXDEBUG_OK) { fprintf(stderr, "create: %s\n", xxdebug_status_string(debug_status)); return 1; }
        if(native_dll_count){
            debug_status=xxdebug_set_windows_native_dlls(debugger,native_dlls,native_dll_count);
            if(debug_status!=XXDEBUG_OK){fprintf(stderr,"native DLL policy: %s\n",xxdebug_status_string(debug_status));result=2;goto done;}
        }
        if(activation_context){
            debug_status=xxdebug_set_windows_activation_context(debugger,1);
            if(debug_status!=XXDEBUG_OK){fprintf(stderr,"activation context: %s\n",xxdebug_status_string(debug_status));result=2;goto done;}
        }
        status = xxdebugscript_target_from_xxdebug(&target, debugger);
        engine_name = backend->name;
    }
#endif
#if XXDEBUGSCRIPT_WITH_XXEMUL
    if (!target.ops && !use_native && !use_debug_emul) {
        if(native_dll_count||activation_context){
            xxemul_status emul_status;
            configured_emulator=xxemul_create_image_file_at(format==XXDEBUGSCRIPT_FORMAT_PE32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,argv[i],image_base,&emul_status);
            if(!configured_emulator){fprintf(stderr,"emulator image: %s\n",xxemul_status_string(emul_status));goto done;}
            if(native_dll_count){
                emul_status=xxemul_set_windows_native_dlls(configured_emulator,native_dlls,native_dll_count);
                if(emul_status!=XXEMUL_STATUS_OK){fprintf(stderr,"native DLL policy: %s\n",xxemul_status_string(emul_status));result=2;goto done;}
            }
            if(activation_context){
                emul_status=xxemul_set_windows_activation_context(configured_emulator,1);
                if(emul_status!=XXEMUL_STATUS_OK){fprintf(stderr,"activation context: %s\n",xxemul_status_string(emul_status));result=2;goto done;}
            }
        }
        status = xxdebugscript_target_from_xxemul(&target, configured_emulator);
        engine_name = "xxemul (direct)";
    }
#endif
    if (status != XXDEBUGSCRIPT_OK || !target.ops) {
        fputs("requested engine is not available in this build\n", stderr);
        result = 2;
        goto done;
    }
#if XXDEBUGSCRIPT_WITH_XXEMUL
    if (telemetry_path) {
        telemetry = open_telemetry(telemetry_path);
        if (!telemetry) {
            fprintf(stderr, "cannot create telemetry file: %s\n", strerror(errno));
            goto done;
        }
        if (xxdebugscript_target_set_emul_telemetry(&target, telemetry) != XXDEBUGSCRIPT_OK) {
            fputs("cannot enable emulator telemetry\n", stderr);
            goto done;
        }
    }
#endif
    printf("engine: %s\n", engine_name);
    if (script_path) {
        const char *error = NULL;
        xxdebug_script *script;
#if XXDEBUGSCRIPT_WITH_XXDEBUG
        if (debugger) script = xxdebug_script_new(debugger, argv[i]);
        else
#endif
            script = xxdebug_script_new_target(&target, argv[i]);
        if (!script) { fputs("cannot create scripting environment\n", stderr); goto done; }
        /* The script owns the adapter context after successful binding. */
        target.ops = NULL;
        target.context = NULL;
        xxdebug_script_set_launch(script, format, flags, argc - i, (const char *const *)(argv + i), NULL);
        xxdebug_script_set_image_base(script, image_base);
        if (options_text && !xxdebug_script_set_options(script, options_text, &error)) {
            fprintf(stderr, "script options error: %s\n", error ? error : "unknown");
        } else if (xxdebug_script_run_file(script, script_path, &error)) {
            if (xxdebug_script_stopped(script)) puts("[script done] Target stopped by script.");
            else if (xxdebug_script_exit_code(script) == -1) puts("[script done] No guest exit code.");
            else printf("[script done] exit code %d\n", xxdebug_script_exit_code(script));
            result = 0;
        } else fprintf(stderr, "script error: %s\n", error ? error : "unknown");
        xxdebug_script_free(script);
    } else result = auto_trace(&target, argv[i], format, flags, argc - i, (const char *const *)(argv + i), image_base);
done:
    xxdebugscript_target_dispose(&target);
    if (telemetry) {
        int failed = ferror(telemetry);
        if (fclose(telemetry) || failed) {
            fputs("cannot write telemetry file\n", stderr);
            result = 1;
        }
    }
#if XXDEBUGSCRIPT_WITH_XXEMUL
    /* The direct adapter borrowed this image. Its hooks/context must go first. */
    xxemul_destroy(configured_emulator);
#endif
#if XXDEBUGSCRIPT_WITH_XXDEBUG
    xxdebug_destroy(debugger);
#endif
    return result;
}
