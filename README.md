# xxdebugscript

`xxdebugscript` runs small JavaScript-style C11 scripts against either
`xxdebug` or `xxemul`. Scripts can inspect a target, control execution, and
write raw or rebuilt files.

## Build

Keep the build outside the source checkout:

```sh
cmake -S . -B /path/to/xxdebugscript-build
cmake --build /path/to/xxdebugscript-build --parallel
ctest --test-dir /path/to/xxdebugscript-build --output-on-failure
```

The standalone build enables the command-line tool and tests. When this
project is added to another CMake build, those options default to off.

Useful options are:

- `XXDEBUGSCRIPT_WITH_XXDEBUG` and `XXDEBUGSCRIPT_WITH_XXEMUL` select adapters.
- `XXDEBUGSCRIPT_BUILD_TOOLS` builds `xxdebug-script`.
- `XXDEBUGSCRIPT_BUILD_TESTS` enables the test suite.
- `XXDEBUGSCRIPT_INSTALL` enables install rules.
- `XXDEBUGSCRIPT_*_SOURCE_DIR` options point to sibling `xxdebug`, `xxemul`,
  and `xxfclib` checkouts.

## CMake and C API

Link `xxdebugscript::xxdebugscript` and include the common target header.
Use the adapter header when constructing a script from `xxdebug` or `xxemul`.

```cmake
target_link_libraries(my_app PRIVATE xxdebugscript::xxdebugscript)
```

```c
#include <xxdebugscript/xxdebugscript_xxemul.h>

xxdebug_script *script = xxdebug_script_new_emul(NULL, target_path);
if (script) {
    const char *error = NULL;
    int ok = xxdebug_script_run_file(script, script_path, &error);
    xxdebug_script_free(script);
}
```

The generic entry points are `xxdebug_script_new_target`,
`xxdebug_script_run`, and `xxdebug_script_run_file`. A borrowed debugger or
emulator must remain alive until its script is freed. Do not use an engine
concurrently with its script.

## Scripts

Scripts normally define `getScriptInfo`, `getDescription`,
`getDefaultOptions`, and `init`. `init` configures the target and starts the
workflow. `DEBUGGER.getOption(name)` reads a typed option supplied by the
caller. `DEBUGGER.create(callback)` resumes execution through the callback.

Run a script with:

```text
xxdebug-script --emul --script FILE TARGET [args]
xxdebug-script --emul --options 'NAME=value; OTHER=false;' --script FILE TARGET
```

The [debugscripts](debugscripts/) directory groups scripts by executable format.
See [sample documentation](docs/samples/README.md) for examples and the
[scripting reference](docs/SCRIPTING.md) for the language and target API.
