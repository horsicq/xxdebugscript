# API breakpoints and hooks

These operations work on stopped Windows x86/x64 targets through xxdebug
and direct xxemul. Resolve functions after process creation, once the DLL is
loaded. They read the guest PEB and PE exports; they never load a host DLL.

```javascript
function init() {
    DEBUGGER.create(function () {
        DEBUGGER.setEntryPointBreakpoint(function () {
            var id = DEBUGGER.setApiBreakpoint("user32.dll!FindWindowA", function () {
                DEBUGGER.log("FindWindowA entered");
                DEBUGGER.removeApiBreakpoint(id);
            });
        });
    });
}
```

`resolveApi("module!Export")` returns its current address, or `null` for a
missing module/export. DLL names ignore ASCII case and accept an omitted
`.dll`; exports retain case. Export ordinals (`module!#123`) and bounded
forwarded exports are supported. Malformed guest tables and unsupported
targets throw. API-set aliases require an actual matching loaded module;
the resolver does not synthesize an API-set schema. No breakpoint remains
pending for a DLL loaded later; call the resolver again after it is loaded.

`setApiBreakpoint(name, callback[, shots])` returns a breakpoint ID.
The callback takes no arguments, as with `setBreakpoint`. `shots` defaults
to zero (unlimited), and one makes a one-shot breakpoint. The callback runs
synchronously at API entry, before the API body; normal script execution
continues afterwards. Use `DEBUGGER.stop()` to end the session.

`hookApi(name, argumentCount, callback[, convention])` returns a breakpoint
ID. Its callback receives `{name, address, returnAddress, args}`:

```javascript
var hook = DEBUGGER.hookApi("user32!FindWindowA", 2, function (call) {
    DEBUGGER.log("class pointer: " + hex(call.args[0]));
    if (!call.args[1]) return 0; // Explicitly skip this call and return NULL.
    // Returning undefined lets the original API execute.
});
// Later, while stopped:
DEBUGGER.removeApiHook(hook);
```

The declared argument count must match the API, and is limited to `0x40`.
Hooks support scalar integer/pointer arguments and EAX/RAX returns; floating
point, vector and aggregate calling conventions are not modeled by this helper.
The default `"winapi"` uses x86 stdcall or the Microsoft x64 ABI. Use
`"cdecl"` for a caller-cleaned x86 function (x64 has the same ABI for both).
Arguments come from the original entry frame, including x64 register and
stack arguments. Changing the `args` array alone does not write guest state.
Unsigned values above JavaScript's exact integer limit are hexadecimal
strings. Return values must be exact numbers in `[-0x1fffffffffffff,
0x1fffffffffffff]`, fitting EAX on x86. Any other return type throws.
An explicit return restores the original caller PC/SP with ABI-correct
cleanup, sets EAX/RAX, and preserves the remaining current registers.
Callback exceptions fail the script and terminate the target before resume.
The `hex()` formatter accepts these exact hexadecimal strings and exact
numeric integers; it rejects fractional, nonfinite or inexact numeric inputs.

`removeApiHook(id)`, `removeApiBreakpoint(id)` and `removeBreakpoint(id)`
remove the registration and return `true`, or `false` if it was not found
or could not be removed. Self-removal inside a callback is supported.
Removal IDs must be actual numbers in `1..0xffffffff`; invalid types,
fractions and values outside that range return `false` without changing hooks.
Register one callback per API address; remove it before replacing it.
An API hook changes program behavior only when its callback explicitly
returns a number. This does not automatically alter PEB flags, timing,
exceptions, or checks performed without an API call.

`example_FindWindow_hooks.ds` provides a bounded example for both ANSI and wide
calls. Its options are `ENABLED=false; ACTION=observe;
WINDOW_CLASS=OLLYDBG; ONCE=false;`. With `ENABLED=true; ACTION=hide`, it
returns NULL only for that class and a NULL title. Other calls execute
normally. `ONCE=true` removes each registration after its first hit.
It tries currently loaded modules at process creation and retries missing
entries once at the main image entry point. DLLs loaded later still require
explicit installation. An entry-point retry does not observe earlier TLS calls
on a native target whose DLL was unavailable at process creation.

The abstract target interface is ABI 6. Recompile custom targets and
clients; the optional appended `resolve_symbol` operation is needed for
these name-based operations. Existing address breakpoints still work with
targets that leave that operation NULL.
