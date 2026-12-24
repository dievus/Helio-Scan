function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

// Unity IL2CPP exposes runtime entry points such as il2cpp_runtime_invoke.
// The library may load after process start, so scan briefly instead of
// sampling once. Resolving managed method names requires additional metadata
// that is unavailable in stripped builds; report that as a limit.
var hookedLibraries = {};
var attempts = 0;
var timer = null;

function inspectLibrary(name) {
  var module = null;
  try { module = Process.findModuleByName(name); } catch (error) { module = null; }
  if (!module) return false;
  if (hookedLibraries[name] !== undefined) return hookedLibraries[name] > 0;
  var exports = [];
  try {
    // Frida 17 exposes export enumeration on the module instance. Keep the
    // global call as a fallback for Frida 16.
    exports = module.enumerateExports();
  } catch (error) {
    try { exports = Module.enumerateExports(name); } catch (error2) { exports = []; }
  }
  var symbols = exports.filter((entry) => /^il2cpp_(?:runtime_invoke|class_from_name|method_get_name|domain_get|thread_attach|field_get|field_set)/i.test(entry.name));
  var hooked = 0;
  for (var index = 0; index < symbols.length && index < 24; index += 1) {
    var entry = symbols[index];
    try {
      Interceptor.attach(entry.address, {
        onEnter() { emit("unity.il2cpp.invoke", { library: name, symbol: entry.name }); },
      });
      hooked += 1;
    } catch (error) { /* symbol may be unreadable */ }
  }
  hookedLibraries[name] = hooked;
  emit("unity.il2cpp.available", { library: name, exports: exports.length, hooked: hooked });
  return hooked > 0;
}

function scan() {
  attempts += 1;
  var found = false;
  var names = ["libil2cpp.so", "libunity.so"];
  for (var index = 0; index < names.length; index += 1) {
    try { found = inspectLibrary(names[index]) || found; } catch (error) { /* keep trying */ }
  }
  if (found || attempts >= 8) {
    if (timer) { clearInterval(timer); timer = null; }
    if (!found) emit("unity.il2cpp.available", { library: null, hooked: 0, reason: "No IL2CPP/Unity runtime was loaded." });
  }
}

scan();
if (!timer && attempts < 8) timer = setInterval(scan, 1000);
