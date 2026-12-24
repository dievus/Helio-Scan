function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

var inspected = {};
var attempts = 0;
var timer = null;

function inspectEngine(name) {
  var module = null;
  try { module = Process.findModuleByName(name); } catch (error) { module = null; }
  if (!module) return false;
  if (inspected[name] !== undefined) return inspected[name] > 0;
  var exports = [];
  try {
    // Frida 17 exposes export enumeration on the module instance. Keep the
    // global call as a fallback for Frida 16.
    exports = module.enumerateExports();
  } catch (error) {
    try { exports = Module.enumerateExports(name); } catch (error2) { exports = []; }
  }
  // Hermes exposes C++ symbols with mangled names and tiny overlapping
  // stubs. Attaching to arbitrary exports crashed the Frida agent and the
  // React Native process on real APKs. Report the engine and its symbol count
  // as inventory instead; JavaScript method tracing is not enabled here and is
  // declared as a limitation rather than faked with unsafe hooks.
  inspected[name] = 0;
  emit("react-native.engine.available", {
    library: name,
    exports: exports.length,
    hooked: 0,
    reason: "Hermes engine detected; mangled C++ symbols are inventory only.",
  });
  return false;
}

function scan() {
  attempts += 1;
  var found = false;
  var names = ["libhermes.so", "libhermes-executor.so", "libjsc.so", "libreactnativejni.so", "libreactnative.so"];
  for (var index = 0; index < names.length; index += 1) {
    try { found = inspectEngine(names[index]) || found; } catch (error) { /* keep trying */ }
  }
  if (found || attempts >= 8) {
    if (timer) { clearInterval(timer); timer = null; }
    if (!found) emit("react-native.engine.available", { library: null, hooked: 0, reason: "No Hermes/JSC engine symbols were found." });
  }
}

scan();
if (!timer && attempts < 8) timer = setInterval(scan, 1000);
