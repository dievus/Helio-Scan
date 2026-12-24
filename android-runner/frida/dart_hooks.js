// Hook the Dart VM entry points exported by Flutter/Dart libraries when the
// symbols are present. Release AOT builds often strip them; in that case the
// adapter reports the limitation instead of claiming the Dart path was tested.
// The libraries load after process start, so keep scanning briefly instead of
// sampling only at script load.
function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

var hookedLibraries = {};
var attempts = 0;
var timer = null;

function hookDartLibrary(name) {
  var module = null;
  try { module = Process.findModuleByName(name); } catch (error) { module = null; }
  if (!module) return false;
  if (hookedLibraries[name]) return hookedLibraries[name] > 0;
  var exports = [];
  try {
    // Frida 17 exposes export enumeration on the module instance. Keep the
    // global call as a fallback for Frida 16.
    exports = module.enumerateExports();
  } catch (error) {
    try { exports = Module.enumerateExports(name); } catch (error2) { exports = []; }
  }
  var interesting = exports.filter((entry) => /^Dart_(?:Invoke|GetField|SetField|New|Allocate|Enter|Exit|InvokeClosure)/i.test(entry.name));
  var hooked = 0;
  for (var index = 0; index < interesting.length; index += 1) {
    var entry = interesting[index];
    try {
      Interceptor.attach(entry.address, {
        onEnter(args) {
          emit("dart.method.invoke", { library: name, symbol: entry.name, args: args.length });
        },
      });
      hooked += 1;
    } catch (error) { /* symbol may be unreadable */ }
  }
  hookedLibraries[name] = hooked;
  emit("dart.adapter.available", { library: name, exports: exports.length, hooked: hooked });
  return hooked > 0;
}

function scan() {
  attempts += 1;
  var found = false;
  var names = ["libflutter.so", "libapp.so", "libdart.so"];
  for (var index = 0; index < names.length; index += 1) {
    try { found = hookDartLibrary(names[index]) || found; } catch (error) { /* keep trying */ }
  }
  if (found || attempts >= 8) {
    if (timer) { clearInterval(timer); timer = null; }
    if (!found) emit("dart.adapter.available", { library: null, hooked: 0, reason: "No Dart entry-point symbols were found." });
  }
}

scan();
if (!timer && attempts < 8) timer = setInterval(scan, 1000);
