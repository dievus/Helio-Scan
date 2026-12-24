function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

var reported = {};
var interestingPattern = /(?:^libmono(?:sgen|-2\.0)?\.so$)|xamarin|flutter|dart|hermes|reactnative|react-native|unity|il2cpp|capacitor|cordova|maestro/i;

function moduleName(name) {
  return String(name || "").split("/").pop();
}

function reportModule(name, extra) {
  var short = moduleName(name);
  if (!short || reported[short]) return;
  reported[short] = true;
  var module = null;
  try { module = Process.findModuleByName(short); } catch (error) { module = null; }
  emit("runtime.module", Object.assign({
    name: short,
    path: module ? module.path : null,
    size: module ? module.size : null,
    base: module ? module.base.toString() : null,
  }, extra || {}));
}

function report() {
  try {
    var modules = Process.enumerateModules();
    var interesting = modules.filter((module) => interestingPattern.test(module.name));
    for (var index = 0; index < interesting.length; index += 1) {
      reportModule(interesting[index].name);
    }
    emit("runtime.ready", {
      count: modules.length,
      frameworks: interesting.map((module) => ({
        name: module.name,
        base: module.base.toString(),
        size: module.size,
        path: module.path,
      })),
    });
  } catch (error) {
    emit("runtime.error", { message: String(error) });
  }
}

// Flutter/React Native/Unity load their runtime libraries after the process
// starts. Enumerating once at script load only sees system libraries, so poll
// a few times and also observe native library loads.
try {
  var dlopen = Module.findExportByName(null, "android_dlopen_ext");
  if (!dlopen) dlopen = Module.findExportByName(null, "dlopen");
  if (dlopen) {
    Interceptor.attach(dlopen, {
      onEnter(args) {
        try {
          var path = args[0].readCString();
          var shortName = moduleName(path);
          // Match the library basename, not the full path: an app package name
          // can contain "flutter" and make unrelated files look like runtimes.
          if (shortName && /\.so$/i.test(shortName) && interestingPattern.test(shortName)) {
            reportModule(shortName, { source: "dlopen" });
          }
        } catch (error) { /* path not readable */ }
      },
    });
  }
} catch (error) { /* dlopen hook is optional */ }

report();
[1000, 3000, 6000, 9000].forEach(function (delay) {
  setTimeout(report, delay);
});
