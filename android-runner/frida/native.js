Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  // Do not hook System.loadLibrary: it resolves the caller class with
  // Reflection.getCallerClass(), so the hook changes the classloader used to
  // find the library and causes UnsatisfiedLinkError for app/framework libs.
  // Runtime.loadLibrary0 receives that class explicitly.
  try {
    var Runtime = Java.use('java.lang.Runtime');
    var loadLibrary0 = Runtime.loadLibrary0.overload('java.lang.Class', 'java.lang.String');
    loadLibrary0.implementation = function (fromClass, name) {
      emit('native.loadLibrary', { name: String(name) });
      return loadLibrary0.call(this, fromClass, name);
    };
  } catch (error) {}
  function commandText(value) {
    try {
      if (value && typeof value !== 'string' && value.length !== undefined) {
        var parts = [];
        for (var index = 0; index < value.length; index += 1) parts.push(String(value[index]));
        return parts.join(' ');
      }
    } catch (error) { /* fall through */ }
    return String(value || '');
  }
  try {
    var Runtime = Java.use('java.lang.Runtime');
    // exec(String), exec(String[]), exec(String[], String[], File) all matter:
    // apps that build an argv array were invisible when only exec(String) was
    // hooked.
    Runtime.exec.overloads.forEach(function (overload) {
      if (!overload.argumentTypes.length) return;
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        emit('native.Runtime.exec', { command: commandText(args[0]).slice(0, 500) });
        return overload.call(this, ...args);
      };
    });
  } catch (error) {}
  try {
    var ProcessBuilder = Java.use('java.lang.ProcessBuilder');
    ProcessBuilder.$init.overloads.forEach(function (overload) {
      if (!overload.argumentTypes.length) return;
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        emit('native.ProcessBuilder', { command: commandText(args[0]).slice(0, 500) });
        return overload.call(this, ...args);
      };
    });
  } catch (error) {}
  try {
    var DexClassLoader = Java.use('dalvik.system.DexClassLoader');
    DexClassLoader.$init.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.ClassLoader').implementation = function (dexPath, optimizedDirectory, librarySearchPath, parent) {
      emit('native.DexClassLoader', { dexPath: String(dexPath).slice(0, 500) });
      return this.$init(dexPath, optimizedDirectory, librarySearchPath, parent);
    };
  } catch (error) {}
});
