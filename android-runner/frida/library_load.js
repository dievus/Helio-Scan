Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var riskyPath = /\/sdcard\/|\/storage\/emulated|\/data\/local\/tmp|\/cache\/|\/tmp\/|^\/data\/user\/0\/.*\/cache/i;

  function report(kind, path, extra) {
    var value = String(path || '');
    emit('library.load', Object.assign({
      kind: kind,
      path: value.slice(0, 500),
      suspicious: riskyPath.test(value),
    }, extra || {}));
  }

  // Hook Runtime.loadLibrary0/load0 instead of System.loadLibrary/load.
  // System.load resolves the caller class with Reflection.getCallerClass();
  // replacing it makes the framework see Frida's caller and breaks the
  // classloader namespace, so app libraries fail with UnsatisfiedLinkError.
  // Runtime.loadLibrary0 takes the caller Class explicitly.
  try {
    var Runtime = Java.use('java.lang.Runtime');
    var loadLibrary0 = Runtime.loadLibrary0.overload('java.lang.Class', 'java.lang.String');
    loadLibrary0.implementation = function (fromClass, name) {
      report('System.loadLibrary', name);
      return loadLibrary0.call(this, fromClass, name);
    };
    var load0 = Runtime.load0.overload('java.lang.Class', 'java.lang.String');
    load0.implementation = function (fromClass, path) {
      report('System.load', path);
      return load0.call(this, fromClass, path);
    };
  } catch (error) {}

  [
    ['dalvik.system.DexClassLoader', '$init', ['java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.ClassLoader']],
    ['dalvik.system.PathClassLoader', '$init', ['java.lang.String', 'java.lang.ClassLoader']],
    ['dalvik.system.InMemoryDexClassLoader', '$init', ['java.nio.ByteBuffer', 'java.lang.ClassLoader']],
  ].forEach(function (entry) {
    try {
      var Cls = Java.use(entry[0]);
      var ctor = Cls[entry[1]];
      ctor.overload.apply(ctor, entry[2]).implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var path = args.length ? String(args[0]) : '';
        report(entry[0], path);
        return ctor.overload.apply(ctor, entry[2]).call(this, ...args);
      };
    } catch (error) {}
  });

  emit('library.ready', {});
});
