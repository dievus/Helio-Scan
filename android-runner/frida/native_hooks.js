Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }

  // Hook Runtime.loadLibrary0/load0, not System.loadLibrary/load. The latter
  // are caller-sensitive: replacing them changes the classloader namespace
  // used to resolve the library and makes app libraries fail to load.
  try {
    var Runtime = Java.use('java.lang.Runtime');
    var loadLibrary0 = Runtime.loadLibrary0.overload('java.lang.Class', 'java.lang.String');
    loadLibrary0.implementation = function (fromClass, name) {
      emit('native.java.loadLibrary', { name: String(name).slice(0, 300) });
      return loadLibrary0.call(this, fromClass, name);
    };
    var load0 = Runtime.load0.overload('java.lang.Class', 'java.lang.String');
    load0.implementation = function (fromClass, path) {
      emit('native.java.load', { path: String(path).slice(0, 500) });
      return load0.call(this, fromClass, path);
    };
  } catch (error) {}

  // android_dlopen_ext is the framework entry point used by libnativeloader
  // for app libraries. Do not also hook bare dlopen: on ARM-translated
  // processes it is called from the native bridge and interposing on it
  // crashes the app with SIGSEGV during library loading.
  try {
    var androidDlopen = Module.findExportByName(null, 'android_dlopen_ext');
    if (androidDlopen) {
      Interceptor.attach(androidDlopen, {
        onEnter: function (args) {
          try {
            emit('native.android_dlopen_ext', { path: String(args[0].readUtf8String() || '').slice(0, 500) });
          } catch (error) {}
        },
      });
    }
  } catch (error) {}

  try {
    var libart = Process.findModuleByName('libart.so') || Process.findModuleByName('libartd.so');
    if (libart) {
      var symbols = libart.enumerateSymbols();
      for (var index = 0; index < symbols.length; index += 1) {
        var symbol = symbols[index];
        if (!/RegisterNatives/.test(symbol.name)) continue;
        Interceptor.attach(symbol.address, {
          onEnter: function (args) {
            try {
              var count = args[3].toInt32();
              emit('native.registerNatives', { count: count });
            } catch (error) {}
          },
        });
        break;
      }
    }
  } catch (error) {}

  try {
    var SSL_CTX_set_verify = Module.findExportByName(null, 'SSL_CTX_set_verify');
    if (SSL_CTX_set_verify) {
      Interceptor.attach(SSL_CTX_set_verify, {
        onEnter: function (args) {
          try { emit('native.ssl.verifyMode', { mode: args[1].toInt32() }); } catch (error) {}
        },
      });
    }
  } catch (error) {}

  emit('native.ready', {});
});
