function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

// React Native classes must not be resolved before SoLoader.init(). Loading
// CatalystInstanceImpl at spawn time triggers its static initializer and can
// crash the app with "SoLoader.init() not yet called" / NoClassDefFoundError.
// Wait for the app to initialize, then hook the bridge context.
var available = false;
var catalystHooked = false;
var attempts = 0;
var timer = null;

function hookCatalyst() {
  if (catalystHooked) return;
  try {
    var Catalyst = Java.use("com.facebook.react.bridge.CatalystInstanceImpl");
    Catalyst.callFunction.overloads.forEach(function (overload) {
      if (overload.implementation) return;
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        emit("react-native.bridge.callFunction", {
          module: String(args[0] || ""),
          method: String(args[1] || ""),
          argument_count: Math.max(0, args.length - 2),
        });
        return overload.call(this, ...args);
      };
    });
    catalystHooked = true;
    emit("react-native.bridge.available", { catalyst: true });
  } catch (error) { /* SoLoader may still be initializing; retry */ }
}

function scan() {
  attempts += 1;
  Java.perform(function () {
    try {
      var ReactContext = Java.use("com.facebook.react.bridge.ReactContext");
      available = true;
      try {
        ReactContext.getJSModule.overloads.forEach(function (overload) {
          if (overload.implementation) return;
          overload.implementation = function () {
            var args = Array.prototype.slice.call(arguments);
            emit("react-native.bridge.getJSModule", { module: args.length ? String(args[0]) : null });
            return overload.call(this, ...args);
          };
        });
      } catch (error) { /* optional */ }
      // Only touch CatalystInstanceImpl after the app has initialized; doing
      // it at spawn caused NoClassDefFoundError before SoLoader.init().
      if (attempts >= 2) hookCatalyst();
    } catch (error) { /* not initialized yet */ }
  });
  if ((available && attempts >= 3) || attempts >= 10) {
    if (timer) { clearInterval(timer); timer = null; }
    emit("react-native.adapter.available", { available: available });
  }
}

scan();
if (!timer && attempts < 10) timer = setInterval(scan, 1000);
