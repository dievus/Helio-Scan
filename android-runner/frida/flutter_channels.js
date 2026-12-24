function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

// Flutter platform channels are the observable boundary between Dart and the
// Java embedding layer. R8 renames io.flutter.plugin.common.MethodChannel in
// many release builds, so the stable FlutterJNI bridge is the primary hook;
// MethodChannel is a best-effort extra when the class keeps its name.
var methodChannelHooked = false;
var jniHooked = false;
var attempts = 0;
var timer = null;

function hookMethodChannel() {
  try {
    var MethodChannel = Java.use("io.flutter.plugin.common.MethodChannel");
    MethodChannel.invokeMethod.overloads.forEach(function (overload) {
      try {
        overload.implementation = function () {
          var args = Array.prototype.slice.call(arguments);
          emit("flutter.channel.invoke", {
            method: String(args[0] || ""),
            argument: args.length > 1 ? String(args[1]) : null,
            channel: String(this.name && this.name.value ? this.name.value : ""),
            source: "MethodChannel",
          });
          return overload.call(this, ...args);
        };
      } catch (error) { /* overload may not be hookable */ }
    });
    methodChannelHooked = true;
    emit("flutter.codec.available", { name: "MethodChannel" });
  } catch (error) { /* obfuscated or not loaded yet */ }
}

function hookJni() {
  try {
    var FlutterJNI = Java.use("io.flutter.embedding.engine.FlutterJNI");
    ["dispatchPlatformMessage", "handlePlatformMessage"].forEach(function (methodName) {
      try {
        FlutterJNI[methodName].overloads.forEach(function (overload) {
          if (!overload.argumentTypes.length) return;
          overload.implementation = function () {
            var args = Array.prototype.slice.call(arguments);
            try {
              emit("flutter.channel.invoke", {
                channel: String(args[0] || ""),
                direction: methodName === "dispatchPlatformMessage" ? "dart-to-platform" : "platform-to-dart",
                argument_bytes: args.length > 1 && args[1] ? Number(args[1].remaining ? args[1].remaining() : 0) : 0,
                source: "FlutterJNI",
              });
            } catch (error) { /* best effort */ }
            return overload.call(this, ...args);
          };
        });
        jniHooked = true;
      } catch (error) { /* overload not present */ }
    });
  } catch (error) { /* not a Flutter app or class not loaded yet */ }
}

function scan() {
  attempts += 1;
  if (!methodChannelHooked) hookMethodChannel();
  if (!jniHooked) hookJni();
  if ((methodChannelHooked && jniHooked) || attempts >= 8) {
    if (timer) { clearInterval(timer); timer = null; }
    emit("flutter.channel.available", {
      hooked: methodChannelHooked || jniHooked,
      method_channel: methodChannelHooked,
      flutter_jni: jniHooked,
    });
  }
}

scan();
if (!timer && attempts < 8) timer = setInterval(scan, 1000);
