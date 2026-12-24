function emit(type, extra) {
  send(Object.assign({ type: type }, extra || {}));
}

var modulePattern = /libssl|libcrypto|boringssl|conscrypt|flutter|monochrome|libnative|libgoat|libapp/i;

function findSymbol(symbol) {
  var found = null;
  Process.enumerateModules().forEach(function (module) {
    if (found) return;
    if (!modulePattern.test(module.name)) return;
    found = Module.findExportByName(module.name, symbol);
  });
  if (!found) found = Module.findExportByName(null, symbol);
  return found;
}

function replaceNoop(symbol, argTypes) {
  var address = findSymbol(symbol);
  if (!address) return;
  try {
    Interceptor.replace(address, new NativeCallback(function () {
      emit('native.' + symbol);
    }, 'void', argTypes));
  } catch (error) {}
}

function forceReturn(symbol, returnValue) {
  var address = findSymbol(symbol);
  if (!address) return;
  try {
    Interceptor.attach(address, {
      onLeave: function (retval) {
        emit('native.' + symbol);
        retval.replace(ptr(returnValue));
      }
    });
  } catch (error) {}
}

// BoringSSL / OpenSSL verification setters. No-op them so the app cannot
// install its own certificate verification callback.
replaceNoop('SSL_CTX_set_custom_verify', ['pointer', 'int', 'pointer']);
replaceNoop('SSL_CTX_set_verify', ['pointer', 'int', 'pointer']);
replaceNoop('SSL_CTX_set_cert_verify_callback', ['pointer', 'pointer', 'pointer']);

// Force the verification result to success if a callback still runs.
forceReturn('SSL_get_verify_result', 0);
forceReturn('X509_verify_cert', 1);
