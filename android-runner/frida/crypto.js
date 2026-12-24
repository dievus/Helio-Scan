Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  try {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.getInstance.overload('java.lang.String').implementation = function (transformation) {
      emit('crypto.Cipher.getInstance', { transformation: String(transformation) });
      return this.getInstance(transformation);
    };
  } catch (error) {}
  try {
    var MessageDigest = Java.use('java.security.MessageDigest');
    MessageDigest.getInstance.overload('java.lang.String').implementation = function (algorithm) {
      emit('crypto.MessageDigest.getInstance', { algorithm: String(algorithm) });
      return this.getInstance(algorithm);
    };
  } catch (error) {}
  try {
    var SecureRandom = Java.use('java.security.SecureRandom');
    SecureRandom.nextBytes.implementation = function (bytes) {
      emit('crypto.SecureRandom.nextBytes', { length: bytes ? bytes.length : 0 });
      return this.nextBytes(bytes);
    };
  } catch (error) {}
  try {
    var KeyStore = Java.use('java.security.KeyStore');
    KeyStore.getInstance.overload('java.lang.String').implementation = function (type) {
      emit('crypto.KeyStore.getInstance', { type: String(type) });
      return this.getInstance(type);
    };
  } catch (error) {}
});
