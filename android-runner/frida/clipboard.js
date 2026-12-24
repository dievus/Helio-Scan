Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  function preview(value) {
    var text = String(value || '');
    if (!text) return '';
    if (text.length <= 120) return text;
    return text.slice(0, 117) + '...';
  }
  function sensitive(text) {
    return /password|passwd|pwd|token|secret|api[_-]?key|otp|pin|session|cookie|authorization/i.test(String(text || ''));
  }
  function readClip(clip) {
    try {
      if (!clip || clip.getItemCount() === 0) return '';
      return String(clip.getItemAt(0).getText() || clip.getItemAt(0).getHtmlText() || '');
    } catch (error) {
      return '';
    }
  }

  try {
    var ClipboardManager = Java.use('android.content.ClipboardManager');
    // setPrimaryClip has one- and two-argument overloads on different API
    // levels. Assigning a single implementation to the method makes Frida
    // throw "argument types do not match" on the other overload, which made a
    // successful clipboard write look like a failed module.
    ClipboardManager.setPrimaryClip.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        try {
          var text = readClip(args[0]);
          emit('clipboard.write', {
            text: preview(text),
            sensitive: sensitive(text),
            description: args.length > 1 ? String(args[1] || '') : '',
          });
        } catch (error) {}
        return overload.call(this, ...args);
      };
    });
    ClipboardManager.getPrimaryClip.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var clip = overload.call(this);
        try {
          var text = readClip(clip);
          emit('clipboard.read', { text: preview(text), sensitive: sensitive(text) });
        } catch (error) {}
        return clip;
      };
    });
  } catch (error) {}

  try {
    var ClipData = Java.use('android.content.ClipData');
    ClipData.newPlainText.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        try {
          emit('clipboard.write', {
            text: preview(args[1]),
            sensitive: sensitive(args[1]),
            description: String(args[0] || ''),
          });
        } catch (error) {}
        return overload.call(ClipData, ...args);
      };
    });
  } catch (error) {}

  emit('clipboard.ready', {});
});
