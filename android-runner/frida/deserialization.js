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
  function hookMethod(className, methodName, label) {
    try {
      var Target = Java.use(className);
      var overloads = Target[methodName].overloads;
      for (var index = 0; index < overloads.length; index += 1) {
        (function (overload) {
          overload.implementation = function () {
            try {
              emit('deserialization.read', {
                sink: label,
                class: className,
                method: methodName,
                args: preview(Array.prototype.map.call(arguments, function (value) { return String(value); }).join(', ')),
              });
            } catch (error) {}
            return overload.apply(this, arguments);
          };
        })(overloads[index]);
      }
      return true;
    } catch (error) {
      return false;
    }
  }

  hookMethod('java.io.ObjectInputStream', 'readObject', 'ObjectInputStream.readObject');
  hookMethod('java.io.ObjectInputStream', 'readUnshared', 'ObjectInputStream.readUnshared');
  hookMethod('java.beans.XMLDecoder', 'readObject', 'XMLDecoder.readObject');
  hookMethod('com.google.gson.Gson', 'fromJson', 'Gson.fromJson');
  hookMethod('com.fasterxml.jackson.databind.ObjectMapper', 'readValue', 'Jackson.readValue');
  hookMethod('org.yaml.snakeyaml.Yaml', 'load', 'SnakeYAML.load');
  hookMethod('org.yaml.snakeyaml.Yaml', 'loadAs', 'SnakeYAML.loadAs');

  emit('deserialization.ready', {});
});
