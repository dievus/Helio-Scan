Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var seen = {};

  try {
    var View = Java.use('android.view.View');
    View.setFilterTouchesWhenObscured.implementation = function (enabled) {
      try {
        var name = String(this.getClass().getName());
        if (!seen[name]) {
          seen[name] = true;
          emit('tapjacking.filter', { view: name, enabled: Boolean(enabled) });
        }
      } catch (error) {}
      return this.setFilterTouchesWhenObscured(enabled);
    };
    View.onFilterTouchEventForSecurity.implementation = function (event) {
      try {
        emit('tapjacking.obscured_touch', {
          view: String(this.getClass().getName()),
          flags: Number(event.getFlags()) || 0,
        });
      } catch (error) {}
      return this.onFilterTouchEventForSecurity(event);
    };
  } catch (error) {}

  emit('tapjacking.ready', {});
});
