Java.perform(function () {
  function emit(type, data) {
    send(Object.assign({ type: type }, data || {}));
  }
  var FLAG_SECURE = 0x00002000;
  var sensitiveActivity = /login|auth|account|profile|payment|checkout|wallet|document|secret|password|settings|admin|token|scan|vault/i;

  try {
    var Window = Java.use('android.view.Window');
    Window.setFlags.implementation = function (flags, mask) {
      try {
        var activity = null;
        try { activity = this.getDecorView().getContext(); } catch (error) {}
        var name = activity && activity.getClass ? String(activity.getClass().getName()) : 'unknown';
        if (sensitiveActivity.test(name)) {
          emit('screenshot.flag', {
            activity: name,
            secure: (Number(flags) & FLAG_SECURE) !== 0,
            flags: Number(flags) || 0,
          });
        }
      } catch (error) {}
      return this.setFlags(flags, mask);
    };
    Window.addFlags.implementation = function (flags) {
      try {
        var activity = null;
        try { activity = this.getDecorView().getContext(); } catch (error) {}
        var name = activity && activity.getClass ? String(activity.getClass().getName()) : 'unknown';
        if (sensitiveActivity.test(name)) {
          emit('screenshot.flag', {
            activity: name,
            secure: (Number(flags) & FLAG_SECURE) !== 0,
            flags: Number(flags) || 0,
          });
        }
      } catch (error) {}
      return this.addFlags(flags);
    };
  } catch (error) {}

  try {
    // Hook the launch dispatcher, not Activity.onCreate itself: every activity
    // overrides onCreate, so a hook on the base class never runs for app
    // activities.
    var Instrumentation = Java.use('android.app.Instrumentation');
    var callActivityOnCreate = Instrumentation.callActivityOnCreate.overload('android.app.Activity', 'android.os.Bundle');
    callActivityOnCreate.implementation = function (activity, savedInstanceState) {
      var result = callActivityOnCreate.call(this, activity, savedInstanceState);
      try {
        var name = String(activity.getClass().getName());
        if (sensitiveActivity.test(name)) {
          var secure = (Number(activity.getWindow().getAttributes().flags) & FLAG_SECURE) !== 0;
          emit('screenshot.activity', { activity: name, secure: secure });
        }
      } catch (error) {}
      return result;
    };
  } catch (error) {}
  try {
    var Activity = Java.use('android.app.Activity');
    Activity.onCreate.implementation = function (savedInstanceState) {
      var result = this.onCreate(savedInstanceState);
      try {
        var name = String(this.getClass().getName());
        if (sensitiveActivity.test(name)) {
          var secure = (Number(this.getWindow().getAttributes().flags) & FLAG_SECURE) !== 0;
          emit('screenshot.activity', { activity: name, secure: secure });
        }
      } catch (error) {}
      return result;
    };
  } catch (error) {}

  emit('screenshot.ready', {});
});
