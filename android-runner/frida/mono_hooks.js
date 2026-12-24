function emit(type, data) {
  send(Object.assign({ type: type }, data || {}));
}

function monoModule() {
  return Process.findModuleByName("libmonosgen-2.0.so")
    || Process.findModuleByName("libmono.so")
    || Process.findModuleByName("libmono-native.so");
}

function exportOf(module, name) {
  return module ? Module.findExportByName(module.name, name) : null;
}

try {
  const mono = monoModule();
  if (!mono) {
    emit("mono.absent", {});
  } else {
    const methodName = exportOf(mono, "mono_method_get_name");
    const methodClass = exportOf(mono, "mono_method_get_class");
    const className = exportOf(mono, "mono_class_get_name");
    const classNamespace = exportOf(mono, "mono_class_get_namespace");
    const invoke = exportOf(mono, "mono_runtime_invoke");
    const methodNameFn = methodName ? new NativeFunction(methodName, "pointer", ["pointer"]) : null;
    const methodClassFn = methodClass ? new NativeFunction(methodClass, "pointer", ["pointer"]) : null;
    const classNameFn = className ? new NativeFunction(className, "pointer", ["pointer"]) : null;
    const namespaceFn = classNamespace ? new NativeFunction(classNamespace, "pointer", ["pointer"]) : null;
    emit("mono.ready", { module: mono.name, invoke_hooked: Boolean(invoke) });
    if (invoke) {
      Interceptor.attach(invoke, {
        onEnter(args) {
          try {
            const method = args[0];
            const klass = methodClassFn ? methodClassFn(method) : null;
            const name = methodNameFn ? methodNameFn(method) : null;
            const cls = klass && classNameFn ? classNameFn(klass) : null;
            const ns = klass && namespaceFn ? namespaceFn(klass) : null;
            emit("mono.invoke", {
              name: name ? name.readUtf8String() : null,
              namespace: ns ? ns.readUtf8String() : null,
              className: cls ? cls.readUtf8String() : null,
            });
          } catch (error) {
            emit("mono.error", { message: String(error) });
          }
        },
      });
    }
  }
} catch (error) {
  emit("mono.error", { message: String(error) });
}
