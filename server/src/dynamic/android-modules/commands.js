/**
 * Scope runner command history to the module that produced it.
 *
 * The runner records progress globally for the active review. When the API
 * merges that progress into per-module results, a command from another module
 * must never appear in this module's check log. Generic commands without a
 * module prefix are kept.
 */
export function filterModuleCommands(moduleId, commands = [], moduleIds = []) {
  const known = moduleIds instanceof Set ? moduleIds : new Set((moduleIds || []).map(String));
  const own = String(moduleId || "");
  return (Array.isArray(commands) ? commands : []).filter((command) => {
    const prefix = String(command?.id || "").split(":")[0];
    if (!prefix) return true;
    if (!known.has(prefix)) return true;
    return prefix === own || own.startsWith(`${prefix}:`);
  });
}
