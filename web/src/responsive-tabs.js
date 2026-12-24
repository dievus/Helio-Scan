// Decide whether a one-row tab strip fits inside its container. Callers switch
// to the section picker instead of introducing a horizontal scrollbar.
export function tabsNeedCollapse({ contentWidth = 0, containerWidth = 0, horizontalPadding = 0, tolerance = 1 } = {}) {
  const content = Number(contentWidth);
  const available = Math.max(0, (Number(containerWidth) || 0) - (Number(horizontalPadding) || 0));
  if (!Number.isFinite(content) || content <= 0) return false;
  return content > available + Math.max(0, Number(tolerance) || 0);
}
