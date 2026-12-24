const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export function normalizeTimezone(value, fallback = "UTC") {
  const candidate = String(value || "").trim() || fallback;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: candidate }).format(new Date());
    return candidate;
  } catch {
    return fallback;
  }
}

function parseTime(value) {
  const match = String(value || "").match(/^([01]\d|2[0-3]):([0-5]\d)$/);
  if (!match) return { hour: 2, minute: 0 };
  return { hour: Number(match[1]), minute: Number(match[2]) };
}

export function normalizeDays(value) {
  const days = (Array.isArray(value) ? value : [])
    .map((item) => Number(item))
    .filter((item) => Number.isInteger(item) && item >= 0 && item <= 6);
  return [...new Set(days)].sort((a, b) => a - b);
}

export function nextRunAt(schedule, from = Date.now()) {
  const cadence = ["daily", "weekly"].includes(schedule?.cadence) ? schedule.cadence : "interval";
  if (cadence === "interval") {
    const minutes = Math.min(10080, Math.max(5, Number(schedule?.interval_minutes) || 60));
    return new Date(from + minutes * 60000).toISOString();
  }
  const timezone = normalizeTimezone(schedule?.timezone);
  const { hour, minute } = parseTime(schedule?.time_of_day);
  const days = cadence === "weekly" ? normalizeDays(schedule?.days_of_week) : [0, 1, 2, 3, 4, 5, 6];
  const allowed = new Set(days.length ? days : [0, 1, 2, 3, 4, 5, 6]);
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone: timezone,
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  let candidate = Math.ceil(from / 60000) * 60000;
  if (candidate <= from) candidate += 60000;
  const limit = from + 14 * 24 * 60 * 60000;
  while (candidate <= limit) {
    const parts = Object.fromEntries(formatter.formatToParts(new Date(candidate)).map((part) => [part.type, part.value]));
    const dayIndex = DAY_NAMES.indexOf(parts.weekday);
    if (allowed.has(dayIndex) && Number(parts.hour) === hour && Number(parts.minute) === minute) {
      return new Date(candidate).toISOString();
    }
    candidate += 60000;
  }
  return new Date(from + 24 * 60 * 60000).toISOString();
}

export function describeCadence(schedule) {
  const cadence = ["daily", "weekly"].includes(schedule?.cadence) ? schedule.cadence : "interval";
  if (cadence === "interval") return `Every ${schedule?.interval_minutes || 60} min`;
  const time = schedule?.time_of_day || "02:00";
  if (cadence === "daily") return `Daily at ${time} ${normalizeTimezone(schedule?.timezone)}`;
  const days = normalizeDays(schedule?.days_of_week);
  return `${days.map((day) => DAY_NAMES[day]).join(", ") || "Weekly"} at ${time} ${normalizeTimezone(schedule?.timezone)}`;
}
