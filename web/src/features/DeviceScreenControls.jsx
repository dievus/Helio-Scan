import React from "react";

const CONTROLS = [
  {
    keycode: "BACK",
    label: "Back",
    icon: <path d="M15 5l-7 7 7 7" />,
  },
  {
    keycode: "HOME",
    label: "Home",
    icon: <path d="M4 11.5 12 5l8 6.5M6.5 10v8.5h11V10" />,
  },
  {
    keycode: "APP_SWITCH",
    label: "Recents",
    icon: (
      <>
        <rect x="5" y="7" width="11" height="11" rx="2" />
        <path d="M9 5h8a2 2 0 0 1 2 2v8" />
      </>
    ),
  },
  {
    keycode: "MENU",
    label: "Menu",
    icon: <path d="M5 7h14M5 12h14M5 17h14" />,
  },
  {
    keycode: "ENTER",
    label: "Enter",
    icon: <path d="M19 5v6a4 4 0 0 1-4 4H5M9 11l-4 4 4 4" />,
  },
  {
    keycode: "VOLUME_DOWN",
    label: "Volume down",
    icon: (
      <>
        <path d="M4 10h3l4-3.5v11L7 14H4z" />
        <path d="M15.5 10.5a3 3 0 0 1 0 3" />
      </>
    ),
  },
  {
    keycode: "VOLUME_UP",
    label: "Volume up",
    icon: (
      <>
        <path d="M4 10h3l4-3.5v11L7 14H4z" />
        <path d="M14.5 9a5 5 0 0 1 0 6M17.5 6.5a8.5 8.5 0 0 1 0 11" />
      </>
    ),
  },
  {
    keycode: "POWER",
    label: "Power",
    icon: (
      <>
        <path d="M12 4v8" />
        <path d="M7.2 7.2a7 7 0 1 0 9.6 0" />
      </>
    ),
  },
];

export default function DeviceScreenControls({ disabled = false, onKey }) {
  return (
    <div className="detached-screen-controls" role="toolbar" aria-label="Emulator controls">
      {CONTROLS.map((control) => (
        <button
          key={control.keycode}
          type="button"
          className="ghost compact"
          title={control.label}
          aria-label={control.label}
          data-device-key={control.keycode}
          disabled={disabled}
          onClick={() => onKey?.(control.keycode)}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">{control.icon}</svg>
        </button>
      ))}
    </div>
  );
}
