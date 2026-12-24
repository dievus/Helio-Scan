import React from "react";
import FloatingDeviceWindow from "./FloatingDeviceWindow.jsx";

/**
 * Shared floating chrome for review devices and playground sessions.
 * One control surface for window chrome; callers supply the device body.
 */
export default function DeviceWorkspace({
  title,
  status,
  onClose,
  children,
  index = 0,
  storageKey = null,
  reviewId = null,
  className = "",
  floating = true,
}) {
  if (!floating) {
    return <div className={`device-workspace${className ? ` ${className}` : ""}`}>{children}</div>;
  }
  return (
    <FloatingDeviceWindow
      title={title}
      status={status}
      onClose={onClose}
      index={index}
      storageKey={storageKey}
      reviewId={reviewId}
      className={className}
    >
      {children}
    </FloatingDeviceWindow>
  );
}
