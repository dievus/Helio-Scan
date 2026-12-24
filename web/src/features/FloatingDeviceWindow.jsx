import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  clampFloatingGeometry,
  floatingDeviceDefaultPosition,
  floatingDeviceDefaultSize,
  readFloatingGeometry,
} from "../floating-geometry.js";

function FloatingDeviceWindow({ title, status, onClose, children, index = 0, storageKey = null, reviewId = null, className = "" }) {
  const storageId = storageKey ? `helioscan.floating.v3:${storageKey}` : null;
  const stored = useRef(null);
  if (!stored.current) {
    stored.current = storageId
      ? readFloatingGeometry(storageId, index)
      : clampFloatingGeometry(null, index);
  }
  const [minimized, setMinimized] = useState(() => stored.current.minimized);
  const [maximized, setMaximized] = useState(() => stored.current.maximized);
  const [position, setPosition] = useState(() => ({ x: stored.current.x, y: stored.current.y }));
  const [size, setSize] = useState(() => ({ width: stored.current.width, height: stored.current.height }));
  const dragRef = useRef(null);
  const restoreRef = useRef(null);
  const movedRef = useRef(Boolean(stored.current.userMoved));
  const windowRef = useRef(null);

  useEffect(() => {
    if (!storageId) return;
    try {
      localStorage.setItem(storageId, JSON.stringify({ ...position, ...size, minimized, maximized, userMoved: movedRef.current }));
    } catch {
      // Browser storage can be unavailable in hardened modes.
    }
  }, [storageId, position, size, minimized, maximized]);

  useEffect(() => {
    if (!reviewId) return undefined;
    const onRestore = (event) => {
      if (String(event.detail?.reviewId || "") !== String(reviewId)) return;
      restoreRef.current = null;
      setMaximized(false);
      setMinimized(false);
      setPosition(floatingDeviceDefaultPosition(index, { minimized: false }));
      setSize(floatingDeviceDefaultSize());
    };
    window.addEventListener("helioscan:restore-device-window", onRestore);
    return () => window.removeEventListener("helioscan:restore-device-window", onRestore);
  }, [reviewId, index]);

  useEffect(() => {
    const element = windowRef.current;
    if (!element || maximized || minimized) return undefined;
    const observer = new ResizeObserver(() => {
      const rect = element.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      setSize((current) => {
        const next = { width: Math.round(rect.width), height: Math.round(rect.height) };
        return next.width === current.width && next.height === current.height ? current : next;
      });
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [maximized, minimized]);

  useEffect(() => {
    const onResize = () => {
      setPosition((current) => ({
        x: Math.max(0, Math.min(window.innerWidth - 240, current.x)),
        y: Math.max(0, Math.min(window.innerHeight - 48, current.y)),
      }));
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  function onPointerDown(event) {
    if (minimized || event.target.closest("button")) return;
    event.currentTarget.setPointerCapture?.(event.pointerId);
    dragRef.current = {
      dx: event.clientX - position.x,
      dy: event.clientY - position.y,
    };
  }

  function onPointerMove(event) {
    if (minimized || !dragRef.current || maximized) return;
    movedRef.current = true;
    setPosition({
      x: Math.max(0, Math.min(window.innerWidth - 240, event.clientX - dragRef.current.dx)),
      y: Math.max(0, Math.min(window.innerHeight - 48, event.clientY - dragRef.current.dy)),
    });
  }

  function onPointerUp() {
    dragRef.current = null;
  }

  function resetPosition() {
    restoreRef.current = null;
    movedRef.current = false;
    setMaximized(false);
    setMinimized(false);
    setPosition(floatingDeviceDefaultPosition(index, { minimized }));
    if (storageId) {
      try { localStorage.removeItem(storageId); } catch { /* storage can be unavailable */ }
    }
  }

  function toggleMinimize() {
    if (maximized) {
      const saved = restoreRef.current;
      if (saved) {
        setPosition(saved.position);
        setSize(saved.size);
      }
      restoreRef.current = null;
      setMaximized(false);
      setMinimized(true);
      return;
    }
    if (minimized) {
      setPosition(floatingDeviceDefaultPosition(index, { minimized: false }));
      setSize(floatingDeviceDefaultSize());
      setMinimized(false);
      return;
    }
    setMinimized(true);
  }

  function toggleMaximize() {
    if (maximized) {
      const saved = restoreRef.current;
      if (saved) {
        setPosition(saved.position);
        setSize(saved.size);
        setMinimized(saved.minimized);
      }
      restoreRef.current = null;
      setMaximized(false);
      return;
    }
    restoreRef.current = { position, size, minimized };
    setMaximized(true);
    setMinimized(false);
  }

  const maxWidth = Math.min(1920, Math.max(360, window.innerWidth - 32));
  const maxHeight = Math.min(1040, Math.max(300, window.innerHeight - 48));
  const style = maximized
    ? {
        left: `${Math.max(8, Math.floor((window.innerWidth - maxWidth) / 2))}px`,
        top: `${Math.max(8, Math.floor((window.innerHeight - maxHeight) / 2))}px`,
        width: `${maxWidth}px`,
        height: `${maxHeight}px`,
      }
    : minimized
      ? {
          left: "12px",
          top: "auto",
          bottom: `${12 + index * 44}px`,
        }
      : {
          left: `${position.x}px`,
          top: `${position.y}px`,
          width: `${size.width}px`,
          height: `${size.height}px`,
        };

  const windowNode = (
    <section
      ref={windowRef}
      className={`floating-device${maximized ? " maximized" : ""}${minimized ? " minimized" : ""}${className ? ` ${className}` : ""}`}
      style={style}
      aria-label={title}
    >
      <div
        className="floating-device-head"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <span className="floating-device-grip" title="Drag to move" aria-hidden="true">⠿</span>
        <span className="floating-device-title">{title}</span>
        <span className="floating-device-status">{status}</span>
        <div className="floating-device-right">
          <div className="floating-device-actions">
          <button type="button" className="ghost compact" title="Reset position" aria-label="Reset position" onClick={resetPosition}>↺</button>
          <button
            type="button"
            className="ghost compact"
            title={minimized ? "Restore" : "Minimize"}
            aria-label={minimized ? "Restore" : "Minimize"}
            onClick={toggleMinimize}
          >
            {minimized ? "□" : "–"}
          </button>
          <button
            type="button"
            className="ghost compact"
            title={maximized ? "Restore" : "Maximize"}
            aria-label={maximized ? "Restore" : "Maximize"}
            onClick={toggleMaximize}
          >
            {maximized ? "❐" : "□"}
          </button>
          <button type="button" className="ghost compact" title="Close" aria-label="Close" onClick={onClose}>×</button>
          </div>
        </div>
      </div>
      <div className="floating-device-body">{children}</div>
    </section>
  );
  if (typeof document === "undefined") return windowNode;
  return createPortal(windowNode, document.body);
}

export default FloatingDeviceWindow;
