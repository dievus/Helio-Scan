import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import SourceViewer from "./SourceViewer.jsx";
import "./styles.css";

const view = new URLSearchParams(window.location.search).get("view");
const Root = view === "source" ? SourceViewer : App;

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
