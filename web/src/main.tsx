import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

try {
  document.documentElement.dataset.theme =
    (localStorage.getItem("ll-theme") ?? "").replace("command", "graphite") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
} catch {
  // Storage is blocked: keep the default theme.
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
