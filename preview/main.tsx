import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter/wght.css";
import "../src/styles.css";
import "../src/workstation.css";
import { PreviewApp } from "./PreviewApp";

const element = document.getElementById("root");
if (!element) throw new Error("The preview root is missing.");

createRoot(element).render(<StrictMode><PreviewApp /></StrictMode>);
