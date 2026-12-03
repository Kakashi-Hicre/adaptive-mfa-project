/**
 * Full-screen loading overlay. Only the dashboard page includes the overlay
 * markup, so every function quietly does nothing when it is missing.
 */
import { $ } from "./dom.js";

export function setLoader(status, detail, progress) {
    if (!$("preloader")) return;

    $("loaderStatus").textContent = status;
    $("loaderDetail").textContent = detail;
    $("loaderProgress").style.width = `${progress}%`;
}

export function hidePreloader() {
    if (!$("preloader")) return;

    $("loaderProgress").style.width = "100%";

    setTimeout(() => {
        $("preloader").classList.add("hidden");
    }, 180);
}

export function showPreloader(status, detail) {
    if (!$("preloader")) return;

    $("preloader").classList.remove("hidden");
    setLoader(status, detail, 45);
}
