import { $ } from "./dom.js";

export function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("overlay").classList.remove("show");
}

export function initSidebar() {
    $("menuBtn").addEventListener("click", () => {
        $("sidebar").classList.toggle("open");
        $("overlay").classList.toggle("show");
    });

    $("overlay").addEventListener("click", closeSidebar);
}
