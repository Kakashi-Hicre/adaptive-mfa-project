/** Switching between the dashboard pages (overview, hospital, ...). */
import { $ } from "../../../shared/js/dom.js";
import { pageDetails } from "../data/pages.js";
import { showPreloader, hidePreloader } from "../../../shared/js/preloader.js";
import { closeSidebar } from "../../../shared/js/sidebar.js";

export function navigateTo(pageName) {
    if (!pageDetails[pageName]) return;

    showPreloader("Opening dashboard...", pageDetails[pageName].title);

    document.querySelectorAll(".page").forEach(page => {
        page.classList.remove("active");
    });

    const page = $(`page-${pageName}`);

    if (page) {
        page.classList.add("active");
    }

    document.querySelectorAll(".nav-link[data-page]").forEach(link => {
        link.classList.toggle("active", link.dataset.page === pageName);
    });

    $("pageTitle").textContent = pageDetails[pageName].title;
    $("pageDescription").textContent = pageDetails[pageName].description;

    closeSidebar();

    // Keep the page in the URL (/dashboard#hospital) so the sidebar links on
    // the Security and Admin pages can open a specific dashboard page.
    history.replaceState(null, "", `#${pageName}`);

    window.scrollTo({ top: 0, behavior: "smooth" });

    setTimeout(hidePreloader, 250);
}

export function initNavigation() {
    // Sidebar tabs
    document.querySelectorAll(".nav-link[data-page]").forEach(link => {
        link.addEventListener("click", () => navigateTo(link.dataset.page));
    });

    // In-page shortcuts (quick cards, "View all activity", ...)
    document.querySelectorAll("[data-go]").forEach(button => {
        button.addEventListener("click", () => navigateTo(button.dataset.go));
    });

    // Open the page named in the URL, e.g. /dashboard#banking
    const fromHash = () => location.hash.slice(1);

    if (pageDetails[fromHash()]) navigateTo(fromHash());

    window.addEventListener("hashchange", () => {
        if (pageDetails[fromHash()]) navigateTo(fromHash());
    });
}
