/**
 * Dashboard entry point: loads data, renders it, and wires up each feature.
 * Loaded from templates/dashboard.html as <script type="module">.
 */
import { getWeeklyActivity, getEvents } from "./data/api.js";
import { setLoader, hidePreloader } from "../../shared/js/preloader.js";
import { initShell } from "../../shared/js/shell.js";
import { initNavigation } from "./features/navigation.js";
import { renderChart } from "./features/chart.js";
import {
    setEvents, renderOverviewEvents, renderTable, initActivityTable
} from "./features/activityTable.js";
import { initExportCsv } from "./features/exportCsv.js";
import { initSettings } from "./features/settings.js";
import { initRefresh } from "./features/refresh.js";

/** Fetch data and (re)draw everything that depends on it. */
async function loadAndRender() {
    const [weeklyActivity, events] = await Promise.all([
        getWeeklyActivity(),
        getEvents()
    ]);

    setEvents(events);
    renderChart(weeklyActivity);
    renderOverviewEvents();
    renderTable();
}

async function initializeDashboard() {
    try {
        setLoader("Preparing dashboards...", "Loading sample events", 35);

        // Event listeners first so the UI is usable as soon as it shows.
        initShell();           // sidebar, logout, admin link (shared by every page)
        initNavigation();
        initActivityTable();
        initExportCsv();
        initSettings();
        initRefresh(loadAndRender);

        await loadAndRender();

        setLoader("Almost ready...", "Preparing your workspace", 80);

        setLoader("Dashboard ready", "Welcome to AMFA Shield", 100);

        setTimeout(hidePreloader, 300);

    } catch (error) {
        console.error("Dashboard initialization failed:", error);

        setLoader(
            "Dashboard loaded with a warning",
            "Some demonstration components could not be initialized",
            100
        );

        setTimeout(hidePreloader, 900);
    }
}

// Module scripts are deferred, so the DOM is ready, but stay defensive.
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initializeDashboard);
} else {
    initializeDashboard();
}
