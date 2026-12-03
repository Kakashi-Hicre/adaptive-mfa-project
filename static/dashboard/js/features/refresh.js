/** Top-bar refresh button. `reload` re-fetches the data and re-renders. */
import { $ } from "../../../shared/js/dom.js";
import { showPreloader, hidePreloader } from "../../../shared/js/preloader.js";
import { showToast } from "../../../shared/js/toast.js";

let refreshInProgress = false;

export function initRefresh(reload) {
    $("refreshBtn").addEventListener("click", () => {
        if (refreshInProgress) return;

        refreshInProgress = true;

        showPreloader(
            "Refreshing dashboard...",
            "Updating the sample interface"
        );

        setTimeout(async () => {
            try {
                await reload();
                showToast(
                    "Dashboard refreshed. Data is still illustrative sample data."
                );
            } catch (error) {
                console.error("Refresh failed:", error);
                showToast("Could not refresh the dashboard.");
            } finally {
                hidePreloader();
                refreshInProgress = false;
            }
        }, 450);
    });
}
