/** Sidebar logout button: calls the Flask /logout route, then returns to login. */
import { $ } from "./dom.js";
import { CONFIG } from "./config.js";
import { showPreloader, hidePreloader } from "./preloader.js";
import { showToast } from "./toast.js";

let logoutInProgress = false;

export function initLogout() {
    $("logoutBtn").addEventListener("click", async () => {
        if (logoutInProgress) return;

        const confirmed = window.confirm(
            "Are you sure you want to log out of AMFA Shield?"
        );

        if (!confirmed) return;

        logoutInProgress = true;

        const button = $("logoutBtn");
        button.disabled = true;

        showPreloader("Logging out...", "Ending your authenticated session");

        try {
            /*
             * Compatible with a Flask GET /logout route that calls
             * session.clear() and redirects to the login page.
             * This request must reach the same Flask application
             * that established the authenticated session.
             */
            const response = await fetch(CONFIG.logoutUrl, {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                redirect: "follow",
                headers: {
                    "Accept": "text/html, application/json"
                }
            });

            if (!response.ok) {
                throw new Error(`Logout request failed: ${response.status}`);
            }

            // Clear only client-side data belonging to this dashboard,
            // never all of localStorage (other apps may share the origin).
            sessionStorage.removeItem(CONFIG.tempStorageKey);

            window.location.replace(CONFIG.loginUrl);

        } catch (error) {
            console.error("Logout failed:", error);

            hidePreloader();
            button.disabled = false;
            logoutInProgress = false;

            showToast(
                "Unable to confirm logout. Check that the Flask server " +
                "is running and that /logout is available."
            );
        }
    });
}
