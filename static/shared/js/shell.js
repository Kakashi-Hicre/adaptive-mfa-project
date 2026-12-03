/**
 * Behaviour of the shared app shell (sidebar, logout, admin link).
 * Every page calls initShell() once.
 */
import { initSidebar } from "./sidebar.js";
import { initLogout } from "./logout.js";

/**
 * The Security Analytics link starts hidden. /admin may be restricted to
 * certain emails (ADMIN_EMAILS), so only reveal the link when the server
 * says this user is allowed to use it.
 */
async function revealAdminLink() {
    const link = document.getElementById("adminLink");
    if (!link) return;

    try {
        const response = await fetch("/api/admin/scenarios", {
            credentials: "same-origin",
            cache: "no-store"
        });

        if (response.ok) link.hidden = false;
    } catch (error) {
        // Leave the link hidden if the check cannot be made.
    }
}

export function initShell() {
    initSidebar();
    initLogout();
    revealAdminLink();
}
