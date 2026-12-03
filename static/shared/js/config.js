/**
 * Settings shared by every page (dashboard, security, admin).
 * Dashboard-only settings live in static/dashboard/js/config.js.
 */
export const CONFIG = {
    // Flask routes
    logoutUrl: "/logout",
    loginUrl: "/",

    // sessionStorage keys owned by the app (cleared on logout)
    tempStorageKey: "amfa_temp_data"
};
