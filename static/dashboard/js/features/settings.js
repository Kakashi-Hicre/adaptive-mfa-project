/** Demonstration security-settings page (not enforced by any backend yet). */
import { $ } from "../../../shared/js/dom.js";
import { showToast } from "../../../shared/js/toast.js";

export function initSettings() {
    $("saveSettingsBtn").addEventListener("click", () => {
        const settings = {
            mfa: $("mfaToggle").checked,
            behaviouralMonitoring: $("behaviourToggle").checked,
            highRiskRestrictions: $("blockToggle").checked
        };

        // These preferences are not enforced by the backend.
        console.log("Demonstration settings:", settings);

        showToast(
            "Demo preferences recorded in this page. " +
            "Backend integration is needed to enforce security policies."
        );
    });
}
