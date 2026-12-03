/** Formatting helpers: dates and the coloured badges used in the tables. */
import { escapeHTML } from "../../../shared/js/dom.js";

export function formatTime(value) {
    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return escapeHTML(value);
    }

    return date.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

export function riskBadge(risk) {
    const allowed = ["low", "medium", "high"];
    const safeRisk = allowed.includes(risk) ? risk : "medium";

    return `<span class="badge ${safeRisk}">${safeRisk.toUpperCase()}</span>`;
}

export function statusBadge(status) {
    const labels = {
        SUCCESS: ["Success", "success"],
        OTP_REQUIRED: ["OTP Required", "pending"],
        BLOCKED: ["Blocked", "blocked"],
        FAILED: ["Failed", "blocked"]
    };

    const result = labels[status] || ["Unknown", "pending"];

    return `<span class="badge ${result[1]}">${result[0]}</span>`;
}
