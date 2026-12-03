/** Overview "recent events" table and the searchable audit-log table. */
import { $, escapeHTML } from "../../../shared/js/dom.js";
import { formatTime, riskBadge, statusBadge } from "../lib/format.js";
import { showToast } from "../../../shared/js/toast.js";

let events = [];

export function setEvents(list) {
    events = list;
}

/** Events matching the current search box and risk filter (also used by CSV export). */
export function getFilteredEvents() {
    const search = $("searchInput").value.trim().toLowerCase();
    const riskFilter = $("riskFilter").value;

    return events.filter(event => {
        const searchable = [
            event.name,
            event.email,
            event.environment,
            event.device,
            event.status
        ].join(" ").toLowerCase();

        return searchable.includes(search) &&
            (riskFilter === "all" || event.risk === riskFilter);
    });
}

export function renderOverviewEvents() {
    $("overviewEvents").innerHTML = events.slice(0, 5).map(event => `
        <tr>
            <td>${escapeHTML(event.name)}</td>
            <td>${escapeHTML(event.environment)}</td>
            <td>${riskBadge(event.risk)}</td>
            <td>${statusBadge(event.status)}</td>
        </tr>
    `).join("");
}

export function renderTable() {
    const filtered = getFilteredEvents();

    $("emptyState").style.display = filtered.length ? "none" : "block";

    $("activityTable").innerHTML = filtered.map(event => `
        <tr>
            <td>
                <strong>${escapeHTML(event.name)}</strong><br>
                <small>${escapeHTML(event.email)}</small>
            </td>
            <td>${escapeHTML(event.environment)}</td>
            <td>${escapeHTML(event.device)}</td>
            <td>${formatTime(event.time)}</td>
            <td>${riskBadge(event.risk)}</td>
            <td>${statusBadge(event.status)}</td>
            <td>
                <button class="action-btn" data-event-id="${event.id}">
                    View details
                </button>
            </td>
        </tr>
    `).join("");
}

export function initActivityTable() {
    $("searchInput").addEventListener("input", renderTable);
    $("riskFilter").addEventListener("change", renderTable);

    $("activityTable").addEventListener("click", event => {
        const button = event.target.closest("[data-event-id]");
        if (!button) return;

        const record = events.find(item =>
            item.id === Number(button.dataset.eventId)
        );

        if (!record) return;

        showToast(
            `Environment: ${record.environment} | ` +
            `Risk: ${record.risk.toUpperCase()} | ` +
            `Status: ${record.status} | ` +
            `Device: ${record.device}`
        );
    });
}
