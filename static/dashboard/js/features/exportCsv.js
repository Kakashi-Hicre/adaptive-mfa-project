/** "Export CSV" button on the audit-log page. */
import { $ } from "../../../shared/js/dom.js";
import { CONFIG } from "../config.js";
import { showToast } from "../../../shared/js/toast.js";
import { getFilteredEvents } from "./activityTable.js";

export function initExportCsv() {
    $("exportBtn").addEventListener("click", () => {
        const headers = [
            "Name", "Email", "Environment", "Device", "Time", "Risk", "Status"
        ];

        const rows = getFilteredEvents().map(event => [
            event.name,
            event.email,
            event.environment,
            event.device,
            event.time,
            event.risk,
            event.status
        ]);

        const csv = [headers, ...rows].map(row =>
            row.map(value =>
                `"${String(value).replace(/"/g, '""')}"`
            ).join(",")
        ).join("\r\n");

        const blob = new Blob(["﻿" + csv], {
            type: "text/csv;charset=utf-8;"
        });

        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");

        anchor.href = url;
        anchor.download = CONFIG.exportFileName;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();

        URL.revokeObjectURL(url);
        showToast("Filtered sample events exported to CSV.");
    });
}
