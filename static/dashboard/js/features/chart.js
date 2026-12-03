/** Seven-day authentication bar chart on the overview page. */
import { $, escapeHTML } from "../../../shared/js/dom.js";

export function renderChart(weeklyActivity) {
    const chart = $("chart");
    const labels = $("chartLabels");

    const max = Math.max(
        ...weeklyActivity.map(day => Math.max(day.success, day.failed))
    );

    chart.innerHTML = weeklyActivity.map(day => `
        <div class="chart-group">
            <div class="bar success"
                 style="height:${day.success / max * 100}%"
                 title="${day.success} successful logins"></div>
            <div class="bar failed"
                 style="height:${day.failed / max * 100}%"
                 title="${day.failed} failed logins"></div>
        </div>
    `).join("");

    labels.innerHTML = weeklyActivity.map(day =>
        `<span>${escapeHTML(day.day)}</span>`
    ).join("");
}
