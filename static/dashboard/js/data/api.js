/**
 * Data access layer. Today it returns the sample data; later, swap the bodies
 * for fetch() calls to your protected Flask endpoints. Every function is async
 * on purpose so callers already `await` them.
 *
 * Example of the later version:
 *   export async function getEvents() {
 *       const res = await fetch("/api/events", { credentials: "same-origin" });
 *       if (res.status === 401) { window.location.href = "/"; return []; }
 *       return res.json();
 *   }
 */
import { weeklyActivity, events } from "./sampleData.js";

export async function getWeeklyActivity() {
    return weeklyActivity;
}

export async function getEvents() {
    return events;
}
