/**
 * SAMPLE DATA (dummy records for the demonstration environment).
 *
 * When the Flask/SQLite backend is ready, replace these exports with calls
 * to authenticated API endpoints (see js/data/api.js) and keep the same shapes,
 * so no rendering code has to change.
 */

// Illustrative successful / failed logins over seven days.
export const weeklyActivity = [
    { day: "Mon", success: 75,  failed: 15 },
    { day: "Tue", success: 90,  failed: 22 },
    { day: "Wed", success: 65,  failed: 18 },
    { day: "Thu", success: 110, failed: 28 },
    { day: "Fri", success: 95,  failed: 20 },
    { day: "Sat", success: 80,  failed: 12 },
    { day: "Sun", success: 105, failed: 25 }
];

// Sample authentication events.
// risk:   "low" | "medium" | "high"
// status: "SUCCESS" | "OTP_REQUIRED" | "BLOCKED" | "FAILED"
export const events = [
    { id: 1, name: "Alex Morgan",         email: "alex@example.com",      environment: "Corporate", device: "Windows · Chrome",  time: "2026-10-14T10:42:00", risk: "low",    status: "SUCCESS" },
    { id: 2, name: "Sample Clinician",    email: "clinician@example.com", environment: "Hospital",  device: "Windows · Edge",    time: "2026-10-14T10:30:00", risk: "medium", status: "OTP_REQUIRED" },
    { id: 3, name: "Finance Operator",    email: "finance@example.com",   environment: "Finance",   device: "Linux · Firefox",   time: "2026-10-14T10:15:00", risk: "high",   status: "BLOCKED" },
    { id: 4, name: "Banking Customer",    email: "customer@example.com",  environment: "Banking",   device: "Android · Chrome",  time: "2026-10-14T09:55:00", risk: "medium", status: "OTP_REQUIRED" },
    { id: 5, name: "Sample Nurse",        email: "nurse@example.com",     environment: "Hospital",  device: "Android · Chrome",  time: "2026-10-14T09:40:00", risk: "low",    status: "SUCCESS" },
    { id: 6, name: "Corporate Admin",     email: "admin@example.com",     environment: "Corporate", device: "Windows · Edge",    time: "2026-10-14T09:22:00", risk: "high",   status: "BLOCKED" },
    { id: 7, name: "Finance Analyst",     email: "analyst@example.com",   environment: "Finance",   device: "Mac · Safari",      time: "2026-10-14T09:10:00", risk: "low",    status: "SUCCESS" },
    { id: 8, name: "Banking Customer 2",  email: "customer2@example.com", environment: "Banking",   device: "iPhone · Safari",   time: "2026-10-14T08:55:00", risk: "low",    status: "SUCCESS" }
];
