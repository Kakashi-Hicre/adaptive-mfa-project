/**
 * Titles and descriptions for each dashboard page.
 * Keys must match the `data-page` / `data-go` attributes in the templates
 * and the `page-<key>` section ids in templates/dashboard/pages/.
 */
export const pageDetails = {
    overview: {
        title: "Demo Overview",
        description: "Sample metrics for demonstration only. Live data is on My Security Profile."
    },
    hospital: {
        title: "Hospital Security",
        description: "Monitor staff authentication and sensitive clinical-system access."
    },
    corporate: {
        title: "Corporate Security",
        description: "Monitor employees, devices, and enterprise system access."
    },
    finance: {
        title: "Finance Security",
        description: "Monitor accounting-system access and sensitive operations."
    },
    banking: {
        title: "Banking Security",
        description: "Monitor customer authentication and suspicious access patterns."
    },
    activity: {
        title: "Login Activity & Audit Logs",
        description: "Search and review sample authentication events."
    },
    settings: {
        title: "Security Settings",
        description: "Review demonstration authentication and monitoring preferences."
    }
};
