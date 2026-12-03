/** Fetch helper for the Sentinel pages. */

export async function getJSON(url) {
    const response = await fetch(url, {
        credentials: "same-origin",
        cache: "no-store"
    });

    // Not signed in (or not allowed): go back to the login page.
    if (response.status === 401) {
        window.location.href = "/";
        const error = new Error("Not authorised");
        error.unauthorised = true;
        throw error;
    }

    if (!response.ok) {
        throw new Error(`Request failed: ${response.status}`);
    }

    return response.json();
}

export async function postJSON(url, body) {
    const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
    });

    if (response.status === 401) {
        window.location.href = "/";
        const error = new Error("Not authorised");
        error.unauthorised = true;
        throw error;
    }

    let data = {};
    try { data = await response.json(); } catch (error) { /* non-JSON body */ }

    return { ok: response.ok, data };
}
