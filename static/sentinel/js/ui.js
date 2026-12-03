/**
 * Small DOM helpers shared by the Security and Admin pages.
 * Everything is built with textContent (never innerHTML), so values coming
 * from the database can never inject markup.
 */

export function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
}

export function setText(id, value) {
    document.getElementById(id).textContent = value;
}

export function fmtTime(utc) {
    // The API sends UTC timestamps like "2026-12-02 10:15:00".
    const date = new Date(String(utc).replace(" ", "T") + "Z");

    if (Number.isNaN(date.getTime())) return String(utc);

    return date.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

export function fmtHour(hour) {
    return hour === null || hour === undefined
        ? "–"
        : String(hour).padStart(2, "0") + ":00";
}

/* ---------- Badges ---------- */

export function levelClass(level) {
    const value = String(level || "").toLowerCase();
    return ["low", "medium", "high"].includes(value) ? value : "info";
}

export function riskBadge(level) {
    return el(
        "span",
        level ? String(level).toUpperCase() : "?",
        `badge ${levelClass(level)}`
    );
}

const OUTCOMES = {
    allowed: ["Allowed", "success"],
    otp_passed: ["Passed OTP", "info"],
    otp_required: ["OTP not completed", "pending"]
};

export function outcomeBadge(outcome) {
    const [text, cls] = OUTCOMES[outcome] || [outcome || "Unknown", "pending"];
    return el("span", text, `badge ${cls}`);
}

/** Risk badge + score number + small coloured meter. */
export function scoreCell(score, level) {
    const wrap = el("div", null, "score");
    wrap.appendChild(riskBadge(level));
    wrap.appendChild(el("span", score === null || score === undefined ? "–" : score, "score-num"));

    const track = el("div", null, "progress progress-sm");
    const fill = el("div", null, `progress-bar ${levelClass(level)}-bar`);
    fill.style.width = `${Math.max(0, Math.min(100, Number(score) || 0))}%`;
    track.appendChild(fill);
    wrap.appendChild(track);

    return wrap;
}

/** <td> listing the reasons behind a score, or a friendly "all normal". */
export function whyCell(reasons, emptyText = "Matches normal behaviour") {
    const cell = el("td", null, "why");

    if (reasons && reasons.length) {
        const list = document.createElement("ul");
        reasons.forEach(reason => list.appendChild(el("li", reason)));
        cell.appendChild(list);
    } else {
        cell.appendChild(el("span", emptyText, "muted-text"));
    }

    return cell;
}

/* ---------- Live refresh ---------- */

/**
 * Runs `task` now and then every `interval` ms, keeps the "Live" pill and the
 * Refresh button in sync, and pauses while the browser tab is hidden.
 */
export function startPolling(task, interval = 5000) {
    const pill = document.getElementById("livePill");
    const label = document.getElementById("updated");
    const button = document.getElementById("refreshBtn");

    let timer = null;
    let running = false;

    function setState(state, text) {
        pill.dataset.state = state;
        label.textContent = text;
    }

    async function tick() {
        if (running) return;
        running = true;
        if (button) button.disabled = true;

        try {
            await task();
            setState("live", `Live · updated ${new Date().toLocaleTimeString()}`);
        } catch (error) {
            if (!error.unauthorised) {
                console.error(error);
                setState("error", "Connection lost · retrying…");
            }
        } finally {
            running = false;
            if (button) button.disabled = false;
        }
    }

    function start() {
        stop();
        timer = setInterval(tick, interval);
    }

    function stop() {
        clearInterval(timer);
        timer = null;
    }

    document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
            stop();
            setState("paused", "Paused · tab hidden");
        } else {
            tick();
            start();
        }
    });

    if (button) button.addEventListener("click", tick);

    tick();
    start();
}
