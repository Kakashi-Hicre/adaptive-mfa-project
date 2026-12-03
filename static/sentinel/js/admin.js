/** Security Analytics: live system view plus the attack simulator. */
import { initShell } from "../../shared/js/shell.js";
import { getJSON, postJSON } from "./api.js";
import {
    el, setText, fmtTime, levelClass, riskBadge, outcomeBadge, scoreCell,
    whyCell, startPolling
} from "./ui.js";

/* ---------- Risk timeline ---------- */

function renderChart(timeline) {
    const plot = document.getElementById("rcPlot");
    plot.replaceChildren();

    const hasData = timeline.length > 0;
    document.getElementById("chartEmpty").style.display = hasData ? "none" : "block";
    document.getElementById("riskChart").style.display = hasData ? "block" : "none";
    document.getElementById("rcAxis").style.display = hasData ? "flex" : "none";

    if (!hasData) return;

    timeline.forEach(point => {
        const score = Number(point.risk_score) || 0;
        const bar = el("div", null, `rc-bar ${levelClass(point.risk_level)}`);

        bar.style.height = `${Math.max(score, 1.5)}%`;
        bar.title = `${point.email} · ${fmtTime(point.time_utc)} · risk ${score} (${point.risk_level})`;
        bar.tabIndex = 0;
        bar.setAttribute("role", "img");
        bar.setAttribute("aria-label", bar.title);

        plot.appendChild(bar);
    });

    setText("rcFrom", fmtTime(timeline[0].time_utc));
    setText("rcTo", fmtTime(timeline[timeline.length - 1].time_utc));
}

/* ---------- Why logins were flagged ---------- */

function renderReasons(reasons) {
    const box = document.getElementById("reasons");
    box.replaceChildren();

    if (!reasons.length) {
        box.appendChild(el("p", "No flagged logins yet.", "muted-text"));
        return;
    }

    const max = Math.max(1, ...reasons.map(r => r.count));

    reasons.forEach(reason => {
        const item = el("div", null, "risk-item");

        const info = el("div", null, "risk-info");
        info.appendChild(el("span", reason.name));
        info.appendChild(el("strong", reason.count));
        item.appendChild(info);

        const track = el("div", null, "progress");
        const fill = el("div", null, "progress-bar blue-bar");
        fill.style.width = `${(100 * reason.count) / max}%`;
        track.appendChild(fill);
        item.appendChild(track);

        box.appendChild(item);
    });
}

/* ---------- Tables ---------- */

function renderFlagged(flagged) {
    const body = document.getElementById("flagged");
    body.replaceChildren();

    document.getElementById("flagEmpty").style.display = flagged.length ? "none" : "block";

    flagged.forEach(item => {
        const row = document.createElement("tr");

        row.appendChild(el("td", fmtTime(item.time_utc)));
        row.appendChild(el("td", item.email));

        const risk = el("td");
        risk.appendChild(scoreCell(item.risk_score, item.risk_level));
        row.appendChild(risk);

        const result = el("td");
        result.appendChild(outcomeBadge(item.outcome));
        row.appendChild(result);

        row.appendChild(whyCell(item.reasons));
        body.appendChild(row);
    });
}

function renderUsers(users) {
    const body = document.getElementById("users");
    body.replaceChildren();

    document.getElementById("usersEmpty").style.display = users.length ? "none" : "block";

    users.forEach(user => {
        const row = document.createElement("tr");

        row.appendChild(el("td", user.email));
        row.appendChild(el("td", user.trusted_samples));

        const model = el("td");
        model.appendChild(
            user.model === "personal"
                ? el("span", "Personal", "badge success")
                : el("span", `Learning · ${user.needed} more`, "badge pending")
        );
        row.appendChild(model);

        const last = el("td");
        if (user.last_level) {
            last.appendChild(scoreCell(user.last_score, user.last_level));
        } else {
            last.textContent = "–";
        }
        row.appendChild(last);

        body.appendChild(row);
    });
}

async function load() {
    const data = await getJSON("/api/admin/stats");
    const totals = data.totals;

    setText("tAtt", totals.attempts);
    setText("tCh", totals.challenged);
    setText("tHi", totals.high);
    setText("tFail", totals.failed);
    setText("tLock", totals.lockouts);

    renderChart(data.timeline);
    renderReasons(data.reasons);
    renderFlagged(data.flagged);
    renderUsers(data.users);
}

/* ---------- Attack simulator ---------- */

const simOut = document.getElementById("simOut");
let simBusy = false;

function showSimMessage(text) {
    simOut.removeAttribute("data-level");
    simOut.replaceChildren(el("p", text, "muted-text"));
}

function showSimResult(result) {
    simOut.dataset.level = levelClass(result.risk_level);
    simOut.replaceChildren();

    const head = el("div", null, "sim-head");
    head.appendChild(el("strong", result.label));
    head.appendChild(riskBadge(result.risk_level));
    simOut.appendChild(head);

    const score = el("div", null, "sim-score");
    score.appendChild(el("span", result.risk_score, "sim-score-num"));
    score.appendChild(el("span", `→ ${result.outcome}`, "sim-outcome"));
    simOut.appendChild(score);

    simOut.appendChild(el("p", `Scored with the ${result.model_used} model`, "sim-meta"));

    if (result.reasons && result.reasons.length) {
        const list = document.createElement("ul");
        result.reasons.forEach(reason => list.appendChild(el("li", reason)));
        simOut.appendChild(list);
    } else {
        simOut.appendChild(
            el("p", "No unusual signals: this matches your normal behaviour.", "muted-text")
        );
    }
}

async function simulate(scenario, button) {
    if (simBusy) return;
    simBusy = true;

    const buttons = document.querySelectorAll(".sim-btns .btn");
    buttons.forEach(b => { b.disabled = true; b.classList.remove("selected"); });
    button.classList.add("selected");
    showSimMessage("Scoring…");

    try {
        const { ok, data } = await postJSON("/api/admin/simulate", { scenario });

        if (ok) showSimResult(data);
        else showSimMessage(data.message || "The simulation failed.");
    } catch (error) {
        if (!error.unauthorised) showSimMessage("Could not reach the server.");
    } finally {
        buttons.forEach(b => { b.disabled = false; });
        simBusy = false;
    }
}

async function loadScenarios() {
    try {
        const data = await getJSON("/api/admin/scenarios");

        data.scenarios.forEach(scenario => {
            const button = el("button", scenario.label, scenario.attack ? "btn attack" : "btn");
            button.type = "button";
            button.addEventListener("click", () => simulate(scenario.key, button));

            document
                .getElementById(scenario.attack ? "simAttack" : "simSafe")
                .appendChild(button);
        });
    } catch (error) {
        if (!error.unauthorised) showSimMessage("Could not load the scenarios.");
    }
}

initShell();
loadScenarios();
startPolling(load);
