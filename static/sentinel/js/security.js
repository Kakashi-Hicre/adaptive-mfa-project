/** My Security Profile: what Sentinel has learned about the signed-in user. */
import { initShell } from "../../shared/js/shell.js";
import { getJSON } from "./api.js";
import {
    el, setText, fmtTime, fmtHour, outcomeBadge, scoreCell, whyCell, startPolling
} from "./ui.js";

function renderLearning(model, need) {
    const badge = document.getElementById("modelBadge");
    const bar = document.getElementById("progress");
    const trusted = model.trusted_samples ?? 0;

    setText("trusted", trusted);

    if (model.model === "personal") {
        badge.textContent = "Personal model active";
        badge.className = "badge success";
        bar.style.width = "100%";

        setText("modelName", "Personal");
        setText("modelNote", "Every login is compared with your own history");
        setText("learnLabel", `${trusted} trusted logins collected`);
        setText("learnPct", "100%");
        setText(
            "learnText",
            "Sentinel is comparing every login against your own history " +
            `(${trusted} trusted logins).`
        );
        return;
    }

    const pct = need ? Math.min(100, Math.round((trusted / need) * 100)) : 0;

    badge.textContent = "Still learning";
    badge.className = "badge info";
    bar.style.width = `${pct}%`;

    setText("modelName", "Learning");
    setText("modelNote", `${model.needed_for_personal ?? "?"} more trusted logins to go`);
    setText("learnLabel", `${trusted} of ${need} trusted logins`);
    setText("learnPct", `${pct}%`);
    setText(
        "learnText",
        `${trusted} of ${need} trusted logins collected. Until then a general ` +
        `model is used. ${model.needed_for_personal ?? "?"} more to go.`
    );
}

function renderProfile(profile) {
    setText("pHour", fmtHour(profile.usual_hour));
    setText(
        "pTyping",
        profile.typing_ms == null ? "–" : `${Math.round(profile.typing_ms)} ms/key`
    );
    setText(
        "pMouse",
        profile.mouse_per_s == null ? "–" : `${Math.round(profile.mouse_per_s)} moves/s`
    );
    setText("pDevices", profile.known_devices ?? "–");
    setText("devices", profile.known_devices ?? "–");
}

function renderAttempts(recent) {
    const body = document.getElementById("rows");
    body.replaceChildren();

    document.getElementById("emptyMsg").style.display = recent.length ? "none" : "block";

    recent.forEach(item => {
        const row = document.createElement("tr");

        row.appendChild(el("td", fmtTime(item.time_utc)));

        const risk = el("td");
        risk.appendChild(scoreCell(item.risk_score, item.risk_level));
        row.appendChild(risk);

        const result = el("td");
        result.appendChild(outcomeBadge(item.outcome));
        row.appendChild(result);

        row.appendChild(el("td", item.model || "–"));
        row.appendChild(whyCell(item.reasons, "Matches your normal behaviour"));

        body.appendChild(row);
    });
}

async function load() {
    const data = await getJSON("/api/security-status");

    renderLearning(data.model, data.min_samples);
    renderProfile(data.profile);
    setText("failed", data.failed_last_24h);
    renderAttempts(data.recent);
}

initShell();
startPolling(load);
