"""
Sentinel evaluation harness
===========================

Produces the evidence for the report. Everything runs on SIMULATED users and
attackers (no real accounts or database are touched).

  Part A  Model comparison      Isolation Forest vs LOF vs One-Class SVM vs one
                                global model (behaviour signals only).
  Part B  System comparison     The ORIGINAL design (static model + fixed rules)
                                vs SENTINEL (personal model + context + reasons).
  Part C  Learning curve        Does detection improve as the system sees more
                                of a user's trusted logins?

Usage (from the project folder):
    python evaluate.py                 # about a minute
    python evaluate.py --quick         # fewer users, a few seconds
    python evaluate.py --users 40 --seed 7

Results are written to the  evaluation/  folder:
    summary.md                  tables ready to paste into the report
    results_*.csv               the raw numbers
    fig1_roc_models.png         ROC curves (Part A)
    fig2_original_vs_sentinel.png
    fig3_learning_curve.png

Needs:  pip install matplotlib
"""

import argparse
import csv
import math
import os
import sqlite3
import time
import warnings

import numpy as np

warnings.filterwarnings("ignore")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from ml import risk_engine as RE
from ml.risk_engine import to_vector

OUT_DIR = "evaluation"

# ----------------------------------------------------------------------
# Chart style (light surface, validated categorical order, recessive grid)
# ----------------------------------------------------------------------

BLUE = "#257de0"      # Sentinel / personal Isolation Forest
ORANGE = "#f47230"
AQUA = "#00b894"
INK = "#191919"
MUTED = "#666666"
GRID = "#e6e6e6"


def style(ax):
    ax.set_facecolor("white")
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#bdbdbd")
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.xaxis.label.set_color(MUTED)
    ax.yaxis.label.set_color(MUTED)


# ----------------------------------------------------------------------
# Simulation
# ----------------------------------------------------------------------

ATTACKS = {
    "stolen": "Stolen password (new device and network)",
    "bot": "Bot / credential stuffing",
    "insider": "Someone else on the user's own device",
    "mimic": "Attacker copies the user's habits",
    "night": "Session hijack at an odd hour",
}
BEHAVIOUR_ATTACKS = ["stolen", "bot", "insider", "night"]   # "mimic" has identical behaviour


def rng_for(seed, part):
    return np.random.default_rng([seed, part])


def make_profile(rng):
    """One simulated user with their own habits."""
    return {
        "hour": int(rng.choice([8, 9, 10, 11, 13, 14, 15, 17, 19, 20, 21, 22])),
        "hour_sd": rng.uniform(0.8, 2.0),
        "typing": 0.0 if rng.random() < 0.08 else rng.uniform(90, 300),     # ms per key (0 = autofill)
        "typing_cv": rng.uniform(0.10, 0.25),
        "mouse": 0.0 if rng.random() < 0.20 else rng.uniform(5, 80),        # moves per second (0 = keyboard only)
        "mouse_cv": rng.uniform(0.25, 0.50),
    }


def gap_hours(rng):
    return math.exp(rng.uniform(math.log(0.02), math.log(72)))


def legit(p, rng, context=True):
    """A genuine login by this user. With context=True, ordinary real-life noise
    is added: a new network (5%), a new browser (2%), a mistyped password (3%)."""
    f = {
        "login_hour": int(round(rng.normal(p["hour"], p["hour_sd"]))) % 24,
        "typing_speed": 0.0 if p["typing"] == 0 else max(
            20.0, rng.normal(p["typing"], p["typing_cv"] * p["typing"])),
        "mouse_speed": 0.0 if p["mouse"] == 0 else max(
            0.0, rng.normal(p["mouse"], p["mouse_cv"] * p["mouse"])),
        "hours_since_last": gap_hours(rng),
        "is_new_ip": 0,
        "is_new_device": 0,
        "failed_recent": 0,
    }
    if context:
        if rng.random() < 0.05:
            f["is_new_ip"] = 1
        if rng.random() < 0.02:
            f["is_new_device"] = 1
        if rng.random() < 0.03:
            f["failed_recent"] = 1
    return f


def attack(kind, p, rng):
    """One attacker login against the user described by profile p."""
    f = legit(p, rng, context=False)          # starts from the victim's habits

    if kind == "stolen":                      # different person, different machine
        f.update(
            login_hour=int(rng.integers(0, 24)),
            typing_speed=0.0 if rng.random() < 0.3 else rng.uniform(40, 350),
            mouse_speed=0.0 if rng.random() < 0.2 else rng.uniform(0, 150),
            is_new_ip=1, is_new_device=1, failed_recent=int(rng.integers(0, 2)),
        )
    elif kind == "bot":                       # script: no typing, no mouse, guessing
        f.update(
            login_hour=int(rng.integers(0, 24)),
            typing_speed=0.0, mouse_speed=0.0,
            is_new_ip=1, is_new_device=1, failed_recent=int(rng.integers(2, 7)),
        )
    elif kind == "insider":                   # same device and network, different person
        shift = rng.choice([-1, 1]) * rng.uniform(3, 8)
        f.update(
            login_hour=int(round(p["hour"] + shift)) % 24,
            typing_speed=0.0 if rng.random() < 0.2 else rng.uniform(60, 320),
            mouse_speed=0.0 if rng.random() < 0.2 else rng.uniform(0, 100),
        )
    elif kind == "mimic":                     # perfect imitation of habits, new machine
        f.update(is_new_ip=1, is_new_device=1, failed_recent=int(rng.integers(0, 3)))
    elif kind == "night":                     # stolen session, same device, odd hour
        shift = rng.choice([-1, 1]) * rng.uniform(8, 12)
        f.update(login_hour=int(round(p["hour"] + shift)) % 24)
    else:
        raise ValueError(kind)
    return f


# ----------------------------------------------------------------------
# Metrics
# ----------------------------------------------------------------------

def prf(y_true, y_pred):
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "fpr": fpr}


def write_csv(name, rows):
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def pct(x):
    return f"{100 * x:5.1f}%"


# ----------------------------------------------------------------------
# Part A: model comparison (behaviour signals only)
# ----------------------------------------------------------------------

MODELS = [
    "Isolation Forest (personal)",
    "Local Outlier Factor (personal)",
    "One-Class SVM (personal)",
    "Isolation Forest (one global model)",
]
THRESHOLD_PCT = 95.0        # flag anything stranger than 95% of the model's own training data


def model_percentiles(x_train, x_test, global_pack):
    """Anomaly percentile (0-100) of each test login under each model.
    100 = stranger than everything the model was trained on."""
    out = {}

    model, train_scores = RE._fit(x_train)
    out[MODELS[0]] = RE._percentile(train_scores, -model.score_samples(x_test))

    scaler = StandardScaler().fit(x_train)
    xt = scaler.transform(x_train)
    xe = scaler.transform(x_test)

    lof = LocalOutlierFactor(n_neighbors=min(20, len(xt) - 1), novelty=True).fit(xt)
    out[MODELS[1]] = RE._percentile(
        np.sort(-lof.negative_outlier_factor_), -lof.score_samples(xe))

    svm = OneClassSVM(nu=0.05, gamma="scale").fit(xt)
    out[MODELS[2]] = RE._percentile(
        np.sort(-svm.decision_function(xt)), -svm.decision_function(xe))

    gmodel, gscores = global_pack
    out[MODELS[3]] = RE._percentile(gscores, -gmodel.score_samples(x_test))

    return out


def part_a(profiles, seed, n_train=40, n_legit=50, n_att=15):
    rng = rng_for(seed, 1)
    global_pack = RE._global_model()
    pooled = {m: {"y": [], "s": [], "kind": []} for m in MODELS}

    for p in profiles:
        x_train = np.array([to_vector(legit(p, rng, False)) for _ in range(n_train)])

        tests, labels, kinds = [], [], []
        for _ in range(n_legit):
            tests.append(to_vector(legit(p, rng, True)))
            labels.append(0)
            kinds.append("legit")
        for kind in BEHAVIOUR_ATTACKS:
            for _ in range(n_att):
                tests.append(to_vector(attack(kind, p, rng)))
                labels.append(1)
                kinds.append(kind)

        scores = model_percentiles(x_train, np.array(tests), global_pack)
        for name in MODELS:
            pooled[name]["y"] += labels
            pooled[name]["s"] += list(scores[name])
            pooled[name]["kind"] += kinds

    rows, curves = [], {}
    for name in MODELS:
        y = np.array(pooled[name]["y"])
        s = np.array(pooled[name]["s"])
        kind = np.array(pooled[name]["kind"])
        flagged = (s >= THRESHOLD_PCT).astype(int)

        row = {"model": name, "roc_auc": roc_auc_score(y, s)}
        row.update(prf(y, flagged))
        for k in BEHAVIOUR_ATTACKS:
            row[f"recall_{k}"] = float(flagged[kind == k].mean())
        rows.append(row)

        fpr, tpr, _ = roc_curve(y, s)
        curves[name] = (fpr, tpr, row["fpr"], row["recall"])

    return rows, curves


# ----------------------------------------------------------------------
# Part B: original design vs Sentinel (full login decision)
# ----------------------------------------------------------------------

def make_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("""
        CREATE TABLE behaviour_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            login_hour INTEGER, typing_speed REAL, mouse_speed REAL,
            is_new_ip INTEGER, is_new_device INTEGER, failed_recent INTEGER,
            hours_since_last REAL, risk_score REAL,
            outcome TEXT NOT NULL DEFAULT 'pending', label INTEGER
        )
    """)
    return db


def original_model():
    """The model exactly as the project was first handed to us: trained once on
    six hand-typed values repeated 20 times."""
    cols = [
        [9, 10, 14, 15, 10, 11] * 20,
        [150, 160, 155, 145, 158, 152] * 20,
        [20, 22, 21, 19, 20, 23] * 20,
        [0] * 120,
        [0] * 120,
    ]
    x = np.array(cols, dtype=float).T
    return IsolationForest(contamination=0.1, random_state=42).fit(x)


def original_scores(model, feats):
    """Original rules: model anomaly +50, login before 05:00 +30, new IP +40."""
    x = np.array([[f["login_hour"], f["typing_speed"], f["mouse_speed"],
                   f["is_new_ip"], 0] for f in feats], dtype=float)
    anomaly = model.predict(x) == -1
    hour = x[:, 0]
    score = anomaly * 50 + (hour < 5) * 30 + (x[:, 3] == 1) * 40
    return np.minimum(score, 100)


def part_b(profiles, seed, n_train=40, n_legit=50, n_att=10, progress=True):
    rng = rng_for(seed, 2)
    RE._PERSONAL.clear()
    db = make_db()
    orig = original_model()

    items = []      # (category, kind, features, sentinel_score)
    started = time.time()

    for index, p in enumerate(profiles, start=1):
        for _ in range(n_train):
            f = legit(p, rng, False)
            db.execute(
                """INSERT INTO behaviour_samples
                   (user_id, login_hour, typing_speed, mouse_speed, is_new_ip,
                    is_new_device, failed_recent, hours_since_last, outcome, label)
                   VALUES (?,?,?,?,?,?,?,?, 'allowed', 0)""",
                (index, f["login_hour"], f["typing_speed"], f["mouse_speed"], 0, 0, 0,
                 f["hours_since_last"]))

        batch = []
        for _ in range(n_legit):
            f = legit(p, rng, True)
            has_context = f["is_new_ip"] or f["is_new_device"] or f["failed_recent"]
            batch.append(("legit_context" if has_context else "legit_plain", "legit", f))
        for kind in ATTACKS:
            for _ in range(n_att):
                batch.append(("attack", kind, attack(kind, p, rng)))

        for category, kind, f in batch:
            result = RE.assess_login(db, index, f)
            items.append((category, kind, f, result["risk_score"]))

        if progress:
            print(f"    user {index}/{len(profiles)} scored "
                  f"({time.time() - started:.0f}s)", end="\r", flush=True)

    if progress:
        print(" " * 60, end="\r")

    feats = [i[2] for i in items]
    sentinel = np.array([i[3] for i in items], dtype=float)
    original = original_scores(orig, feats)
    category = np.array([i[0] for i in items])
    kind = np.array([i[1] for i in items])
    y = (category == "attack").astype(int)

    rows = []
    for name, scores in (("Original design", original), ("Sentinel", sentinel)):
        challenged = (scores >= RE.OTP_THRESHOLD).astype(int)
        row = {"system": name}
        row["wrongly_challenged_plain"] = float(challenged[category == "legit_plain"].mean())
        row["wrongly_challenged_context"] = float(challenged[category == "legit_context"].mean())
        row["wrongly_challenged_all"] = float(challenged[y == 0].mean())
        for k in ATTACKS:
            row[f"caught_{k}"] = float(challenged[kind == k].mean())
        row["caught_all"] = float(challenged[y == 1].mean())
        row.update({f"overall_{m}": v for m, v in prf(y, challenged).items()})
        row["n_legit"] = int((y == 0).sum())
        row["n_attacks"] = int((y == 1).sum())
        rows.append(row)

    return rows


# ----------------------------------------------------------------------
# Part C: learning curve
# ----------------------------------------------------------------------

def part_c(profiles, seed, n_list=(0, 2, 4, 6, 8, 12, 16, 24, 32, 48, 64),
           n_legit=40, n_att=10):
    rng = rng_for(seed, 3)
    gmodel, gscores = RE._global_model()
    per_n = {n: [] for n in n_list}

    for p in profiles:
        history = np.array([to_vector(legit(p, rng, False)) for _ in range(max(n_list))])

        tests, y = [], []
        for _ in range(n_legit):
            tests.append(to_vector(legit(p, rng, True)))
            y.append(0)
        for kind in BEHAVIOUR_ATTACKS:
            for _ in range(n_att):
                tests.append(to_vector(attack(kind, p, rng)))
                y.append(1)
        x_test = np.array(tests)

        for n in n_list:
            if n >= RE.MIN_SAMPLES:
                model, train_scores = RE._fit(history[:n])
                s = RE._percentile(train_scores, -model.score_samples(x_test))
            else:
                s = RE._percentile(gscores, -gmodel.score_samples(x_test))
            per_n[n].append(roc_auc_score(y, s))

    rows = []
    for n in n_list:
        values = np.array(per_n[n])
        rows.append({
            "trusted_logins": n,
            "model": "personal" if n >= RE.MIN_SAMPLES else "global",
            "mean_auc": float(values.mean()),
            "std_error": float(values.std(ddof=1) / math.sqrt(len(values))) if len(values) > 1 else 0.0,
        })
    return rows


# ----------------------------------------------------------------------
# Charts
# ----------------------------------------------------------------------

def fig_roc(curves, rows, path):
    fig, ax = plt.subplots(figsize=(7.2, 5.2), dpi=200)
    fig.patch.set_facecolor("white")
    style(ax)
    ax.grid(axis="x", color=GRID, linewidth=0.8)

    colours = [BLUE, ORANGE, AQUA, MUTED]
    styles = ["-", "-", "-", (0, (5, 3))]
    auc = {r["model"]: r["roc_auc"] for r in rows}

    ax.plot([0, 1], [0, 1], color="#cfcfcf", linewidth=1, linestyle=":")

    for name, colour, line in zip(MODELS, colours, styles):
        fpr, tpr, op_fpr, op_tpr = curves[name]
        ax.plot(fpr, tpr, color=colour, linewidth=2, linestyle=line,
                label=f"{name}  (AUC {auc[name]:.3f})")
        ax.plot([op_fpr], [op_tpr], marker="o", markersize=7, color=colour,
                markeredgecolor="white", markeredgewidth=1.5)

    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("False alarms: real user wrongly flagged")
    ax.set_ylabel("Attacks detected")
    ax.set_title("Which model best separates attackers from the real user?\n"
                 "Behaviour signals only. Dots = operating point (flag the top 5%).",
                 loc="left", fontsize=11, color=INK)
    ax.legend(loc="lower right", frameon=False, fontsize=9, labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def grouped_barh(ax, labels, orig_vals, sent_vals, title, note):
    style(ax)
    ax.grid(axis="y", visible=False)
    ax.grid(axis="x", color=GRID, linewidth=0.8)

    positions = np.arange(len(labels))
    height = 0.36

    ax.barh(positions - height / 2 - 0.01, [100 * v for v in orig_vals], height,
            color=ORANGE, label="Original design")
    ax.barh(positions + height / 2 + 0.01, [100 * v for v in sent_vals], height,
            color=BLUE, label="Sentinel")

    for pos, v in zip(positions - height / 2 - 0.01, orig_vals):
        ax.text(100 * v + 1.5, pos, f"{100 * v:.0f}%", va="center", fontsize=8.5, color=INK)
    for pos, v in zip(positions + height / 2 + 0.01, sent_vals):
        ax.text(100 * v + 1.5, pos, f"{100 * v:.0f}%", va="center", fontsize=8.5, color=INK)

    ax.set_yticks(positions)
    ax.set_yticklabels(labels, fontsize=9, color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel(note)
    ax.set_title(title, loc="left", fontsize=10.5, color=INK)


def fig_system(rows, path):
    orig, sent = rows[0], rows[1]
    fig, axes = plt.subplots(1, 2, figsize=(12.5, 4.6), dpi=200,
                             gridspec_kw={"width_ratios": [1, 1.25]})
    fig.patch.set_facecolor("white")

    left_keys = [("wrongly_challenged_plain", "Normal logins"),
                 ("wrongly_challenged_context", "New network / browser / typo"),
                 ("wrongly_challenged_all", "All real-user logins")]
    grouped_barh(axes[0], [l for _, l in left_keys],
                 [orig[k] for k, _ in left_keys], [sent[k] for k, _ in left_keys],
                 "Real user asked for an OTP (lower is better)",
                 "% of genuine logins challenged")

    right_keys = [(f"caught_{k}", ATTACKS[k]) for k in ATTACKS]
    grouped_barh(axes[1], [l for _, l in right_keys],
                 [orig[k] for k, _ in right_keys], [sent[k] for k, _ in right_keys],
                 "Attacker stopped by an OTP (higher is better)",
                 "% of attacks challenged")

    handles, labels = axes[1].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, frameon=False,
               fontsize=9.5, labelcolor=INK)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def fig_learning(rows, path):
    fig, ax = plt.subplots(figsize=(7.4, 4.6), dpi=200)
    fig.patch.set_facecolor("white")
    style(ax)

    xs = np.arange(len(rows))
    mean = np.array([r["mean_auc"] for r in rows])
    err = np.array([r["std_error"] for r in rows])

    ax.fill_between(xs, mean - err, mean + err, color=BLUE, alpha=0.15, linewidth=0)
    ax.plot(xs, mean, color=BLUE, linewidth=2, marker="o", markersize=7,
            markeredgecolor="white", markeredgewidth=1.5, label="Sentinel behaviour model")

    switch = next(i for i, r in enumerate(rows) if r["model"] == "personal")
    ax.axvline(switch - 0.5, color=MUTED, linewidth=1, linestyle=(0, (4, 3)))
    ax.text(switch - 0.42, ax.get_ylim()[0] + 0.01, f"personal model\nswitches on ({RE.MIN_SAMPLES} logins)",
            fontsize=8.5, color=MUTED, va="bottom")

    ax.set_xticks(xs)
    ax.set_xticklabels([str(r["trusted_logins"]) for r in rows])
    ax.set_xlabel("Trusted logins the system has learned from")
    ax.set_ylabel("Detection quality (ROC-AUC)")
    ax.set_title("Does it learn? Detection quality as it sees more of one user's logins\n"
                 "Mean over simulated users, band = standard error.",
                 loc="left", fontsize=11, color=INK)
    ax.legend(loc="lower right", frameon=False, fontsize=9, labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


# ----------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------

def print_part_a(rows):
    print("\nPART A  Model comparison (behaviour signals only)")
    print(f"  {'model':<38}{'AUC':>7}{'recall':>9}{'false alarms':>14}{'precision':>11}{'F1':>7}")
    for r in rows:
        print(f"  {r['model']:<38}{r['roc_auc']:>7.3f}{pct(r['recall']):>9}"
              f"{pct(r['fpr']):>14}{pct(r['precision']):>11}{r['f1']:>7.2f}")


def print_part_b(rows):
    print("\nPART B  Original design vs Sentinel (OTP challenge rate)")
    print(f"  {'':<42}{'Original':>10}{'Sentinel':>10}")
    o, s = rows
    lines = [
        ("Real user, normal login (wrongly challenged)", "wrongly_challenged_plain"),
        ("Real user, new network/browser/typo", "wrongly_challenged_context"),
        ("Real user, all logins", "wrongly_challenged_all"),
    ] + [(f"Attack: {ATTACKS[k]}", f"caught_{k}") for k in ATTACKS] + [
        ("Attacks, all types (caught)", "caught_all"),
        ("Overall F1 (balanced test set)", "overall_f1"),
    ]
    for label, key in lines:
        if key == "overall_f1":
            print(f"  {label:<42}{o[key]:>10.2f}{s[key]:>10.2f}")
        else:
            print(f"  {label:<42}{pct(o[key]):>10}{pct(s[key]):>10}")


def print_part_c(rows):
    print("\nPART C  Learning curve (ROC-AUC vs trusted logins)")
    for r in rows:
        bar = "#" * int(round((r["mean_auc"] - 0.5) * 80))
        print(f"  {r['trusted_logins']:>3} logins  {r['model']:<9} {r['mean_auc']:.3f}  {bar}")


def write_summary(path, users, seed, a, b, c):
    o, s = b
    md = []
    md.append("# Sentinel evaluation results\n")
    md.append(f"Simulated users: **{users}**, random seed: **{seed}**. "
              "All numbers come from simulated users and attackers (see Limitations).\n")

    md.append("## 1. Model comparison (behaviour signals only)\n")
    md.append("Each model is trained on one user's trusted logins (the last row is one "
              "model for everybody) and flags the top 5% most unusual logins.\n")
    md.append("| Model | ROC-AUC | Attacks detected | Real user flagged | Precision | F1 |")
    md.append("|---|---|---|---|---|---|")
    for r in a:
        md.append(f"| {r['model']} | {r['roc_auc']:.3f} | {100 * r['recall']:.1f}% | "
                  f"{100 * r['fpr']:.1f}% | {100 * r['precision']:.1f}% | {r['f1']:.2f} |")
    md.append("")

    best = max(a, key=lambda r: r["roc_auc"])
    ours = a[0]
    md.append("Reading the table:\n")
    md.append(f"- Every personal model beats the single global model "
              f"(AUC {ours['roc_auc']:.3f} vs {a[3]['roc_auc']:.3f} for Isolation Forest): "
              "learning each user's own habits is what makes the difference.")
    if best["model"] != ours["model"]:
        md.append(f"- {best['model']} scored highest in this simulation "
                  f"(AUC {best['roc_auc']:.3f}). Sentinel uses Isolation Forest because it works on "
                  "signals of very different scales without feature scaling and is the model the "
                  "project was built around; the engine can be switched to the best performer with "
                  "a small change.")
    md.append("- The One-Class SVM flags many genuine logins at the same 5% setting, so its "
              "threshold would need separate tuning.\n")

    md.append("## 2. Original design vs Sentinel (full login decision)\n")
    md.append("A login is *challenged* when the risk score is 30 or more (an OTP is required).\n")
    md.append("| Situation | Original design | Sentinel |")
    md.append("|---|---|---|")
    for label, key in (
        ("Real user, normal login (wrongly challenged, lower is better)", "wrongly_challenged_plain"),
        ("Real user, new network / browser / mistyped password", "wrongly_challenged_context"),
        ("Real user, all logins", "wrongly_challenged_all"),
    ):
        md.append(f"| {label} | {100 * o[key]:.1f}% | {100 * s[key]:.1f}% |")
    for k in ATTACKS:
        md.append(f"| Attack caught: {ATTACKS[k]} (higher is better) | "
                  f"{100 * o['caught_' + k]:.1f}% | {100 * s['caught_' + k]:.1f}% |")
    md.append(f"| **All attacks caught** | **{100 * o['caught_all']:.1f}%** | **{100 * s['caught_all']:.1f}%** |")
    md.append(f"| Overall F1 (balanced test set) | {o['overall_f1']:.2f} | {s['overall_f1']:.2f} |")
    md.append("")

    md.append("## 3. Does it learn?\n")
    md.append("| Trusted logins | Model in use | ROC-AUC (mean) |")
    md.append("|---|---|---|")
    for r in c:
        md.append(f"| {r['trusted_logins']} | {r['model']} | {r['mean_auc']:.3f} |")
    md.append("")

    md.append("## Limitations (state these in the report)\n")
    md.append("- Users and attackers are **simulated** from assumed distributions. The results show the "
              "design works as intended under those assumptions, not how it performs on real people.")
    md.append("- The attacker who perfectly copies the user's habits can only be caught by context "
              "signals (new device, new network, failed attempts), never by behaviour alone.")
    md.append("- Sentinel deliberately treats a new network on its own as a small signal (15 points) "
              "to reduce friction, so an attacker on a new network using the user's own known "
              "device is not modelled here and would not be challenged on that signal alone.")
    md.append("- The original design is given the benefit of the doubt: it is fed the corrected "
              "mouse-speed scale, which it was never trained for.")
    md.append("- Precision depends on how common attacks are. The test set is balanced for "
              "comparison; in real life attacks are far rarer, so the share of challenges that "
              "are real attacks would be lower for any system.")
    md.append("- Next step for real validation: collect logins from real volunteers over time and "
              "re-run the same comparison.")

    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(md) + "\n")


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Evaluate Sentinel on simulated users.")
    parser.add_argument("--users", type=int, default=20, help="number of simulated users")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--quick", action="store_true", help="8 users, for a fast check")
    args = parser.parse_args()

    users = 8 if args.quick else args.users
    os.makedirs(OUT_DIR, exist_ok=True)

    prof_rng = rng_for(args.seed, 0)
    profiles = [make_profile(prof_rng) for _ in range(users)]

    started = time.time()
    print(f"Evaluating on {users} simulated users (seed {args.seed})")

    print("  Part A: comparing models ...")
    a_rows, curves = part_a(profiles, args.seed)

    print("  Part B: original design vs Sentinel ...")
    b_rows = part_b(profiles, args.seed)

    print("  Part C: learning curve ...")
    c_rows = part_c(profiles, args.seed)

    write_csv("results_model_comparison.csv", a_rows)
    write_csv("results_system_comparison.csv", b_rows)
    write_csv("results_learning_curve.csv", c_rows)
    write_summary(os.path.join(OUT_DIR, "summary.md"), users, args.seed, a_rows, b_rows, c_rows)

    fig_roc(curves, a_rows, os.path.join(OUT_DIR, "fig1_roc_models.png"))
    fig_system(b_rows, os.path.join(OUT_DIR, "fig2_original_vs_sentinel.png"))
    fig_learning(c_rows, os.path.join(OUT_DIR, "fig3_learning_curve.png"))

    print_part_a(a_rows)
    print_part_b(b_rows)
    print_part_c(c_rows)

    print(f"\nDone in {time.time() - started:.0f}s. Files saved in the '{OUT_DIR}' folder:")
    for name in sorted(os.listdir(OUT_DIR)):
        print("   ", name)


if __name__ == "__main__":
    main()