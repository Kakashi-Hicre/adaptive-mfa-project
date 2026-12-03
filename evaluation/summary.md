# Sentinel evaluation results

Simulated users: **20**, random seed: **42**. All numbers come from simulated users and attackers (see Limitations).

## 1. Model comparison (behaviour signals only)

Each model is trained on one user's trusted logins (the last row is one model for everybody) and flags the top 5% most unusual logins.

| Model | ROC-AUC | Attacks detected | Real user flagged | Precision | F1 |
|---|---|---|---|---|---|
| Isolation Forest (personal) | 0.946 | 79.6% | 7.6% | 92.6% | 0.86 |
| Local Outlier Factor (personal) | 0.984 | 99.2% | 7.3% | 94.2% | 0.97 |
| One-Class SVM (personal) | 0.811 | 100.0% | 37.9% | 76.0% | 0.86 |
| Isolation Forest (one global model) | 0.724 | 38.8% | 8.3% | 84.9% | 0.53 |

Reading the table:

- Every personal model beats the single global model (AUC 0.946 vs 0.724 for Isolation Forest): learning each user's own habits is what makes the difference.
- Local Outlier Factor (personal) scored highest in this simulation (AUC 0.984). Sentinel uses Isolation Forest because it works on signals of very different scales without feature scaling and is the model the project was built around; the engine can be switched to the best performer with a small change.
- The One-Class SVM flags many genuine logins at the same 5% setting, so its threshold would need separate tuning.

## 2. Original design vs Sentinel (full login decision)

A login is *challenged* when the risk score is 30 or more (an OTP is required).

| Situation | Original design | Sentinel |
|---|---|---|
| Real user, normal login (wrongly challenged, lower is better) | 15.1% | 3.6% |
| Real user, new network / browser / mistyped password | 60.9% | 34.5% |
| Real user, all logins | 20.1% | 7.0% |
| Attack caught: Stolen password (new device and network) (higher is better) | 100.0% | 100.0% |
| Attack caught: Bot / credential stuffing (higher is better) | 100.0% | 100.0% |
| Attack caught: Someone else on the user's own device (higher is better) | 46.0% | 65.5% |
| Attack caught: Attacker copies the user's habits (higher is better) | 100.0% | 100.0% |
| Attack caught: Session hijack at an odd hour (higher is better) | 44.0% | 58.5% |
| **All attacks caught** | **78.0%** | **84.8%** |
| Overall F1 (balanced test set) | 0.79 | 0.88 |

## 3. Does it learn?

| Trusted logins | Model in use | ROC-AUC (mean) |
|---|---|---|
| 0 | global | 0.730 |
| 2 | global | 0.730 |
| 4 | global | 0.730 |
| 6 | global | 0.730 |
| 8 | personal | 0.805 |
| 12 | personal | 0.853 |
| 16 | personal | 0.881 |
| 24 | personal | 0.922 |
| 32 | personal | 0.935 |
| 48 | personal | 0.937 |
| 64 | personal | 0.947 |

## Limitations (state these in the report)

- Users and attackers are **simulated** from assumed distributions. The results show the design works as intended under those assumptions, not how it performs on real people.
- The attacker who perfectly copies the user's habits can only be caught by context signals (new device, new network, failed attempts), never by behaviour alone.
- Sentinel deliberately treats a new network on its own as a small signal (15 points) to reduce friction, so an attacker on a new network using the user's own known device is not modelled here and would not be challenged on that signal alone.
- The original design is given the benefit of the doubt: it is fed the corrected mouse-speed scale, which it was never trained for.
- Precision depends on how common attacks are. The test set is balanced for comparison; in real life attacks are far rarer, so the share of challenges that are real attacks would be lower for any system.
- Next step for real validation: collect logins from real volunteers over time and re-run the same comparison.
