import json, os, sys
import numpy as np, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
H = os.path.dirname(os.path.abspath(__file__)); OUT = sys.argv[1] if len(sys.argv) > 1 else H
R = json.load(open(H + "/results.json")); E = R["E1_layers"]; T = R["E2_signatures"]["tlsh"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.spines.top": False, "axes.spines.right": False})
L = ["rules only", "heuristics only", "full engine"]
f, a = plt.subplots(figsize=(4.4, 2.6)); x = np.arange(3)
a.bar(x - .2, [E[l]["suspicious_30"]["recall"] * 100 for l in L], .4, color="#eb6834", label="Malware flagged (recall)")
a.bar(x + .2, [E[l]["suspicious_30"]["fpr"] * 100 for l in L], .4, color="#2a78d6", label="Benign flagged (FPR)")
for i, l in enumerate(L): a.text(i - .2, E[l]["suspicious_30"]["recall"] * 100 + 1.5, f"{E[l]['suspicious_30']['recall']*100:.0f}", ha="center", fontsize=7.5)
a.set_xticks(x); a.set_xticklabels(L); a.set_ylabel("% of files (score >= 30)"); a.legend(frameon=False, fontsize=7.5)
f.tight_layout(); f.savefig(OUT + "/fig_layers.png", dpi=230); plt.close()
th = [int(k) for k in T]; f, a = plt.subplots(figsize=(4.4, 2.7))
for key, c, lab, mk in (("mutated_copies", "#1baf7a", "Modified copies of known samples", "^"), ("same_family_new_samples", "#eb6834", "New samples, known family", "o"), ("unseen_family", "#52514e", "Unseen family", "s"), ("benign_fp", "#2a78d6", "Benign (false positive)", "D")):
    a.plot(th, [T[str(t)][key] * 100 for t in th], marker=mk, color=c, lw=2, label=lab)
a.axvline(70, color="#999", ls=":"); a.text(72, 50, "default\n70", fontsize=7, color="#555")
a.set_xlabel("TLSH distance threshold"); a.set_ylabel("Detected (%)"); a.legend(frameon=False, fontsize=7)
f.tight_layout(); f.savefig(OUT + "/fig_tlsh.png", dpi=230); plt.close()
P = [p for p in E["per_check"] if p[1] + p[2] > 0.004][:12]
f, a = plt.subplots(figsize=(4.4, 3.2)); y = np.arange(len(P))
a.barh(y - .2, [p[1] * 100 for p in P], .4, color="#eb6834", label="Malware"); a.barh(y + .2, [p[2] * 100 for p in P], .4, color="#2a78d6", label="Benign")
a.set_yticks(y); a.set_yticklabels([p[0].replace("H: ", "(heur) ").replace("_", " ") for p in P], fontsize=7); a.invert_yaxis(); a.set_xlabel("Files on which the check fired (%)"); a.legend(frameon=False)
f.tight_layout(); f.savefig(OUT + "/fig_checks.png", dpi=230); plt.close(); print("ok")
