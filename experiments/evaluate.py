"""Evaluation of the antivirus engine on real Windows PE files (static reading only; nothing is executed).

Usage: python experiments/evaluate.py <corpus_dir>
corpus_dir/{benign,malware}/<sha256> and corpus_dir/manifest.json (sha256, label, source family).
The corpus is the same one used for the Static File Inspector paper (theZoo malware + PyPI wheel DLLs);
samples are NOT stored in this repository.
E1 layer contribution  E2 exact vs fuzzy (TLSH) signatures  E3 real-time monitor latency  E4 throughput.
"""
import json, os, random, sys, tempfile, time, shutil
from collections import defaultdict
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
from av.scanner import Scanner, verdict_for  # noqa: E402
from av.signatures import SignatureDB, tlsh_of, _tlsh  # noqa: E402
from av.monitor import FolderMonitor  # noqa: E402
C = sys.argv[1]; MAN = json.load(open(os.path.join(C, "manifest.json"))); OUT = {}
path = lambda m: os.path.join(C, m["label"], m["sha256"])

def mets(y, p):
    tp = sum(1 for a, b in zip(y, p) if a and b); fp = sum(1 for a, b in zip(y, p) if not a and b)
    fn = sum(1 for a, b in zip(y, p) if a and not b); tn = len(y) - tp - fp - fn
    pr = tp / (tp + fp) if tp + fp else 0; rc = tp / (tp + fn) if tp + fn else 0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": pr, "recall": rc, "fpr": fp / (fp + tn) if fp + tn else 0, "f1": 2 * pr * rc / (pr + rc) if pr + rc else 0}

# ---------------- E1: which layer catches what (default rules + heuristics, empty signature DB)
tmpd = tempfile.mkdtemp(); empty = os.path.join(tmpd, "empty.json"); json.dump({"version": "empty", "signatures": []}, open(empty, "w"))
S = Scanner(signatures=empty); rows = []
t0 = time.perf_counter()
for m in MAN:
    # scan under a neutral .exe name so the extension rules do not fire on hash-named files
    r = S.scan_file(path(m), "full", display_name="sample.exe")
    rs = sum(x["points"] for x in r["reasons"] if x["source"] == "Rule"); hs = sum(x["points"] for x in r["reasons"] if x["source"] == "Heuristic")
    rows.append({"y": m["label"] == "malware", "fam": m["source"], "score": r["score"], "rule": min(rs, 100), "heur": min(hs, 100),
                 "rules_hit": [h["rule"] for h in r["rules"]], "heur_hit": [h["check"] for h in r["heuristics"]]})
el = time.perf_counter() - t0
y = [r["y"] for r in rows]; E1 = {}
for name, key in (("rules only", "rule"), ("heuristics only", "heur"), ("full engine", "score")):
    E1[name] = {"suspicious_30": mets(y, [r[key] >= 30 for r in rows]), "malicious_70": mets(y, [r[key] >= 70 for r in rows])}
hits = defaultdict(lambda: [0, 0])
for r in rows:
    for h in set(r["rules_hit"]) | {"H: " + x for x in set(r["heur_hit"])}: hits[h][0 if r["y"] else 1] += 1
nm, nb = sum(y), len(y) - sum(y)
E1["per_check"] = sorted([(k, v[0] / nm, v[1] / nb) for k, v in hits.items()], key=lambda t: -t[1])
OUT["E1_layers"] = E1; OUT["corpus"] = {"malware": nm, "benign": nb, "families": len({r["fam"] for r in rows if r["y"]})}
OUT["E4_throughput"] = {"files": len(MAN), "seconds": el, "files_per_s": len(MAN) / el, "mb": sum(os.path.getsize(path(m)) for m in MAN) / 2**20}

# ---------------- E2: exact SHA-256 vs TLSH similarity signatures
random.seed(3); fam = defaultdict(list)
for m in MAN:
    if m["label"] == "malware": fam[m["source"]].append(m)
fams = sorted(fam); random.shuffle(fams); known = set(fams[: len(fams) // 2])
train, test_same, test_new = [], [], []
for f in fams:
    items = fam[f][:]; random.shuffle(items)
    if f in known:
        k = max(1, len(items) // 2); train += items[:k]; test_same += items[k:]
    else:
        test_new += items
benign = [m for m in MAN if m["label"] == "benign"]
dig = {m["sha256"]: tlsh_of(open(path(m), "rb").read()) for m in MAN}
trainsig = [(m, dig[m["sha256"]]) for m in train if dig[m["sha256"]]]
def nearest(d):
    return min((_tlsh.diff(d, t) for _, t in trainsig), default=999) if d else 999
dist = {m["sha256"]: nearest(dig[m["sha256"]]) for m in test_same + test_new + benign}
# 1-byte mutated copies of training samples (re-packing stand-in): append a byte, flip one byte in the overlay area
mut = []
for m, _ in trainsig:
    b = bytearray(open(path(m), "rb").read()); b[-1] ^= 0xFF; b += b"\x00" * 16
    mut.append(nearest(tlsh_of(bytes(b))))
TH = [10, 20, 30, 40, 50, 70, 100, 150]
OUT["E2_signatures"] = {
    "train_samples": len(train), "train_with_tlsh": len(trainsig), "test_same_family": len(test_same), "test_unseen_family": len(test_new), "benign": len(benign),
    "tlsh_coverage": sum(1 for m in MAN if dig[m["sha256"]]) / len(MAN),
    "exact_sha256": {"mutated_copies": 0.0, "same_family_new_samples": 0.0, "unseen_family": 0.0, "benign_fp": 0.0},
    "tlsh": {str(t): {"mutated_copies": sum(d <= t for d in mut) / len(mut), "same_family_new_samples": sum(dist[m["sha256"]] <= t for m in test_same) / len(test_same),
                      "unseen_family": sum(dist[m["sha256"]] <= t for m in test_new) / len(test_new), "benign_fp": sum(dist[m["sha256"]] <= t for m in benign) / len(benign)} for t in TH}}

# ---------------- E3: real-time monitor latency (harmless EICAR file, polling interval 0.5 s and 2 s)
from av.samples import eicar_bytes
lat = {}
for iv in (0.5, 2.0):
    d = tempfile.mkdtemp(); got = []
    mon = FolderMonitor(d, Scanner(), interval=iv, on_result=lambda r: got.append(time.perf_counter())); mon.start()
    L = []
    for i in range(10):
        got.clear(); t = time.perf_counter(); open(os.path.join(d, f"t{i}.com"), "wb").write(eicar_bytes())
        while not got and time.perf_counter() - t < 10: time.sleep(0.01)
        if got: L.append(got[0] - t)
        time.sleep(iv * 0.37)
    mon.stop(); shutil.rmtree(d, ignore_errors=True)
    lat[str(iv)] = {"mean_s": sum(L) / len(L), "max_s": max(L), "n": len(L)}
OUT["E3_monitor_latency"] = lat
json.dump(OUT, open(os.path.join(HERE, "results.json"), "w"), indent=1, default=float)
print(json.dumps({k: v for k, v in OUT.items() if k != "E1_layers"}, indent=1)[:3000]); print(json.dumps(E1["full engine"], indent=1)); print(E1["per_check"][:20])
