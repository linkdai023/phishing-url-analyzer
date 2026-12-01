import csv
import glob
import sys

from analyzer import analyze

N_BENIGN = 300
THRESHOLDS = [1, 15, 20, 30, 40, 50]
REPORT_THRESHOLD = 30   # 用这个报警线来列出误报和漏报
DEV_PATH = "data/openphish_dev.txt"


def load_lines(path):
    urls = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                urls.append(line)
    return urls


def load_benign(path, n):
    urls = []
    with open(path) as f:
        for rank, domain in csv.reader(f):
            urls.append("https://" + domain)
            if len(urls) == n:
                break
    return urls


def confusion(phishing_scores, benign_scores, threshold):
    tp = sum(1 for s in phishing_scores if s >= threshold)
    fn = len(phishing_scores) - tp
    fp = sum(1 for s in benign_scores if s >= threshold)
    tn = len(benign_scores) - fp
    return tp, fn, fp, tn


def main():
    # Usage:
    #   python3 evaluate.py                          -> development set
    #   python3 evaluate.py data/openphish_test.txt  -> a test set
    phishing_path = sys.argv[1] if len(sys.argv) > 1 else DEV_PATH
    phishing = load_lines(phishing_path)

    if phishing_path != DEV_PATH:
        # The feed is a rolling list: some URLs may also be in older sets we have
        # already looked at. Remove them, otherwise the "test" would include
        # questions we already saw.
        seen = set()
        for other in sorted(glob.glob("data/openphish_*.txt")):
            if other != phishing_path:
                seen |= set(load_lines(other))
        before = len(phishing)
        phishing = [u for u in phishing if u not in seen]
        print(f"Test set: {phishing_path}  ({before - len(phishing)} URLs already seen in older sets were removed)")
    else:
        print(f"Development set: {phishing_path}")
    benign = load_benign("data/top-1m.csv", N_BENIGN) + load_lines("data/benign_free_hosting.txt")

    phishing_scores = [analyze(u)["risk_score"] for u in phishing]
    benign_scores = [analyze(u)["risk_score"] for u in benign]

    print(f"Phishing: {len(phishing)}   Benign: {len(benign)}\n")
    print("Threshold    TP    FN    FP    TN   Precision   Recall")
    for t in THRESHOLDS:
        tp, fn, fp, tn = confusion(phishing_scores, benign_scores, t)
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        print(f"{t:>9} {tp:>5} {fn:>5} {fp:>5} {tn:>5} {precision:>11.1%} {recall:>8.1%}")

    missed = [u for u, s in zip(phishing, phishing_scores) if s < REPORT_THRESHOLD]
    false_alarms = [u for u, s in zip(benign, benign_scores) if s >= REPORT_THRESHOLD]

    print(f"\nAt threshold {REPORT_THRESHOLD}:")
    print("False alarms:")
    for url in false_alarms:
        print("  ", url)

    with open("data/missed.txt", "w") as f:
        for url in missed:
            f.write(url + "\n")
    print(f"{len(missed)} missed URLs written to data/missed.txt")


main()