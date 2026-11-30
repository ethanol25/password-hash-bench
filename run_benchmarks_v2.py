
import csv
import platform
import statistics
import time

import config
from hasher import hash_password, verify_password
from attacks import dictionary_attack

ALGORITHMS = ["sha256", "bcrypt", "argon2id"]

# --- A: throughput settings (guesses per trial chosen so each trial takes a few seconds)
GUESSES_PER_TRIAL = {"sha256": 200_000, "bcrypt": 25, "argon2id": 100}
TRIALS = 5

# --- B: real cracking settings
RANKS = [1, 10, 100, 1_000, 10_000, 1_000_000]   # position of the target word in the wordlist
CRACK_TIMEOUT_SEC = 60
CRACK_REPEATS = 3

# --- C: password spaces (name, alphabet size, length)
SPACES = [
    ("lower, len 6", 26, 6),
    ("lower+digits, len 8", 36, 8),
    ("letters+digits, len 8", 62, 8),
    ("all printable (94), len 8", 94, 8),
    ("all printable (94), len 12", 94, 12),
]


def load_ranked_words(ranks):
    wanted = set(ranks)
    found = {}
    with open(config.WORDLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        i = 0
        for line in f:
            w = line.strip()
            if not w:
                continue
            i += 1
            if i in wanted:
                found[i] = w
                if len(found) == len(wanted):
                    break
    return found


def load_candidates(n):
    out = []
    with open(config.WORDLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w:
                out.append(w)
                if len(out) >= n:
                    break
    return out


def measure_throughput():
    rows = []
    for algo in ALGORITHMS:
        n = GUESSES_PER_TRIAL[algo]
        candidates = load_candidates(n)
        # a password that is NOT in the candidate list, so every guess is a miss
        hashed = hash_password("§not-in-list§", algo)
        verify_password(candidates[0], hashed, algo)  # warm-up
        rates = []
        for t in range(TRIALS):
            start = time.perf_counter()
            for c in candidates:
                verify_password(c, hashed, algo)
            elapsed = time.perf_counter() - start
            rates.append(n / elapsed)
            print(f"  throughput {algo} trial {t + 1}/{TRIALS}: {n / elapsed:,.1f} guesses/s")
        rows.append({
            "algorithm": algo,
            "guesses_per_trial": n,
            "trials": TRIALS,
            "mean_rate": statistics.mean(rates),
            "median_rate": statistics.median(rates),
            "stdev_rate": statistics.stdev(rates),
            "min_rate": min(rates),
            "max_rate": max(rates),
        })
    return rows


def measure_cracking(rate_by_algo):
    words = load_ranked_words(RANKS)
    rows = []
    for algo in ALGORITHMS:
        timed_out_at = None
        for rank in RANKS:
            word = words[rank]
            row = {"algorithm": algo, "wordlist_rank": rank, "password": word}
            if timed_out_at is not None:
                # a lower rank already hit the timeout, so skip and project instead
                row.update(cracked="not attempted", time_ms_mean="", attempts_mean="",
                           projected_time_s=rank / rate_by_algo[algo])
                rows.append(row)
                continue
            hashed = hash_password(word, algo)
            runs = []
            for _ in range(CRACK_REPEATS):
                r = dictionary_attack(hashed, algo, timeout_sec=CRACK_TIMEOUT_SEC)
                runs.append(r)
                if not r["cracked"]:
                    break  # no point repeating a timeout
            ok = all(r["cracked"] for r in runs)
            print(f"  crack {algo} rank {rank:>9,}: "
                  f"{'cracked' if ok else 'TIMEOUT'} in {statistics.mean(r['time_ms'] for r in runs) / 1000:.2f} s")
            row.update(
                cracked="yes" if ok else "no (timeout)",
                time_ms_mean=statistics.mean(r["time_ms"] for r in runs),
                attempts_mean=statistics.mean(r["attempts"] for r in runs),
                projected_time_s=rank / rate_by_algo[algo],
            )
            if not ok:
                timed_out_at = rank
            rows.append(row)
    return rows


def human(seconds):
    for unit, size in (("years", 31_557_600), ("days", 86_400), ("hours", 3_600), ("min", 60)):
        if seconds >= size:
            return f"{seconds / size:,.3g} {unit}"
    return f"{seconds:,.3g} s"


def project(rate_by_algo):
    rows = []
    for name, alphabet, length in SPACES:
        keyspace = alphabet ** length
        for algo in ALGORITHMS:
            worst = keyspace / rate_by_algo[algo]
            rows.append({
                "password_space": name, "keyspace": keyspace, "algorithm": algo,
                "rate_guesses_per_s": rate_by_algo[algo],
                "worst_case_seconds": worst, "worst_case_readable": human(worst),
                "average_case_readable": human(worst / 2),
            })
    return rows


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} rows to {path}")


if __name__ == "__main__":
    meta = (f"python {platform.python_version()} | {platform.platform()} | {platform.processor()}\n"
            f"bcrypt rounds={config.BCRYPT_ROUNDS} | argon2 t={config.ARGON2_TIME_COST} "
            f"m={config.ARGON2_MEMORY_COST}KiB p={config.ARGON2_PARALLELISM}\n"
            f"single-process, single-core verify_password loop; wordlist={config.WORDLIST_FILE.name}\n")
    print(meta)
    with open("results_meta.txt", "w", encoding="utf-8") as f:
        f.write(meta)

    print("A. Throughput")
    thr = measure_throughput()
    write_csv(thr, "results_throughput.csv")
    rate = {r["algorithm"]: r["median_rate"] for r in thr}

    print("B. Real dictionary cracking by wordlist rank")
    write_csv(measure_cracking(rate), "results_cracking.csv")

    print("C. Projection")
    write_csv(project(rate), "results_projection.csv")
