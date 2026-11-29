import time
import tracemalloc
from typing import List, Dict, Any

import config
from hasher import hash_password, verify_password

ALGORITHMS = ["sha256", "bcrypt", "argon2id"]

def benchmark_usability(password: str = "password123", iterations: int = 5) -> List[Dict[str, Any]]:
    results = []
    for algo in ALGORITHMS:
        hash_times = []
        verify_times = []
        cpu_times = []

        tracemalloc.start()
        for _ in range(iterations):
            t0 = time.perf_counter()
            c0 = time.process_time()
            h = hash_password(password, algo)
            c1 = time.process_time()
            t1 = time.perf_counter()

            hash_times.append((t1 - t0) * 1000)
            cpu_times.append((c1 - c0) * 1000)

            v0 = time.perf_counter()
            verify_password(password, h, algo)
            v1 = time.perf_counter()
            verify_times.append((v1 - v0) * 1000)

        _, peak_py_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        if algo == "argon2id":
            crypto_mem_kb = float(config.ARGON2_MEMORY_COST)
        elif algo == "bcrypt":
            crypto_mem_kb = 4.0
        else:
            crypto_mem_kb = 0.25

        results.append({
            "algorithm": algo,
            "hash_time_ms": sum(hash_times) / iterations,
            "verify_time_ms": sum(verify_times) / iterations,
            "cpu_time_ms": sum(cpu_times) / iterations,
            "peak_memory_kb": peak_py_bytes / 1024 + crypto_mem_kb
        })
    return results

def print_benchmark_table(results: List[Dict[str, Any]]) -> None:
    print(f"\n{'Algorithm':<12} | {'Hash (ms)':<12} | {'Login (ms)':<12} | {'CPU (ms)':<12} | {'Memory (KB)':<12}")
    print("-" * 70)
    for r in results:
        print(
            f"{r['algorithm']:<12} | "
            f"{r['hash_time_ms']:<12.2f} | "
            f"{r['verify_time_ms']:<12.2f} | "
            f"{r['cpu_time_ms']:<12.2f} | "
            f"{r['peak_memory_kb']:<12.2f}"
        )