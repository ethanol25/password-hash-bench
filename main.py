import string
from auth import register_user, auth_user, load_users
from generator import generate_password
from benchmark import benchmark_usability, print_benchmark_table, benchmark_argon2, print_argon2_table
from attacks import dictionary_attack, brute_force_attack
from run_benchmarks import run_all_benchmarks, write_csv

def select_algorithm() -> str:
    print("\nSelect Hashing Algorithm: ")
    print("1. SHA-256")
    print("2. bcrypt")
    print("3. Argon2id")
    choice = input("Choice [1-3]: ").strip()
    mapping = {"1": "sha256", "2": "bcrypt", "3": "argon2id"}
    return mapping.get(choice, "argon2id")

def handle_register() -> None:
    username = input("\nEnter username: ").strip()
    if not username:
        print("Username cannot be empty.")
        return

    use_gen = input("Generate secure password? (y/n): ").strip().lower()
    if use_gen == "y":
        length_str = input("Password length").strip()
        length = int(length_str) if length_str.isdigit() else 12
        password = generate_password(length=length)
        print(f"Generated password: {password}")
    else:
        password = input("Enter password: ").strip()

    algo = select_algorithm()
    elapsed_ms = register_user(username, password, algo)
    print(f"User '{username}' registered with {algo} in {elapsed_ms:.2f} ms.")

def handle_login() -> None:
    username = input("\nEnter username: ").strip()
    password = input("Enter password: ").strip()
    is_valid, elapsed_ms, algo = auth_user(username, password)

    if is_valid:
        print(f"Login successful using {algo} in {elapsed_ms:.2f} ms.")
    else:
        print(f"Login failed. Time taken: {elapsed_ms:.2f} ms. Reason: {algo}")

def handle_benchmark() -> None:
    iter_str = input("\nIterations per algorithm: ").strip()
    iterations = int(iter_str) if iter_str.isdigit() else 5
    results = benchmark_usability(iterations=iterations)
    print_benchmark_table(results)

def handle_argon2_test() -> None:
    iter_str = input("\nIterations per config: ").strip()
    iterations = int(iter_str) if iter_str.isdigit() else 3
    # Vary one setting at a time: (time, memory in KiB, threads)
    configs = [
        (1, 65536, 2), (2, 65536, 2), (3, 65536, 2),
        (2, 16384, 2), (2, 65536, 2), (2, 131072, 2),
        (2, 65536, 1), (2, 65536, 2), (2, 65536, 4),
    ]
    results = benchmark_argon2(configs, iterations=iterations)
    print_argon2_table(results)

def handle_full_benchmark() -> None:
    repeats_str = input("\nRepeats per algorithm/password type: ").strip()
    repeats = int(repeats_str) if repeats_str.isdigit() else 3
    # Runs every algorithm against every password type and averages the results
    rows = run_all_benchmarks(repeats=repeats)
    write_csv(rows)

def handle_attack() -> None:
    users = load_users()
    if not users:
        print("No users found for attack.")
        return

    print("\nAvailable Users:")
    for u, data in users.items():
        print(f"- {u} (Algorithm: {data['algorithm']})")

    target = input("Enter target username for attack: ").strip()
    if target not in users:
        print("User not found.")
        return

    stored_hash = users[target]["hash"]
    algorithm = users[target]["algorithm"]

    print("\nAttack Options:")
    print("1. Dictionary Attack")
    print("2. Brute Force Attack")
    mode = input("Choice [1-2]: ").strip()

    if mode == "1":
        timeout_str = input("Timeout in seconds (0 for no timeout): ").strip()
        timeout = float(timeout_str) if timeout_str else 15

        print("\nStarting Dictionary Attack...")
        result = dictionary_attack(stored_hash, algorithm, timeout_sec=timeout if timeout > 0 else None)
    elif mode == "2":
        max_length_str = input("Max password length for brute force: ").strip()
        max_length = int(max_length_str) if max_length_str.isdigit() else 3
        timeout_str = input("Timeout in seconds (0 for no timeout): ").strip()
        timeout = float(timeout_str) if timeout_str else 15

        print("\nStarting Brute Force Attack...")
        result = brute_force_attack(stored_hash, algorithm, max_length=max_length, charset=string.ascii_lowercase, timeout_sec=timeout if timeout > 0 else None)
    else:
        print("Invalid choice.")
        return

    print("\nAttack Result:")
    print(f"Cracked: {result['cracked']}")
    print(f"Password: {result['password']}")
    print(f"Attempts: {result['attempts']}")
    print(f"Time (ms): {result['time_ms']:.2f}")
    print(f"Rate (attempts/sec): {result['rate_hps']:.2f}")
    if "timeout" in result:
        print(f"Timeout occurred: {result['timeout']}")

    
def main() -> None:
    while True:
        print("\nMenu:")
        print("1. Register User")
        print("2. Login User")
        print("3. Benchmark Usability")
        print("4. Run Hash Attack")
        print("5. Test Argon2 Parameters")
        print("6. Run Full Benchmark (CSV)")
        print("7. Exit")

        choice = input("Select option [1-7]: ").strip()
        if choice == "1":
            handle_register()
        elif choice == "2":
            handle_login()
        elif choice == "3":
            handle_benchmark()
        elif choice == "4":
            handle_attack()
        elif choice == "5":
            handle_argon2_test()
        elif choice == "6":
            handle_full_benchmark()
        elif choice == "7":
            print("Exiting...")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()