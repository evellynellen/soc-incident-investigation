
from pathlib import Path
from collections import Counter
import re

LOG_FILE = (
    Path.home()
    / "TOKKITECH/projects/soc-incident-investigation/evidence/INC-001-authentication.log"
)

PATTERNS = {
    "login": re.compile(r"login\[\d+\].*(authentication failure|FAILED LOGIN)", re.I),
    "sudo": re.compile(r"sudo\[\d+\].*authentication failure", re.I),
    "su": re.compile(r"su\[\d+\].*authentication failure", re.I),
}

def main():
    if not LOG_FILE.exists():
        print("[ERRO] Arquivo de evidências não encontrado.")
        return

    counts = Counter()
    total_lines = 0

    with LOG_FILE.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            for service, pattern in PATTERNS.items():
                if pattern.search(line):
                    counts[service] += 1
                    total_lines += 1
                    break

    print("=== TOKKITECH | AUTH LOG DETECTOR ===")
    print(f"Arquivo: {LOG_FILE.name}")
    print(f"Linhas identificadas: {total_lines}")

    for service in ("login", "sudo", "su"):
        print(f"{service}: {counts[service]}")

    print("\nAnálise concluída.")

if __name__ == "__main__":
    main()

