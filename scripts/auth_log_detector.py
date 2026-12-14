"""Detector de eventos de autenticação Linux (TOKKITECH SOC Lab)."""

import argparse
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
SAMPLE_LOG = PROJECT_DIR / "data" / "sample_logs" / "ssh_bruteforce.log"

THRESHOLD = 5                   # falhas SSH do mesmo IP...
WINDOW = timedelta(minutes=5)   # ...dentro desta janela

# Cabeçalho da linha: data, host, programa e PID (o PID nem sempre existe)
HEADER = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) "
    r"(?P<host>\S+) (?P<service>sshd-session|sshd|sudo|su|login)(\[\d+\])?: "
    r"(?P<message>.*)$"
)
SSH = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
# Uma única regra de falha por serviço, para não contar a mesma tentativa duas vezes
LOCAL_FAILURES = {
    "login": re.compile(r"^FAILED LOGIN .*?(?:FOR '(?P<user>[^']*)'|$)"),
    "sudo": re.compile(r"^pam_unix\(sudo(?:-i)?:auth\): authentication failure.*?(?:\suser=(?P<user>\S+))?$"),
    "su": re.compile(r"^pam_unix\(su(?:-l)?:auth\): authentication failure.*?(?:\suser=(?P<user>\S+))?$"),
}


def parse_time(text):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    # O formato clássico não tem ano; 2000 serve só para comparar intervalos
    return datetime.strptime(f"2000 {text}", "%Y %b %d %H:%M:%S")


def parse_line(line):
    """Transforma uma linha de log em um evento (dicionário) ou None."""
    header = HEADER.match(line.strip())
    if not header:
        return None

    service = header["service"]
    message = header["message"]

    if service.startswith("sshd"):
        match = SSH.match(message)
        if not match:
            return None
        service = "ssh"
        result = "failure" if match["result"] == "Failed" else "success"
        ip = match["ip"]
    else:
        match = LOCAL_FAILURES[service].match(message)
        if not match:
            return None
        result = "failure"
        ip = None

    return {
        "time": parse_time(header["time"]),
        "host": header["host"],
        "service": service,
        "result": result,
        "user": match["user"] or "desconhecido",
        "ip": ip,
    }


def detect_alerts(events, threshold=THRESHOLD, window=WINDOW):
    """Regras: força bruta por IP e login com sucesso depois dela."""
    alerts = []
    failures = {}   # ip -> horários das falhas recentes
    flagged = {}    # ip -> alerta de força bruta em andamento

    for event in sorted(events, key=lambda e: e["time"]):
        ip = event["ip"]
        if ip is None:
            continue

        recent = [t for t in failures.get(ip, []) if event["time"] - t <= window]
        failures[ip] = recent
        if len(recent) == 0:
            flagged.pop(ip, None)

        if event["result"] == "failure":
            recent.append(event["time"])
            if ip in flagged:
                flagged[ip]["count"] += 1
            elif len(recent) >= threshold:
                flagged[ip] = {
                    "rule": "SSH_BRUTE_FORCE", "severity": "MÉDIA", "mitre": "T1110.001",
                    "ip": ip, "time": event["time"], "count": len(recent),
                }
                alerts.append(flagged[ip])
        elif len(recent) >= threshold:
            alerts.append({
                "rule": "SSH_SUCCESS_AFTER_BRUTE_FORCE", "severity": "ALTA", "mitre": "T1078",
                "ip": ip, "time": event["time"], "count": len(recent),
            })

    return alerts


def analyze(path):
    with Path(path).open(encoding="utf-8", errors="replace") as file:
        events = [event for event in map(parse_line, file) if event]
    return events, detect_alerts(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", default=SAMPLE_LOG, help="arquivo de log")
    args = parser.parse_args()

    if not Path(args.log).is_file():
        parser.error(f"arquivo não encontrado: {args.log}")

    events, alerts = analyze(args.log)

    print("=== TOKKITECH | AUTH LOG DETECTOR ===")
    print(f"Arquivo: {Path(args.log).name}")

    print("\n--- Timeline ---")
    for e in sorted(events, key=lambda e: e["time"]):
        origin = e["ip"] or "local"
        print(f"{e['time']:%d/%m %H:%M:%S}  {e['service']:<5} {e['result']:<7} "
              f"usuário={e['user']}  origem={origin}")

    print("\n--- Falhas por serviço ---")
    counts = Counter(e["service"] for e in events if e["result"] == "failure")
    for service in ("ssh", "login", "sudo", "su"):
        print(f"{service}: {counts[service]}")

    print("\n--- Alertas ---")
    if not alerts:
        print("Nenhuma regra disparou.")
    for a in alerts:
        print(f"[{a['severity']}] {a['rule']} | IP {a['ip']} | {a['count']} falhas | "
              f"{a['time']:%d/%m %H:%M:%S} | MITRE {a['mitre']}")


if __name__ == "__main__":
    main()
