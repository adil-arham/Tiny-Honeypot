import json
import sys
from collections import Counter


def summarize(lines):
    events = [json.loads(line) for line in lines if line.strip()]
    logins = [e for e in events if e["event"] == "login"]
    return {
        "connections": sum(e["event"] == "connect" for e in events),
        "login_attempts": len(logins),
        "ips": Counter(e["ip"] for e in events if e["event"] == "connect"),
        "usernames": Counter(e["username"] for e in logins),
        "passwords": Counter(e["password"] for e in logins),
    }


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "honeypot.log"
    try:
        with open(path, encoding="utf-8") as f:
            data = summarize(f)
    except FileNotFoundError:
        sys.exit(f"No log file at {path}")
    print(f"Connections: {data['connections']}")
    print(f"Login attempts: {data['login_attempts']}")
    for key in ("ips", "usernames", "passwords"):
        print(f"\nTop {key}:")
        for value, count in data[key].most_common(5):
            print(f"  {count:>4}  {value}")


if __name__ == "__main__":
    main()
