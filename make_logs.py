"""Creates a practice login log with normal activity and planted attacks.

Nothing here attacks a real computer. It only writes text files.
The outside IP addresses come from ranges reserved for documentation.

Run:  python3 make_logs.py
"""
import json
import random
from datetime import datetime, timedelta

SERVER = "lab-server"
DAY = datetime(2027, 1, 4)
STAFF = {
    "maria": "10.0.0.21",
    "devon": "10.0.0.22",
    "aisha": "10.0.0.23",
    "tom": "10.0.0.24",
    "wei": "10.0.0.25",
    "nora": "10.0.0.26",
    "sam": "10.0.0.27",
    "lucia": "10.0.0.28",
}


def make_events():
    """Return a list of (time, user, ip, success)."""
    random.seed(42)  # same log every time, so scores can be compared
    events = []

    # Normal: staff log in a few times a day and sometimes mistype a password.
    for user, ip in STAFF.items():
        for hour in (8, 12, 15):
            time = DAY + timedelta(hours=hour, minutes=random.randint(0, 50))
            for _ in range(random.choice([0, 0, 0, 1, 2])):
                events.append((time, user, ip, False))
                time += timedelta(seconds=random.randint(5, 20))
            events.append((time, user, ip, True))

    # Normal but noisy: an old backup job with an expired password.
    # It fails every 10 minutes all day. Annoying, but not an attack.
    for i in range(144):
        events.append((DAY + timedelta(minutes=10 * i, seconds=3), "backup", "10.0.0.15", False))

    # Attack 1: many fast guesses at one account.
    for i in range(12):
        events.append((DAY + timedelta(hours=2, minutes=14, seconds=9 * i), "root", "203.0.113.50", False))

    # Attack 2: one slow guess at each of many accounts.
    for i, user in enumerate(STAFF):
        events.append((DAY + timedelta(hours=11, minutes=5, seconds=100 * i), user, "198.51.100.23", False))

    # Attack 3: guesses at one account, and the last one works.
    for i in range(7):
        events.append((DAY + timedelta(hours=22, minutes=41, seconds=11 * i), "maria", "203.0.113.77", False))
    events.append((DAY + timedelta(hours=22, minutes=42, seconds=25), "maria", "203.0.113.77", True))

    events.sort(key=lambda event: event[0])
    return events


ANSWERS = {
    "brute_force": ["203.0.113.50", "203.0.113.77"],
    "password_spray": ["198.51.100.23"],
    "break_in": ["203.0.113.77"],
}


def main():
    events = make_events()
    with open("auth.log", "w") as file:
        for number, (time, user, ip, success) in enumerate(events):
            result = "Accepted" if success else "Failed"
            file.write(
                f"{time.isoformat()} {SERVER} sshd[{4000 + number}]: "
                f"{result} password for {user} from {ip} port {50000 + number} ssh2\n"
            )
    with open("answers.json", "w") as file:
        json.dump(ANSWERS, file, indent=2)
    print(f"Wrote auth.log with {len(events)} login attempts.")


if __name__ == "__main__":
    main()


