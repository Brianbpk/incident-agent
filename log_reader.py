"""Turns each line of auth.log into a LoginEvent that is easy to work with."""
import re
from datetime import datetime

PATTERN = re.compile(
    r"^(\S+) \S+ sshd\[\d+\]: (Accepted|Failed) password for (\S+) from (\S+) port \d+"
)


class LoginEvent:
    def __init__(self, line_number, time, user, ip, success):
        self.line_number = line_number  # so a report can point to the evidence
        self.time = time
        self.user = user
        self.ip = ip
        self.success = success

    def __repr__(self):
        word = "OK" if self.success else "FAILED"
        return f"line {self.line_number}: {self.time} {self.user} from {self.ip} {word}"


def read_log(path="auth.log"):
    events = []
    with open(path) as file:
        for line_number, line in enumerate(file, start=1):
            match = PATTERN.match(line)
            if match is None:
                continue  # not a login line
            time, result, user, ip = match.groups()
            events.append(
                LoginEvent(line_number, datetime.fromisoformat(time), user, ip, result == "Accepted")
            )
    return events


if __name__ == "__main__":
    all_events = read_log()
    print(f"Read {len(all_events)} events. The first five:")
    for event in all_events[:5]:
        print(event)
