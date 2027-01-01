"""Checks your rules against the planted attacks.

Practice log:  python score.py
Test log:      python score.py test1
"""
import json
import sys

import rules
from log_reader import read_log


def main():
    if len(sys.argv) > 1:
        name = sys.argv[1]
        log_file, answer_file = f"{name}.log", f"{name}_answers.json"
    else:
        log_file, answer_file = "auth.log", "answers.json"

    events = read_log(log_file)
    with open(answer_file) as file:
        answers = json.load(file)

    print(f"Scoring {log_file} ({len(events)} login attempts)")
    for rule, expected in answers.items():
        found = set(getattr(rules, rule)(events))
        expected = set(expected)
        print(f"\n{rule}")
        print(f"  Caught:       {len(found & expected)} of {len(expected)}")
        print(f"  Missed:       {', '.join(sorted(expected - found)) or 'none'}")
        print(f"  False alarms: {', '.join(sorted(found - expected)) or 'none'}")


if __name__ == "__main__":
    main()
