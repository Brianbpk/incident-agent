
from log_reader import read_log
LOG_FILE = "auth.log"

def search_by_ip(ip):
    """Return every login attempt from one IP address."""
    results = []
    search = read_log(LOG_FILE)
    for event in search:
        if event.ip == ip:
            results.append(str(event))
    return results


def search_by_user(user):
    """Return every login attempt on one account."""
    results = []
    search = read_log(LOG_FILE)
    for event in search:
        if event.user == user:
            results.append(str(event))

    return results


if __name__ == "__main__":
    for line in search_by_user("maria"):
        print(line)
