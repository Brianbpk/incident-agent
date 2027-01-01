"""Rules that flag suspicious IP addresses in a list of login events."""


def distributed(events):
    """Flag IPs that take turns guessing at one account."""
    suspicious = []
    users = {}
    for event in events:
        if event.success == False:
            if event.user not in users:
                users[event.user] = []
            users[event.user].append(event)
    for user, failures in users.items():
        for i in range(len(failures) - 4):
            seconds = (failures[i + 4].time - failures[i].time).total_seconds()
            if seconds <= 300:
                group = failures[i:i + 5]
                ips = set()
                for event in group:
                    ips.add(event.ip)
                if len(ips) >= 3:
                    for ip in ips:
                        if ip not in suspicious:
                            suspicious.append(ip)
    return suspicious


def brute_force(events):
    """Flag an IP with 5 or more failed logins within 5 minutes."""
    suspicious = []

    # Step 1. Make a dictionary: each IP -> a list of its failed events.
    ips = {}
    for event in events:
        if event.success == False:
            if event.ip not in ips:
                ips[event.ip] = []
            ips[event.ip].append(event)

    # Step 2. For each IP, look at every group of 5 failures in a row.
    #         Compare the first and fifth. Are they 300 seconds apart or less?
    for ip, failures in ips.items():
        for i in range(len(failures) - 4):
            seconds = (failures[i + 4].time - failures[i].time).total_seconds()
            # Step 3. If so, add that IP to suspicious, once.
            if seconds <= 300:
                if ip not in suspicious:
                    suspicious.append(ip)

    for ip in distributed(events):
        if ip not in suspicious:
            suspicious.append(ip)
    return suspicious


def password_spray(events):
    """Flag an IP that fails on many different accounts."""
    suspicious = []

    ips = {}
    for event in events:
        if event.success == False:
            if event.ip not in ips:
                ips[event.ip] = []
            ips[event.ip].append(event)

    for ip, failures in ips.items():
        users = set()
        for event in failures:
            users.add(event.user)
        if len(users) >= 5:
            suspicious.append(ip)

    return suspicious


def break_in(events):
    """Flag an IP that gets in after several failures on the same account."""
    suspicious = []
    fails = {}

    for event in events:
        if event.user not in fails:
            fails[event.user] = []

        if event.success == False:
            fails[event.user].append(event.ip)
        else:
            if len(fails[event.user]) >= 5 and event.ip in fails[event.user]:
                if event.ip not in suspicious:
                    suspicious.append(event.ip)
            fails[event.user] = []

    return suspicious
