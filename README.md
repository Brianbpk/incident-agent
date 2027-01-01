# Incident investigation agent

Python rules scan a server's login log and flag suspicious addresses. An AI agent then investigates each alert, decides if it's a real attack, and writes a short report that cites line numbers from the log.

I built this to learn how security analysts work through alerts. All the logs are simulated. No real systems or people are involved.

## How it works

1. **Rules.** `rules.py` reads the log and flags IP addresses. There's no AI in this step.
2. **Tools.** `tools.py` has two functions that search the log, one by IP address and one by username.
3. **Agent.** `agent.py` sends each alert to Gemini. The model picks which searches to run, reads the results and writes a report with a verdict: attack, probably normal, or unsure.

## What the rules look for

| Rule | Flags |
|---|---|
| `brute_force` | 5 failed logins from one address within 5 minutes |
| `distributed` | 3 or more addresses taking turns on one account (runs inside `brute_force`) |
| `password_spray` | One address failing on 5 or more accounts |
| `break_in` | 5 or more failures on an account, then a login from one of the addresses that failed |

## Results

| Log | Caught | False alarms |
|---|---|---|
| `test1`, first version of the rules | 3 of 11 | 3 |
| `test1`, after fixes | 9 of 11 | 3 |
| `test2`, not seen while writing the rules | 9 of 10 | 3 |

The first version counted failures per address. In `test1`, five addresses took turns on one account and got in, and the rules missed it. I fixed that by grouping failures by account.

The 3 false alarms in `test2` come from two addresses: one person who forgot a password and one shared computer. I ran the agent on both, plus one real break-in. It got all three right, and every line number it cited matched the log.

## What I learned from a bad test

In `test1`, the agent called a normal user an attacker. Its reason was that his failed logins were exactly 18 seconds apart, which looks like a script. It had a point. The simulated log gave him robot timing by mistake. `test2` uses uneven timing for normal users.

## Known limits

- Slow guessing gets through. One attempt every two or three minutes never puts 5 failures inside 5 minutes.
- The logs are simulated and small, about 200 logins each. Real logs are messier.
- The agent can be wrong, so a person should check its verdict before acting on it.
- The free Gemini tier may use what you send to improve Google's products. Don't send it real logs.

## Run it

You need Python 3.11 or newer.

```
pip install -r requirements.txt
python make_logs.py
python score.py
python score.py test2
```

To run the agent, get a [Gemini API key](https://aistudio.google.com/apikey) and put it in a file named `.env`:

```
GEMINI_API_KEY=your-key-here
```

Then pick a log, and add addresses if you only want to check some of them:

```
python agent.py test2
python agent.py test2 203.0.113.222
```

Never commit your `.env` file.

## Who did what

I wrote the `brute_force`, `distributed` and `password_spray` rules, the first version of `break_in`, and both search tools, with Claude as a tutor. Claude wrote the log generator, the test logs, the scoring script, the Gemini connection, most of the agent's instructions and the final version of `break_in`.
