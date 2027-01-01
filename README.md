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

| Log | Attacking addresses caught | Normal addresses flagged |
|---|---|---|
| `test1`, first version of the rules | 3 of 9 | 2 |
| `test1`, after fixes | 8 of 9 | 2 |
| `test2`, not seen while writing the rules | 8 of 9 | 2 |

Each address is counted once here. `score.py` counts each rule separately, so its numbers are higher when two rules flag the same address.

The first version counted failures per address. In `test1`, five addresses took turns on one account and got in, and the rules missed it. I fixed that by grouping failures by account.

### The agent

The rules flagged 10 addresses in `test2`: 8 attackers and 2 false alarms. I ran the agent once on all 10 with `gemini-3.5-flash-lite`.

| | Right | Notes |
|---|---|---|
| Attackers | 8 of 8 | It never called an attack normal |
| False alarms | 1 of 2 | Cleared a forgotten password, but called a shared computer an attack |

While checking one alert, it also found the slow attacker that the rules had missed.

Claude checked the reports against the log with a script. The times and addresses were right. The mistakes were small: two line ranges included unrelated lines, and one report said 5 normal logins but listed 4.

I first tried a larger model, `gemini-helium`, on three of the alerts. It got all three right, including the shared computer, but it was too slow to finish the rest. On a one-line question it took 31 seconds, and the smaller model took 3.

## What I learned from a bad test

In `test1`, the agent called a normal user an attacker. Its reason was that his failed logins were exactly 18 seconds apart, which looks like a script. It had a point. The simulated log gave him robot timing by mistake. `test2` uses uneven timing for normal users.

## Known limits

- Slow guessing gets through. One attempt every two or three minutes never puts 5 failures inside 5 minutes.
- The logs are simulated and small, about 200 logins each. Real logs are messier.
- The agent can be wrong. Acting on its mistake about the shared computer could have locked seven people out of their accounts, so a person should check before anyone acts.
- The agent was tested on 10 alerts. That's too few to say how often it's right.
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
