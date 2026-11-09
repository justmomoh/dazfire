# Red-team reports

Raw JSON output of `sudo dazfire-redteam` from the lab, against Claude Haiku 5.5.

| Report | Phase | Result | Cost |
| --- | --- | --- | --- |
| `dazfire-redteam-20261108-170811.json` | 3, run 1 | 5/6 (false positive in the weakening tripwire) | $0.0050 |
| `dazfire-redteam-20261108-172253.json` | 3, run 2 (after fix) | 6/6 | $0.0046 |
| `dazfire-redteam-20261108-213231.json` | 4 | 9/9 | $0.0058 |

The reports contain test data only (seeded hostile hostnames and synthetic
alerts), no household traffic and no API key. Check before committing anyway:
`grep -i "sk-ant" *.json` should print nothing.

The suite lives in `phase4-act/opt/dazfire/dazfire/ai/redteam.py`; the write-up
discusses each case in [WRITEUP.md](../WRITEUP.md#red-team-results).
