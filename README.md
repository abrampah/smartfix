# Smart Attacker, Smart Fix

**An AI tool that finds how a weak AWS identity could become admin, and the single permission that stops it.**

CSCI 6660 Introduction to Artificial Intelligence, term project, University of New Haven, Fall 2026.
**Team:** Emmanuel Mensah-Abrampah (individual project).

**Video demo (5 min):** https://youtu.be/L1KdhmQ4hiw  ·  **Slides:** [`slides/Smart_Fix_Video_Slides.pdf`](slides/Smart_Fix_Video_Slides.pdf) (also `.pptx`)

![attack map before the fix](maps/demo_before.png)

## The problem
AWS permissions chain together. A basic audit asks "who is admin?" and flags only the admins. But if an
intern can become `dev-role`, and `dev-role` can launch code as `ci-deployer` (an admin), the intern is
effectively admin, and the audit never sees it.

## What it does
1. **Find:** every identity that can reach admin, and how.
2. **Rank:** the routes, quietest first (how hard each would be to notice in the logs).
3. **Fix:** the one permission whose removal blocks the most, plus a step-by-step plan that closes everything.

It is **read-only**: it reads the JSON from `aws iam get-account-authorization-details` and never calls AWS.

## AI techniques (all from the course)
| Technique | Module | Used for |
|---|---|---|
| BFS | 2, uninformed search | fewest-step route to admin |
| UCS | 2, uninformed search | quietest route (edge cost = log noise) |
| A\* with an admissible, consistent heuristic | 3, informed search | quietest route with fewer nodes expanded |
| MDP + value iteration (stretch goal) | 8–9, MDPs | would a rational attacker try, given the risk of being caught? |

**Graph.** Nodes are IAM users and roles plus `ADMIN`. Edges are 7 escalation tricks (assume role,
create access key, pass a role to Lambda or EC2, update login profile, update a trust policy, attach a
policy to itself). Each edge costs 1 (quiet) to 5 (loud).

**A\* heuristic.** `h(n) = cmin × hops(n)`: `cmin` is the cheapest edge cost (1) and `hops(n)` is the fewest
steps from n to the nearest admin, found once with a BFS that runs backward from the admins. Every real step costs
at least `cmin`, so h never overestimates (admissible) and changes by at most one edge cost per step (consistent):
A\* returns the same optimal route as UCS. If no admin is reachable, h is infinity and A\* skips that identity.

**MDP (stretch goal).** States are identities plus ADMIN and CAUGHT. Actions: use an edge, or STOP (worth 0). Using an
edge of cost c gets you caught with probability 0.06 × c. Rewards: +10 for admin, −25 for caught, −0.1
per step, γ = 0.95. `V(s) > 0` means the attacker would try.

**Fix.** Each edge needs certain permissions on its source. The tool removes each candidate permission
in turn, re-checks who can still reach admin, and keeps the one that leaves the fewest (ties are broken by
the attacker's remaining MDP value).

## Install
Needs **Python 3.10 or newer** (tested on 3.14, Windows 11) and one library, matplotlib (for the maps and charts).
```
git clone https://github.com/abrampah/smartfix.git
cd smartfix
python -m venv .venv
.venv\Scripts\activate          # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
```

## Run it
The test accounts are already in the repository; `make_accounts.py` rebuilds them (same seed, same accounts).
```
python make_accounts.py                                       # builds demo + test accounts
python smartfix.py accounts/demo.json                         # scan
python smartfix.py accounts/demo.json --from intern --compare # BFS vs UCS vs A*, ranked routes
python smartfix.py accounts/demo.json --map maps/demo         # before/after maps
python smartfix.py accounts/demo.json --plan                  # full fix plan
python evaluate.py                                            # the evaluation below (about 1 minute)
```
`run_demo.bat` (Windows) runs the same demo as the video, one step per key press.

Options: `--algo bfs|ucs|astar` picks the search used by the scan (default `astar`).
On your own account (read-only, free): `aws iam get-account-authorization-details > my_account.json`,
then run `python smartfix.py my_account.json`.

## Results (20 test accounts, 95 planted exposed identities)
| Method | Paths found | False paths | Avg stealth cost | Nodes expanded |
|---|---|---|---|---|
| Basic admin audit (baseline) | 0 / 95 | 0 | — | — |
| Risky-permission grep (baseline) | 95 / 95 | 215 | — | — |
| BFS | 95 / 95 | 0 | 5.96 | 944 |
| UCS | 95 / 95 | 0 | 5.88 | 951 |
| A\* | 95 / 95 | 0 | 5.88 | 333 |
| MDP attacker (stretch) | 28 / 95 would attack | 0 | 2.79 | — |

* One recommended fix blocked **56%** of exposed identities, vs **16%** for a random permission.
  The full plan left **0** exposed in all 20 accounts.
* At 1,000 identities: BFS and UCS expand about 14,500 nodes, A\* expands 268.
* Every count above is deterministic; only the millisecond timings change from machine to machine.
* Full tables: [`results/results.md`](results/results.md) and [`results/results.csv`](results/results.csv).

| Best fix vs a random fix | Nodes expanded as accounts grow |
|---|---|
| ![fix vs random](results/chart_fix_vs_random.png) | ![nodes expanded](results/chart_nodes_expanded.png) |

**What the numbers mean.** The admin audit misses every chained route, and a permission grep finds them only by
also flagging 215 identities that cannot actually escalate. Search finds exactly the 95 planted routes. BFS takes a
louder route than necessary in 5 of 95 cases, which is why cost-aware search matters. A\* returns the same optimal cost
as UCS every time, while expanding about a third of the nodes; on large accounts most of the saving comes from
`h = ∞`, which lets A\* skip identities that can never reach admin. The MDP attacker only goes for short, quiet
routes (average cost 2.79), so the routes it would use are the ones to fix first.

## Limits
* Stealth costs and MDP risk numbers are estimates, not learned from real CloudTrail logs.
* IAM conditions, permission boundaries and org SCPs are ignored.
* Test accounts are generated with planted paths (`make_accounts.py`). A CloudGoat sandbox test is still to do.
* Only run it on accounts you own or are authorized to assess.

## Credits
* **Escalation tricks:** the 7 IAM privilege-escalation methods follow the public research by Rhino Security Labs,
  "AWS IAM Privilege Escalation – Methods and Mitigation" (Spencer Gietzen), and the AWS IAM documentation.
  The stealth costs are my own estimates.
* **Algorithms:** BFS, UCS, A\*, MDPs and value iteration as taught in CSCI 6660 (based on UC Berkeley CS188).
* **Library:** [matplotlib](https://matplotlib.org) for the maps and charts. Everything else is the Python standard library.
* **Data:** all test accounts are synthetic, generated by `make_accounts.py`; no real AWS account data is included.
* **CloudGoat** (Rhino Security Labs) is named as a future test environment; it was not used.
* **AI assistance:** Claude (Anthropic) was used as a coding assistant to help write the code. I chose the problem
  and approach, applied the instructor's feedback, and reviewed, ran and evaluated all of the code.

## Files
| File | What it does |
|---|---|
| `iam_model.py` | reads the AWS export, checks the 7 tricks, builds the graph |
| `search.py` | BFS, UCS, A\*, heuristic, ranked routes |
| `mdp.py` | attacker MDP and value iteration |
| `fixer.py` | best single fix and the fix plan |
| `mapviz.py` | before/after attack maps |
| `smartfix.py` | command line |
| `make_accounts.py` | demo, test and scale accounts with known answers |
| `evaluate.py` | the evaluation and charts |
| `maps_side_by_side.py` | puts the before and after maps in one picture (used by `run_demo.bat`) |
| `run_demo.bat` | the video demo, one step per key press (Windows) |
| `accounts/`, `tests/`, `scale/` | demo account, 20 test accounts with `truth.json`, and scale accounts (10 to 1,000 identities) |
| `results/` | evaluation tables and charts |
| `maps/` | before and after attack maps for the demo account |
| `slides/` | the slides used in the video |
