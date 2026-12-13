"""
fixer.py - pick the ONE permission whose removal blocks the most.

Every escalation edge needs certain permissions on its source identity
(for example dev-role needs iam:PassRole). Removing any one of them deletes
that edge. So the candidate fixes are all those (identity, permission) pairs.

For each candidate we delete it, re-check who can still reach ADMIN, and score:
  1st: fewest identities still able to reach ADMIN      (search: reverse BFS)
  2nd: lowest total attacker value left                  (MDP: value iteration)
Admins are never asked to give up admin rights: those are intended.
"""
from search import reaches_admin
from mdp import value_iteration


def candidates(G):
    found = {}
    for e in G.edges:
        if e.src in G.admins:
            continue
        for arn, action, policy in e.requires:
            found[(arn, action)] = policy
    return found


def total_attacker_value(G):
    V, _ = value_iteration(G)
    return sum(v for n, v in V.items() if n not in G.admins)


def rank_fixes(G, top=3):
    before = reaches_admin(G)
    scored = []
    for perm, policy in candidates(G).items():
        after = reaches_admin(G.without(perm))
        scored.append({"perm": perm, "policy": policy, "left": after,
                       "blocked": len(before) - len(after)})
    scored.sort(key=lambda s: len(s["left"]))
    # break ties among the best few with the MDP attacker value
    for s in scored[:max(top, 5)]:
        s["value_left"] = total_attacker_value(G.without(s["perm"]))
    head = sorted(scored[:max(top, 5)],
                  key=lambda s: (len(s["left"]), round(s["value_left"], 6), s["perm"][1], s["perm"][0]))
    return before, head[:top]


def fix_plan(G, max_steps=10):
    """Greedy: apply the best fix, repeat until nobody can reach ADMIN."""
    plan = []
    while reaches_admin(G) and len(plan) < max_steps:
        _, best = rank_fixes(G, top=1)
        if not best:
            break
        plan.append(best[0])
        G = G.without(best[0]["perm"])
    return plan
