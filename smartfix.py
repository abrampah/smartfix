"""
smartfix.py - Smart Attacker, Smart Fix (command line)

  python smartfix.py accounts/demo.json                    scan the whole account
  python smartfix.py accounts/demo.json --from intern      routes for one identity
  python smartfix.py accounts/demo.json --from intern --compare   BFS vs UCS vs A*
  python smartfix.py accounts/demo.json --map maps/demo    before/after pictures
  python smartfix.py accounts/demo.json --plan             fix everything, step by step

Read-only: it reads an exported JSON file and never talks to AWS.
"""
import argparse
import os
import sys
import time

from iam_model import load_account, ADMIN
from search import bfs, ucs, astar, make_heuristic, reaches_admin, k_quietest_routes
from mdp import value_iteration, attacker_route
from fixer import rank_fixes, fix_plan

os.system("")                       # turns on colours in the Windows terminal
sys.stdout.reconfigure(encoding="utf-8")
USE_COLOR = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")
C = {"red": "\033[38;5;203m", "lime": "\033[38;5;149m", "dim": "\033[38;5;245m",
     "bold": "\033[1m", "end": "\033[0m"}


def c(text, *styles):
    if not USE_COLOR:
        return str(text)
    return "".join(C[s] for s in styles) + str(text) + C["end"]


def route_text(G, path, tricks=True):
    out = c(G.name(path[0].src), "bold")
    for e in path:
        if e.trick == "is_admin":
            out += c(" → ", "red") + c(ADMIN, "red", "bold")
        else:
            arrow = " →[%s]→ " % e.short if tricks else " → "
            out += c(arrow, "dim") + (c(ADMIN, "red", "bold") if e.dst == ADMIN else c(G.name(e.dst), "bold"))
    return out


def run_search(G, start, algo, h):
    if algo == "bfs":
        return bfs(G, start)
    if algo == "ucs":
        return ucs(G, start)
    return astar(G, start, h)


def scan(G, path, algo):
    h = make_heuristic(G)
    V, policy = value_iteration(G)
    vulnerable = reaches_admin(G)
    print(c("smartfix", "bold"), c("· scan %s" % path, "dim"))
    print(c("  %d identities · %d escalation edges · intended admins: %s" % (
        len(G.ids), len([e for e in G.edges if e.trick != "is_admin"]),
        ", ".join(sorted(G.name(a) for a in G.admins)) or "none"), "dim"))
    print(c("  basic admin audit would flag: only the admins above (0 escalation paths)", "dim"))
    print()
    if not vulnerable:
        print(c("  No identity can reach ADMIN. Nothing to fix.", "lime", "bold"))
        return
    print(c("  %d identities can become ADMIN" % len(vulnerable), "red", "bold") + c("   (search: %s)" % algo.upper(), "dim"))
    print(c("  %-14s %6s %8s   %s" % ("IDENTITY", "STEPS", "STEALTH", "MDP ATTACKER (STRETCH GOAL)"), "dim"))
    rows = []
    for n in vulnerable:
        r = run_search(G, n, algo, h)
        rows.append((r.cost, G.name(n), r, V[n]))
    for cost, name, r, v in sorted(rows, key=lambda x: (x[0], x[1])):
        verdict = c("attacks  (expected value %+.1f)" % v, "red") if v > 0 else c("stays out: too risky", "dim")
        print("  %-14s %6d %8d   %s" % (name, r.steps, r.cost, verdict))
    print()
    show_fix(G)


def show_fix(G):
    before, fixes = rank_fixes(G, top=3)
    best = fixes[0]
    arn, action = best["perm"]
    print(c("FIX  ", "lime", "bold") + c("remove %s from %s" % (action, G.name(arn)), "bold") +
          c("   (policy: %s)" % best["policy"], "dim"))
    print(c("     blocks %d of %d identities that could reach ADMIN" % (best["blocked"], len(before)), "lime"))
    if best["left"]:
        print(c("     still exposed after this fix: %s  (run --plan for the full fix list)" %
                ", ".join(sorted(G.name(n) for n in best["left"])), "dim"))
    for alt in fixes[1:]:
        a2, act2 = alt["perm"]
        print(c("     next best: remove %s from %s (blocks %d)" % (act2, G.name(a2), alt["blocked"]), "dim"))


def detail(G, start_name, algo, compare):
    try:
        start = G.by_name(start_name)
    except KeyError:
        sys.exit("No identity called %r in this account." % start_name)
    h = make_heuristic(G)
    print(c("FROM %s" % start_name, "bold"))
    if start in G.admins:
        print("  already an admin")
        return
    if compare:
        print(c("  %-6s %6s %8s %10s %9s   %s" % ("ALGO", "STEPS", "STEALTH", "EXPANDED", "TIME", "ROUTE"), "dim"))
        for a in ["bfs", "ucs", "astar"]:
            t = time.perf_counter()
            r = run_search(G, start, a, h)
            ms = (time.perf_counter() - t) * 1000
            if r.found:
                print("  %-6s %6d %8d %10d %7.2fms   %s" % (a.upper(), r.steps, r.cost, r.expanded, ms, route_text(G, r.path, tricks=False)))
            else:
                print("  %-6s   no route (%d expanded)" % (a.upper(), r.expanded))
        print()
    routes = k_quietest_routes(G, start, k=3)
    if not routes:
        print(c("  no route to ADMIN", "lime"))
        return
    print(c("  quietest routes, ranked by stealth cost (lower = harder to notice):", "dim"))
    for i, p in enumerate(routes, 1):
        print("  %s %s  %s" % (c("#%d" % i, "red", "bold"), c("stealth %-3d" % sum(e.cost for e in p), "dim"), route_text(G, p)))
    V, policy = value_iteration(G)
    ar = attacker_route(G, start, policy)
    print()
    if ar:
        print(c("  MDP attacker (stretch goal): ", "dim") + c("would attack (value %+.2f)" % V[start], "red") +
              c(" via ", "dim") + route_text(G, ar, tricks=False))
    else:
        print(c("  MDP attacker (stretch goal): would stay out (every route too risky)", "dim"))
    print()
    show_fix(G)


def plan(G):
    steps = fix_plan(G)
    print(c("FIX PLAN", "lime", "bold") + c("  (apply in order until nobody can reach ADMIN)", "dim"))
    for i, s in enumerate(steps, 1):
        arn, action = s["perm"]
        print("  %d. remove %s from %s  %s" % (i, c(action, "bold"), c(G.name(arn), "bold"),
                                             c("→ %d still exposed" % len(s["left"]), "dim")))


def main():
    ap = argparse.ArgumentParser(description="Smart Attacker, Smart Fix: AWS IAM escalation finder (read-only)")
    ap.add_argument("account", help="JSON from: aws iam get-account-authorization-details")
    ap.add_argument("--from", dest="start", help="show routes for one identity")
    ap.add_argument("--algo", choices=["bfs", "ucs", "astar"], default="astar")
    ap.add_argument("--compare", action="store_true", help="run BFS, UCS and A* side by side")
    ap.add_argument("--map", help="save before/after attack maps with this file prefix")
    ap.add_argument("--plan", action="store_true", help="greedy plan that removes every route")
    args = ap.parse_args()

    G = load_account(args.account)
    if args.start:
        detail(G, args.start, args.algo, args.compare)
    elif args.plan:
        plan(G)
    else:
        scan(G, args.account, args.algo)
    if args.map:
        from mapviz import draw_before_after
        files = draw_before_after(G, args.map)
        print(c("\n  maps saved: %s" % ", ".join(files), "dim"))


if __name__ == "__main__":
    main()
