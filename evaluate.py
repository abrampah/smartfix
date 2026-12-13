"""
evaluate.py - the evaluation promised in the proposal.

  python evaluate.py

1. Test set (tests/t01-t20, right answers in tests/truth.json):
   every method is scored on paths found, false paths, stealth cost,
   nodes expanded and time. Baselines: a basic admin audit, and a
   "risky permission" grep that flags anyone holding a risky action.
2. Fixes: does the single recommended fix block more than a random
   candidate fix? Does the full fix plan leave 0 identities exposed?
3. Scale: nodes expanded and time for BFS / UCS / A* on accounts of
   10 to 1,000 identities.

Writes results/results.md, results/results.csv and two charts.
"""
import csv
import glob
import json
import os
import random
import time

from iam_model import load_account
from search import bfs, ucs, astar, make_heuristic, reaches_admin
from mdp import value_iteration, attacker_route
from fixer import rank_fixes, fix_plan, candidates

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")
RISKY = ["sts:AssumeRole", "iam:PassRole", "iam:CreateAccessKey", "iam:UpdateLoginProfile",
         "iam:UpdateAssumeRolePolicy", "iam:AttachUserPolicy", "iam:AttachRolePolicy",
         "iam:PutUserPolicy", "iam:PutRolePolicy"]


def grep_baseline(G):
    """Flags every non-admin identity holding any risky action, whatever the target."""
    from fnmatch import fnmatchcase
    flagged = set()
    for arn, ident in G.ids.items():
        if arn in G.admins:
            continue
        for effect, actions, _, _ in ident.statements:
            if effect == "Allow" and any(fnmatchcase(r.lower(), a.lower()) for a in actions for r in RISKY):
                flagged.add(arn)
    return flagged


def run_method(G, name, h):
    """Returns (reported identities, {identity: route cost}, nodes expanded, seconds)."""
    starts = [n for n in G.ids if n not in G.admins]
    t = time.perf_counter()
    reported, costs, expanded = set(), {}, 0
    if name == "audit":
        pass                                   # only flags existing admins: no escalation paths
    elif name == "grep":
        reported = grep_baseline(G)
    elif name == "mdp":
        V, policy = value_iteration(G)
        expanded = None
        for n in starts:
            if V[n] > 0:
                reported.add(n)
                costs[n] = sum(e.cost for e in attacker_route(G, n, policy))
    else:
        if name == "astar":
            h = make_heuristic(G)              # timed: building the heuristic is part of A*'s cost
        fn = {"bfs": bfs, "ucs": ucs, "astar": lambda G, s: astar(G, s, h)}[name]
        for n in starts:
            r = fn(G, n)
            expanded += r.expanded
            if r.found:
                reported.add(n)
                costs[n] = r.cost
    return reported, costs, expanded, time.perf_counter() - t


METHODS = [("audit", "Basic admin audit (baseline)"), ("grep", "Risky-permission grep (baseline)"),
           ("bfs", "BFS"), ("ucs", "UCS"), ("astar", "A*"), ("mdp", "MDP attacker")]


def test_set():
    truth = json.load(open(os.path.join(HERE, "tests", "truth.json")))
    agg = {m: {"found": 0, "false": 0, "cost": [], "expanded": 0, "time": 0.0} for m, _ in METHODS}
    total_truth = 0
    louder = 0          # cases where BFS picked a louder route than UCS
    astar_optimal = 0   # cases where A* matched UCS's optimal cost
    compared = 0
    fix_rows = []
    for k in sorted(x for x in truth if x.startswith("t")):
        G = load_account(os.path.join(HERE, "tests", k + ".json"))
        h = make_heuristic(G)
        want = {G.by_name(n) for n in truth[k]}
        total_truth += len(want)
        results = {}
        for m, _ in METHODS:
            rep, costs, exp, sec = run_method(G, m, h)
            results[m] = costs
            a = agg[m]
            a["found"] += len(rep & want)
            a["false"] += len(rep - want)
            a["cost"] += list(costs.values())
            a["expanded"] += exp or 0
            a["time"] += sec
        for n in want:
            compared += 1
            louder += results["bfs"][n] > results["ucs"][n]
            astar_optimal += results["astar"][n] == results["ucs"][n]
        # fixes
        before, best = rank_fixes(G, top=1)
        cands = list(candidates(G))
        rnd = random.Random(7)
        sample = [rnd.choice(cands) for _ in range(30)]
        rand_blocked = sum(len(before) - len(reaches_admin(G.without(p))) for p in sample) / len(sample)
        plan = fix_plan(G)
        left = G
        for s in plan:
            left = left.without(s["perm"])
        fix_rows.append({"account": k, "exposed": len(before), "best_blocks": best[0]["blocked"],
                         "random_blocks": rand_blocked, "plan_len": len(plan), "left_after_plan": len(reaches_admin(left))})
    return agg, total_truth, louder, astar_optimal, compared, fix_rows


def scale():
    rows = []
    for path in sorted(glob.glob(os.path.join(HERE, "scale", "s*.json"))):
        G = load_account(path)
        h = make_heuristic(G)
        row = {"identities": len(G.ids), "edges": len(G.edges)}
        for m in ["bfs", "ucs", "astar"]:
            _, _, exp, sec = run_method(G, m, h)
            row[m + "_expanded"], row[m + "_ms"] = exp, sec * 1000
        rows.append(row)
    return rows


def charts(scale_rows, fix_rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.ticker
    from matplotlib import font_manager as fm
    f = r"C:\Windows\Fonts\CascadiaMono.ttf"
    mono = fm.FontProperties(fname=f) if os.path.exists(f) else None
    PAPER, INK, MUTED, GRID = "#F2EEE5", "#16140F", "#7A7368", "#DDD6C8"
    COL = {"bfs": "#B07A1E", "ucs": "#2F6FA8", "astar": "#C8331E"}   # validated: CVD-safe on paper
    NAME = {"bfs": "BFS", "ucs": "UCS", "astar": "A*"}

    def style(ax):
        ax.set_facecolor(PAPER)
        for s in ["top", "right"]:
            ax.spines[s].set_visible(False)
        for s in ["left", "bottom"]:
            ax.spines[s].set_color(MUTED)
        ax.tick_params(colors=MUTED, labelsize=10)
        ax.grid(axis="y", color=GRID, lw=0.8)
        ax.set_axisbelow(True)

    # 1. nodes expanded vs account size
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=200)
    fig.patch.set_facecolor(PAPER); style(ax)
    xs = [r["identities"] for r in scale_rows]
    for m in ["bfs", "ucs", "astar"]:
        ys = [r[m + "_expanded"] for r in scale_rows]
        ax.plot(xs, ys, color=COL[m], lw=2, marker="o", ms=5, label=NAME[m],
                ls=(0, (4, 3)) if m == "bfs" else "-", zorder=3 if m == "bfs" else 2)   # BFS sits on top of UCS
        dy = {"bfs": 9, "ucs": -9, "astar": 0}[m]
        ax.annotate("%s  %s" % (NAME[m], format(ys[-1], ",")), (xs[-1], ys[-1]), xytext=(8, dy),
                    textcoords="offset points", va="center", color=INK, fontproperties=mono, fontsize=10)
    ax.set_xlabel("identities in the account", color=MUTED, fontproperties=mono)
    ax.set_ylabel("nodes expanded (all identities searched)", color=MUTED, fontproperties=mono)
    ax.legend(frameon=False, loc="upper left", prop=mono)
    ax.set_xlim(0, max(xs) * 1.2)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: format(int(v), ",")))
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart_nodes_expanded.png"), facecolor=PAPER)
    plt.close(fig)

    # 2. one fix: smartfix vs random candidate
    tot = sum(r["exposed"] for r in fix_rows)
    best = 100 * sum(r["best_blocks"] for r in fix_rows) / tot
    rnd = 100 * sum(r["random_blocks"] for r in fix_rows) / tot
    fig, ax = plt.subplots(figsize=(8, 3.2), dpi=200)
    fig.patch.set_facecolor(PAPER); style(ax); ax.grid(axis="x", color=GRID, lw=0.8); ax.grid(axis="y", visible=False)
    ax.barh([1, 0], [best, rnd], color=["#2F7D3A", "#B5AD9E"], height=0.5)
    ax.set_yticks([1, 0], ["smartfix: best single fix", "random permission removed"], fontproperties=mono, color=INK)
    for y, v in [(1, best), (0, rnd)]:
        ax.text(v + 1, y, "%.0f%%" % v, va="center", color=INK, fontproperties=mono, fontsize=12)
    ax.set_xlim(0, 110)
    ax.set_xlabel("exposed identities blocked by ONE removed permission (20 test accounts)", color=MUTED, fontproperties=mono)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "chart_fix_vs_random.png"), facecolor=PAPER)
    plt.close(fig)
    return best, rnd


def main():
    os.makedirs(OUT, exist_ok=True)
    agg, total, louder, optimal, compared, fix_rows = test_set()
    srows = scale()
    best, rnd = charts(srows, fix_rows)

    lines = ["# Results", "", "## Test set: 20 accounts, %d planted exposed identities" % total, "",
             "| Method | Paths found | False paths | Avg stealth cost | Nodes expanded | Time |",
             "|---|---|---|---|---|---|"]
    with open(os.path.join(OUT, "results.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["method", "found", "planted", "false_paths", "avg_stealth_cost", "nodes_expanded", "time_ms"])
        for m, label in METHODS:
            a = agg[m]
            cost = "%.2f" % (sum(a["cost"]) / len(a["cost"])) if a["cost"] else "—"
            exp = format(a["expanded"], ",") if m in ("bfs", "ucs", "astar") else "—"
            lines.append("| %s | %d / %d | %d | %s | %s | %.1f ms |" % (label, a["found"], total, a["false"], cost, exp, a["time"] * 1000))
            w.writerow([m, a["found"], total, a["false"], cost, a["expanded"], round(a["time"] * 1000, 2)])
    mdp_found = agg["mdp"]["found"]
    lines += ["", "* BFS picked a louder route than UCS for %d of %d exposed identities." % (louder, compared),
              "* A* matched UCS's optimal stealth cost for %d of %d (it should be all: the heuristic is admissible)." % (optimal, compared),
              "* The MDP attacker would actually attack from %d of %d exposed identities; the rest are too risky to be worth it." % (mdp_found, total),
              "", "## One fix", "",
              "* smartfix's single best fix blocked **%.0f%%** of exposed identities; a random candidate permission blocked %.0f%%." % (best, rnd),
              "* Following the full fix plan left **%d** identities exposed across all 20 accounts (average plan length %.1f)." % (
                  sum(r["left_after_plan"] for r in fix_rows), sum(r["plan_len"] for r in fix_rows) / len(fix_rows)),
              "", "| Account | Exposed | Best fix blocks | Random fix blocks (avg) | Plan length | Left after plan |", "|---|---|---|---|---|---|"]
    for r in fix_rows:
        lines.append("| %s | %d | %d | %.1f | %d | %d |" % (r["account"], r["exposed"], r["best_blocks"], r["random_blocks"], r["plan_len"], r["left_after_plan"]))
    lines += ["", "## Scale (every identity searched once)", "",
              "| Identities | Edges | BFS expanded | UCS expanded | A* expanded | BFS ms | UCS ms | A* ms |", "|---|---|---|---|---|---|---|---|"]
    for r in srows:
        lines.append("| %d | %d | %s | %s | %s | %.1f | %.1f | %.1f |" % (
            r["identities"], r["edges"], format(r["bfs_expanded"], ","), format(r["ucs_expanded"], ","),
            format(r["astar_expanded"], ","), r["bfs_ms"], r["ucs_ms"], r["astar_ms"]))
    open(os.path.join(OUT, "results.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print("\nwrote results/results.md, results/results.csv, results/chart_*.png")


if __name__ == "__main__":
    main()
