"""
mapviz.py - draw the attack map before and after the recommended fix.

Layout: identities are placed in columns by how many steps they are from ADMIN
(ADMIN on the right). Identities that cannot reach ADMIN sit faded on the left.
Red = part of a route to ADMIN. Green = the permission the tool says to remove.
"""
import os
from collections import deque
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm

from iam_model import ADMIN
from search import reaches_admin
from fixer import rank_fixes

PAPER, INK, MUTED, FAINT = "#F2EEE5", "#16140F", "#7A7368", "#CFC7B6"
RED, GREEN = "#C8331E", "#2F7D3A"
_font = r"C:\Windows\Fonts\CascadiaMono.ttf"
MONO = fm.FontProperties(fname=_font) if os.path.exists(_font) else fm.FontProperties(family="monospace")


def _hops(G):
    rev = {}
    for e in G.edges:
        if e.trick == "self_attach":          # layout only: keep self-escalators in their natural column
            continue
        rev.setdefault(e.dst, []).append(e.src)
    hops, q = {ADMIN: 0}, deque([ADMIN])
    while q:
        n = q.popleft()
        for m in rev.get(n, []):
            if m not in hops:
                hops[m] = hops[n] + 1
                q.append(m)
    return hops


def _layout(G):
    hops = _hops(G)
    maxh = max(hops.values())
    cols = {}
    for n in G.out:
        col = (maxh - hops[n] + 1) if n in hops else 0
        cols.setdefault(col, []).append(n)
    for n in reaches_admin(G):                # reach ADMIN only by attaching a policy to themselves
        if n in cols.get(0, []):
            cols[0].remove(n); cols.setdefault(1, []).append(n)
    pos = {}
    for col, nodes in cols.items():
        nodes.sort(key=lambda n: G.name(n))
        for i, n in enumerate(nodes):
            pos[n] = (col, (i + 1) / (len(nodes) + 1))
    return pos, maxh + 1


def _draw(G, pos, ncols, title, out, cut=None, removed=()):
    fig, ax = plt.subplots(figsize=(13.33, 7.5), dpi=150)
    fig.patch.set_facecolor(PAPER); ax.set_facecolor(PAPER)
    ax.set_xlim(-0.6, ncols + 0.6); ax.set_ylim(-0.05, 1.16); ax.axis("off")
    exposed = reaches_admin(G)
    live = exposed | G.admins | {ADMIN}
    for e in G.edges:
        (x1, y1), (x2, y2) = pos[e.src], pos[e.dst]
        hot = e.src in exposed and e.dst in live
        color, lw = (RED, 2.2) if hot else ((INK, 1.0) if e.src in G.admins else (FAINT, 1.0))
        rad = 0.5 if x1 == x2 else (-0.25 if e.trick == "self_attach" else 0.0)
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="-|>", color=color, lw=lw, shrinkA=9, shrinkB=9,
                                    mutation_scale=12, connectionstyle="arc3,rad=%s" % rad))
    for e in removed:
        (x1, y1), (x2, y2) = pos[e.src], pos[e.dst]
        ax.plot([x1, x2], [y1, y2], color=GREEN, lw=1.6, ls=(0, (3, 3)))
        ax.text((x1 + x2) / 2, (y1 + y2) / 2, "✕", color=GREEN, fontsize=16, ha="center", va="center", fontweight="bold")
    for n, (x, y) in pos.items():
        if n == ADMIN:
            ax.scatter([x], [y], s=900, color=RED, zorder=5)
            ax.text(x, y - 0.06, "ADMIN", ha="center", va="top", fontproperties=MONO, fontsize=12, color=RED, fontweight="bold")
            continue
        if n in G.admins:
            ax.scatter([x], [y], s=120, color=INK, zorder=5)
            ax.text(x, y + 0.03, G.name(n) + " (admin)", ha="center", va="bottom", fontproperties=MONO,
                    fontsize=8, color=INK, zorder=6)
            continue
        hot = n in exposed
        ax.scatter([x], [y], s=160 if hot else 60, facecolor=PAPER, edgecolor=RED if hot else FAINT, lw=2 if hot else 1, zorder=5)
        ax.text(x, y + 0.03, G.name(n), ha="center", va="bottom", fontproperties=MONO,
                fontsize=9 if hot else 7, color=INK if hot else MUTED, zorder=6)
    ax.text(-0.5, 1.15, title, fontproperties=MONO, fontsize=14, color=INK, fontweight="bold", va="top")
    if cut:
        ax.text(-0.5, 1.10, cut, fontproperties=MONO, fontsize=11, color=GREEN, va="top")
    ax.text(0, 0.0, "cannot reach ADMIN", ha="center", fontproperties=MONO, fontsize=8, color=MUTED)
    fig.savefig(out, facecolor=PAPER, bbox_inches="tight")
    plt.close(fig)


def draw_before_after(G, prefix):
    os.makedirs(os.path.dirname(prefix) or ".", exist_ok=True)
    pos, ncols = _layout(G)
    before, fixes = rank_fixes(G, top=1)
    perm = fixes[0]["perm"]
    removed = [e for e in G.edges if any((r[0], r[1]) == perm for r in e.requires)]
    after = G.without(perm)
    f1, f2 = prefix + "_before.png", prefix + "_after.png"
    words = lambda k: "%d %s can reach ADMIN" % (k, "identity" if k == 1 else "identities")
    _draw(G, pos, ncols, "BEFORE  ·  " + words(len(before)), f1)
    _draw(after, pos, ncols, "AFTER  ·  " + words(len(reaches_admin(after))), f2,
          cut="fix: remove %s from %s" % (perm[1], G.name(perm[0])), removed=removed)
    return [f1, f2]
