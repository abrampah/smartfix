"""
search.py - find a route from an identity to ADMIN.

Same graph-search pattern as the Pacman search project:
  frontier (queue / priority queue) + explored set + "expanded" counter.

  BFS  : fewest steps          (Module 2, uninformed search)
  UCS  : lowest total cost     (Module 2) - cost = log noise, so lowest = quietest
  A*   : UCS + a heuristic     (Module 3, informed search)

Every function returns a Result: the list of edges (or None), its total cost,
and how many nodes were expanded (popped and explored). Fewer expanded = less work.
"""
import heapq
import itertools
from collections import deque
from iam_model import ADMIN

INF = float("inf")


class Result:
    def __init__(self, path, expanded):
        self.path = path                      # list of Edge, or None if no route
        self.expanded = expanded
        self.cost = sum(e.cost for e in path) if path else INF
        self.steps = len(path) if path else 0

    @property
    def found(self):
        return self.path is not None


def bfs(G, start):
    frontier = deque([(start, [])])
    explored = set()
    expanded = 0
    while frontier:
        node, path = frontier.popleft()
        if node in explored:
            continue
        explored.add(node)
        expanded += 1
        if node == ADMIN:
            return Result(path, expanded)
        for e in G.neighbors(node):
            if e.dst not in explored:
                frontier.append((e.dst, path + [e]))
    return Result(None, expanded)


def ucs(G, start):
    return astar(G, start, heuristic=lambda n: 0)


def astar(G, start, heuristic):
    tie = itertools.count()                    # breaks ties so heapq never compares paths
    frontier = [(heuristic(start), next(tie), 0, start, [])]
    explored = set()
    expanded = 0
    while frontier:
        f, _, g, node, path = heapq.heappop(frontier)
        if f == INF:                           # heuristic says ADMIN is unreachable from here
            break
        if node in explored:
            continue
        explored.add(node)
        expanded += 1
        if node == ADMIN:
            return Result(path, expanded)
        for e in G.neighbors(node):
            if e.dst not in explored:
                g2 = g + e.cost
                heapq.heappush(frontier, (g2 + heuristic(e.dst), next(tie), g2, e.dst, path + [e]))
    return Result(None, expanded)


def make_heuristic(G):
    """The A* heuristic suggested in the proposal feedback:

        h(n) = cmin * hops(n)

    cmin    = the cheapest stealth cost of any edge (every real escalation step costs >= cmin)
    hops(n) = fewest edges from n to the nearest admin, found ONCE with a BFS
              that runs backward from the admins (and the ADMIN node).

    Admissible: any route from n must take at least hops(n) real steps before it
    reaches an admin, and each of those steps costs at least cmin. The last
    'already admin' step costs 0, which is why admins themselves count as hops = 0.
    Consistent: one edge changes hops by at most 1 and costs at least cmin.
    If no admin can be reached, h = infinity and A* drops that identity at once.
    """
    reverse = {}
    for e in G.edges:
        if e.trick != "is_admin":
            reverse.setdefault(e.dst, []).append(e.src)
    goals = set(G.admins) | {ADMIN}
    hops = {g: 0 for g in goals}
    q = deque(goals)
    while q:
        n = q.popleft()
        for m in reverse.get(n, []):
            if m not in hops:
                hops[m] = hops[n] + 1
                q.append(m)
    cmin = min((e.cost for e in G.edges if e.cost > 0), default=1)

    def h(n):
        return cmin * hops[n] if n in hops else INF
    return h


def reaches_admin(G):
    """All non-admin identities that have SOME route to ADMIN (reverse BFS)."""
    reverse = {}
    for e in G.edges:
        reverse.setdefault(e.dst, []).append(e.src)
    seen, q = {ADMIN}, deque([ADMIN])
    while q:
        n = q.popleft()
        for m in reverse.get(n, []):
            if m not in seen:
                seen.add(m)
                q.append(m)
    return {n for n in seen if n != ADMIN and n not in G.admins}


def k_quietest_routes(G, start, k=3, limit=50000):
    """RANK: the k quietest different routes from start to ADMIN.
    UCS over whole paths (a node may not repeat inside one path)."""
    tie = itertools.count()
    frontier = [(0, next(tie), start, [])]
    routes, pops = [], 0
    while frontier and len(routes) < k and pops < limit:
        g, _, node, path = heapq.heappop(frontier)
        pops += 1
        if node == ADMIN:
            routes.append(path)
            continue
        visited = {start} | {e.dst for e in path}
        for e in G.neighbors(node):
            if e.dst not in visited:
                heapq.heappush(frontier, (g + e.cost, next(tie), e.dst, path + [e]))
    return routes
