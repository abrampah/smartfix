"""
mdp.py - model the attacker as a rational decision-maker (Modules 8-9, MDPs).

Search asks "what is the quietest route?". A real attacker also asks
"is it worth the risk at all?". We model that as an MDP:

  states      : identities, plus two terminal states ADMIN (win) and CAUGHT (lose)
  actions     : use one escalation edge, or STOP (walk away with nothing)
  transitions : using an edge of cost c gets you caught with probability
                p(c) = DETECT_PER_COST * c; otherwise you land on the next identity
  rewards     : +WIN for reaching ADMIN, -CAUGHT for being caught, -STEP per move

Value iteration (same as the Gridworld project) computes V(s), the attacker's
expected reward from s, and the best action in every state (the policy).
V(s) > 0  -> a rational attacker WOULD try to escalate from s.
V(s) = 0  -> every route is too risky; the attacker would STOP.
"""
from iam_model import ADMIN

WIN, CAUGHT, STEP = 10.0, 25.0, 0.1
DETECT_PER_COST = 0.06
GAMMA = 0.95


def p_caught(edge):
    return min(0.9, DETECT_PER_COST * edge.cost)


def value_iteration(G, iterations=100, tol=1e-6):
    states = [n for n in G.out if n != ADMIN]
    V = {n: 0.0 for n in states}
    V[ADMIN] = 0.0        # terminal: the +WIN reward is paid on arrival

    def q_value(e, V):
        p = p_caught(e)
        win_now = WIN if e.dst == ADMIN else 0.0
        return p * (-CAUGHT) + (1 - p) * (-STEP + win_now + GAMMA * V[e.dst])

    for _ in range(iterations):
        newV = {ADMIN: 0.0}
        delta = 0.0
        for s in states:
            best = 0.0                                   # STOP is always allowed, worth 0
            for e in G.neighbors(s):
                best = max(best, q_value(e, V))
            newV[s] = best
            delta = max(delta, abs(best - V[s]))
        V = newV
        if delta < tol:
            break

    policy = {}
    for s in states:
        best, choice = 0.0, None                         # None = STOP
        for e in G.neighbors(s):
            q = q_value(e, V)
            if q > best + 1e-12:
                best, choice = q, e
        policy[s] = choice
    return V, policy


def attacker_route(G, start, policy):
    """Follow the policy from `start`, assuming each step succeeds."""
    path, node, seen = [], start, set()
    while node != ADMIN and node not in seen:
        seen.add(node)
        e = policy.get(node)
        if e is None:
            return None          # the attacker chooses to STOP
        path.append(e)
        node = e.dst
    return path if node == ADMIN else None
