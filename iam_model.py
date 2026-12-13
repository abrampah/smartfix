"""
iam_model.py - read an AWS account export and turn it into a graph.

Input: the JSON that `aws iam get-account-authorization-details` prints
(read-only, free). We only READ this file; nothing in AWS is ever changed.

Output: a Graph whose
  * nodes are identities (IAM users and roles) plus one special node "ADMIN"
  * edges are known escalation tricks: "identity A can become identity B"
    Each edge has a COST = how much noise the step makes in the logs
    (1 = quiet and common, 5 = loud and unusual). Search uses this cost.

Simplifications (stated in the proposal as out of scope):
  * IAM Conditions, permission boundaries and org SCPs are ignored.
  * Only Allow/Deny on Action + Resource is evaluated.
"""
import json
from fnmatch import fnmatchcase

ADMIN = "ADMIN"

# Escalation tricks we model. cost = log noise of the step.
# requires = the permissions the SOURCE identity must hold for the step to work.
TRICKS = {
    "assume_role":   {"cost": 1, "label": "sts:AssumeRole", "short": "AssumeRole"},
    "create_key":    {"cost": 2, "label": "iam:CreateAccessKey", "short": "CreateAccessKey"},
    "pass_lambda":   {"cost": 3, "label": "iam:PassRole + lambda:CreateFunction", "short": "PassRole+Lambda"},
    "login_profile": {"cost": 3, "label": "iam:UpdateLoginProfile", "short": "LoginProfile"},
    "pass_ec2":      {"cost": 4, "label": "iam:PassRole + ec2:RunInstances", "short": "PassRole+EC2"},
    "update_trust":  {"cost": 5, "label": "iam:UpdateAssumeRolePolicy", "short": "UpdateTrust"},
    "self_attach":   {"cost": 5, "label": "attach a policy to itself", "short": "self-attach"},
    "is_admin":      {"cost": 0, "label": "already has admin rights", "short": "admin"},
}

# AWS-managed policies sometimes missing from an export; known documents.
BUILTIN_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess":
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/ReadOnlyAccess":
        {"Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*", "ec2:Describe*", "iam:Get*", "iam:List*"], "Resource": "*"}]},
}


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


class Identity:
    def __init__(self, arn, name, kind):
        self.arn, self.name, self.kind = arn, name, kind  # kind: "user" or "role"
        self.statements = []   # (effect, actions, resources, policy_name)
        self.trust = []        # role only: trust policy statements

    def can(self, action, resource):
        """Does this identity's policy allow `action` on `resource`? Explicit Deny wins."""
        allowed = False
        for effect, actions, resources, _ in self.statements:
            if any(fnmatchcase(action.lower(), a.lower()) for a in actions) and \
               any(fnmatchcase(resource, r) for r in resources):
                if effect == "Deny":
                    return False
                allowed = True
        return allowed

    def policy_for(self, action, resource):
        """Name of the policy that grants `action` (used to tell the user where to fix)."""
        for effect, actions, resources, pname in self.statements:
            if effect == "Allow" and any(fnmatchcase(action.lower(), a.lower()) for a in actions) \
               and any(fnmatchcase(resource, r) for r in resources):
                return pname
        return "?"

    def trusts(self, principal):
        """Role only: does the trust policy let `principal` assume this role?
        principal is an identity ARN or a service like 'lambda.amazonaws.com'."""
        for st in self.trust:
            if st.get("Effect") != "Allow":
                continue
            if "sts:AssumeRole" not in [a for a in as_list(st.get("Action"))] and "sts:*" not in as_list(st.get("Action")):
                continue
            p = st.get("Principal", {})
            if p == "*":
                return True
            for svc in as_list(p.get("Service")):
                if svc == principal:
                    return True
            for aws in as_list(p.get("AWS")):
                if aws == "*" or aws == principal:
                    return True
                # "arn:aws:iam::123:root" or "123" = anyone in the account who has permission
                acct = principal.split(":")[4] if principal.startswith("arn:") else None
                if acct and aws in (acct, "arn:aws:iam::%s:root" % acct):
                    return True
        return False

    def is_admin(self):
        return self.can("*", "*") or (self.can("iam:AttachRolePolicy", "*") and self.can("iam:CreateUser", "*")
                                      and self.can("ec2:RunInstances", "*") and self.can("s3:DeleteBucket", "*"))


class Edge:
    def __init__(self, src, dst, trick, requires):
        self.src, self.dst, self.trick = src, dst, trick
        self.cost = TRICKS[trick]["cost"]
        self.label = TRICKS[trick]["label"]
        self.short = TRICKS[trick]["short"]   # compact label for the terminal
        self.requires = requires   # list of (identity_arn, action, policy_name)

    def __repr__(self):
        return "%s -[%s]-> %s" % (self.src, self.trick, self.dst)


class Graph:
    def __init__(self, identities, edges):
        self.ids = identities                    # arn -> Identity
        self.edges = edges                       # list of Edge
        self.out = {a: [] for a in identities}
        self.out[ADMIN] = []
        for e in edges:
            self.out[e.src].append(e)
        self.admins = {a for a, i in identities.items() if i.is_admin()}

    def name(self, arn):
        return ADMIN if arn == ADMIN else self.ids[arn].name

    def by_name(self, name):
        for a, i in self.ids.items():
            if i.name == name or a == name:
                return a
        raise KeyError("no identity called %r" % name)

    def without(self, perm):
        """A copy of the graph with one permission (identity_arn, action) removed:
        every edge that needed it disappears."""
        keep = [e for e in self.edges if not any((r[0], r[1]) == perm for r in e.requires)]
        return Graph(self.ids, keep)

    def neighbors(self, node):
        return self.out.get(node, [])


# ----------------------------------------------------------------------------- loading
def _doc(d):
    if isinstance(d, str):          # some exports URL-encode policy docs
        from urllib.parse import unquote
        d = json.loads(unquote(d))
    return d


def _add_doc(ident, doc, pname):
    for st in as_list(_doc(doc).get("Statement")):
        if "Action" not in st:      # NotAction etc. not supported -> skipped
            continue
        ident.statements.append((st.get("Effect", "Allow"), as_list(st["Action"]),
                                 as_list(st.get("Resource", "*")), pname))


def load_account(path):
    data = json.load(open(path, encoding="utf-8"))
    managed = dict(BUILTIN_POLICIES)
    for pol in data.get("Policies", []):
        for v in pol.get("PolicyVersionList", []):
            if v.get("IsDefaultVersion"):
                managed[pol["Arn"]] = _doc(v["Document"])
    groups = {g["GroupName"]: g for g in data.get("GroupDetailList", [])}
    ids = {}

    def attach(ident, inline, attached):
        for p in inline or []:
            _add_doc(ident, p["PolicyDocument"], p["PolicyName"])
        for p in attached or []:
            if p["PolicyArn"] in managed:
                _add_doc(ident, managed[p["PolicyArn"]], p["PolicyName"])

    for u in data.get("UserDetailList", []):
        ident = Identity(u["Arn"], u["UserName"], "user")
        attach(ident, u.get("UserPolicyList"), u.get("AttachedManagedPolicies"))
        for gname in u.get("GroupList", []):
            g = groups.get(gname, {})
            attach(ident, g.get("GroupPolicyList"), g.get("AttachedManagedPolicies"))
        ids[ident.arn] = ident
    for r in data.get("RoleDetailList", []):
        ident = Identity(r["Arn"], r["RoleName"], "role")
        attach(ident, r.get("RolePolicyList"), r.get("AttachedManagedPolicies"))
        ident.trust = as_list(_doc(r.get("AssumeRolePolicyDocument", {})).get("Statement"))
        ids[ident.arn] = ident
    return build_graph(ids)


def build_graph(ids):
    """Check every escalation trick for every pair of identities -> list of edges."""
    edges = []
    users = [i for i in ids.values() if i.kind == "user"]
    roles = [i for i in ids.values() if i.kind == "role"]
    for a in ids.values():
        req = lambda act, res: (a.arn, act, a.policy_for(act, res))
        if a.is_admin():
            edges.append(Edge(a.arn, ADMIN, "is_admin", []))
            continue  # an admin already has everything
        for r in roles:
            if r is a:
                continue
            if a.can("sts:AssumeRole", r.arn) and r.trusts(a.arn):
                edges.append(Edge(a.arn, r.arn, "assume_role", [req("sts:AssumeRole", r.arn)]))
            if a.can("iam:PassRole", r.arn):
                if r.trusts("lambda.amazonaws.com") and a.can("lambda:CreateFunction", "*"):
                    edges.append(Edge(a.arn, r.arn, "pass_lambda",
                                      [req("iam:PassRole", r.arn), req("lambda:CreateFunction", "*")]))
                if r.trusts("ec2.amazonaws.com") and a.can("ec2:RunInstances", "*"):
                    edges.append(Edge(a.arn, r.arn, "pass_ec2",
                                      [req("iam:PassRole", r.arn), req("ec2:RunInstances", "*")]))
            if a.can("iam:UpdateAssumeRolePolicy", r.arn) and a.can("sts:AssumeRole", r.arn):
                edges.append(Edge(a.arn, r.arn, "update_trust",
                                  [req("iam:UpdateAssumeRolePolicy", r.arn), req("sts:AssumeRole", r.arn)]))
        for u in users:
            if u is a:
                continue
            if a.can("iam:CreateAccessKey", u.arn):
                edges.append(Edge(a.arn, u.arn, "create_key", [req("iam:CreateAccessKey", u.arn)]))
            if a.can("iam:UpdateLoginProfile", u.arn):
                edges.append(Edge(a.arn, u.arn, "login_profile", [req("iam:UpdateLoginProfile", u.arn)]))
        attach = "iam:AttachUserPolicy" if a.kind == "user" else "iam:AttachRolePolicy"
        put = "iam:PutUserPolicy" if a.kind == "user" else "iam:PutRolePolicy"
        for act in (attach, put):
            if a.can(act, a.arn):
                edges.append(Edge(a.arn, ADMIN, "self_attach", [req(act, a.arn)]))
    return Graph(ids, edges)
