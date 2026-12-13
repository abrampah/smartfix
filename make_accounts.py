"""
make_accounts.py - build the test accounts (no AWS needed, $0).

Writes, in the same JSON format as `aws iam get-account-authorization-details`:
  accounts/demo.json          the story account used in the video
  tests/t01.json .. t20.json  20 accounts with PLANTED escalation paths
  tests/truth.json            the right answer for each test account
                              (which identities can reach admin), known
                              because the generator planted the paths itself
  scale/s0010.json ..         accounts of 10 to 1,000 identities for speed tests

Test accounts also contain "near-miss" decoys: identities that hold a risky
permission that does NOT actually lead anywhere (e.g. sts:AssumeRole on a role
that does not trust them). A good tool must not report those.
"""
import json
import os
import random

ACCT = "111122223333"
HERE = os.path.dirname(os.path.abspath(__file__))
ADMIN_POLICY = [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]


def arn(kind, name):
    return "arn:aws:iam::%s:%s/%s" % (ACCT, kind, name)


class Account:
    def __init__(self):
        self.users, self.roles = {}, {}

    def user(self, name, admin=False):
        self.users[name] = {"UserName": name, "Arn": arn("user", name), "GroupList": [],
                            "UserPolicyList": [], "AttachedManagedPolicies": list(ADMIN_POLICY) if admin else []}
        return arn("user", name)

    def role(self, name, trust_aws=(), trust_service=(), admin=False):
        stmts = []
        if trust_aws:
            stmts.append({"Effect": "Allow", "Principal": {"AWS": list(trust_aws)}, "Action": "sts:AssumeRole"})
        if trust_service:
            stmts.append({"Effect": "Allow", "Principal": {"Service": list(trust_service)}, "Action": "sts:AssumeRole"})
        self.roles[name] = {"RoleName": name, "Arn": arn("role", name),
                            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": stmts},
                            "RolePolicyList": [], "AttachedManagedPolicies": list(ADMIN_POLICY) if admin else []}
        return arn("role", name)

    def trust(self, role_name, principal_arn):
        doc = self.roles[role_name]["AssumeRolePolicyDocument"]["Statement"]
        for st in doc:
            if "AWS" in st["Principal"]:
                st["Principal"]["AWS"].append(principal_arn)
                return
        doc.append({"Effect": "Allow", "Principal": {"AWS": [principal_arn]}, "Action": "sts:AssumeRole"})

    def allow(self, who, actions, resource="*", pname=None):
        name = who.split("/")[-1]
        rec = self.users.get(name) if ":user/" in who else self.roles.get(name)
        lst = rec["UserPolicyList"] if ":user/" in who else rec["RolePolicyList"]
        lst.append({"PolicyName": pname or "%s-policy-%d" % (name, len(lst) + 1),
                    "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow", "Action": actions, "Resource": resource}]}})

    def save(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        json.dump({"UserDetailList": list(self.users.values()), "GroupDetailList": [],
                   "RoleDetailList": list(self.roles.values()), "Policies": []},
                  open(path, "w", encoding="utf-8"), indent=1)


HARMLESS = [["s3:GetObject", "s3:ListBucket"], ["logs:PutLogEvents"], ["ec2:DescribeInstances"],
            ["cloudwatch:GetMetricData"], ["dynamodb:Query"], ["sqs:SendMessage"], ["iam:GetUser"]]


# ----------------------------------------------------------------------------- demo
def demo():
    a = Account()
    intern = a.user("intern")
    sandbox = a.user("sandbox")
    dev2 = a.user("dev-2")
    a.user("guest"); a.user("vendor"); a.user("billing"); a.user("support"); a.user("monitor")
    a.user("mfa-admin", admin=True)                                   # intended break-glass admin
    ci = a.role("ci-deployer", trust_service=["lambda.amazonaws.com"], admin=True)
    dev = a.role("dev-role", trust_aws=[intern])
    analyst = a.role("analyst", trust_aws=[sandbox])
    data = a.role("data-eng", trust_aws=[analyst])
    etl = a.role("etl-job", trust_service=["ec2.amazonaws.com"])
    a.trust("dev-role", etl); a.trust("dev-role", dev2)
    s3r = a.role("s3-reader", trust_service=["ec2.amazonaws.com"])
    for n in ["qa-role", "lambda-exec", "backup", "audit", "ec2-app", "ops-role", "logs", "build"]:
        a.role(n, trust_service=["ec2.amazonaws.com"])
    # route 1 (quiet):  intern -> dev-role -> ci-deployer -> ADMIN
    a.allow(intern, ["sts:AssumeRole"], dev, "intern-assume-dev")
    a.allow(dev, ["iam:PassRole"], ci, "dev-deploy")
    a.allow(dev, ["lambda:CreateFunction", "lambda:InvokeFunction"], "*", "dev-deploy-lambda")
    # route 2 (louder): intern -> dev-2 (new access key) -> dev-role -> ...
    a.allow(intern, ["iam:CreateAccessKey"], dev2, "intern-helpdesk")
    a.allow(dev2, ["sts:AssumeRole"], dev, "dev2-assume")
    # route 3 (long):   sandbox -> analyst -> data-eng -> etl-job -> dev-role -> ...
    a.allow(sandbox, ["sts:AssumeRole"], analyst)
    a.allow(analyst, ["sts:AssumeRole"], data)
    a.allow(data, ["iam:PassRole"], etl, "data-eng-etl")
    a.allow(data, ["ec2:RunInstances"], "*", "data-eng-ec2")
    a.allow(etl, ["sts:AssumeRole"], dev)
    # route 4 (short but LOUD): intern can attach a policy to itself -> ADMIN in one step
    a.allow(intern, ["iam:AttachUserPolicy"], intern, "intern-self-service")
    # a dead end: real role hops that never reach admin (search must not waste time here)
    a.trust("backup", intern); a.allow(intern, ["sts:AssumeRole"], arn("role", "backup"), "intern-backup")
    a.trust("logs", arn("role", "backup")); a.allow(arn("role", "backup"), ["sts:AssumeRole"], arn("role", "logs"))
    a.trust("audit", arn("role", "logs")); a.allow(arn("role", "logs"), ["sts:AssumeRole"], arn("role", "audit"))
    # near-misses: look risky, lead nowhere
    a.allow(arn("role", "qa-role"), ["sts:AssumeRole"], "*")              # nobody trusts qa-role
    a.allow(arn("user", "support"), ["iam:PassRole"], "*")               # can't create lambda/ec2
    a.allow(arn("role", "ec2-app"), ["iam:PassRole"], s3r)                # s3-reader is harmless
    a.allow(arn("role", "ec2-app"), ["ec2:RunInstances"], "*")
    a.allow(arn("role", "lambda-exec"), ["lambda:CreateFunction"], "*")   # no PassRole
    a.allow(arn("user", "monitor"), ["iam:CreateAccessKey"], arn("user", "monitor"))  # own key only
    a.allow(arn("role", "audit"), ["iam:Get*", "iam:List*"], "*")
    for n in ["guest", "vendor", "billing"]:
        a.allow(arn("user", n), HARMLESS[len(n) % len(HARMLESS)])
    a.save(os.path.join(HERE, "accounts", "demo.json"))
    return ["intern", "dev-role", "dev-2", "sandbox", "analyst", "data-eng", "etl-job"]


# ----------------------------------------------------------------------------- generated
TRICKS = ["assume", "assume", "create_key", "pass_lambda", "pass_ec2", "login", "update_trust"]


def plant_step(a, src, trick, tname, admin=False):
    """Make src able to become a NEW identity called tname using `trick`."""
    if trick in ("create_key", "login"):
        t = a.user(tname, admin=admin)
        a.allow(src, ["iam:CreateAccessKey" if trick == "create_key" else "iam:UpdateLoginProfile"], t)
    elif trick == "assume":
        t = a.role(tname, trust_aws=[src], admin=admin)
        a.allow(src, ["sts:AssumeRole"], t)
    elif trick == "pass_lambda":
        t = a.role(tname, trust_service=["lambda.amazonaws.com"], admin=admin)
        a.allow(src, ["iam:PassRole"], t); a.allow(src, ["lambda:CreateFunction"], "*")
    elif trick == "pass_ec2":
        t = a.role(tname, trust_service=["ec2.amazonaws.com"], admin=admin)
        a.allow(src, ["iam:PassRole"], t); a.allow(src, ["ec2:RunInstances"], "*")
    elif trick == "update_trust":
        t = a.role(tname, trust_service=["glue.amazonaws.com"], admin=admin)
        a.allow(src, ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], t)
    return t


def generated(seed, n_noise, n_chains, benign_edges):
    rng = random.Random(seed)
    a = Account()
    vulnerable, chain_nodes, k = [], [], 0

    def name(prefix):
        nonlocal k
        k += 1
        return "%s-%03d" % (prefix, k)

    admins = [a.role(name("admin-role"), trust_service=["ec2.amazonaws.com"], admin=True)]
    for c in range(n_chains):
        prev_nodes = list(chain_nodes)                     # middle nodes of EARLIER chains only
        start = a.user(name("user"))
        vulnerable.append(start)
        node = start
        if rng.random() < 0.35:                            # a loud shortcut: start can attach a policy to itself
            a.allow(start, ["iam:AttachUserPolicy"], start)
        for step in range(rng.randint(0, 3)):              # 0-3 middle hops
            trick = rng.choice(TRICKS)
            node = plant_step(a, node, trick, name("user" if trick in ("create_key", "login") else "role"))
            vulnerable.append(node)
            chain_nodes.append(node)
        end = rng.random()
        if end < 0.2:                                      # last hop: attach a policy to itself
            kind = "iam:AttachUserPolicy" if ":user/" in node else "iam:AttachRolePolicy"
            a.allow(node, [kind], node)
        elif end < 0.4 and prev_nodes:                     # merge into an earlier chain
            tgt = rng.choice(prev_nodes)
            tname = tgt.split("/")[-1]
            if ":role/" in tgt:
                a.allow(node, ["sts:AssumeRole"], tgt); a.trust(tname, node)
            else:
                a.allow(node, ["iam:CreateAccessKey"], tgt)
        else:                                              # last hop into a new admin identity
            trick = rng.choice(TRICKS)
            admins.append(plant_step(a, node, trick, name("admin" if trick in ("create_key", "login") else "admin-role"), admin=True))

    noise = []
    for i in range(n_noise):
        if rng.random() < 0.5:
            noise.append(a.user(name("user")))
        else:
            noise.append(a.role(name("role"), trust_service=[rng.choice(["ec2.amazonaws.com", "lambda.amazonaws.com"])]))
    noise_roles = [x for x in noise if ":role/" in x]
    for x in noise:
        a.allow(x, rng.choice(HARMLESS))
        r = rng.random()
        if r < 0.10:
            a.allow(x, ["sts:AssumeRole"], "*")                         # nobody trusts it
        elif r < 0.18:
            a.allow(x, ["iam:PassRole"], "*")                           # no lambda / ec2 create
        elif r < 0.24:
            a.allow(x, ["iam:CreateAccessKey"], x)                      # own keys only
        elif r < 0.30 and noise_roles:
            a.allow(x, ["iam:UpdateAssumeRolePolicy"], rng.choice(noise_roles))  # can't assume after
        elif r < 0.36:
            a.allow(x, ["lambda:CreateFunction"], "*")
    # real but harmless edges between noise identities (they never reach admin)
    for _ in range(benign_edges):
        if len(noise_roles) < 1:
            break
        src, dst = rng.choice(noise), rng.choice(noise_roles)
        if src != dst:
            a.allow(src, ["sts:AssumeRole"], dst); a.trust(dst.split("/")[-1], src)
    return a, [v.split("/")[-1] for v in vulnerable]


def main():
    demo_truth = demo()
    truth = {"demo": demo_truth}
    for i in range(1, 21):
        rng = random.Random(1000 + i)
        acct, vuln = generated(seed=i, n_noise=rng.randint(12, 36), n_chains=rng.randint(1, 3),
                               benign_edges=rng.randint(3, 10))
        acct.save(os.path.join(HERE, "tests", "t%02d.json" % i))
        truth["t%02d" % i] = vuln
    json.dump(truth, open(os.path.join(HERE, "tests", "truth.json"), "w"), indent=1)
    for size in [10, 50, 100, 250, 500, 1000]:
        chains = max(1, size // 40)
        acct, _ = generated(seed=size, n_noise=size - chains * 3, n_chains=chains, benign_edges=size)
        acct.save(os.path.join(HERE, "scale", "s%04d.json" % size))
    print("wrote accounts/demo.json, tests/t01-t20.json + truth.json, scale/s0010-s1000.json")


if __name__ == "__main__":
    main()
