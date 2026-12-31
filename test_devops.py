#!/usr/bin/env python3
"""Tests for bekci-devops.md: every rule has commands it catches and commands it leaves alone.
Run: python3 -I test_devops.py
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["BEKCI_LOG"] = os.path.join(tempfile.mkdtemp(prefix="bekci-devops-"), "test.log")
sys.path.insert(0, HERE)
import bekci  # noqa: E402

PACK = os.path.join(HERE, "bekci-devops.md")
broken = []
rules = bekci.load_rules(PACK, broken)

# rule id -> (caught, left alone)
CASES = {
    "k8s-delete": (["kubectl delete pod web-1", "kubectl -n app delete deploy api"],
                   ["kubectl get pods", "kubectl describe deploy delete-me", "echo kubectl delete is dangerous"]),
    "k8s-prod-change": (["kubectl --context prod apply -f app.yaml", "kubectl -n production scale deploy api --replicas=0",
                         "kubectl --context=prod-eu rollout restart deploy/api"],
                        ["kubectl --context staging apply -f app.yaml", "kubectl --context prod get pods"]),
    "k8s-node-ops": (["kubectl drain node-1 --ignore-daemonsets", "kubectl cordon node-2"],
                     ["kubectl get nodes", "kubectl uncordon node-2"]),
    "k8s-prod-shell": (["kubectl --context prod exec -it api-0 -- sh", "kubectl -n production port-forward svc/db 5432"],
                       ["kubectl --context dev exec -it api-0 -- sh", "kubectl --context prod logs api-0"]),
    "k8s-secret-values": (["kubectl get secret db -o yaml", "kubectl get secrets -o jsonpath='{.data}'",
                           "kubectl get secret db --output json", "kubectl get -n x secret -o yaml"],
                          ["kubectl get secrets", "kubectl get secret db"]),
    "k8s-prod-context": (["kubectl config use-context prod-eu", "kubectl config set-context production --namespace app"],
                         ["kubectl config use-context dev", "kubectl config get-contexts"]),
    "helm-uninstall": (["helm uninstall api -n app", "helm delete api", "helm -n x uninstall foo"],
                       ["helm list", "helm status api", "helm -n x list"]),
    "helm-prod-release": (["helm upgrade api ./chart -f values-prod.yaml", "helm rollback api 3 --kube-context production"],
                          ["helm upgrade api ./chart -f values-dev.yaml", "helm template api ./chart"]),
    "helm-push": (["helm push chart.tgz oci://registry/charts"], ["helm package ./chart"]),
    "tf-apply": (["terraform apply", "cd infra && terraform apply", "sudo -E terraform apply", "TF_LOG=1 terraform apply",
                 "bash -c 'terraform apply'", "terraform -chdir=infra apply plan.out", "terragrunt run-all apply"],
                 ["terraform plan", "terraform validate", "echo 'run terraform apply later'",
                  "grep -n 'terraform apply' notes.md", "printf '%s' \"Commands like git push, terraform apply\""]),
    "tf-destroy": (["terraform destroy", "tofu -chdir=envs/dev destroy"],
                   ["terraform plan -destroy -out d.plan", "terraform fmt"]),
    "tf-auto-approve": (["terraform apply -auto-approve", "terraform destroy -auto-approve -target=x"],
                        ["terraform plan -out p", "echo auto-approve"]),
    "tf-state-change": (["terraform state rm aws_instance.web", "terraform state mv a b", "tofu state push x.tfstate"],
                        ["terraform state list", "terraform state show aws_instance.web"]),
    "tf-lock-import-taint": (["terraform force-unlock 1234", "terraform import aws_s3_bucket.b my-bucket", "terraform taint x"],
                             ["terraform untaint x", "terraform init"]),
    "docker-push": (["docker push registry/app:1.0", "docker image push app", "docker buildx build --push -t app ."],
                    ["docker build -t app .", "docker pull nginx"]),
    "docker-prune": (["docker system prune -af", "docker volume prune"],
                     ["docker system df", "docker image ls"]),
    "docker-host-access": (["docker run --privileged alpine", "docker run -v /:/host alpine",
                            "docker run -v /var/run/docker.sock:/var/run/docker.sock app", "docker run --net=host app"],
                           ["docker run -v ./data:/data alpine", "docker run --rm -p 8080:80 nginx"]),
    "aws-delete": (["aws ec2 terminate-instances --instance-ids i-1", "aws iam delete-user --user-name x",
                    "aws rds delete-db-instance --db-instance-identifier db"],
                   ["aws ec2 describe-instances", "aws iam list-users"]),
    "aws-s3-delete": (["aws s3 rm s3://b/k --recursive", "aws s3 rb s3://b", "aws s3 sync . s3://b --delete"],
                      ["aws s3 ls s3://b", "aws s3 sync . s3://b"]),
    "gcloud-delete": (["gcloud compute instances delete vm-1", "gcloud projects remove-iam-policy-binding p --member x"],
                      ["gcloud compute instances list", "gcloud config list"]),
    "az-delete": (["az group delete -n rg", "az keyvault purge --name kv"],
                  ["az group list", "az account show"]),
    "cloud-token-print": (["gcloud auth print-access-token", "aws ecr get-login-password", "az account get-access-token",
                           "aws configure get aws_secret_access_key"],
                          ["gcloud auth list", "aws sts get-caller-identity"]),
    "service-stop": (["systemctl stop nginx", "sudo systemctl disable --now docker"],
                     ["systemctl status nginx", "systemctl restart nginx"]),
    "db-destroy": (["psql -c 'DROP TABLE users'", "dropdb app", "redis-cli FLUSHALL", "mysql -e 'truncate table logs'"],
                   ["psql -c 'select * from users'", "echo dropdown"]),
    "git-history-rewrite": (["git filter-branch --tree-filter x HEAD", "git filter-repo --path secrets.txt --invert-paths"],
                            ["git log --oneline", "git branch -a"]),
}

fail = 0


def check(ok, name):
    global fail
    if not ok:
        fail += 1
        print("FAIL", name)


ids = [r["id"] for r in rules]
check(not broken, "pack parses cleanly: %s" % broken)
check(len(ids) == 25, "25 rules: %d" % len(ids))
check(sorted(ids) == sorted(CASES), "every rule has tests: %s" % (set(ids) ^ set(CASES)))
by_id = {r["id"]: r for r in rules}
for rid, (caught, alone) in CASES.items():
    # Match each rule in isolation, including the hook's shell normalization.
    rule = by_id[rid]
    for cmd in caught:
        got = bekci.decide_rules({"tool_name": "Bash", "tool_input": {"command": cmd}}, [rule])
        check(got and got[:2] == (rule["karar"], rid), "%s should catch %r" % (rid, cmd))
    for cmd in alone:
        got = bekci.decide_rules({"tool_name": "Bash", "tool_input": {"command": cmd}}, [rule])
        check(got is None, "%s should leave %r alone" % (rid, cmd))

# Loading several files with os.pathsep keeps both packs; a missing file fails closed.
base = os.path.join(HERE, "bekci-kurallar.md")
both_broken = []
both = bekci.load_rules(base + os.pathsep + PACK, both_broken)
check(not both_broken and len(both) == len(bekci.load_rules(base)) + 25, "pathsep loads both files")
miss_broken = []
bekci.load_rules(PACK + os.pathsep + os.path.join(HERE, "missing.md"), miss_broken)
check(len(miss_broken) == 1, "missing pack file is reported as broken")
check(bekci.decide({"tool_name": "Bash", "tool_input": {"command": "ls"}}, [], miss_broken)[0] == "ask",
      "missing pack fails closed")
# The pack cannot loosen built-in rules.
check(bekci.decide({"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}, rules)[0] == "ask",
      "built-in force-push still asks")
cli = subprocess.run([sys.executable, "-I", os.path.join(HERE, "bekci.py"), "--check", PACK], capture_output=True, text=True)
check(cli.returncode == 0, "--check clean: %s" % cli.stdout)

total = 3 + sum(len(a) + len(b) for a, b in CASES.values()) + 5
print("%d/%d ok" % (total - fail, total))


def test_devops():
    assert fail == 0


if __name__ == "__main__":
    sys.exit(1 if fail else 0)
