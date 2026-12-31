# Bekci DevOps rules

Optional rule pack for Kubernetes, Helm, Terraform, Docker, cloud CLIs and
databases. Load it next to your own rules:

    BEKCI_KURALLAR=bekci-kurallar.md:bekci-devops.md

Rules ask before changes that are hard to undo or reach production. They add
protection only; built-in rules still apply. Patterns are Python regexes,
matched case-insensitively against the shell command. A tool name only
counts at the start of a command (after `;`, `&&`, `|`, `(`, `sudo`, `env`,
`xargs`, `sh -c '...'`), after the hook splits the command.
The database rule also checks raw text. Production patterns look for the
whole word prod or production, including in names such as prod-eu.
Tests: `python3 -I test_devops.py`.

### k8s-delete
- olay: bash
- karar: ask
- desen: `^kubectl\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*delete(\s|$)`
- mesaj: kubectl delete removes cluster resources. Confirm the context and namespace first.

### k8s-prod-change
- olay: bash
- karar: ask
- desen: `^kubectl\b(?=[^;&|]*\bprod(uction)?\b)[^;&|]*\s(apply|create|patch|replace|scale|edit|set|annotate|label|autoscale|rollout\s+(restart|undo|pause))(\s|$)`
- mesaj: This changes a production cluster. Confirm before running.

### k8s-node-ops
- olay: bash
- karar: ask
- desen: `^kubectl\b[^;&|]*\s(drain|cordon|taint)\b`
- mesaj: Node maintenance moves workloads. Confirm the node and context.

### k8s-prod-shell
- olay: bash
- karar: ask
- desen: `^kubectl\b(?=[^;&|]*\bprod(uction)?\b)[^;&|]*\s(exec|cp|port-forward|debug|attach)\b`
- mesaj: Interactive access to a production pod. Confirm before running.

### k8s-secret-values
- olay: bash
- karar: deny
- desen: `^kubectl\b(?=[^;&|\n]*\sget\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*secrets?\b)[^;&|\n]*(\s-o\s*=?\s*\S*(yaml|json|go-template|custom-columns)|--output(?!(?:=|\s+)name(?:\s|$))|--template)`
- mesaj: Printing Kubernetes secret values puts credentials into the transcript. List names only.

### k8s-prod-context
- olay: bash
- karar: ask
- desen: `^kubectl\s+config\s+(use-context|set-context)\b[^;&|]*\bprod(uction)?\b`
- mesaj: Switching to a production context. Every later kubectl command will hit production.

### helm-uninstall
- olay: bash
- karar: ask
- desen: `^helm\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*(uninstall|delete|del)\b`
- mesaj: helm uninstall removes a release and its resources.

### helm-prod-release
- olay: bash
- karar: ask
- desen: `^helm\s+(?=[^;&|]*\bprod(uction)?\b)(?:-\S+(?:\s+[^-\s]\S*)?\s+)*(upgrade|install|rollback)\b`
- mesaj: This changes a production release. Confirm before running.

### helm-push
- olay: bash
- karar: ask
- desen: `^helm\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*push\b`
- mesaj: helm push publishes a chart to a registry.

### tf-apply
- olay: bash
- karar: ask
- desen: `^(terraform|tofu|terragrunt)\s+(?:(?:-chdir=\S+|'-chdir=[^']*')\s+)?(run-all\s+)?apply\b`
- mesaj: terraform apply changes real infrastructure. Review the plan first.

### tf-destroy
- olay: bash
- karar: ask
- desen: `^(terraform|tofu|terragrunt)\s+(?:(?:-chdir=\S+|'-chdir=[^']*')\s+)?(run-all\s+)?destroy\b`
- mesaj: terraform destroy deletes infrastructure.

### tf-auto-approve
- olay: bash
- karar: ask
- desen: `^(terraform|tofu|terragrunt)\b[^;&|]*\s-auto-approve\b`
- mesaj: -auto-approve skips the plan review.

### tf-state-change
- olay: bash
- karar: ask
- desen: `^(terraform|tofu)\s+(?:(?:-chdir=\S+|'-chdir=[^']*')\s+)?state\s+(rm|mv|push|replace-provider)\b`
- mesaj: Editing Terraform state by hand can orphan or duplicate resources.

### tf-lock-import-taint
- olay: bash
- karar: ask
- desen: `^(terraform|tofu)\s+(?:(?:-chdir=\S+|'-chdir=[^']*')\s+)?(force-unlock|import|taint)\b`
- mesaj: force-unlock, import and taint change state outside a normal plan.

### docker-push
- olay: bash
- karar: ask
- desen: `^(docker|podman)\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*(image\s+)?push\b|^docker\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*buildx\s+build\b[^;&|]*\s--push\b`
- mesaj: Pushing an image publishes it to a registry.

### docker-prune
- olay: bash
- karar: ask
- desen: `^(docker|podman)\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*(system|volume|image|container|network|builder)\s+prune\b`
- mesaj: prune deletes Docker data; volumes may hold databases.

### docker-host-access
- olay: bash
- karar: ask
- desen: `^(docker|podman)\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*(container\s+)?(run|create)\b[^;&|]*(--privileged|--pid[= ]host|--net(work)?[= ]host|(-v|--volume)[= ]?/:|docker\.sock)`
- mesaj: This container gets host-level access (privileged, host namespaces, root or Docker socket mount).

### aws-delete
- olay: bash
- karar: ask
- desen: `^aws\s+[\w-]+\s+(delete|terminate|remove|deregister|purge|revoke)[\w-]*\b`
- mesaj: This AWS call deletes or revokes a resource.

### aws-s3-delete
- olay: bash
- karar: ask
- desen: `^aws\s+s3\s+(rm|rb)\b|^aws\s+s3\s+sync\b[^;&|]*\s--delete\b`
- mesaj: This removes objects or buckets from S3.

### gcloud-delete
- olay: bash
- karar: ask
- desen: `^gcloud\b[^;&|]*\s(delete|remove-iam-policy-binding)\b`
- mesaj: This gcloud call deletes a resource or permission.

### az-delete
- olay: bash
- karar: ask
- desen: `^az\b[^;&|]*\s(delete|purge)\b`
- mesaj: This Azure CLI call deletes a resource.

### cloud-token-print
- olay: bash
- karar: ask
- desen: `^aws\s+(configure\s+(get|export-credentials)|sts\s+get-session-token|ecr\s+get-login-password)\b|^gcloud\s+auth\s+print-(access|identity)-token\b|^az\s+account\s+get-access-token\b`
- mesaj: This prints a cloud credential. Pipe it straight into the command that needs it, or skip it.

### service-stop
- olay: bash
- karar: ask
- desen: `^systemctl\s+(stop|disable|mask|kill)\b`
- mesaj: Stopping or disabling a system service.

### db-destroy
- olay: bash
- karar: ask
- desen: `\bdrop\s+(database|table|schema)\b|\btruncate\s+table\b|\bdropdb\b|\bflushall\b|\bflushdb\b`
- mesaj: This deletes database data.

### git-history-rewrite
- olay: bash
- karar: ask
- desen: `^git\s+(filter-branch|filter-repo)\b|^bfg\b[^;&|]*\s--(delete|strip|replace)`
- mesaj: Rewriting git history changes every later commit id.
