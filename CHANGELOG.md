# Changelog

## Unreleased

- Compose services set to run as root are reported.
- An Ingress without a TLS section is reported.
- README covers docker-compose files.
- Passwords written in a compose file are reported.
- Compose files that publish database ports to other machines are reported.
- Compose services that mount the Docker socket or system folders are reported.
- docker-compose files are checked for privileged mode, host namespaces, capabilities and unpinned images.
- Passwords and keys kept in a ConfigMap are reported.
- `*` in a role is read as including secrets and `pods/exec`, and roles that can create service account tokens are reported.
- Values such as `<your-token>`, AWS ARNs and names ending in `_ARN`, `_PROJECT` or `_REGION` are no longer reported as secrets written in the manifest.
- Report network policies that allow everything in.
- Report Services with external IPs.
- Report pods that share a process namespace.
- Bindings to system:anonymous or system:unauthenticated are reported.
- Roles with nodes/proxy are reported.
- A ClusterRole that can read every secret is reported.
- escalate, bind and impersonate are reported.
- Roles with pods/exec or pods/attach are reported.
- Pods with `os.name: windows` are no longer asked for Linux settings that the API refuses on them.
- Adding `SYS_MODULE`, `SYS_RAWIO`, `BPF` or `DAC_READ_SEARCH` is high, not medium.
- Adding only `NET_BIND_SERVICE`, which the restricted Pod Security Standard allows, is no longer reported.
- Settings such as `ACCESS_TOKEN_EXPIRE_MINUTES` and `TOKEN_AUDIENCE` are no longer reported as secrets written in the manifest.
- Pods that set unsafe sysctls are reported.
- An unconfined AppArmor profile is reported.
- procMount: Unmasked is reported.
- Windows HostProcess containers are reported.
- Init containers are reported as `initContainers[0]`, not as ordinary containers. A baseline recorded earlier may list those findings again; write it once more.
- Findings name the line, so GitHub annotations and code scanning point at the right place instead of the top of the file.
- Reports a `Secret` manifest that holds its values, which puts passwords in git.
- Adding a container or list item no longer makes `--baseline` report old findings again. Existing baseline files still work.
- Switches such as `ALLOW_EMPTY_PASSWORD: "yes"` are no longer reported as secrets written in the manifest.
- A kustomize JSON patch or a commented-out manifest no longer ends the run with `no YAML documents found`.
- Can run as a pre-commit hook.
- `--write-baseline` and `--baseline` report only findings that are new.
- Can be used as a GitHub Action.
- Can be installed with pipx or pip, which adds a `kube-lens` command.
- `-` reads from standard input.
- `--sarif` writes a report for GitHub code scanning.
- `--github` prints GitHub Actions annotations.
- `--markdown` prints a table of findings.
- A manifest with a wrong type, such as `rules: true`, no longer stops the audit with a crash.
- One file that cannot be parsed, such as a Helm template, no longer stops the other files from being audited. Exit status is still 2.
- Flags roles that allow everything and bindings to `cluster-admin`.
- Argo `Rollout` and OpenShift `DeploymentConfig` workloads are audited instead of scoring 100 unread.
- A password written inside a URL, such as `postgres://app:...@db`, is reported without printing it.
- `API_KEY`, `ACCESS_KEY` and `PRIVATE_KEY` written in `env` are reported, and a `$(OTHER)` reference no longer is.
- A comment-only YAML file inside a folder no longer stops the whole scan.
- Findings name the workload, such as `Deployment/web`, so files with several documents can be told apart.
- A container with a numeric `runAsUser` above 0 is no longer reported as possibly running as root.
- `--ignore TEXT` leaves out accepted findings.
- Settings such as `TOKEN_EXPIRY` are no longer reported as secrets.
- Flags containers without a memory limit.
- Flags `seccompProfile: Unconfined`.
- Flags `hostPort`.
- Flags passwords and tokens written into `env` values, without printing them.
- Ephemeral containers are checked
- ReplicationController and PodTemplate are checked instead of passing silently
- A container that runs as user 0 is reported
- `CAP_SYS_ADMIN` counts the same as `SYS_ADMIN`
- Runtime sockets, /proc, /run and paths with a trailing slash are high risk

## 0.1.0

- Initial Kubernetes manifest risk auditor
- Privileged, host namespace, hostPath, image, and capability checks
- Text and JSON reports
