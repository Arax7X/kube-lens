# KubeLens

KubeLens is an offline Kubernetes manifest risk auditor.

## Checks

- Privileged containers
- Host namespace and host filesystem access
- Root and privilege-escalation settings
- Missing read-only root filesystems
- Dangerous Linux capabilities
- Unpinned container images
- `Secret` manifests with their values written in the file. Only the key names are shown. Empty values, `${NAME}` and `<name>` stand-ins and SOPS encrypted values are not reported.

## Usage

```bash
pip install pyyaml
python3 kube_lens.py examples/risky-pod.yaml
python3 kube_lens.py manifests/*.yaml --json
```

KubeLens reads manifests locally and does not contact a Kubernetes cluster.

## Development

```bash
python3 -m unittest test_kube_lens.py
python3 -m py_compile kube_lens.py
```

## Newer checks

Also flags secrets written into `env` values, `hostPort`, `seccompProfile: Unconfined`, roles that allow everything and bindings to `cluster-admin`. Roles that can read secrets, run commands in pods or create service account tokens are reported too, including through `*`.

## In pipelines

```sh
kube-lens deploy/ --fail-on medium
```

`--fail-on` sets the lowest severity that gives exit status 1: high (default), medium, low or never.

## Accepted findings

`--ignore TEXT` leaves out findings whose path or evidence contains the text, and recalculates the score. Repeat it for more than one. The number left out is printed to standard error.

## Markdown report

`--markdown` prints the findings as a table, ready for a pull request comment or a ticket.

## GitHub annotations

In a GitHub Actions step, `--github` marks each finding on the run and the pull request, on the line it is about. Text, JSON and SARIF output name the line too.

## GitHub code scanning

`--sarif --fail-on never` writes SARIF 2.1.0 for your manifest files. Upload the file with `github/codeql-action/upload-sarif` to see findings under code scanning. The job needs the `security-events: write` permission.

## Reading from a pipe

Use `-` as the file name:

```sh
helm template ./chart | python3 kube_lens.py -
```

When a folder is checked, Helm chart templates that are not YAML until Helm fills them in are skipped, and the number is printed to standard error.

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/kube-lens
kube-lens --help
```

`pip install` works too, inside a virtual environment.

## As a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: Arax7X/kube-lens@main
  with:
    path: .
    fail-on: high
```

Findings show up on the pull request. For a fixed version, use a commit SHA instead of `main`.

## Only fail on new findings

An existing project often has many findings on day one. Record them once, commit the file, and later runs report only what is new:

```sh
python3 kube_lens.py --write-baseline baseline.json .
python3 kube_lens.py --baseline baseline.json .
```

Run both from the same folder, so the file names match.

## As a pre-commit hook

Add this to `.pre-commit-config.yaml`, then run `pre-commit autoupdate --bleeding-edge` to pin the newest commit (the older version tags have no hook):

```yaml
repos:
  - repo: https://github.com/Arax7X/kube-lens
    rev: main
    hooks:
      - id: kube-lens
```

Helm chart templates that are not YAML until Helm fills them in are skipped. By default it checks files matching `(^|/)(k8s|kubernetes|manifests|deploy)/.*\.ya?ml$`; set `files:` to change that.

## Also checked

- An Ingress without a `tls` section
- Passwords and keys kept in a ConfigMap
- docker-compose files: privileged or root services, host namespaces and mounts, published database ports and written passwords
