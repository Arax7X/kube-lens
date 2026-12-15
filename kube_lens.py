#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path


def finding(severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def walk_pods(document: dict):
    kind = document.get("kind")
    spec = document.get("spec")
    if not isinstance(spec, dict):
        return
    if kind in {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"}:
        template = spec.get("template")
        if isinstance(template, dict):
            spec = template.get("spec", {})
    if kind == "CronJob":
        job_spec = spec.get("jobTemplate", {}).get("spec", {})
        spec = job_spec.get("template", {}).get("spec", {})
    if kind == "Pod":
        spec = spec
    if isinstance(spec, dict):
        yield spec


def audit_document(document: dict, source: str) -> dict:
    findings = []
    pods = list(walk_pods(document))
    if not pods:
        return {"file": source, "score": 100, "findings": []}

    for pod_index, pod_spec in enumerate(pods):
        prefix = f"podSpec[{pod_index}]"
        if pod_spec.get("hostNetwork") is True:
            findings.append(finding(
                "high", f"{prefix}.hostNetwork",
                "hostNetwork is enabled",
                "Disable host networking unless the workload has an explicitly documented need.",
            ))
        if pod_spec.get("hostPID") is True:
            findings.append(finding(
                "high", f"{prefix}.hostPID",
                "hostPID is enabled",
                "Disable host PID namespace access.",
            ))
        if pod_spec.get("hostIPC") is True:
            findings.append(finding(
                "medium", f"{prefix}.hostIPC",
                "hostIPC is enabled",
                "Disable host IPC namespace access unless strictly required.",
            ))

        for volume in pod_spec.get("volumes", []) or []:
            host_path = volume.get("hostPath")
            if isinstance(host_path, dict):
                path = host_path.get("path", "")
                findings.append(finding(
                    "high" if path in {"/", "/etc", "/var/run", "/var/run/docker.sock"} else "medium",
                    f"{prefix}.volumes.{volume.get('name', 'unnamed')}",
                    f"hostPath mount: {path}",
                    "Use a scoped volume or projected service data instead of host filesystem paths.",
                ))

        containers = list(pod_spec.get("initContainers", []) or []) + list(pod_spec.get("containers", []) or [])
        for container_index, container in enumerate(containers):
            location = f"{prefix}.containers[{container_index}]"
            name = container.get("name", "unnamed")
            image = container.get("image", "")
            if not image:
                findings.append(finding(
                    "medium", f"{location}.image",
                    f"{name} has no image",
                    "Define an explicit container image.",
                ))
            elif image.endswith(":latest") or ":" not in image:
                findings.append(finding(
                    "medium", f"{location}.image",
                    f"Unpinned image: {image}",
                    "Pin images by digest or supported immutable tag.",
                ))

            security_context = container.get("securityContext") or {}
            if security_context.get("privileged") is True:
                findings.append(finding(
                    "high", f"{location}.securityContext.privileged",
                    f"{name} is privileged",
                    "Remove privileged mode and grant only required Linux capabilities.",
                ))
            if security_context.get("allowPrivilegeEscalation") is not False:
                findings.append(finding(
                    "medium", f"{location}.securityContext.allowPrivilegeEscalation",
                    f"{name} does not explicitly disable privilege escalation",
                    "Set allowPrivilegeEscalation: false.",
                ))
            if security_context.get("readOnlyRootFilesystem") is not True:
                findings.append(finding(
                    "low", f"{location}.securityContext.readOnlyRootFilesystem",
                    f"{name} does not use a read-only root filesystem",
                    "Set readOnlyRootFilesystem: true and mount writable volumes explicitly.",
                ))
            if security_context.get("runAsNonRoot") is not True:
                findings.append(finding(
                    "medium", f"{location}.securityContext.runAsNonRoot",
                    f"{name} does not require a non-root user",
                    "Set runAsNonRoot: true and runAsUser to a dedicated UID.",
                ))
            capabilities = security_context.get("capabilities") or {}
            added = capabilities.get("add") or []
            if added:
                findings.append(finding(
                    "high" if any(cap.upper() in {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"} for cap in added) else "medium",
                    f"{location}.securityContext.capabilities.add",
                    f"{name} adds capabilities: {', '.join(map(str, added))}",
                    "Remove unnecessary Linux capabilities and use the least-privilege set.",
                ))

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings)
    score = max(score, 0)
    return {"file": source, "score": score, "findings": findings}


def read_yaml(path: Path) -> list:
    try:
        import yaml
    except ImportError:
        raise RuntimeError("PyYAML is required; install it with pip install pyyaml")
    with path.open("r", encoding="utf-8") as handle:
        documents = list(yaml.safe_load_all(handle))
    return [document for document in documents if isinstance(document, dict)]


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline Kubernetes manifest risk auditor.")
    parser.add_argument("files", nargs="+")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    reports = []
    try:
        for name in args.files:
            path = Path(name)
            documents = read_yaml(path)
            if not documents:
                raise ValueError(f"{path}: no YAML documents found")
            combined_findings = []
            for document in documents:
                combined_findings.extend(audit_document(document, str(path))["findings"])
            score = 100 - sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in combined_findings)
            reports.append({
                "file": str(path),
                "score": max(score, 0),
                "findings": combined_findings,
            })
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                print(f"  [{item['severity']}] {item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    return 1 if any(
        item["severity"] == "high"
        for report in reports
        for item in report["findings"]
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
