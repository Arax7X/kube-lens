#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import quote


def finding(severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


class Located(dict):
    """A YAML mapping that remembers the line it starts on."""
    line = 0


def locate(findings, node) -> None:
    """Give findings that have no line yet the line of the part they are about."""
    line = getattr(node, "line", 0)
    for item in findings if line else []:
        item.setdefault("line", line)


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


# scheme://user:password@host, as in postgres://app:pw@db/app
URL_PASSWORD = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:([^/\s@]+)@")


def _list(value) -> list:
    return value if isinstance(value, list) else []


# "yes" or "false" switches something on or off, as in ALLOW_EMPTY_PASSWORD.
SWITCHES = {"true", "false", "yes", "no", "on", "off", "0", "1"}


def walk_pods(document: dict):
    kind = document.get("kind")
    if kind == "List" or (str(kind).endswith("List") and "items" in document):
        for item in _list(document.get("items")):
            yield from walk_pods(_mapping(item))
        return
    spec = _mapping(document.get("spec"))
    name = _mapping(document.get("metadata")).get("name")
    if kind == "PodTemplate":
        spec = _mapping(_mapping(document.get("template")).get("spec"))
    elif str(kind) in {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "ReplicationController",
                  # OpenShift and Argo Rollouts use the same pod template.
                  "DeploymentConfig", "Rollout"}:
        spec = _mapping(_mapping(spec.get("template")).get("spec"))
    elif kind == "CronJob":
        job = _mapping(_mapping(spec.get("jobTemplate")).get("spec"))
        spec = _mapping(_mapping(job.get("template")).get("spec"))
    elif kind != "Pod":
        return
    if spec:
        yield (f"{kind}/{name} " if name else ""), spec


def unpinned(image: str) -> bool:
    """No digest, and no tag other than latest. A registry port is not a tag."""
    if "@" in image:
        return False
    _, colon, tag = image.rsplit("/", 1)[-1].partition(":")
    return not colon or tag == "latest"


def groups_of(rule) -> set:
    return set(map(str, _list(rule.get("apiGroups"))))


def audit_access(document: dict):
    """Findings for RBAC objects that hand out full control."""
    kind = document.get("kind")
    if str(kind).endswith("List"):
        for item in _list(document.get("items")):
            yield from audit_access(_mapping(item))
        return
    metadata = _mapping(document.get("metadata"))
    # The cluster's own default roles show up in exports and cannot be changed.
    if _mapping(metadata.get("labels")).get("kubernetes.io/bootstrapping") == "rbac-defaults":
        return
    owner = f"{kind}/{metadata.get('name', 'unnamed')}"
    if str(kind) in {"Role", "ClusterRole"}:
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            groups = _list(rule.get("apiGroups"))
            if ("*" in (_list(rule.get("verbs"))) and "*" in (_list(rule.get("resources")))
                    and ("*" in groups or "" in groups)):
                yield finding(
                    "high" if kind == "ClusterRole" else "medium", f"{owner} rules[{index}]",
                    "Role allows every action on every resource",
                    "List only the verbs and resources the workload needs.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            verbs = {str(v) for v in _list(rule.get("verbs"))}
            resources = {str(r) for r in _list(rule.get("resources"))}
            # "*" covers every subresource too. With every verb as well, it is already reported above.
            every = ("*" in resources and "*" not in verbs and "create" in verbs
                     and bool({"", "*"} & set(map(str, _list(rule.get("apiGroups"))))))
            if every or resources & {"pods/exec", "pods/attach", "*/exec", "*/attach"} and verbs & {"create", "get", "*"}:
                yield finding(
                    "high" if kind == "ClusterRole" else "medium", f"{owner} rules[{index}]",
                    "Role can run commands inside running pods",
                    "Grant pods/exec only to people who debug, in one namespace.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            verbs = {str(v) for v in _list(rule.get("verbs"))}
            resources = {str(r) for r in _list(rule.get("resources"))}
            if verbs & {"escalate", "impersonate"} or ("bind" in verbs and resources & {"roles", "clusterroles"}):
                yield finding(
                    "high" if kind == "ClusterRole" else "medium", f"{owner} rules[{index}]",
                    "Role can give itself more permissions",
                    "Remove escalate, bind and impersonate unless this is an administrator role.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            verbs = {str(v) for v in _list(rule.get("verbs"))}
            resources = {str(r) for r in _list(rule.get("resources"))}
            groups = set(map(str, _list(rule.get("apiGroups"))))
            # "*" includes secrets. With every verb as well, it is already reported above.
            listed = "secrets" in resources or ("*" in resources and "*" not in verbs)
            if (kind == "ClusterRole" and listed and verbs & {"get", "list", "watch", "*"}
                    and groups & {"", "*"} and not rule.get("resourceNames")):
                yield finding(
                    "medium", f"{owner} rules[{index}]",
                    "ClusterRole can read every secret in the cluster",
                    "Name the secrets with resourceNames, or use a Role in one namespace.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            verbs = {str(v) for v in _list(rule.get("verbs"))}
            resources = {str(r) for r in _list(rule.get("resources"))}
            if (resources & {"serviceaccounts/token", "*/token"} and verbs & {"create", "*"}
                    and groups_of(rule) & {"", "*"} and not rule.get("resourceNames")):
                yield finding(
                    "high" if kind == "ClusterRole" else "medium", f"{owner} rules[{index}]",
                    "Role can create tokens for other service accounts",
                    "Name the accounts with resourceNames, or remove serviceaccounts/token.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
        for index, rule in enumerate(map(_mapping, _list(document.get("rules")))):
            verbs = {str(v) for v in _list(rule.get("verbs"))}
            resources = {str(r) for r in _list(rule.get("resources"))}
            if resources & {"nodes/proxy", "*/proxy"} and groups_of(rule) & {"", "*"}:
                yield finding(
                    "high" if kind == "ClusterRole" else "medium", f"{owner} rules[{index}]",
                    "Role can reach the kubelet through nodes/proxy",
                    "Use nodes/metrics or nodes/stats, which cannot run commands.",
                ) | ({"line": rule.line} if getattr(rule, "line", 0) else {})
    elif str(kind) in {"RoleBinding", "ClusterRoleBinding"}:
        subjects = [_mapping(s) for s in _list(document.get("subjects"))]
        role = _mapping(document.get("roleRef")).get("name")
        if (any(s.get("name") in ("system:anonymous", "system:unauthenticated") for s in subjects)
                and role != "system:public-info-viewer"):
            yield finding(
                "high", f"{owner} subjects",
                "A role is given to people who have not logged in",
                "Remove system:anonymous and system:unauthenticated from the subjects.",
            )
        # Every account that can log in, including each pod's own.
        everyone = sorted({s.get("name") for s in subjects
                           if s.get("name") in ("system:authenticated", "system:serviceaccounts")})
        if (everyone and kind == "ClusterRoleBinding" and role != "cluster-admin"
                and not str(role).startswith("system:")):
            yield finding(
                "medium", f"{owner} subjects",
                f"ClusterRole {role} is given to {', '.join(everyone)}",
                "Name the users or service accounts that need it.",
            )
        if role != "cluster-admin":
            return
        names = [f"{s.get('kind')} {s.get('name')}" for s in subjects
                 if s.get("name") != "system:masters"]
        if names:
            yield finding(
                "high" if kind == "ClusterRoleBinding" else "medium", f"{owner} roleRef",
                f"cluster-admin is given to {', '.join(names)}",
                "Bind a role that holds only the permissions needed.",
            )


def written(value) -> bool:
    """False for an empty value, a ${NAME} or <name> left to be filled in, and SOPS encrypted text."""
    text = str(value or "").strip()
    return bool(text) and not re.fullmatch(r"\$\{[^}]*\}|\$\([^)]*\)|<[^>]*>|ENC\[.*\]", text)


def audit_secrets(document: dict):
    """A Secret kept with its values in a file is a password in git: base64 is not encryption."""
    kind = document.get("kind")
    if str(kind).endswith("List"):
        for item in _list(document.get("items")):
            yield from audit_secrets(_mapping(item))
        return
    # The cluster fills in a token Secret itself.
    if kind != "Secret" or document.get("type") == "kubernetes.io/service-account-token":
        return
    keys = [str(key) for field in ("data", "stringData")
            for key, value in _mapping(document.get(field)).items() if written(value)]
    if keys:
        name = _mapping(document.get("metadata")).get("name", "unnamed")
        yield finding(
            "high", f"Secret/{name} data",
            f"Secret values are written in the manifest: {', '.join(sorted(set(keys)))}",
            "Keep them out of git: use a secret manager, Sealed Secrets or SOPS.",
        )


def audit_configmap(document: dict):
    """A ConfigMap is not protected like a Secret, so a password does not belong in it."""
    if document.get("kind") != "ConfigMap":
        return
    keys = [str(key) for key, value in _mapping(document.get("data")).items()
            if re.fullmatch(r"(?i).*(password|passwd|secret_access_key|client_secret|private_key)", str(key))
            and isinstance(value, str) and value and not value.startswith(("$", "/", "<"))]
    if keys:
        name = _mapping(document.get("metadata")).get("name", "unnamed")
        listed = ", ".join(sorted(keys))
        yield finding(
            "high", f"ConfigMap/{name} data",
            f"ConfigMap holds secret values: {listed}",
            "Move them to a Secret kept in a secret manager.",
        )


def compose_services(document: dict):
    """(name, service) for a docker-compose file, which has services and no kind."""
    if "kind" in document or "apiVersion" in document:
        return
    services = _mapping(document.get("services"))
    # An override file often only adds ports or settings, without naming an image again.
    settings = {"image", "build", "extends", "ports", "volumes", "environment", "privileged", "cap_add",
                "devices", "security_opt", "network_mode", "pid", "ipc"}
    for name, service in services.items():
        if isinstance(service, dict) and settings & set(service):
            yield name, service


DATA_PORTS = {"1433", "2375", "3306", "5432", "5984", "6379", "9200", "11211", "27017"}


def open_data_ports(ports):
    """Database and admin ports that other machines can reach."""
    for port in _list(ports):
        if isinstance(port, dict):
            host, published, target = str(port.get("host_ip", "")), port.get("published"), str(port.get("target"))
        else:
            # "${DB_PORT:-5432}" has a colon of its own, which is not the one between the parts.
            text = re.sub(r"\$\{[^}]*\}", "$VAR", str(port))
            parts = text.split("/")[0].rsplit(":", 2)
            host = parts[0] if len(parts) == 3 else ""
            published, target = (parts[-2] if len(parts) > 1 else None), parts[-1]
        if published is not None and target in DATA_PORTS and host not in {"127.0.0.1", "::1", "[::1]"}:
            yield target


def audit_compose(document: dict):
    for name, service in compose_services(document):
        first = len(found := [])
        place = f"services.{name}"
        if str(service.get("user", "")).split(":")[0] in ("root", "0"):
            found.append(finding("medium", f"{place}.user", f"{name} is set to run as root",
                                 "Use a non-root user."))
        raw = [str(d).split(":")[0] for d in _list(service.get("devices"))]
        raw = [d for d in raw if re.match(r"/dev/(sd[a-z]|nvme|vd[a-z]|xvd[a-z]|mem$|kmem$)", d)]
        if raw:
            found.append(finding("high", f"{place}.devices", f"{name} is given {', '.join(raw)} directly",
                                 "Whoever controls the service can read the whole disk or memory; remove the device."))
        if str(service.get("privileged", "")).lower() == "true":
            found.append(finding("high", f"{place}.privileged", f"{name} is privileged",
                                 "Remove privileged mode and add only the capabilities needed."))
        for key in ("network_mode", "pid", "ipc"):
            if service.get(key) == "host":
                found.append(finding("high", f"{place}.{key}", f"{name} shares the host's {key.split('_')[0]} namespace",
                                     "Remove it unless the service cannot work without the host."))
        risky = [str(c) for c in _list(service.get("cap_add"))
                 if str(c).upper().removeprefix("CAP_") in {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"}]
        if risky:
            found.append(finding("high", f"{place}.cap_add", f"{name} adds capabilities: {', '.join(risky)}",
                                 "Drop them; most services need none of these."))
        if any(str(o).replace("=", ":").endswith(":unconfined") for o in _list(service.get("security_opt"))):
            found.append(finding("high", f"{place}.security_opt", f"{name} turns off a security profile",
                                 "Keep the default seccomp and AppArmor profiles."))
        for volume in _list(service.get("volumes")):
            source = volume.get("source") if isinstance(volume, dict) else str(volume).split(":")[0]
            if str(source).endswith("docker.sock"):
                found.append(finding("high", f"{place}.volumes", f"{name} can control Docker through its socket",
                                     "Do not mount the Docker socket into a service."))
            elif (str(source).rstrip("/") or str(source)[:1]) in {"/", "/etc", "/root", "/proc", "/var/run"}:
                found.append(finding("high", f"{place}.volumes", f"{name} mounts the host folder {source}",
                                     "Mount only the folder the service needs."))
        for port in open_data_ports(service.get("ports")):
            found.append(finding("high", f"{place}.ports", f"{name} publishes port {port} to other machines",
                                 "Bind it to 127.0.0.1, or leave it unpublished."))
        env = service.get("environment")
        pairs = env.items() if isinstance(env, dict) else (str(item).partition("=")[::2] for item in _list(env))
        for key, value in pairs:
            if (re.search(r"(?i)(password|passwd|secret|token|api_key)$", str(key)) and written(value)
                    and not str(value).startswith(("$", "/")) and str(value).lower() not in SWITCHES):
                found.append(finding("high", f"{place}.environment.{key}", f"{name} has {key} written in the file",
                                     "Read it from an untracked .env file or a Docker secret."))
        image = service.get("image")
        # With "build", the image name is only what the result gets called.
        if isinstance(image, str) and "build" not in service and "$" not in image and unpinned(image):
            found.append(finding("medium", f"{place}.image", f"Unpinned image: {image}",
                                 "Pin images by digest or supported immutable tag."))
        locate(found, service)
        yield from found[first:]


def objects(document: dict):
    """The objects in a document: a List, as "kubectl get -o yaml" writes it, holds several."""
    if str(document.get("kind")).endswith("List"):
        for item in _list(document.get("items")):
            yield from objects(_mapping(item))
    else:
        yield document


def audit_object(document: dict):
    """Findings for the kinds that are judged on their own, without a pod."""
    kind = document.get("kind")
    name = _mapping(document.get("metadata")).get("name", "unnamed")
    yield from audit_configmap(document)
    if kind == "Service" and _list(_mapping(document.get("spec")).get("externalIPs")):
        yield finding(
            "medium", f"Service/{name} spec.externalIPs",
            "Service claims outside IP addresses",
            "externalIPs can capture traffic meant for others; use a LoadBalancer or Ingress.",
        )
    # A rule with neither "from" nor "ports" matches every connection.
    if kind == "NetworkPolicy" and any(rule == {} for rule in _list(_mapping(document.get("spec")).get("ingress"))):
        yield finding(
            "medium", f"NetworkPolicy/{name} spec.ingress",
            "NetworkPolicy lets all incoming traffic through",
            "Name who may connect with from, or limit the ports.",
        )
    if kind == "Ingress" and not _mapping(document.get("spec")).get("tls"):
        yield finding(
            "medium", f"Ingress/{name} spec.tls",
            "Ingress has no TLS section",
            "Add a tls entry, unless a load balancer in front already does HTTPS.",
        )


def audit_document(document: dict, source: str) -> dict:
    findings = [*audit_access(document), *audit_secrets(document), *audit_compose(document)]
    for part in objects(document):
        found = list(audit_object(part))
        locate(found, part)
        findings += found
    # For a List, this is the start of the list; its own parts are more exact.
    locate(findings, document)
    pods = list(walk_pods(document))

    for pod_index, (owner, pod_spec) in enumerate(pods):
        prefix = f"{owner}podSpec[{pod_index}]"
        first_of_pod = len(findings)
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
        if pod_spec.get("shareProcessNamespace") is True:
            findings.append(finding(
                "medium", f"{prefix}.shareProcessNamespace",
                "Containers in the pod share one process namespace",
                "Each container can read the others' processes and files; remove shareProcessNamespace.",
            ))
        if pod_spec.get("hostIPC") is True:
            findings.append(finding(
                "medium", f"{prefix}.hostIPC",
                "hostIPC is enabled",
                "Disable host IPC namespace access unless strictly required.",
            ))

        for volume in map(_mapping, _list(pod_spec.get("volumes"))):
            host_path = volume.get("hostPath")
            if isinstance(host_path, dict):
                path = host_path.get("path", "")
                findings.append(finding(
                    "high" if (str(path).rstrip("/") or "/") in {
                        "/", "/etc", "/proc", "/var/run", "/run", "/var/lib/kubelet", "/var/run/docker.sock",
                        "/run/docker.sock", "/run/containerd/containerd.sock",
                    } else "medium",
                    f"{prefix}.volumes.{volume.get('name', 'unnamed')}",
                    f"hostPath mount: {path}",
                    "Use a scoped volume or projected service data instead of host filesystem paths.",
                ))
                locate(findings[-1:], host_path)

        # Kubernetes allows these by default; any other can affect the whole node.
        safe = ("kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
                "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start",
                "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time",
                "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes")
        for sysctl in map(_mapping, _list(_mapping(pod_spec.get("securityContext")).get("sysctls"))):
            if sysctl.get("name") not in safe:
                findings.append(finding(
                    "medium", f"{prefix}.securityContext.sysctls",
                    f"Unsafe sysctl is set: {sysctl.get('name')}",
                    "Remove it, or set it on a node kept for this workload.",
                ))
        pod_security = _mapping(pod_spec.get("securityContext"))
        containers = [(key, index, _mapping(c))
                      for key in ("initContainers", "containers", "ephemeralContainers")
                      for index, c in enumerate(_list(pod_spec.get(key)))]
        locate(findings[first_of_pod:], pod_spec)
        # The API refuses these two Linux settings on a Windows pod, so nobody could follow the advice.
        windows_pod = _mapping(pod_spec.get("os")).get("name") == "windows"
        for key, container_index, container in containers:
            first_of_container = len(findings)
            location = f"{prefix}.{key}[{container_index}]"
            name = container.get("name", "unnamed")
            image = str(container.get("image") or "")
            if not image:
                findings.append(finding(
                    "medium", f"{location}.image",
                    f"{name} has no image",
                    "Define an explicit container image.",
                ))
            elif unpinned(image):
                findings.append(finding(
                    "medium", f"{location}.image",
                    f"Unpinned image: {image}",
                    "Pin images by digest or supported immutable tag.",
                ))

            security_context = _mapping(container.get("securityContext"))
            if security_context.get("privileged") is True:
                findings.append(finding(
                    "high", f"{location}.securityContext.privileged",
                    f"{name} is privileged",
                    "Remove privileged mode and grant only required Linux capabilities.",
                ))
            if security_context.get("allowPrivilegeEscalation") is not False and not windows_pod:
                findings.append(finding(
                    "medium", f"{location}.securityContext.allowPrivilegeEscalation",
                    f"{name} does not explicitly disable privilege escalation",
                    "Set allowPrivilegeEscalation: false.",
                ))
            if security_context.get("readOnlyRootFilesystem") is not True and not windows_pod:
                findings.append(finding(
                    "low", f"{location}.securityContext.readOnlyRootFilesystem",
                    f"{name} does not use a read-only root filesystem",
                    "Set readOnlyRootFilesystem: true and mount writable volumes explicitly.",
                ))
            user = security_context.get("runAsUser", pod_security.get("runAsUser"))
            # A numeric user above 0 is already not root.
            if (security_context.get("runAsNonRoot", pod_security.get("runAsNonRoot")) is not True
                    and not (isinstance(user, int) and user > 0)):
                findings.append(finding(
                    "medium", f"{location}.securityContext.runAsNonRoot",
                    f"{name} does not require a non-root user",
                    "Set runAsNonRoot: true and runAsUser to a dedicated UID.",
                ))
            if user == 0:
                findings.append(finding(
                    "high", f"{location}.securityContext.runAsUser",
                    f"{name} runs as user 0",
                    "Run as a dedicated non-root UID.",
                ))
            for variable in map(_mapping, _list(container.get("env"))):
                label = str(variable.get("name", ""))
                words = label.upper().split("_")
                value = str(variable.get("value") or "")
                secret = ({"PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY"} & set(words)
                          # API_KEY and friends; a value that is a path names a key file.
                          or (words[-2:] in (["API", "KEY"], ["ACCESS", "KEY"], ["PRIVATE", "KEY"])
                              and not value.startswith("/")))
                # "$(OTHER)" is filled in by Kubernetes from another variable.
                reference = re.fullmatch(r"\$\([A-Za-z_][A-Za-z0-9_.-]*\)", value)
                switch = value.lower() in SWITCHES
                # An ARN names where something is kept; "<your-token>" is still to be filled in.
                stand_in = value.startswith("arn:") or not written(value)
                # "/var/run/secrets/token" says where the value is mounted.
                stand_in = stand_in or bool(re.match(r"/(var|run|etc|mnt|opt|srv|usr|secrets|vault|app|tmp|home)/", value))
                if secret and not stand_in and not switch and not reference and words[-1] not in {"ARN", "PROJECT", "REGION", "FILE", "PATH", "NAME", "URL", "TTL", "EXPIRY", "EXPIRATION", "TIMEOUT", "SECONDS", "MINUTES", "HOURS", "DAYS", "LIFETIME", "URI", "ISSUER", "AUDIENCE", "ALGORITHM", "LENGTH", "POLICY", "ENDPOINT", "DIR", "TYPE", "HEADER", "ENABLED"}:
                    findings.append(finding(
                        "high", f"{location}.env.{label}",
                        f"{name} has {label} written in the manifest",
                        "Read it from a Secret with valueFrom.secretKeyRef.",
                    ))
                    locate(findings[-1:], variable)
            for variable in map(_mapping, _list(container.get("env"))):
                password = URL_PASSWORD.match(str(variable.get("value") or ""))
                if password and not password.group(1).startswith("$") and written(password.group(1)):
                    label = str(variable.get("name", ""))
                    findings.append(finding(
                        "high", f"{location}.env.{label}",
                        f"{name} has a password inside the URL in {label}",
                        "Keep the whole URL in a Secret and read it with valueFrom.secretKeyRef.",
                    ))
                    locate(findings[-1:], variable)
            if any(_mapping(port).get("hostPort") for port in _list(container.get("ports"))):
                findings.append(finding(
                    "medium", f"{location}.ports.hostPort",
                    f"{name} opens a port on the node",
                    "Expose it through a Service instead.",
                ))
            windows = _mapping(security_context.get("windowsOptions", pod_security.get("windowsOptions")))
            if windows.get("hostProcess") is True:
                findings.append(finding(
                    "high", f"{location}.securityContext.windowsOptions.hostProcess",
                    f"{name} runs as a Windows host process",
                    "Run as an ordinary container; a host process has full access to the node.",
                ))
            if security_context.get("procMount") == "Unmasked":
                findings.append(finding(
                    "high", f"{location}.securityContext.procMount",
                    f"{name} can see the unmasked /proc",
                    "Remove procMount so sensitive parts of /proc stay hidden.",
                ))
            armor = _mapping(security_context.get("appArmorProfile", pod_security.get("appArmorProfile")))
            if armor.get("type") == "Unconfined":
                findings.append(finding(
                    "high", f"{location}.securityContext.appArmorProfile",
                    f"{name} runs without AppArmor",
                    "Use RuntimeDefault.",
                ))
            profile = security_context.get("seccompProfile", pod_security.get("seccompProfile"))
            if _mapping(profile).get("type") == "Unconfined":
                findings.append(finding(
                    "high", f"{location}.securityContext.seccompProfile",
                    f"{name} runs without a seccomp filter",
                    "Use RuntimeDefault.",
                ))
            if "memory" not in _mapping(_mapping(container.get("resources")).get("limits")):
                findings.append(finding(
                    "low", f"{location}.resources.limits.memory",
                    f"{name} has no memory limit",
                    "Set a limit so one workload cannot use up the node.",
                ))
            capabilities = _mapping(security_context.get("capabilities"))
            added = _list(capabilities.get("add"))
            # The one capability the restricted Pod Security Standard lets a container add.
            if any(str(cap).upper().removeprefix("CAP_") != "NET_BIND_SERVICE" for cap in added):
                findings.append(finding(
                    "high" if any(str(cap).upper().removeprefix("CAP_") in {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE",
                                                                                  "SYS_MODULE", "SYS_RAWIO", "BPF", "DAC_READ_SEARCH"} for cap in added) else "medium",
                    f"{location}.securityContext.capabilities.add",
                    f"{name} adds capabilities: {', '.join(map(str, added))}",
                    "Remove unnecessary Linux capabilities and use the least-privilege set.",
                ))
            # The exact part where there is one, otherwise the container.
            for item in findings[first_of_container:]:
                if ".securityContext." in item["path"]:
                    locate([item], security_context)
            locate(findings[first_of_container:], container)

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings)
    score = max(score, 0)
    return {"file": source, "score": score, "findings": findings}


def read_yaml(path: Path) -> list:
    try:
        import yaml
    except ImportError:
        raise RuntimeError("PyYAML is required; install it with pip install pyyaml")
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    try:
        class Loader(yaml.SafeLoader):
            pass

        def located_mapping(loader, node):
            data = Located()
            data.line = node.start_mark.line + 1
            yield data
            data.update(loader.construct_mapping(node))

        def any_tag(loader, suffix, node):
            # CloudFormation's !Ref or compose's !reset: keep the plain value and run nothing.
            if isinstance(node, yaml.MappingNode):
                return loader.construct_mapping(node)
            if isinstance(node, yaml.SequenceNode):
                return loader.construct_sequence(node)
            return loader.construct_scalar(node)

        Loader.add_constructor("tag:yaml.org,2002:map", located_mapping)
        Loader.add_multi_constructor("!", any_tag)
        documents = list(yaml.load_all(text, Loader=Loader))
    except yaml.YAMLError as error:
        raise ValueError(f"{path}: invalid YAML: {error}") from None
    found = [document for document in documents if isinstance(document, dict)]
    # A JSON patch is a list, and a manifest may be commented out. Neither has anything
    # to audit, but an empty pipe means the command before it failed.
    harmless = any(isinstance(document, list) for document in documents) or (
        str(path) != "-" and all(document is None for document in documents) and not has_content(path))
    if not found and not harmless:
        raise ValueError(f"{path}: no YAML documents found")
    return found


def has_content(path: Path) -> bool:
    """False for a file that holds only comments and document markers."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return any(line.strip() not in {"", "---", "..."} and not line.lstrip().startswith("#")
               for line in lines)


def unrendered(path: Path) -> bool:
    """A Helm chart template that is not YAML until Helm has filled it in."""
    if not any(folder.name == "templates" and (folder.parent / "Chart.yaml").is_file()
               for folder in path.resolve().parents):
        return False
    if "{{" not in path.read_text(encoding="utf-8", errors="replace"):
        return False
    try:
        read_yaml(path)
    except ValueError:
        return True
    return False


def expand(names, skip_templates=False):
    """Files as given, and every matching file inside any folder."""
    found = []
    for name in names:
        path = Path(name)
        if not path.is_dir():
            if skip_templates and path.is_file() and unrendered(path):
                print(f"Skipped Helm template {name}", file=sys.stderr)
            else:
                found.append(name)
            continue
        inside = sorted(str(p) for p in path.rglob("*")
                        if p.is_file() and (p.suffix in {".yml", ".yaml"}) and has_content(p))
        if not inside:
            raise ValueError(f"no YAML files in {name}")
        templates = [p for p in inside if unrendered(Path(p))]
        if templates:
            print(f"Skipped {len(templates)} Helm template(s) in {name}; "
                  "check what they render with: helm template CHART | kube-lens -", file=sys.stderr)
            inside = [p for p in inside if p not in templates]
        found += inside
    return found


def rows(reports):
    """(file, line or None, place, finding) for each finding."""
    for report in reports:
        for item in report["findings"]:
            yield report["file"], item.get("line"), f"{report['file']} {item['path']}", item


def markdown(found):
    cell = lambda text: str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    table = [f"| {item['severity']} | {cell(place)} | {cell(item['evidence'])} | {cell(item['recommendation'])} |"
             for _, _, place, item in found]
    if not table:
        return "No risky patterns found."
    return "\n".join(["| Severity | Where | Finding | What to do |", "|---|---|---|---|", *table])


def annotations(found):
    """GitHub Actions workflow commands, so findings show up on the pull request."""
    def escape(text, extra=""):
        for char in "%\r\n" + extra:
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    for file, line, place, item in found:
        where = "file=" + escape(file, ":,") + (f",line={line}" if line else "")
        level = {"high": "error", "medium": "warning"}.get(item["severity"], "notice")
        yield f"::{level} {where}::{escape(place + ': ' + item['evidence'])}"


def sarif(found):
    """SARIF 2.1.0, which GitHub code scanning and most security dashboards read."""
    rules, results = {}, []
    for file, line, place, item in found:
        # The advice is the same for every hit of one check, so it names the rule.
        rule = re.sub(r"[^a-z0-9]+", "-", item["recommendation"].lower()).strip("-")[:60]
        rules[rule] = {"id": rule, "shortDescription": {"text": item["recommendation"]}}
        location = {"artifactLocation": {"uri": quote("stdin" if file == "-" else Path(file).as_posix())}}
        location["region"] = {"startLine": line or 1}
        results.append({
            "ruleId": rule,
            "level": {"high": "error", "medium": "warning"}.get(item["severity"], "note"),
            "message": {"text": f"{place}: {item['evidence']}"},
            "locations": [{"physicalLocation": location}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "kube-lens", "rules": list(rules.values())}}, "results": results}],
    }


def finding_key(file, item):
    """What makes a finding the same one next week: line numbers are left out, as they move."""
    evidence = re.sub(r" on line \d+$", "", item["evidence"])
    return (file.replace("\\", "/").removeprefix("./"), steady(item["path"]), evidence)


def steady(place):
    """A place without line or list numbers, which shift when something is added above."""
    place = re.sub(r":\d+$", "", place.replace("\\", "/"))
    return re.sub(r"\[\d+\]", "", place).removeprefix("./")


def read_baseline(path):
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        # Files written by earlier versions still hold the list numbers.
        return Counter((str(file), steady(str(place)), str(evidence)) for file, place, evidence in entries)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{path} is not a baseline file: {error}") from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline Kubernetes manifest risk auditor.")
    parser.add_argument("files", nargs="+")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for pull requests and reports")
    output.add_argument("--github", action="store_true", help="GitHub Actions annotations")
    output.add_argument("--sarif", action="store_true", help="for code scanning dashboards")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    parser.add_argument("--skip-templates", action="store_true",
                        help="also skip Helm chart templates that are named as files, as a pre-commit hook does")
    parser.add_argument("--ignore", action="append", default=[], metavar="TEXT",
                        help="leave out findings whose path or evidence contains TEXT (repeatable)")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--write-baseline", metavar="FILE", help="record today's findings, then exit")
    baseline.add_argument("--baseline", metavar="FILE", help="report only findings that are not in FILE")
    args = parser.parse_args(argv)

    reports = []
    failed = False
    try:
        for name in expand(args.files, args.skip_templates):
            path = Path(name)
            # One unreadable file, such as a Helm template, must not hide the rest.
            try:
                documents = read_yaml(path)
            except (OSError, ValueError) as error:
                print(f"Error: {error}", file=sys.stderr)
                failed = True
                continue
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
        return 2
    if failed and not reports:
        return 2

    if args.ignore:
        ignored = 0
        for report in reports:
            kept = [f for f in report["findings"]
                    if not any(text in f"{f['path']} {f['evidence']}" for text in args.ignore if text)]
            removed = len(report["findings"]) - len(kept)
            if removed:
                ignored += removed
                report["findings"] = kept
                report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}[f["severity"]] for f in kept))
        print(f"Ignored {ignored} finding(s)", file=sys.stderr)
    if args.write_baseline:
        if failed:
            print("Error: no baseline written, because a file could not be read", file=sys.stderr)
            return 2
        keys = sorted(finding_key(report["file"], item) for report in reports for item in report["findings"])
        try:
            Path(args.write_baseline).write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Recorded {len(keys)} finding(s) in {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            known = read_baseline(args.baseline)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for report in reports:
            new = []
            for item in report["findings"]:
                key = finding_key(report["file"], item)
                # Each record covers one finding, so a second identical one is still new.
                if known[key] > 0:
                    known[key] -= 1
                else:
                    new.append(item)
            report["findings"] = new
            report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3}.get(f["severity"], 0) for f in new))
    if args.as_json:
        print(json.dumps(reports, indent=2))
    elif args.sarif:
        print(json.dumps(sarif(rows(reports)), indent=2))
    elif args.github:
        for command in annotations(rows(reports)):
            print(command)
    elif args.markdown:
        print(markdown(rows(reports)))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                line = f"line {item['line']}: " if item.get("line") else ""
                print(f"  [{item['severity']}] {line}{item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    # An unread file means the audit is incomplete, whatever the others showed.
    if failed:
        return 2
    return 1 if any(item["severity"] in levels for item in [item for report in reports for item in report["findings"]]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
