"""Cloud Configuration Auditor: scans simplified cloud configuration files for risky settings"""
import json
from dataclasses import dataclass, asdict

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


class ConfigError(Exception):
    """raised when config file is missing, not readable, or malformed"""

@dataclass
class Finding:
    rule_id: str
    severity: str
    resource_type: str
    resource_name: str
    evidence: str
    impact: str
    recommendation: str



def load_config(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise ConfigError(f"Config file not found: {path}")
    except json.JSONDecodeError as e:
        raise ConfigError(f"Invalid JSON in {path}: {e}")
    except OSError as e:
        raise ConfigError(f"Could not read {path}: {e}")
    return validate_config(data)

def validate_config(data):
    if not isinstance(data, dict) or not isinstance(data.get("resources"), list):
        raise ConfigError(f"Config must be an object with a 'resources' list")
    for i, res in enumerate(data["resources"]):
        if not isinstance(res, dict):
            raise ConfigError(f"Resource {i} must be an object")
        for key in ("type", "name"):
            if not isinstance(res.get(key), str) or not res[key]:
                raise ConfigError(f"Resource {i} is missing a valid '{key}'")
        if not isinstance(res.get("properties", {}), dict):
            raise ConfigError(f"Resource {i} has invalid 'properties'")
    return data["resources"]

def _make(rule_id, severity, res, evidence, impact, fix):
    return Finding(rule_id, severity, res["type"], res["name"], evidence, impact, fix)

def check_public_storage(res):
    p = res.get("properties", {})
    if res["type"] != "storage_bucket":
        return []
    if p.get("public_access") is True or p.get("acl") in ("public-read", "public-read-write"):
        return [_make(
            "STORAGE-001", "critical", res,
            f"public_access={p.get('public_access')}, acl={p.get('acl')}",
            "Anyone on the internet can read the stored data",
            "Disable public access, use a private ACL, and grant access through scoped identities"
        )]
    return []

def check_storage_encryption(res):
    if res["type"] != "storage_bucket":
        return []
    if res.get("properties", {}).get("encrypted") is not True:
        return [_make(
            "STORAGE-002", "medium", res,
            f"encrypted={res.get('properties', {}).get('encrypted')}",
            "Data at rest is not protected if the storage or a backup is exposed.",
            "Enable encryption at rest with managed keys."
        )]
    return []

def check_storage_logging(res):
    if res["type"] != "storage_bucket":
        return []
    if res.get("properties", {}).get("logging") is not True:
        return [_make(
            "STORAGE-003", "low", res,
            f"logging={res.get('properties', {}).get('logging')}",
            "Without access logs, suspicious activity cannot be investigated.",
            "Enable access logging to a separate, protected location."
        )]
    return []

def check_open_security_group(res):
    if res["type"] != "security_group":
        return []
    findings = []
    for rule in res.get("properties", {}).get("ingress", []):
        if not isinstance(rule, dict) or rule.get("cidr") not in OPEN_CIDRS:
            continue
        port = rule.get("port")
        if port in ADMIN_PORTS:
            findings.append(_make(
                "NET-001", "critical", res,
                f"Ingress {ADMIN_PORTS[port]} (port {port}) allowed from {rule['cidr']}",
                "Admin ports exposed to the internet invite brute-force and exploitation",
                "Restrict source to a VPN or bastion IP range, or remove the rule."
            ))
        elif port in ("all", "*", None):
            findings.append(_make(
                "NET-002", "high", res,
                f"Ingress on all ports allowed from {rule['cidr']}",
                "Every service on the attached resources is reachable from internet",
                "Allow only specific ports required and limit source ranges"
            ))
        else:
            findings.append(_make(
                "NET-003", "medium", res,
                f"Ingress port {port} allowed from {rule['cidr']}",
                "A service is reachable from anywhere, this may be intended for public services",
                "Confirm the service is meant to be public, otherwise narrow source range"
            ))
    return findings

def check_iam_wildcards(res):
    if res["type"] != "iam_policy":
        return []
    findings = []
    for stmt in res.get("properties", {}).get("statements", []):
        if not isinstance(stmt, dict) or stmt.get("effect") != "Allow":
            continue
        actions = stmt.get("actions", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = stmt.get("resources", [])
        resources = [resources] if isinstance(resources, str) else resources
        wild = [a for a in actions if a == "*" or a.endswith(":*")]
        if not wild:
            continue
        full_admin = "*" in wild and "*" in resources
        findings.append(_make(
            "IAM-001", "critical" if full_admin else "high", res,
            f"Allow actions {wild} on resources {resources}",
            "Over-broad permissions violate least privilege and increase the damage from a compromised identity",
            "Replace wildcards with the specific actions and resources the workload needs"
        ))

    return findings

RULES = [
    check_public_storage,
    check_storage_encryption,
    check_storage_logging,
    check_open_security_group,
    check_iam_wildcards
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

def audit(resources):
    findings = []
    for res in resources:
        for rule in RULES:
            findings.extend(rule(res))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.resource_name))


if __name__ == "__main__":
    for f in audit(load_config("samples/insecure_config.json")):
        print(f.severity.upper(), f.rule_id, f.resource_name, "-", f.evidence)
