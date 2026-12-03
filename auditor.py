"""Cloud Configuration Auditor: scans simplified cloud configuration files for risky settings"""
import json
from dataclasses import dataclass, asdict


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

if __name__ == "__main__":
    resources = load_config("samples/insecure_config.json")
    for res in resources:
        for finding in check_public_storage(res):
            print(finding)
