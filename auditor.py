"""Cloud Configuration Auditor: scans simplified cloud configuration files for risky settings"""
import json


class ConfigError(Exception):
    """raised when config file is missing, not readable, or malformed"""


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
