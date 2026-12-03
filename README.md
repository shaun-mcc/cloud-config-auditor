# Cloud Config Auditor

A Python command-line tool that scans simplified cloud configuration files (JSON) for common security misconfigurations. It works on sample files only, so no cloud account is needed.

**Status:** In development. Core loading, validation, and the first rules are working.

## Input format

The tool reads a JSON file with a `resources` list. Each resource has a `type`, a `name`, and type-specific `properties`. See `samples/insecure_config.json` for an example that includes intentional misconfigurations and a secure control resource.

## Rules implemented

| Rule | Severity | Description |
|---|---|---|
| STORAGE-001 | Critical | Publicly accessible storage buckets |
| NET-001 | Critical | SSH/RDP open to 0.0.0.0/0 or ::/0 |
| NET-002 | High | Security group allows all ports from the internet |
| NET-003 | Medium | Other ports open to the internet (confirm intent) |

Each finding records the rule ID, severity, resource, evidence, impact, and a recommended fix.

## In progress

- Wildcard IAM permission rule
- Encryption and logging rules
- Severity-sorted text and JSON reports
- Command-line interface
- Unit tests and GitHub Actions

## Limitations

- Uses a simplified JSON schema, not native AWS or Azure formats
- Terraform and other infrastructure-as-code parsing is not supported yet
- Rules are examples and do not cover a full benchmark such as CIS
