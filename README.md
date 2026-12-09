# Cloud Config Auditor

A Python command-line tool that scans simplified cloud configuration files (JSON) for common security misconfigurations. It works on sample files only, so no cloud account is needed.

**Status:** In development. Core loading, validation, and core rules are working. Reporting and CLI next.

## Input format

The tool reads a JSON file with a `resources` list. Each resource has a `type`, a `name`, and type-specific `properties`. See `samples/insecure_config.json` for an example that includes intentional misconfigurations and a secure control resource.
Supported resource types: `storage_bucket`, `security_group`, `iam_policy`

## Rules implemented

| Rule | Severity | Description |
|---|---|---|
| STORAGE-001 | Critical | Publicly accessible storage bucket |
| STORAGE-002 | Medium | Storage bucket without encryption at rest |
| STORAGE-003 | Low | Storage bucket without access logging |
| NET-001 | Critical | SSH or RDP open to 0.0.0.0/0 or ::/0 |
| NET-002 | High | Security group allows all ports from the internet |
| NET-003 | Medium | Other ports open to the internet (confirm intent) |
| IAM-001 | Critical / High | Wildcard `Allow` permissions; critical when both actions and resources are `*` |

Each finding records the rule ID, severity, resource, evidence, impact, and a recommended fix. Sorted by severity then resource name.

## In progress

- Encryption and logging rules
- Text and JSON report output
- Command-line interface
- Unit tests and GitHub Actions

## Limitations

- Uses a simplified JSON schema, not native AWS or Azure formats
- Terraform and other infrastructure-as-code parsing is not supported yet
- Rules are examples and do not cover a full benchmark such as CIS
