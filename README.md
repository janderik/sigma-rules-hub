# Sigma Rules Hub

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-orange)]()
[![Maintenance](https://img.shields.io/badge/maintenance-active-blue)]()
[![Sigma Rules](https://img.shields.io/badge/Sigma-Rules-100+-red)]()

> A comprehensive collection of Sigma detection rules for SIEM systems, with validation and conversion tools.

## Features

- **Windows Detection Rules**: Event logs, Sysmon, PowerShell
- **Linux Detection Rules**: Audit logs, syslog, process monitoring
- **Cloud Detection Rules**: AWS CloudTrail, Azure AD, GCP Audit
- **Rule Validator**: Validate rules against Sigma specification
- **Rule Converter**: Convert rules to Splunk, Elastic, QRadar formats
- **Contributing Guidelines**: Easy contribution process

## Quick Start

### Prerequisites

- Python 3.8 or higher

### Installation

```bash
# Clone the repository
git clone https://github.com/janderik/sigma-rules-hub.git
cd sigma-rules-hub

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

### Validate Rules

```bash
# Validate all rules
python tools/validator.py --rules ./rules

# Validate specific directory
python tools/validator.py --rules ./rules/windows

# Validate single file
python tools/validator.py --rules ./rules/windows/suspicious_process.yaml
```

### Convert Rules

```bash
# Convert to Splunk format
python tools/converter.py --rules ./rules --format splunk --output ./output/splunk

# Convert to Elastic format
python tools/converter.py --rules ./rules --format elastic --output ./output/elastic

# Convert to QRadar format
python tools/converter.py --rules ./rules --format qradar --output ./output/qradar
```

## Rule Syntax

Sigma rules follow a standardized YAML format:

```yaml
title: Suspicious Process Execution
id: abc12345-6789-0abc-def0-1234567890ab
status: experimental
description: Detects suspicious process execution patterns
references:
    - https://example.com/reference
author: Security Team
date: 2024/01/15
modified: 2024/01/20
tags:
    - attack.execution
    - attack.t1059
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
        CommandLine|contains:
            - 'whoami'
            - 'net user'
            - 'net group'
    condition: selection
falsepositives:
    - Legitimate administrative tools
level: high
```

## Rule Categories

### Windows Rules
- **Process Creation**: Suspicious process execution
- **Network Connections**: Unusual network activity
- **File Operations**: Suspicious file modifications
- **Registry Events**: Registry persistence mechanisms
- **PowerShell**: Suspicious PowerShell commands

### Linux Rules
- **Process Execution**: Suspicious process behavior
- **Authentication**: Login anomalies
- **File Operations**: Suspicious file access
- **Network**: Unusual network connections
- **Privilege Escalation**: sudo abuse detection

### Cloud Rules
- **AWS**: CloudTrail events, IAM anomalies
- **Azure**: AD sign-ins, resource changes
- **GCP**: Audit logs, IAM anomalies

## Contributing

### Adding New Rules

1. Fork the repository
2. Create a new YAML file following the naming convention
3. Include all required fields (title, id, status, etc.)
4. Test with the validator
5. Submit a pull request

### Rule Naming Convention

```
{category}_{technique_name}.yaml
```

Examples:
- `process_suspicious_execution.yaml`
- `network_c2_communication.yaml`
- `persistence_registry_runkey.yaml`

## Rule IDs

Each rule must have a unique UUID. Generate one with:

```bash
python -c "import uuid; print(str(uuid.uuid4()))"
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
