# Ubuntu Security Suite (`ubuntu-security-suite`)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Snap Base](https://img.shields.io/badge/snap-core24-orange)](https://snapcraft.io)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org)

**`ubuntu-security-suite`** is a modular, zero-dependency Python command-line auditing suite designed to evaluate core security baselines on Ubuntu Linux systems. Packaged as a strictly confined **Snap** on `core24`, it adheres to SOLID design principles, dependency injection, defensive input validation, and least-privilege confinement.

## Architectural Highlights

* **Abstract Security Check Interface (`ISecurityCheck`):** enforces a uniform contract across all auditing modules, ensuring Open/Closed extensibility and Liskov Substitution compliance.
* **Defensive Input Validation:** all configuration objects and module constructors validate parameters upon initialization, preventing invalid states or magic numbers.
* **Immutable State and Derived Properties:** uses frozen dataclasses and `Enum` types to eliminate magic strings, while overall compliance outcomes and summary metrics are dynamically derived via `@property`.
* **Isolated Unit Testing:** includes a complete `unittest` suite (`test_security_suite.py`) verifying business logic, error handling, and edge cases in isolation using mocks.

## Security Modules

| Domain | Target | Verification Logic |
| :--- | :--- | :--- |
| **Network Defense** | `ufw` | Verifies active firewall enforcement, default incoming policy, and privilege boundaries. |
| **Identity & Filesystem** | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` | Validates `root` ownership (`UID 0`), `S_ISREG` file type, and strict octal permissions (`<= 0644` / `<= 0640`). |
| **Remote Access Hardening** | `/etc/ssh/sshd_config` | Parses active (uncommented) directives with inline-comment stripping and tolerant regexes to audit `PermitRootLogin` and `PasswordAuthentication`. |
| **Patch Management** | `/etc/apt/apt.conf.d/20auto-upgrades` | Confirms automated security patching (`Unattended-Upgrade`) is active using a tolerant regex. |

## Snap Confinement Model

Built with `confinement: strict` on `core24`, the Snap explicitly declares granular, read-only `system-files` interfaces (`etc-ssh-read`, `etc-apt-read`) alongside `system-observe` and `network-control` rather than requesting broad classic confinement.

## Threat Model

This tool is designed for **local, read-only security auditing** of Ubuntu LTS systems. The threat model is deliberately narrow:

| Asset | Threat | Mitigation |
| :--- | :--- | :--- |
| System configuration files (`/etc/shadow`, `/etc/ssh/sshd_config`, etc.) | Unauthorized modification | The Snap declares **read-only** `system-files` plugs; the auditor never writes to system paths. |
| Audit report (stdout / JSON) | Tampering or exfiltration | Output is written to stdout only; no network egress, no telemetry, no remote logging. |
| Snap runtime | Privilege escalation | `confinement: strict` on `core24`; plugs are scoped to a single file each. |
| Distribution channel | Supply-chain tampering | Local installation via `--dangerous` is **explicitly documented** as the intended channel for this portfolio tool. Publication to the Snap Store would require a Snap Declaration for the `system-files` plugs. |

**What this tool does NOT protect against:**
- A compromised host (the auditor reads from a system that may already be untrusted).
- A malicious user with write access to the audit report or to the Snap payload.
- Network-based attacks (the tool performs no network operations beyond querying UFW state).
- Side-channel attacks on the Snap runtime.

## Known Limitations

The following limitations are **by design** or **out of scope** for v2.0.0:

| Limitation | Details |
| :--- | :--- |
| **No PAM / `login.defs` / `sysctl` checks** | The auditor covers UFW, critical file permissions, OpenSSH hardening, and unattended upgrades only. PAM configuration, `login.defs`, `sysctl`, and `pam.d` are **not** audited. |
| **No UFW rule inspection** | The auditor verifies the UFW operational state and the default incoming policy. Individual rule inspection (`ufw status numbered`) is **not** performed. |
| **`S_ISREG` bypass via bind mounts** | The `S_ISREG` check rejects symlinks and special files, but a bind-mounted regular file with permissive mode is still reported as `FAIL` only if its mode exceeds the baseline. |
| **`sshd_config` parsing is line-based** | The auditor strips inline comments and tolerates `;` terminators, but does **not** implement a full `sshd_config` grammar (e.g., `Match` blocks, `Include` directives). |
| **APT directive matching is heuristic** | The `Unattended-Upgrade` check uses a tolerant regex, not a full APT parser. Edge cases (e.g., multi-line directives) may be missed. |
| **No `--strict` mode** | `ExitCode.INCOMPLETE` (3) is returned when `INFO` or `WARN` findings are present, but there is no `--strict` flag to treat `WARN` as `NON_COMPLIANT`. |
| **No remote / agent mode** | The tool is local-only. There is no agent, daemon, or remote reporting capability. |
| **Snap Store publication** | The `system-files` plugs require a Snap Declaration for Store publication. The intended channel is local installation via `--dangerous`, as documented. |

**Contributions that address any of the above limitations are welcome.**

## Quick Start

### 1. Local Execution and Testing
```bash
git clone https://github.com/<your-username>/ubuntu-security-suite.git
cd ubuntu-security-suite
chmod +x security_suite.py

# Run isolated unit tests
python3 -m unittest discover -v

# Run standard CLI audit
sudo ./security_suite.py

# Run audit with structured JSON output
sudo ./security_suite.py --json

# Run audit with verbose diagnostic logging
sudo ./security_suite.py --verbose
```

### 2. Building and Installing the Snap Package
Ensure `snapcraft` is installed (`sudo snap install snapcraft --classic`):

```bash
snapcraft
sudo snap install ubuntu-security-suite_1.0.0_amd64.snap --dangerous

sudo snap connect ubuntu-security-suite:system-observe
sudo snap connect ubuntu-security-suite:network-control
sudo snap connect ubuntu-security-suite:etc-ssh-read
sudo snap connect ubuntu-security-suite:etc-apt-read

sudo ubuntu-security-suite
```

## Exit Codes

* `0`: Audit completed and system is compliant (`COMPLIANT`).
* `1`: One or more critical security baseline checks failed (`NON_COMPLIANT`).
* `2`: Configuration validation error.
* `3`: Audit completed with warnings or informational findings (`INCOMPLETE`).

## Author

Maria Carolina Bray  
Cybersecurity, Data Engineering & AI Alignment Specialist  
Contributing to the Ubuntu & Snapcraft Open-Source Ecosystems
