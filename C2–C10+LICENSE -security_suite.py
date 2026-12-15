#!/usr/bin/env python3
"""
Ubuntu Security Suite - Enterprise CIS-Aligned Security Baseline Auditor
Author: Maria Carolina Bray
License: Apache-2.0
Version: 2.0.0
"""
import argparse
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
import logging
import os
import re
import stat
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple


class CheckSeverity(Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INFO = "INFO"


class AuditOutcome(Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    INCOMPLETE = "INCOMPLETE"


class ExitCode(Enum):
    SUCCESS = 0
    NON_COMPLIANT = 1
    CONFIGURATION_ERROR = 2
    INCOMPLETE = 3


class AuditMessages:
    UFW_ACTIVE = "UFW firewall is active and enforcing rules."
    UFW_INACTIVE = "UFW firewall is inactive."
    UFW_NO_PRIVS = "Insufficient privileges to inspect UFW status."
    UFW_MISSING = "UFW binary is not installed on this host."
    UFW_TIMEOUT = "UFW status inspection timed out."
    UFW_DEFAULT_DENY = "UFW default incoming policy is set to deny."
    UFW_DEFAULT_NOT_DENY = "UFW default incoming policy is not set to deny."
    FILE_MISSING = "Target system file does not exist."
    FILE_BAD_OWNER = "File is not owned by expected system UID."
    FILE_PERM_OK = "File permissions comply with security baseline."
    FILE_PERM_FAIL = "File permissions are overly permissive."
    FILE_NO_PRIVS = "Permission denied while inspecting file metadata."
    FILE_NOT_REGULAR = "Target path is not a regular file (possible symlink or special file)."
    SSH_MISSING = "OpenSSH server configuration not found."
    SSH_ROOT_OK = "Root login via SSH is restricted."
    SSH_ROOT_FAIL = "PermitRootLogin is enabled; disable it immediately."
    SSH_PASS_OK = "Password authentication is disabled."
    SSH_PASS_WARN = "Password authentication is enabled; enforce key-based auth."
    SSH_NO_PRIVS = "Permission denied reading SSH configuration."
    APT_MISSING = "Unattended upgrades configuration file not found."
    APT_ENABLED = "Automatic security updates are active."
    APT_DISABLED = "Automatic security updates are disabled."
    APT_NO_PRIVS = "Permission denied reading APT configuration."


@dataclass(frozen=True)
class AuditConfig:
    DEFAULT_CRITICAL_FILES: Dict[str, int] = field(
        default_factory=lambda: {
            "/etc/passwd": 0o644,
            "/etc/group": 0o644,
            "/etc/shadow": 0o640,
            "/etc/gshadow": 0o640,
        }
    )
    DEFAULT_SSH_CONFIG_PATH: str = "/etc/ssh/sshd_config"
    DEFAULT_APT_CONFIG_PATH: str = "/etc/apt/apt.conf.d/20auto-upgrades"
    DEFAULT_COMMAND_TIMEOUT_SEC: int = 5
    DEFAULT_EXPECTED_OWNER_UID: int = 0

    critical_files: Dict[str, int] = field(default_factory=dict)
    ssh_config_path: str = DEFAULT_SSH_CONFIG_PATH
    apt_config_path: str = DEFAULT_APT_CONFIG_PATH
    command_timeout_sec: int = DEFAULT_COMMAND_TIMEOUT_SEC
    expected_owner_uid: int = DEFAULT_EXPECTED_OWNER_UID

    def __post_init__(self) -> None:
        if self.command_timeout_sec <= 0:
            raise ValueError("command_timeout_sec must be strictly positive.")
        if self.expected_owner_uid < 0:
            raise ValueError("expected_owner_uid must be non-negative.")
        if not self.ssh_config_path.strip():
            raise ValueError("ssh_config_path cannot be empty.")
        if not self.apt_config_path.strip():
            raise ValueError("apt_config_path cannot be empty.")

        resolved_files = (
            dict(self.critical_files)
            if self.critical_files
            else dict(self.DEFAULT_CRITICAL_FILES)
        )
        for path, mode in resolved_files.items():
            if not path.startswith("/"):
                raise ValueError(f"Invalid absolute path in critical_files: {path}")
            if not (0 <= mode <= 0o777):
                raise ValueError(f"Invalid octal permission mode {oct(mode)} for {path}")
        object.__setattr__(self, "critical_files", resolved_files)


@dataclass(frozen=True)
class CheckFinding:
    domain: str
    control_name: str
    severity: CheckSeverity
    message: str
    evidence: Optional[str] = None


@dataclass(frozen=True)
class AuditReport:
    tool_name: str
    tool_version: str
    hostname: str
    timestamp_utc: str
    findings: Tuple[CheckFinding, ...]

    @property
    def outcome(self) -> AuditOutcome:
        if any(f.severity == CheckSeverity.FAIL for f in self.findings):
            return AuditOutcome.NON_COMPLIANT
        if any(f.severity == CheckSeverity.WARN for f in self.findings):
            return AuditOutcome.INCOMPLETE
        if any(f.severity == CheckSeverity.INFO for f in self.findings):
            return AuditOutcome.INCOMPLETE
        return AuditOutcome.COMPLIANT

    @property
    def summary_counts(self) -> Dict[str, int]:
        return {
            sev.value: sum(1 for f in self.findings if f.severity == sev)
            for sev in CheckSeverity
        }


class ISecurityCheck(ABC):
    @property
    @abstractmethod
    def domain(self) -> str:
        pass

    @abstractmethod
    def execute(self) -> List[CheckFinding]:
        pass


class UfwFirewallCheck(ISecurityCheck):
    BINARY_NAME = "ufw"
    SUBCOMMAND = "status"
    ACTIVE_MARKER = "Status: active"
    PRIVILEGE_ERROR_MARKER = "root"

    def __init__(self, timeout_sec: int, logger: logging.Logger) -> None:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be strictly positive.")
        self._timeout_sec = timeout_sec
        self._logger = logger

    @property
    def domain(self) -> str:
        return "Network Defense"

    def execute(self) -> List[CheckFinding]:
        self._logger.debug("Starting UFW firewall inspection.")
        try:
            proc = subprocess.run(
                [self.BINARY_NAME, self.SUBCOMMAND, "verbose"],
                capture_output=True,
                text=True,
                timeout=self._timeout_sec,
                check=False,
            )
            stdout_clean = proc.stdout.strip()
            stderr_clean = proc.stderr.strip().lower()

            if self.ACTIVE_MARKER not in stdout_clean:
                if proc.returncode != 0 and self.PRIVILEGE_ERROR_MARKER in stderr_clean:
                    return [
                        CheckFinding(
                            self.domain,
                            "UFW Operational State",
                            CheckSeverity.WARN,
                            AuditMessages.UFW_NO_PRIVS,
                        )
                    ]
                return [
                    CheckFinding(
                        self.domain,
                        "UFW Operational State",
                        CheckSeverity.FAIL,
                        AuditMessages.UFW_INACTIVE,
                    )
                ]

            findings: List[CheckFinding] = [
                CheckFinding(
                    self.domain,
                    "UFW Operational State",
                    CheckSeverity.PASS,
                    AuditMessages.UFW_ACTIVE,
                )
            ]

            default_deny = re.search(
                r"Default:\s*deny\s*\(incoming\)",
                stdout_clean,
                re.IGNORECASE,
            )
            if default_deny:
                findings.append(
                    CheckFinding(
                        self.domain,
                        "UFW Default Incoming Policy",
                        CheckSeverity.PASS,
                        AuditMessages.UFW_DEFAULT_DENY,
                    )
                )
            else:
                findings.append(
                    CheckFinding(
                        self.domain,
                        "UFW Default Incoming Policy",
                        CheckSeverity.WARN,
                        AuditMessages.UFW_DEFAULT_NOT_DENY,
                    )
                )

            return findings

        except FileNotFoundError:
            return [
                CheckFinding(
                    self.domain,
                    "UFW Operational State",
                    CheckSeverity.INFO,
                    AuditMessages.UFW_MISSING,
                )
            ]
        except subprocess.TimeoutExpired:
            self._logger.error("UFW command exceeded timeout of %ds", self._timeout_sec)
            return [
                CheckFinding(
                    self.domain,
                    "UFW Operational State",
                    CheckSeverity.WARN,
                    AuditMessages.UFW_TIMEOUT,
                )
            ]


class FilesystemPermissionsCheck(ISecurityCheck):
    def __init__(
        self,
        target_files: Dict[str, int],
        expected_owner_uid: int,
        logger: logging.Logger,
    ) -> None:
        if not target_files:
            raise ValueError("target_files dictionary cannot be empty.")
        if expected_owner_uid < 0:
            raise ValueError("expected_owner_uid must be non-negative.")
        self._target_files = dict(target_files)
        self._expected_owner_uid = expected_owner_uid
        self._logger = logger

    @property
    def domain(self) -> str:
        return "Identity & Filesystem"

    def execute(self) -> List[CheckFinding]:
        self._logger.debug("Starting filesystem permissions audit.")
        findings: List[CheckFinding] = []
        for filepath, max_mode in self._target_files.items():
            findings.append(self._inspect_single_file(filepath, max_mode))
        return findings

    def _inspect_single_file(self, filepath: str, max_mode: int) -> CheckFinding:
        if not filepath.startswith("/"):
            raise ValueError(f"Path must be absolute: {filepath}")

        if not os.path.exists(filepath):
            return CheckFinding(
                self.domain,
                f"File Audit: {filepath}",
                CheckSeverity.INFO,
                AuditMessages.FILE_MISSING,
            )

        try:
            st = os.stat(filepath)
            actual_mode = stat.S_IMODE(st.st_mode)

            if not stat.S_ISREG(st.st_mode):
                return CheckFinding(
                    self.domain,
                    f"File Type: {filepath}",
                    CheckSeverity.FAIL,
                    AuditMessages.FILE_NOT_REGULAR,
                    evidence=f"mode={oct(actual_mode)}",
                )

            if st.st_uid != self._expected_owner_uid:
                return CheckFinding(
                    self.domain,
                    f"Ownership: {filepath}",
                    CheckSeverity.FAIL,
                    AuditMessages.FILE_BAD_OWNER,
                    evidence=f"actual_uid={st.st_uid}, expected_uid={self._expected_owner_uid}",
                )

            if actual_mode <= max_mode:
                return CheckFinding(
                    self.domain,
                    f"Permissions: {filepath}",
                    CheckSeverity.PASS,
                    AuditMessages.FILE_PERM_OK,
                    evidence=f"actual={oct(actual_mode)}, max={oct(max_mode)}",
                )

            return CheckFinding(
                self.domain,
                f"Permissions: {filepath}",
                CheckSeverity.FAIL,
                AuditMessages.FILE_PERM_FAIL,
                evidence=f"actual={oct(actual_mode)}, max={oct(max_mode)}",
            )
        except PermissionError:
            return CheckFinding(
                self.domain,
                f"Permissions: {filepath}",
                CheckSeverity.WARN,
                AuditMessages.FILE_NO_PRIVS,
            )


class SshHardeningCheck(ISecurityCheck):
    SECURE_ROOT_VALUES = ("no", "prohibit-password")
    DISABLED_AUTH_VALUE = "no"

    def __init__(self, config_path: str, logger: logging.Logger) -> None:
        if not config_path.strip():
            raise ValueError("config_path cannot be empty.")
        self._config_path = config_path
        self._logger = logger

    @property
    def domain(self) -> str:
        return "Remote Access Hardening"

    def execute(self) -> List[CheckFinding]:
        self._logger.debug("Starting OpenSSH configuration audit at %s", self._config_path)

        if not os.path.exists(self._config_path):
            return [
                CheckFinding(
                    self.domain,
                    "OpenSSH Configuration",
                    CheckSeverity.INFO,
                    AuditMessages.SSH_MISSING,
                )
            ]

        try:
            with open(self._config_path, "r", encoding="utf-8", errors="ignore") as handle:
                active_lines = []
                for line in handle:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    active_lines.append(self._strip_inline_comment(stripped))
            blob = "\n".join(active_lines)
            return [
                self._evaluate_root_login(blob),
                self._evaluate_password_auth(blob),
            ]
        except PermissionError:
            return [
                CheckFinding(
                    self.domain,
                    "OpenSSH Configuration",
                    CheckSeverity.WARN,
                    AuditMessages.SSH_NO_PRIVS,
                )
            ]

    @staticmethod
    def _strip_inline_comment(line: str) -> str:
        """Remove inline comments from an sshd_config line.

        sshd_config treats '#' as a comment delimiter anywhere on a line.
        We strip everything from the first '#' onward and trim whitespace,
        so directives followed by inline comments are still parsed correctly.
        """
        if "#" in line:
            return line.split("#", 1)[0].strip()
        return line.strip()

    def _evaluate_root_login(self, config_blob: str) -> CheckFinding:
        match = re.search(
            r"^\s*PermitRootLogin\s+(\S+)",
            config_blob,
            re.MULTILINE | re.IGNORECASE,
        )
        if not match:
            return CheckFinding(
                self.domain,
                "PermitRootLogin",
                CheckSeverity.PASS,
                AuditMessages.SSH_ROOT_OK,
                evidence="directive_not_set",
            )

        value = match.group(1).lower().rstrip(";")
        if value in self.SECURE_ROOT_VALUES:
            return CheckFinding(
                self.domain,
                "PermitRootLogin",
                CheckSeverity.PASS,
                AuditMessages.SSH_ROOT_OK,
                evidence=f"value={value}",
            )

        return CheckFinding(
            self.domain,
            "PermitRootLogin",
            CheckSeverity.FAIL,
            AuditMessages.SSH_ROOT_FAIL,
            evidence=f"value={value}",
        )

    def _evaluate_password_auth(self, config_blob: str) -> CheckFinding:
        match = re.search(
            r"^\s*PasswordAuthentication\s+(\S+)",
            config_blob,
            re.MULTILINE | re.IGNORECASE,
        )
        if match and match.group(1).lower().rstrip(";") == self.DISABLED_AUTH_VALUE:
            return CheckFinding(
                self.domain,
                "PasswordAuthentication",
                CheckSeverity.PASS,
                AuditMessages.SSH_PASS_OK,
                evidence=f"value={self.DISABLED_AUTH_VALUE}",
            )

        detected = match.group(1).lower().rstrip(";") if match else "default_yes"
        return CheckFinding(
            self.domain,
            "PasswordAuthentication",
            CheckSeverity.WARN,
            AuditMessages.SSH_PASS_WARN,
            evidence=f"value={detected}",
        )


class UnattendedUpgradesCheck(ISecurityCheck):
    REQUIRED_DIRECTIVE = 'APT::Periodic::Unattended-Upgrade "1";'

    def __init__(self, apt_config_path: str, logger: logging.Logger) -> None:
        if not apt_config_path.strip():
            raise ValueError("apt_config_path cannot be empty.")
        self._apt_config_path = apt_config_path
        self._logger = logger

    @property
    def domain(self) -> str:
        return "Patch Management"

    def execute(self) -> List[CheckFinding]:
        self._logger.debug("Starting unattended-upgrades audit at %s", self._apt_config_path)

        if not os.path.exists(self._apt_config_path):
            return [
                CheckFinding(
                    self.domain,
                    "Unattended Upgrades",
                    CheckSeverity.WARN,
                    AuditMessages.APT_MISSING,
                )
            ]

        try:
            with open(self._apt_config_path, "r", encoding="utf-8") as handle:
                content = handle.read()

            cleaned_lines = []
            for line in content.splitlines():
                if "#" in line:
                    line = line.split("#", 1)[0]
                cleaned_lines.append(line)
            cleaned = "\n".join(cleaned_lines)

            pattern = re.compile(
                r'APT::Periodic::Unattended-Upgrade\s+"?\s*1\s*"?\s*;',
                re.IGNORECASE,
            )
            if pattern.search(cleaned):
                return [
                    CheckFinding(
                        self.domain,
                        "Unattended Upgrades",
                        CheckSeverity.PASS,
                        AuditMessages.APT_ENABLED,
                    )
                ]

            return [
                CheckFinding(
                    self.domain,
                    "Unattended Upgrades",
                    CheckSeverity.FAIL,
                    AuditMessages.APT_DISABLED,
                )
            ]
        except PermissionError:
            return [
                CheckFinding(
                    self.domain,
                    "Unattended Upgrades",
                    CheckSeverity.WARN,
                    AuditMessages.APT_NO_PRIVS,
                )
            ]


class SecurityAuditEngine:
    TOOL_NAME = "ubuntu-security-suite"
    TOOL_VERSION = "2.0.0"

    def __init__(self, checks: Sequence[ISecurityCheck], logger: logging.Logger) -> None:
        if not checks:
            raise ValueError("SecurityAuditEngine requires at least one ISecurityCheck instance.")
        self._checks = list(checks)
        self._logger = logger

    def run_audit(self) -> AuditReport:
        self._logger.info("Executing security baseline audit across %d modules.", len(self._checks))
        collected_findings: List[CheckFinding] = []

        for check in self._checks:
            try:
                collected_findings.extend(check.execute())
            except Exception as exc:
                self._logger.exception("Unexpected error in module %s: %s", check.domain, exc)
                collected_findings.append(
                    CheckFinding(
                        domain=check.domain,
                        control_name="Module Execution",
                        severity=CheckSeverity.WARN,
                        message=f"Module execution interrupted: {exc}",
                    )
                )

        return AuditReport(
            tool_name=self.TOOL_NAME,
            tool_version=self.TOOL_VERSION,
            hostname=os.uname().nodename,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            findings=tuple(collected_findings),
        )


class ReportFormatter:
    BANNER_WIDTH = 68

    @staticmethod
    def to_json(report: AuditReport) -> str:
        serializable = {
            "metadata": {
                "tool": report.tool_name,
                "version": report.tool_version,
                "hostname": report.hostname,
                "timestamp_utc": report.timestamp_utc,
                "overall_outcome": report.outcome.value,
                "summary": report.summary_counts,
            },
            "findings": [
                {
                    "domain": f.domain,
                    "control": f.control_name,
                    "severity": f.severity.value,
                    "message": f.message,
                    "evidence": f.evidence,
                }
                for f in report.findings
            ],
        }
        return json.dumps(serializable, indent=2)

    @classmethod
    def to_cli(cls, report: AuditReport) -> str:
        lines = [
            "=" * cls.BANNER_WIDTH,
            f" {report.tool_name.upper()} v{report.tool_version} | Host: {report.hostname}",
            f" Timestamp (UTC): {report.timestamp_utc} | Outcome: {report.outcome.value}",
            "=" * cls.BANNER_WIDTH,
            "",
        ]

        for f in report.findings:
            ev = f" ({f.evidence})" if f.evidence else ""
            lines.append(
                f"[{f.severity.value:<4}] [{f.domain}] {f.control_name}: {f.message}{ev}"
            )

        counts = report.summary_counts
        lines.extend(
            [
                "",
                "-" * cls.BANNER_WIDTH,
                (
                    f" Summary -> PASS: {counts[CheckSeverity.PASS.value]} | "
                    f"WARN: {counts[CheckSeverity.WARN.value]} | "
                    f"FAIL: {counts[CheckSeverity.FAIL.value]} | "
                    f"INFO: {counts[CheckSeverity.INFO.value]}"
                ),
                "-" * cls.BANNER_WIDTH,
            ]
        )
        return "\n".join(lines)


def configure_logging(verbose: bool = False) -> logging.Logger:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    return logging.getLogger("ubuntu_security_suite")


def build_default_engine(config: AuditConfig, logger: logging.Logger) -> SecurityAuditEngine:
    checks: List[ISecurityCheck] = [
        UfwFirewallCheck(timeout_sec=config.command_timeout_sec, logger=logger),
        FilesystemPermissionsCheck(
            target_files=config.critical_files,
            expected_owner_uid=config.expected_owner_uid,
            logger=logger,
        ),
        SshHardeningCheck(config_path=config.ssh_config_path, logger=logger),
        UnattendedUpgradesCheck(apt_config_path=config.apt_config_path, logger=logger),
    ]
    return SecurityAuditEngine(checks=checks, logger=logger)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enterprise-grade Ubuntu Security Baseline Auditing Suite"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit audit report in structured JSON format",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging output",
    )
    args = parser.parse_args(argv)

    logger = configure_logging(verbose=args.verbose)

    try:
        config = AuditConfig()
        engine = build_default_engine(config=config, logger=logger)
        report = engine.run_audit()
    except ValueError as val_err:
        logger.critical("Configuration validation failed: %s", val_err)
        return ExitCode.CONFIGURATION_ERROR.value

    if args.json:
        sys.stdout.write(ReportFormatter.to_json(report) + "\n")
    else:
        sys.stdout.write(ReportFormatter.to_cli(report) + "\n")

    if report.outcome == AuditOutcome.NON_COMPLIANT:
        return ExitCode.NON_COMPLIANT.value
    if report.outcome == AuditOutcome.INCOMPLETE:
        return ExitCode.INCOMPLETE.value
    return ExitCode.SUCCESS.value


if __name__ == "__main__":
    sys.exit(main())
