
1. Quick Update on security_suite.py

Open security_suite.py on GitHub, click the pencil icon (Edit this file), and update line 5 in the module docstring from License: GPL-3.0 to:
License: Apache-2.0


#!/usr/bin/env python3
"""
Unit Test Suite for Ubuntu Security Suite
Author: Maria Carolina Bray
License: GPL-3.0
"""

import json
import logging
import subprocess
import unittest
from unittest.mock import MagicMock, mock_open, patch

from security_suite import (
    AuditConfig,
    AuditOutcome,
    AuditReport,
    CheckFinding,
    CheckSeverity,
    FilesystemPermissionsCheck,
    ReportFormatter,
    SecurityAuditEngine,
    SshHardeningCheck,
    UfwFirewallCheck,
    UnattendedUpgradesCheck,
)


class TestAuditConfigValidation(unittest.TestCase):
    def test_default_config_is_valid(self) -> None:
        config = AuditConfig()
        self.assertEqual(config.command_timeout_sec, 5)
        self.assertIn("/etc/passwd", config.critical_files)

    def test_invalid_timeout_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            AuditConfig(command_timeout_sec=0)
        with self.assertRaises(ValueError):
            AuditConfig(command_timeout_sec=-3)

    def test_invalid_uid_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            AuditConfig(expected_owner_uid=-1)

    def test_relative_file_path_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            AuditConfig(critical_files={"relative/path/file": 0o644})

    def test_invalid_octal_mode_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            AuditConfig(critical_files={"/etc/passwd": 0o1777})


class TestUfwFirewallCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("test_ufw")
        self.check = UfwFirewallCheck(timeout_sec=3, logger=self.logger)

    @patch("subprocess.run")
    def test_ufw_active_returns_pass(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(
            returncode=0, stdout="Status: active\n", stderr=""
        )
        findings = self.check.execute()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, CheckSeverity.PASS)

    @patch("subprocess.run")
    def test_ufw_inactive_returns_fail(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(
            returncode=0, stdout="Status: inactive\n", stderr=""
        )
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.FAIL)

    @patch("subprocess.run", side_effect=FileNotFoundError)
    def test_ufw_missing_returns_info(self, mock_run: MagicMock) -> None:
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.INFO)

    @patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="ufw", timeout=3))
    def test_ufw_timeout_returns_warn(self, mock_run: MagicMock) -> None:
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.WARN)


class TestFilesystemPermissionsCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("test_fs")
        self.check = FilesystemPermissionsCheck(
            target_files={"/etc/shadow": 0o640},
            expected_owner_uid=0,
            logger=self.logger,
        )

    @patch("os.path.exists", return_value=True)
    @patch("os.stat")
    def test_secure_permissions_and_root_owner(
        self, mock_stat: MagicMock, mock_exists: MagicMock
    ) -> None:
        mock_stat.return_value = MagicMock(st_mode=0o100640, st_uid=0)
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.PASS)

    @patch("os.path.exists", return_value=True)
    @patch("os.stat")
    def test_overly_permissive_file_returns_fail(
        self, mock_stat: MagicMock, mock_exists: MagicMock
    ) -> None:
        mock_stat.return_value = MagicMock(st_mode=0o100666, st_uid=0)
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.FAIL)

    @patch("os.path.exists", return_value=True)
    @patch("os.stat")
    def test_non_root_owner_returns_fail(
        self, mock_stat: MagicMock, mock_exists: MagicMock
    ) -> None:
        mock_stat.return_value = MagicMock(st_mode=0o100640, st_uid=1000)
        findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.FAIL)


class TestSshHardeningCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("test_ssh")
        self.check = SshHardeningCheck(
            config_path="/etc/ssh/sshd_config", logger=self.logger
        )

    @patch("os.path.exists", return_value=True)
    def test_hardened_ssh_config_passes(self, mock_exists: MagicMock) -> None:
        sample_cfg = "# PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication no\n"
        with patch("builtins.open", mock_open(read_data=sample_cfg)):
            findings = self.check.execute()
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.severity == CheckSeverity.PASS for f in findings))

    @patch("os.path.exists", return_value=True)
    def test_insecure_root_login_fails(self, mock_exists: MagicMock) -> None:
        sample_cfg = "PermitRootLogin yes\nPasswordAuthentication no\n"
        with patch("builtins.open", mock_open(read_data=sample_cfg)):
            findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.FAIL)
        self.assertEqual(findings[1].severity, CheckSeverity.PASS)


class TestUnattendedUpgradesCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("test_apt")
        self.check = UnattendedUpgradesCheck(
            apt_config_path="/etc/apt/apt.conf.d/20auto-upgrades", logger=self.logger
        )

    @patch("os.path.exists", return_value=True)
    def test_enabled_unattended_upgrades_passes(self, mock_exists: MagicMock) -> None:
        sample_apt = (
            'APT::Periodic::Update-Package-Lists "1";\n'
            'APT::Periodic::Unattended-Upgrade "1";\n'
        )
        with patch("builtins.open", mock_open(read_data=sample_apt)):
            findings = self.check.execute()
        self.assertEqual(findings[0].severity, CheckSeverity.PASS)


class TestEngineAndFormatter(unittest.TestCase):
    def test_engine_requires_at_least_one_check(self) -> None:
        logger = logging.getLogger("test_engine")
        with self.assertRaises(ValueError):
            SecurityAuditEngine(checks=[], logger=logger)

    def test_report_derived_outcome_and_json_serialization(self) -> None:
        report = AuditReport(
            tool_name="ubuntu-security-suite",
            tool_version="1.0.0",
            hostname="ubuntu-node-01",
            timestamp_utc="2026-12-15T07:00:00+00:00",
            findings=(
                CheckFinding("Network", "UFW", CheckSeverity.PASS, "Active"),
                CheckFinding("SSH", "RootLogin", CheckSeverity.FAIL, "Enabled"),
            ),
        )
        self.assertEqual(report.outcome, AuditOutcome.NON_COMPLIANT)
        self.assertEqual(report.summary_counts["PASS"], 1)
        self.assertEqual(report.summary_counts["FAIL"], 1)

        rendered_json = ReportFormatter.to_json(report)
        parsed = json.loads(rendered_json)
        self.assertEqual(parsed["metadata"]["overall_outcome"], "NON_COMPLIANT")
        self.assertEqual(len(parsed["findings"]), 2)


if __name__ == "__main__":
    unittest.main()


