"""Suricata command executor for rule validation and pcap testing."""

import asyncio
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class RuleValidationResult:
    """Result of rule syntax validation."""

    rule_path: str
    valid: bool = False
    error_message: Optional[str] = None


@dataclass
class AlertInfo:
    """Alert information from eve.json."""

    timestamp: str
    signature_id: int
    signature: str
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    proto: str
    raw_json: dict = field(default_factory=dict)


@dataclass
class RuleTestResult:
    """Result of testing rule against pcap."""

    rule_path: str
    pcap_path: str
    rule_valid: bool = False
    rule_error: Optional[str] = None
    alerts: list[AlertInfo] = field(default_factory=list)
    matched: bool = False
    error: Optional[str] = None


class SuricataExecutor:
    """Execute Suricata commands for rule validation and testing."""

    def __init__(self, suricata_path: Optional[str] = None):
        """Initialize SuricataExecutor.

        Args:
            suricata_path: Path to suricata executable. If None, will search in PATH.
        """
        self.suricata_path = suricata_path or self._find_suricata()
        if not self.suricata_path:
            raise RuntimeError("suricata not found. Please install Suricata.")

    def _find_suricata(self) -> Optional[str]:
        """Find suricata executable.

        Search order:
        1. SURICATA_PATH environment variable
        2. System PATH
        """
        # 1. Check environment variable
        env_path = os.environ.get("SURICATA_PATH")
        if env_path and Path(env_path).exists():
            return env_path

        # 2. Search in PATH
        return shutil.which("suricata")

    async def _run_command(
        self,
        args: list[str],
        timeout: float = 120.0,
        cwd: Optional[str] = None,
    ) -> tuple[int, str, str]:
        """Run command asynchronously.

        Args:
            args: Command and arguments
            timeout: Timeout in seconds
            cwd: Working directory

        Returns:
            Tuple of (return_code, stdout, stderr)
        """
        process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )

        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout,
            )
            return (
                process.returncode or 0,
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"),
            )
        except asyncio.TimeoutError:
            process.kill()
            raise RuntimeError(f"Command timed out after {timeout} seconds")

    async def check_suricata_version(self) -> str:
        """Check suricata version.

        Returns:
            Version string
        """
        returncode, stdout, _ = await self._run_command(
            [self.suricata_path, "--build-info"]
        )
        # Extract version from first line
        first_line = stdout.split("\n")[0]
        return first_line

    async def validate_rule(self, rule_content: str) -> RuleValidationResult:
        """Validate suricata rule syntax.

        Args:
            rule_content: The rule content to validate

        Returns:
            RuleValidationResult with validation status
        """
        # Create temporary file for the rule
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".rules", delete=False
        ) as tmp:
            tmp.write(rule_content)
            rule_path = tmp.name

        try:
            # Run suricata with -T flag to test configuration
            returncode, stdout, stderr = await self._run_command(
                [self.suricata_path, "-S", rule_path, "-T"],
                timeout=30.0,
            )

            # Check for errors
            combined_output = stdout + stderr

            # Look for error patterns
            error_patterns = [
                r"error:.*rule\s*[" r"<" r"]*\d+",
                r"Error:.*rules",
                r"Failed to load rules",
                r"rule syntax error",
            ]

            error_match = None
            for pattern in error_patterns:
                match = re.search(pattern, combined_output, re.IGNORECASE)
                if match:
                    error_match = match.group(0)
                    break

            if returncode == 0 and not error_match:
                return RuleValidationResult(
                    rule_path=rule_path,
                    valid=True,
                )
            else:
                # Extract more specific error message
                error_msg = error_match or combined_output.strip().split("\n")[-1]
                return RuleValidationResult(
                    rule_path=rule_path,
                    valid=False,
                    error_message=error_msg,
                )

        finally:
            # Clean up temporary file
            Path(rule_path).unlink(missing_ok=True)

    async def validate_rule_file(self, rule_path: str) -> RuleValidationResult:
        """Validate suricata rule file syntax.

        Args:
            rule_path: Path to rule file

        Returns:
            RuleValidationResult with validation status
        """
        # Check if file exists
        if not Path(rule_path).exists():
            return RuleValidationResult(
                rule_path=rule_path,
                valid=False,
                error_message=f"Rule file not found: {rule_path}",
            )

        # Run suricata with -T flag to test configuration
        returncode, stdout, stderr = await self._run_command(
            [self.suricata_path, "-S", rule_path, "-T"],
            timeout=30.0,
        )

        # Check for errors
        combined_output = stdout + stderr

        # Look for error patterns
        error_patterns = [
            r"error:.*rule",
            r"Error:.*rules",
            r"Failed to load rules",
            r"rule syntax error",
        ]

        error_match = None
        for pattern in error_patterns:
            match = re.search(pattern, combined_output, re.IGNORECASE)
            if match:
                error_match = match.group(0)
                break

        if returncode == 0 and not error_match:
            return RuleValidationResult(
                rule_path=rule_path,
                valid=True,
            )
        else:
            error_msg = error_match or combined_output.strip().split("\n")[-1]
            return RuleValidationResult(
                rule_path=rule_path,
                valid=False,
                error_message=error_msg,
            )

    def _parse_eve_json(self, eve_path: str) -> list[AlertInfo]:
        """Parse eve.json file and extract alerts.

        Args:
            eve_path: Path to eve.json file

        Returns:
            List of AlertInfo objects
        """
        alerts = []

        if not Path(eve_path).exists():
            return alerts

        with open(eve_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                try:
                    event = json.loads(line)

                    # Only process alert events
                    if event.get("event_type") != "alert":
                        continue

                    alert_data = event.get("alert", {})
                    alert = AlertInfo(
                        timestamp=event.get("timestamp", ""),
                        signature_id=alert_data.get("signature_id", 0),
                        signature=alert_data.get("signature", ""),
                        src_ip=event.get("src_ip", ""),
                        src_port=event.get("src_port", 0),
                        dest_ip=event.get("dest_ip", ""),
                        dest_port=event.get("dest_port", 0),
                        proto=event.get("proto", ""),
                        raw_json=event,
                    )
                    alerts.append(alert)

                except json.JSONDecodeError:
                    continue

        return alerts

    def _extract_sid_from_rule(self, rule_content: str) -> Optional[int]:
        """Extract sid from rule content.

        Args:
            rule_content: Rule content string

        Returns:
            sid value or None if not found
        """
        # Match sid:NUMBER; pattern
        match = re.search(r"sid:\s*(\d+)\s*;", rule_content)
        if match:
            return int(match.group(1))
        return None

    async def test_rule_with_pcap(
        self,
        rule_content: str,
        pcap_path: str,
        expected_sid: Optional[int] = None,
    ) -> RuleTestResult:
        """Test rule against pcap file.

        Args:
            rule_content: Rule content string
            pcap_path: Path to pcap file
            expected_sid: Expected sid to match (optional, extracted from rule if not provided)

        Returns:
            RuleTestResult with test results
        """
        # Check if pcap file exists
        pcap_path = os.path.expanduser(pcap_path)
        if not Path(pcap_path).exists():
            return RuleTestResult(
                rule_path="<inline>",
                pcap_path=pcap_path,
                rule_valid=False,
                error=f"PCAP file not found: {pcap_path}",
            )

        # Extract sid from rule if not provided
        if expected_sid is None:
            expected_sid = self._extract_sid_from_rule(rule_content)

        # Create temporary directory for logs
        with tempfile.TemporaryDirectory() as tmp_dir:
            # Create temporary rule file
            rule_path = os.path.join(tmp_dir, "test.rules")
            with open(rule_path, "w") as f:
                f.write(rule_content)

            # First validate the rule
            validation = await self.validate_rule_file(rule_path)
            if not validation.valid:
                return RuleTestResult(
                    rule_path=rule_path,
                    pcap_path=pcap_path,
                    rule_valid=False,
                    rule_error=validation.error_message,
                )

            # Run suricata with the rule against pcap
            log_path = os.path.join(tmp_dir, "log")
            os.makedirs(log_path, exist_ok=True)
            returncode, stdout, stderr = await self._run_command(
                [
                    self.suricata_path,
                    "-r", pcap_path,
                    "-S", rule_path,
                    "-l", log_path,
                    "-k", "none",  # Disable checksum validation
                ],
                timeout=60.0,
            )

            # Parse eve.json for alerts
            eve_path = os.path.join(log_path, "eve.json")
            alerts = self._parse_eve_json(eve_path)

            # Check if any alert matches the expected sid
            matched = False
            if expected_sid is not None:
                matched = any(a.signature_id == expected_sid for a in alerts)
            else:
                matched = len(alerts) > 0

            return RuleTestResult(
                rule_path=rule_path,
                pcap_path=pcap_path,
                rule_valid=True,
                alerts=alerts,
                matched=matched,
            )

    async def test_rule_file_with_pcap(
        self,
        rule_path: str,
        pcap_path: str,
        expected_sids: Optional[list[int]] = None,
    ) -> RuleTestResult:
        """Test rule file against pcap file.

        Args:
            rule_path: Path to rule file
            pcap_path: Path to pcap file
            expected_sids: Expected sids to match (optional)

        Returns:
            RuleTestResult with test results
        """
        # Check if files exist
        rule_path = os.path.expanduser(rule_path)
        pcap_path = os.path.expanduser(pcap_path)
        if not Path(rule_path).exists():
            return RuleTestResult(
                rule_path=rule_path,
                pcap_path=pcap_path,
                rule_valid=False,
                error=f"Rule file not found: {rule_path}",
            )

        if not Path(pcap_path).exists():
            return RuleTestResult(
                rule_path=rule_path,
                pcap_path=pcap_path,
                rule_valid=False,
                error=f"PCAP file not found: {pcap_path}",
            )

        # Extract sids from rule file if not provided
        if expected_sids is None:
            with open(rule_path, "r") as f:
                rule_content = f.read()
            expected_sids = []
            for match in re.finditer(r"sid:\s*(\d+)\s*;", rule_content):
                expected_sids.append(int(match.group(1)))

        # First validate the rule file
        validation = await self.validate_rule_file(rule_path)
        if not validation.valid:
            return RuleTestResult(
                rule_path=rule_path,
                pcap_path=pcap_path,
                rule_valid=False,
                rule_error=validation.error_message,
            )

        # Create temporary directory for logs
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_path = os.path.join(tmp_dir, "log")
            os.makedirs(log_path, exist_ok=True)
            returncode, stdout, stderr = await self._run_command(
                [
                    self.suricata_path,
                    "-r", pcap_path,
                    "-S", rule_path,
                    "-l", log_path,
                    "-k", "none",  # Disable checksum validation
                ],
                timeout=60.0,
            )

            # Parse eve.json for alerts
            eve_path = os.path.join(log_path, "eve.json")
            alerts = self._parse_eve_json(eve_path)

            # Check if alerts match expected sids
            matched = False
            if expected_sids:
                matched = any(a.signature_id in expected_sids for a in alerts)
            else:
                matched = len(alerts) > 0

            return RuleTestResult(
                rule_path=rule_path,
                pcap_path=pcap_path,
                rule_valid=True,
                alerts=alerts,
                matched=matched,
            )
