"""
Verdict Calculation Logic for Windows Triage

This module implements the verdict calculation system that determines the
final assessment for files, processes, services, and hashes based on
OFFLINE analysis against local baselines.

For threat intelligence (each platform's records, no verdict), use lookup_ioc (threat intel) separately.

Verdict Categories (in priority order):

    SUSPICIOUS - Anomalies or suspicious patterns detected
        - Protected process name in wrong location (svchost.exe in C:\\Temp)
        - Unicode evasion (RLO attacks, homoglyphs)
        - Double extensions (invoice.pdf.exe)
        - Unexpected process parent (Word spawning cmd.exe)
        - Known tool patterns (mimikatz.exe)
        - LOLBin in non-standard location
        - Vulnerable driver detected

    EXPECTED_LOLBIN - Matches baseline AND is a LOLBin
        - LOLBin in expected location (certutil.exe in System32)
        - Legitimate Windows tool that can be abused for malicious purposes

    EXPECTED - Matches Windows baseline, no risk factors
        - Path and/or filename found in VanillaWindowsReference
        - No LOLBin, no suspicious patterns

    UNKNOWN - Not in any database, or a baseline path whose hash matches none of its builds (NEUTRAL, not suspicious)
        - Our baseline cannot cover all legitimate software
        - Third-party apps, enterprise tools, or newer Windows components
        - Only flag as suspicious if actual indicators present

Key Design Decisions:

    1. Verdict Priority: SUSPICIOUS > EXPECTED_LOLBIN > EXPECTED > UNKNOWN
       Higher-risk verdicts always take precedence to prevent false negatives.

    2. UNKNOWN is neutral: Being absent from our baseline is NOT suspicious.
       Many legitimate applications won't be in VanillaWindowsReference.

    3. Path + filename validation: A file can be EXPECTED even if only the
       filename matches baseline AND it's in a system directory.

    4. Protected process detection: Critical system processes (svchost.exe,
       lsass.exe, csrss.exe) in non-system paths are always SUSPICIOUS.

    5. No MALICIOUS verdict: This module is offline-only. For threat
       intelligence, use lookup_ioc (threat intel), which returns each
       platform's records (no verdict).
"""

from dataclasses import dataclass
from enum import Enum

# Windows system binaries that should only exist in system directories.
# Finding these filenames outside System32/SysWOW64/WinSxS is a
# masquerading indicator (T1036.005).
#
# Sources:
#   Sigma e4a6b256 "System File Execution Location Anomaly"
#   Sigma d5866ddf "Files With System Process Name In Unsuspected Locations"
#   SANS Hunt Evil, 13Cubed, MITRE CAR-2021-04-001, Red Canary
#
# Filenames NOT in this set get UNKNOWN when found outside baseline
# paths — they are legitimate software in non-baseline directories,
# not masquerading indicators.
_MASQUERADE_TARGETS = {
    # --- Both Sigma rules (core set) ---
    "atbroker.exe",
    "audiodg.exe",
    "bcdedit.exe",
    "bitsadmin.exe",
    "certreq.exe",
    "certutil.exe",
    "cmstp.exe",
    "conhost.exe",
    "csrss.exe",
    "dashost.exe",
    "dfrgui.exe",
    "dllhost.exe",
    "dwm.exe",
    "eventvwr.exe",
    "explorer.exe",
    "fsquirt.exe",
    "lsaiso.exe",
    "lsass.exe",
    "lsm.exe",
    "msiexec.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "runtimebroker.exe",
    "schtasks.exe",
    "services.exe",
    "sihost.exe",
    "smartscreen.exe",
    "smss.exe",
    "spoolsv.exe",
    "svchost.exe",
    "taskhost.exe",
    "taskhostw.exe",
    "taskmgr.exe",
    "werfault.exe",
    "werfaultsecure.exe",
    "wininit.exe",
    "winlogon.exe",
    "wlanext.exe",
    "wscript.exe",
    "wsmprovhost.exe",
    # --- Execution rule only ---
    "consent.exe",
    "cscript.exe",
    "defrag.exe",
    "dism.exe",
    "dllhst3g.exe",
    "finger.exe",
    "logonui.exe",
    "ntoskrnl.exe",
    "powershell_ise.exe",
    "runonce.exe",
    "winver.exe",
    "wsl.exe",
    # --- File creation rule only ---
    "backgroundtaskhost.exe",
    "cmdl32.exe",
    "eventcreate.exe",
    "extrac32.exe",
    "fontdrvhost.exe",
    "ipconfig.exe",
    "iscsicli.exe",
    "iscsicpl.exe",
    "logman.exe",
    "msinfo32.exe",
    "mstsc.exe",
    "nbtstat.exe",
    "odbcconf.exe",
    "regini.exe",
    "searchfilterhost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "shellappruntime.exe",
    "systemsettingsbroker.exe",
    "tiworker.exe",
    "vssadmin.exe",
    "w32tm.exe",
    "wermgr.exe",
    "wevtutil.exe",
    "winrshost.exe",
    "winrtnetmuahostserver.exe",
    "wlrmdr.exe",
    "wmiprvse.exe",
    "wslhost.exe",
    "wsreset.exe",
    "wudfhost.exe",
    "wwahost.exe",
    # --- Additional (Red Canary, Nextron, SANS) ---
    "cmd.exe",
    # notepad.exe excluded — MSIX Store version installs to WindowsApps
    "sethc.exe",
    # --- Accessibility features (ATT&CK T1546.008; sethc and atbroker above) ---
    "displayswitch.exe",
    "magnify.exe",
    "narrator.exe",
    "osk.exe",
    "utilman.exe",
}


class Verdict(Enum):
    """Triage verdict categories (offline analysis only).

    Note: MALICIOUS is intentionally not included. For threat intelligence
    records, use lookup_ioc (threat intel) separately.
    """

    SUSPICIOUS = "SUSPICIOUS"
    EXPECTED_LOLBIN = "EXPECTED_LOLBIN"
    EXPECTED = "EXPECTED"
    UNKNOWN = "UNKNOWN"

    def __str__(self) -> str:
        return self.value


@dataclass
class VerdictResult:
    """Result of verdict calculation with reasoning."""

    verdict: Verdict
    reasons: list[str]
    confidence: str  # "high", "medium", "low"

    def to_dict(self) -> dict:
        return {
            "verdict": str(self.verdict),
            "reasons": self.reasons,
            "confidence": self.confidence,
        }


def calculate_file_verdict(
    path_in_baseline: bool,
    filename_in_baseline: bool,
    is_system_path: bool,
    filename_findings: list[dict],
    lolbin_info: dict | None,
    is_protected_process: bool = False,
    directory_known_for_file: bool = False,
    dir_normalized: str = "",
    filename: str = "",
    component_folder_unverified: bool = False,
) -> VerdictResult:
    """
    Calculate verdict for a file/path check (offline analysis only).

    For threat intelligence lookups, use lookup_ioc (threat intel) separately.

    Args:
        path_in_baseline: True if exact path exists in baseline
        filename_in_baseline: True if filename exists in baseline (any path)
        is_system_path: True if path is in Windows system directories
        filename_findings: Findings from filename analysis (unicode, patterns, etc.)
        lolbin_info: LOLBin info if filename is a known LOLBin
        is_protected_process: True if filename matches a protected process name
        directory_known_for_file: True if this directory is a known location for this filename
        dir_normalized: Unused, retained for API compatibility
        component_folder_unverified: KnownGoodDB.winsxs_component_unverified

    Returns:
        VerdictResult with verdict, reasons, and confidence
    """
    reasons = []

    # Priority 1: Critical filename issues (unicode evasion, double extension)
    critical_findings = [
        f for f in filename_findings if f.get("severity") == "critical"
    ]
    if critical_findings:
        reasons.append("Critical filename issues detected")
        for finding in critical_findings[:2]:
            reasons.append(finding.get("description", finding.get("type")))
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    # Priority 3: Suspicious filename patterns (known tools)
    tool_findings = [f for f in filename_findings if f.get("type") == "known_tool"]
    if tool_findings:
        reasons.append(f"Known tool: {tool_findings[0].get('tool_name', 'unknown')}")
        reasons.append(f"Category: {tool_findings[0].get('category', 'unknown')}")
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    # Priority 4: Path or filename matches baseline
    if path_in_baseline:
        if lolbin_info:
            reasons.append("Path matches Windows baseline")
            reasons.append(
                f"LOLBin: can be abused for {', '.join(lolbin_info.get('functions', [])[:2])}"
            )
            return VerdictResult(
                verdict=Verdict.EXPECTED_LOLBIN, reasons=reasons, confidence="high"
            )
        reasons.append("Path matches Windows baseline")
        return VerdictResult(
            verdict=Verdict.EXPECTED, reasons=reasons, confidence="high"
        )

    # Priority 5: Known Windows binary in unexpected directory
    if filename_in_baseline and not path_in_baseline:
        if component_folder_unverified:
            reasons.append(
                "component folder not in baseline; version and hash unverifiable;"
                " compare the file's signature"
            )
            return VerdictResult(
                verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low"
            )
        if directory_known_for_file:
            # Known directory for this file, just not this exact path
            # (e.g., different WinSxS version)
            if lolbin_info:
                reasons.append("Filename matches baseline in known directory")
                reasons.append(
                    f"LOLBin: can be abused for "
                    f"{', '.join(lolbin_info.get('functions', [])[:2])}"
                )
                return VerdictResult(
                    verdict=Verdict.EXPECTED_LOLBIN,
                    reasons=reasons,
                    confidence="medium",
                )
            reasons.append("Filename matches baseline in known directory")
            return VerdictResult(
                verdict=Verdict.EXPECTED, reasons=reasons, confidence="medium"
            )

        # Only masquerade targets trigger SUSPICIOUS in unknown directories.
        # Other baseline filenames (setup.exe, OneDriveSetup.exe, etc.)
        # are legitimate software in non-baseline paths -> UNKNOWN.
        if filename.lower() in _MASQUERADE_TARGETS:
            reasons.append(
                "System binary in unexpected directory (masquerade indicator)"
            )
            if is_protected_process:
                reasons.append("Protected system process -- high masquerading risk")
                return VerdictResult(
                    verdict=Verdict.SUSPICIOUS,
                    reasons=reasons,
                    confidence="high",
                )
            return VerdictResult(
                verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
            )

        # Baseline filename but not a masquerade target -- normal software
        # in a non-baseline directory. Not suspicious.
        reasons.append(
            "Filename in baseline but not a masquerade target -- "
            "verify with hash if needed"
        )
        return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")

    # Priority 6: High severity filename issues
    high_findings = [f for f in filename_findings if f.get("severity") == "high"]
    if high_findings:
        for finding in high_findings[:2]:
            reasons.append(finding.get("description", finding.get("type")))
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
        )

    # Default: Unknown (neutral - just not in our baseline)
    reasons.append("Not in baseline (neutral - may be legitimate third-party software)")
    return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")


def calculate_process_verdict(
    process_known: bool,
    parent_valid: bool | None,
    path_valid: bool | None,
    user_valid: bool | None,
    findings: list[dict],
) -> VerdictResult:
    """
    Calculate verdict for a process tree check.

    Args:
        process_known: True if process is in expected_processes table
        parent_valid: True if parent is valid for this process
        path_valid: True if path is valid (None if not checked)
        user_valid: True if user context is valid (None if not checked)
        findings: List of anomaly findings

    Returns:
        VerdictResult
    """
    reasons = []

    # Check for critical findings first (e.g., process spoofing)
    critical_findings = [f for f in findings if f.get("severity") == "critical"]
    if critical_findings:
        for finding in critical_findings:
            reasons.append(finding.get("description", finding.get("type")))
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    if not process_known:
        # Not in our expectations database - check for other issues
        # (Critical findings already handled above and returned)
        # Check high severity findings
        high_findings = [f for f in findings if f.get("severity") == "high"]
        if high_findings:
            for finding in high_findings[:2]:
                reasons.append(finding.get("description", finding.get("type")))
            return VerdictResult(
                verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
            )
        reasons.append("Process not in expectations database (neutral)")
        return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")

    # Process is known - check relationships
    if parent_valid is False:
        reasons.append("Unexpected parent process")
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    if path_valid is False:  # Explicitly False, not None
        reasons.append("Unexpected executable path")
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    if user_valid is False:  # Explicitly False, not None
        reasons.append("Unexpected user context")
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
        )

    if parent_valid is None:
        reasons.append(
            "No list of expected parents for this process; parent is not on its known-bad list"
        )
        return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")

    # All checks passed
    reasons.append("Process relationship matches expectations")
    return VerdictResult(verdict=Verdict.EXPECTED, reasons=reasons, confidence="high")


def calculate_service_verdict(
    service_in_baseline: bool,
    binary_path_matches: bool | None,
    binary_findings: list[dict],
    not_compared: str = "no binary_path supplied",
    baseline_executable: str = "",
) -> VerdictResult:
    """
    Calculate verdict for a service check.

    Args:
        service_in_baseline: True if service name exists in baseline
        binary_path_matches: True if binary path matches baseline (None if not checked)
        binary_findings: Findings about the binary path/name

    Returns:
        VerdictResult
    """
    reasons = []

    # Check for suspicious binary
    critical_findings = [f for f in binary_findings if f.get("severity") == "critical"]
    if critical_findings:
        for finding in critical_findings[:2]:
            reasons.append(finding.get("description", finding.get("type")))
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    if service_in_baseline:
        if binary_path_matches is False:
            reasons.append(
                "Service name in baseline but its executable is not the baseline's"
                + (f" ({baseline_executable})" if baseline_executable else "")
            )
            reasons.append("May indicate hijacked service")
            return VerdictResult(
                verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
            )
        if binary_path_matches is None:
            reasons.append(
                f"Service name is a default Windows service; executable not compared: {not_compared}"
            )
            return VerdictResult(
                verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low"
            )
        reasons.append(
            "Service name and executable match the Windows baseline (arguments, ServiceDll and account not compared)"
        )
        return VerdictResult(
            verdict=Verdict.EXPECTED, reasons=reasons, confidence="high"
        )

    # Unknown service
    high_findings = [f for f in binary_findings if f.get("severity") == "high"]
    if high_findings:
        for finding in high_findings[:2]:
            reasons.append(finding.get("description", finding.get("type")))
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="medium"
        )

    reasons.append(
        "Service not in baseline (neutral - may be third-party or enterprise software)"
    )
    return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")


def calculate_hash_verdict(
    is_vulnerable_driver: bool = False,
    driver_info: dict | None = None,
    is_lolbin: bool = False,
    lolbin_info: dict | None = None,
) -> VerdictResult:
    """
    Calculate verdict for a hash-only lookup (offline analysis only).

    Checks against vulnerable driver database. For threat intelligence
    lookups, use lookup_ioc (threat intel) separately.

    Args:
        is_vulnerable_driver: True if hash matches vulnerable driver
        driver_info: Driver details from LOLDrivers database
        is_lolbin: True if hash matches a known LOLBin
        lolbin_info: LOLBin details

    Returns:
        VerdictResult
    """
    reasons = []

    # Vulnerable driver (BYOVD attack potential)
    if is_vulnerable_driver and driver_info:
        product = driver_info.get("product", "unknown")
        # LOLDrivers' category, in any of its spellings ("malicious driver"...)
        category = str(driver_info.get("vulnerability_type") or "")
        malicious = "malicious" in category.lower()
        if malicious:
            reasons.append(f"Known malicious driver (LOLDrivers): {product}")
        else:
            reasons.append(f"Vulnerable driver: {product}")
        if driver_info.get("cve"):
            reasons.append(f"CVE: {driver_info['cve']}")
        if category and not malicious:
            reasons.append(f"Vulnerability: {category}")
        return VerdictResult(
            verdict=Verdict.SUSPICIOUS, reasons=reasons, confidence="high"
        )

    # Known LOLBin hash
    if is_lolbin and lolbin_info:
        reasons.append(f"LOLBin: {lolbin_info.get('name', 'unknown')}")
        return VerdictResult(
            verdict=Verdict.EXPECTED_LOLBIN, reasons=reasons, confidence="medium"
        )

    # Hash not in local databases
    reasons.append("Hash not found in local databases (neutral)")
    reasons.append("For threat intel, use lookup_ioc (threat intel)")
    return VerdictResult(verdict=Verdict.UNKNOWN, reasons=reasons, confidence="low")
