"""
YARA Scanner Monitor — threat hunting via YARA rules.
Scans configured paths for malware patterns, crypto miners,
reverse shells, webshells, credential stealers, and obfuscated scripts.

Supports both built-in rules (~/.angel/yara_rules/) and custom external rules.

Requires: yara-python (pip install yara-python)
"""

import os
import time
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger("angel.monitors.yara_scanner")

# Directories to always skip (large/irrelevant)
SKIP_DIRS = {
    "node_modules", ".git", "venv", ".venv", "env", "__pycache__",
    ".cache", "vendor", ".next", "dist", "build", ".npm", ".yarn",
    "target", "bin", "obj", "sessions", ".tox", ".mypy_cache",
    ".pytest_cache", "coverage", "htmlcov", ".eggs",
}

# Default built-in rules directory
BUILTIN_RULES_DIR = Path("~/.angel/yara_rules").expanduser()

# File extensions to scan (skip binaries, images, archives for speed)
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".bash", ".zsh",
    ".php", ".rb", ".go", ".rs", ".java", ".c", ".cpp", ".h",
    ".pl", ".pm", ".lua", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg",
    ".json", ".xml", ".html", ".htm", ".css",
    ".sql", ".graphql", ".proto",
    ".env", ".env.example", ".env.local",
    ".txt", ".md", ".rst",
}

# Skip files larger than 2MB
MAX_FILE_SIZE = 2 * 1024 * 1024

# Severity defaults per rule category (can be overridden by meta.severity)
SEVERITY_MAP = {
    "reverse_shell": "CRITICAL",
    "webshell": "CRITICAL",
    "credential_stealer": "CRITICAL",
    "cryptominer": "HIGH",
    "obfuscated_script": "MEDIUM",
}


def _yara_available() -> bool:
    """Check if yara-python is installed."""
    try:
        import yara  # noqa: F401
        return True
    except ImportError:
        return False


def _compile_rules(config: dict):
    """
    Load and compile all YARA rules from configured directories.
    Returns (compiled_rules, rule_count) or (None, 0) on failure.
    """
    if not _yara_available():
        return None, 0

    import yara

    # Collect rule directories
    rules_dir_str = config.get("rules_dir", str(BUILTIN_RULES_DIR))
    rules_dir = Path(rules_dir_str).expanduser()
    all_rules_dirs = [rules_dir]
    if rules_dir != BUILTIN_RULES_DIR and BUILTIN_RULES_DIR.exists():
        all_rules_dirs.append(BUILTIN_RULES_DIR)

    # Collect all rule files
    all_rule_files = []
    for rdir in all_rules_dirs:
        if not rdir.exists():
            continue
        for f in sorted(rdir.iterdir()):
            if f.suffix in (".yara", ".yar") and f.is_file():
                all_rule_files.append(str(f))

    if not all_rule_files:
        log.warning("No YARA rule files found in any rules directory.")
        return None, 0

    # Compile all rules at once
    try:
        filepaths = {f"rule_{i}": f for i, f in enumerate(all_rule_files)}
        compiled = yara.compile(filepaths=filepaths)
        log.info(f"Loaded {len(all_rule_files)} YARA rule file(s)")
        return compiled, len(all_rule_files)
    except Exception as e:
        log.error(f"Failed to compile YARA rules: {e}")
        return None, 0


def _should_skip_dir(dirname: str, exclude: set) -> bool:
    """Check if directory should be skipped."""
    return dirname in SKIP_DIRS or dirname in exclude or dirname.startswith(".")


def _scan_file(filepath: Path, compiled_rules) -> list[dict]:
    """Scan a single file against compiled YARA rules. Returns list of findings."""
    findings = []
    try:
        # Size check
        try:
            if filepath.stat().st_size > MAX_FILE_SIZE:
                return []
        except OSError:
            return []

        # Skip symlinks
        if filepath.is_symlink():
            return []

        matches = compiled_rules.match(str(filepath), timeout=5)

        for match in matches:
            rule_name = match.rule
            meta = match.meta or {}
            severity = meta.get("severity", SEVERITY_MAP.get(
                meta.get("category", ""), "MEDIUM"
            ))
            description = meta.get("description", f"YARA rule '{rule_name}' matched")
            category = meta.get("category", "unknown")

            # Get matched strings for details
            matched_strings = []
            for s in match.strings:
                for inst in s.instances[:3]:  # Limit to first 3 instances
                    matched_strings.append(f"  {s.identifier} @ offset {inst.offset}")
            matched_detail = "\n".join(matched_strings) if matched_strings else "  (pattern matched in file)"

            finding_key = f"yara:{rule_name}:{filepath}"
            findings.append({
                "type": f"yara_{category}",
                "key": finding_key,
                "severity": severity,
                "title": f"YARA: {description}",
                "description": f"Rule '{rule_name}' matched in {filepath.name}",
                "details": (
                    f"File: {filepath}\n"
                    f"Rule: {rule_name}\n"
                    f"Category: {category}\n"
                    f"Severity: {severity}\n"
                    f"Matched strings:\n{matched_detail}"
                ),
                "action": _get_action_for_category(category),
            })

    except Exception as e:
        log.debug(f"YARA scan error on {filepath}: {e}")

    return findings


def _get_action_for_category(category: str) -> str:
    """Return recommended action based on finding category."""
    actions = {
        "reverse_shell": "CRITICAL: Investigate immediately. This may be a backdoor.",
        "webshell": "CRITICAL: Remove the webshell and investigate how it was deployed.",
        "credential_stealer": "CRITICAL: This may steal credentials. Remove and investigate.",
        "cryptominer": "Remove the miner and check for unauthorized access.",
        "obfuscated_script": "Review this script — obfuscation may hide malicious intent.",
    }
    return actions.get(category, "Review this finding and take appropriate action.")


def _scan_directory(
    directory: Path,
    compiled_rules,
    exclude: set,
    timeout: float,
) -> list[dict]:
    """Recursively scan a directory with a per-path timeout."""
    findings = []
    start_time = time.time()

    for root, dirs, files in os.walk(str(directory), followlinks=False):
        # Timeout check
        if time.time() - start_time > timeout:
            log.warning(f"YARA scan timeout ({timeout}s) exceeded for {directory}")
            break

        # Filter directories in-place
        dirs[:] = [d for d in dirs if not _should_skip_dir(d, exclude)]

        for filename in files:
            ext = Path(filename).suffix.lower()
            if ext not in SCAN_EXTENSIONS:
                continue
            filepath = Path(root) / filename
            findings.extend(_scan_file(filepath, compiled_rules))

    return findings


def scan_yara(config: dict, learning) -> list[dict]:
    """
    Main entry point — scan configured paths using YARA rules.

    Config keys:
        enabled: bool        — whether this monitor is active
        rules_dir: str       — path to custom YARA rules directory
        scan_paths: list     — paths to scan
        max_findings: int    — cap on total findings returned (default: 50)
        timeout_per_path: float — max seconds per path (default: 10)
        exclude_dirs: list   — additional directories to skip
    """
    # Check yara-python availability
    if not _yara_available():
        log.error(
            "yara-python is not installed. Install with: pip install yara-python"
        )
        return []

    # Compile rules
    compiled_rules, rule_count = _compile_rules(config)
    if compiled_rules is None:
        return []

    # Resolve scan paths
    scan_paths = config.get("scan_paths", ["~"])
    max_findings = config.get("max_findings", 50)
    timeout_per_path = config.get("timeout_per_path", 10)
    exclude = set(config.get("exclude_dirs", []))

    log.info(f"🔍 YARA scan starting ({rule_count} rules, {len(scan_paths)} paths)...")

    findings = []
    for path_str in scan_paths:
        path = Path(path_str).expanduser()
        if not path.exists():
            log.warning(f"YARA scan path does not exist: {path}")
            continue

        if path.is_file():
            findings.extend(_scan_file(path, compiled_rules))
        elif path.is_dir():
            findings.extend(_scan_directory(path, compiled_rules, exclude, timeout_per_path))

        # Cap findings
        if len(findings) >= max_findings:
            log.info(f"YARA scan hit max_findings cap ({max_findings})")
            findings = findings[:max_findings]
            break

    log.info(f"🔍 YARA scan complete — {len(findings)} finding(s)")
    return findings
