#!/usr/bin/env python3
# =============================================================================
#  Name     : epo_fetch_events.py
#  Version  : 1.23.0
#  Date     : 2026-12-08
#  Author   : Lars Niklasson (github.com/lniklasson)
#  License  : MIT (see LICENSE)
#  Purpose  : Incrementally fetches Trellix ePO threat events into JSON files
#             for the ArcSight JSON Folder Follower (parser: trellix_epo.jsonparser.properties)
# -----------------------------------------------------------------------------
#  Changelog
#  1.23.0 2026-12-08  Clean-up: files matching processed_cleanup_pattern (default
#                     "*.json.processed", the files ArcSight has read and renamed) in
#                     output_dir that are older than processed_cleanup_minutes (default 60,
#                     0 = off) are deleted at the start of each run. A pattern that would
#                     match unread .json files is refused.
#  1.22.0 2026-12-08  Everything is based on the script's directory, not the current directory:
#                     relative paths in the config and the defaults (output_dir, state_file,
#                     lock_file, log_file, ca_cert) are resolved against the script's directory,
#                     the config file is only searched for there, and --create-config-file
#                     writes there by default. Paths typed on the command line (--config,
#                     --output-dir, FILE arguments) are relative to the current directory;
#                     --config and --verify-config-file fall back to the script's directory.
#  1.21.0 2026-12-08  The lock file is created in the script's directory (named after the
#                     state file, e.g. epo_state.lock) instead of next to the state file,
#                     which for a relative state_file meant the current directory.
#                     New setting lock_file to choose another path.
#  1.20.0 2026-12-03  CatalogProductName (-> deviceCustomString3) is set from the product code in
#                     Analyzer, like the OpenText ePO SmartConnector: e.g. ENDP_AM_1070 ->
#                     "Endpoint Security Threat Prevention". Table in product_names (product
#                     code prefix -> name, longest prefix wins); AnalyzerName when no match.
#  1.19.0 2026-12-03  SYSTEM (or another system account) as the only user always triggers the
#                     lookup of the users registered on the device: UserName is fetched even
#                     when it is missing from system_columns, and the device is looked up in
#                     the order of user_lookup_order (default TargetHostName, TargetIPV4,
#                     AnalyzerHostName, AgentGUID): by system name and by IP address
#                     (EPOComputerProperties.IPAddress). When the target device is found in ePO
#                     but has no registered user, the lookup stops there (no user from another
#                     device). LoggedOnUserSource tells which device was used, or why none.
#  1.18.0 2026-12-03  Events without a real user (e.g. Adaptive Threat Protection Block with
#                     user "system") get the users registered on the system in
#                     TargetHostName ("Threat Target Host Name"), looked up by system name
#                     (EPOLeafNode.NodeName); all users are written to destinationUserName.
#                     The reporting agent's system is only used when TargetHostName is empty.
#                     LoggedOnUserSource records where the users came from. Several users
#                     with the same domain are split into one domain + the user names.
#  1.17.0 2026-12-03  DOMAIN\user is split: the user part stays in Effective*UserName and the
#                     domain goes to EffectiveSourceNtDomain/EffectiveTargetNtDomain
#                     (-> sourceNtDomain/destinationNtDomain). System accounts such as
#                     NT AUTHORITY\SYSTEM or NT INSTANS\SYSTEM are not split. Setting
#                     split_domain (default true). "NT INSTANS/*" added to the system accounts.
#  1.16.0 2026-12-03  User normalization: EffectiveTargetUserName gets the real user and
#                     EffectiveSourceUserName the system account (SYSTEM, NT AUTHORITY\...),
#                     instead of the real user in SourceUserName and SYSTEM in TargetUserName.
#                     Events without a real user (e.g. Adaptive Threat Protection) get the
#                     logged-on user of the system (EPOComputerProperties.UserName ->
#                     LoggedOnUserName). UserNameRule records what was done. Settings:
#                     normalize_users, use_logged_on_user, system_user_patterns.
#  1.15.0 2026-12-02  Fields whose value is null, an empty string or the string "null"
#                     are left out of the JSON files (omit_empty_values, default true).
#                     The ArcSight parser treats a missing field as empty, so typed
#                     tokens (IPAddress, Integer, MacAddress ...) no longer fail on null.
#  1.14.0 2026-12-02  Log file epo_fetch_events.log next to the script with short
#                     information about each run (start/end, pages, errors).
#                     Rotated automatically: log_max_mb (default 100), log_backups
#                     generations .1, .2 ... (default 1), log_level (default INFO).
#                     log_file can point elsewhere. --debug also logs DEBUG to the file.
#  1.13.0 2026-12-02  --verify-config-file [FILE] checks a config offline: JSON syntax,
#                     required fields, value types and ranges, files/directories,
#                     misspelled keys and file permissions. Exit 0 = OK, 1 = errors.
#  1.12.0 2026-12-02  --fetch-latest-id shows the newest AutoID in ePO and the config
#                     line to start from it. start_index can be "latest": the first
#                     run (no state file) then starts at the newest AutoID instead of 1.
#  1.11.0 2026-12-02  --fetch-id ID|FROM-TO[,...] fetches exactly the given AutoIDs
#                     (e.g. 15392277, 1-3, 1-3,7) without touching the state file.
#                     --output-dir DIR overrides output_dir for one run.
#  1.10.0 2026-12-02  --create-config-file [FILE] creates a basic config with the
#                     REQUIRED fields marked (warns and asks before overwriting an
#                     existing file, --force overwrites). Required fields (epo_url,
#                     username, password) are validated before connecting.
#  1.9.1  2026-12-02  epo_url without scheme (e.g. "epo01:8443") now gets https://
#                     added automatically instead of failing with "No connection
#                     adapters were found". Invalid epo_url gives a clear error.
#                     --check-connection reports invalid URLs instead of a traceback.
#  1.9.0  2026-11-13  All comments, log messages, help texts and output in English.
#  1.8.1  2026-11-13  MIT license. Published on GitHub.
#  1.8.0  2026-11-05  Enrichment according to ArcSight's ePO mapping: the ePO server
#                     (ServerHostName, ServerIPAddress, LoadBalanceHttpPort),
#                     system properties per AgentGUID (SystemSerialNumber, EmailAddress,
#                     PlatformID, SystemManufacturer, SystemModel), event description
#                     (Name) per ThreatEventID and AnalyzerDATVersionNum. Lookups are
#                     separate queries (no join) and optional. Duplicates are removed.
#                     --describe TABLE shows the columns of ePO tables.
#                     --check-connection also tests the enrichment.
#  1.7.0  2026-11-05  --debug (alias -v/--verbose): prints the config (password
#                     masked), every HTTP call, normalization, file and state
#                     writes. --version added.
#  1.6.0  2026-11-05  MAC addresses normalized to 00:11:22:AA:BB:CC.
#                     ThreatHandled normalized to "true"/"false".
#  1.5.0  2026-11-05  Password as base64 in the config (password_b64).
#                     --encode-password creates the string. Plain text ("password")
#                     is still supported but logs a warning.
#  1.4.0  2026-11-05  Password can be set in the config file. Order: environment
#                     variable, config, terminal prompt. Warning if the config is
#                     readable by others.
#  1.3.0  2026-11-03  TLS controlled by verify_tls (true/false) and ca_cert (CA file).
#                     Fixed: verify was ignored when REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE
#                     was set in the environment.
#  1.2.0  2026-11-03  --check-connection (network, TLS, login, query permission).
#                     Clear error message with line/column for invalid JSON in the config.
#  1.1.0  2026-11-03  Compatible with Python 3.6. Config is loaded automatically
#                     (epo_config.json etc.), otherwise defaults are used.
#  1.0.0  2026-10-21  First version: core.executeQuery with basic auth,
#                     keyset pagination on EPOEvents.AutoID, state file, atomic
#                     writes, retry/backoff, lock file, IPv4 decoding.
# =============================================================================
"""
epo_fetch_events.py - Incremental fetching of threat events from Trellix ePO on-prem
via the Web API (core.executeQuery) into local JSON files for the ArcSight JSON Folder Follower.

How it works
  * Basic auth (user + password) against https://<epo>:8443/remote/core.executeQuery
  * Keyset pagination on EPOEvents.AutoID:
        select (top N) ...  where (gt EPOEvents.AutoID <cursor>)  order (asc EPOEvents.AutoID)
    A full page (N rows) means there may be more -> the next page is fetched right away.
  * First run: from --start-index (or start_index in the config), inclusive.
    Later runs: continue after the last fetched AutoID (saved in the state file).
  * Each page is written atomically as {"meta": {...}, "events": [...]} and the state is
    updated only afterwards -> an interruption never loses data.
  * Retry with backoff on network errors/429/5xx. Lock file prevents parallel runs.

The password is read in this order:
  1. the environment variable named by password_env (default EPO_PASSWORD), plain text
  2. "password_b64" in the config file, base64 encoded (protect the file: chmod 600)
  3. interactive prompt (only when the script runs in a terminal)
The ePO user needs permission to run queries against Threat Events.

Create the base64 string for "password_b64" (pick one):
  ./epo_fetch_events.py --encode-password        # prompts for the password, prints the string
  echo -n 'MyPassword' | base64                  # Linux (-n matters: no trailing newline)
  python3 -c "import base64,getpass; print(base64.b64encode(getpass.getpass().encode()).decode())"
Put the result in the config file:  "password_b64": "TXlQYXNzd29yZA==",
NOTE: base64 is encoding, not encryption - it hides the password from casual view, but
anyone who can read the file can decode it. Protect the file with chmod 600.

Usage
  python epo_fetch_events.py --create-config-file     # create a basic epo_config.json
  python epo_fetch_events.py --verify-config-file     # check the config (offline)
  python epo_fetch_events.py --encode-password        # create the password_b64 string
  python epo_fetch_events.py --check-connection       # test connection/login/permissions
  python epo_fetch_events.py --start-index 1          # first run
  python epo_fetch_events.py                          # afterwards (e.g. scheduled)
  python epo_fetch_events.py --config other.json      # explicit config file
  python epo_fetch_events.py --fetch-id 1-3           # fetch exactly AutoID 1, 2 and 3 (state untouched)
  python epo_fetch_events.py --fetch-latest-id        # show the newest AutoID in ePO
  python epo_fetch_events.py --debug                  # show everything the script does

Config: without --config, epo_config.json, epo_config.example.json or
config.example.json is read (the first one found in the script's directory). If none
exists, the defaults in DEFAULT_CONFIG are used. Missing keys get their default value.

Directories: everything is based on the script's directory, not on the directory the
script is started from. Relative paths in the config (output_dir, state_file, lock_file,
log_file, ca_cert) are relative to the script's directory. Paths typed on the command
line (--config, --output-dir, FILE) are relative to the current directory.

Requires: Python 3.6+ and requests  (pip install requests)
"""
import argparse
import base64
import binascii
import difflib
import fnmatch
import getpass
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import socket
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

__version__ = "1.23.0"
__author__ = "Lars Niklasson (github.com/lniklasson)"

# All relative paths in the config and all defaults are based on this directory
SCRIPT_DIR = Path(__file__).resolve().parent
PATH_KEYS = ("output_dir", "state_file", "lock_file", "log_file", "ca_cert")

log = logging.getLogger("epo_fetch")
# File-only logger for summaries of commands that print to the console (no duplicate on screen)
flog = logging.getLogger("epo_fetch_file")
flog.propagate = False

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
LOG_FILE_NAME = "epo_fetch_events.log"

# Columns in EPOEvents (present for all threat events)
COLUMNS_EPOEVENTS = """
AutoID AutoGUID ServerID ReceivedUTC DetectedUTC EventTimeLocal AgentGUID
Analyzer AnalyzerName AnalyzerVersion AnalyzerHostName AnalyzerIPV4 AnalyzerIPV6 AnalyzerMAC
AnalyzerDATVersion AnalyzerEngineVersion AnalyzerDetectionMethod
SourceHostName SourceIPV4 SourceIPV6 SourceMAC SourceUserName SourceProcessName SourceURL
TargetHostName TargetIPV4 TargetIPV6 TargetMAC TargetUserName TargetPort TargetProtocol
TargetProcessName TargetFileName
ThreatCategory ThreatEventID ThreatSeverity ThreatName ThreatType ThreatActionTaken ThreatHandled
TenantId
""".split()

# Columns in EPExtendedEvent (Endpoint Security details: hashes, paths, rules etc.)
COLUMNS_EXTENDED = """
EventAutoID Location BladeName AnalyzerTechnologyVersion AnalyzerContentCreationDate
AnalyzerContentVersion AMCoreContentVersion AnalyzerRuleID AnalyzerRuleName AnalyzerRegInfo
AnalyzerGTIQuery ThreatDetectedOnCreation ThreatImpact
SourcePort SourceShareName SourceProcessHash SourceProcessSigned SourceProcessSigner
SourceParentProcessName SourceParentProcessHash SourceParentProcessSigned SourceParentProcessSigner
SourceFilePath SourceFileSize SourceHash SourceSigned SourceSigner
SourceModifyTime SourceAccessTime SourceCreateTime
SourceDeviceDisplayName SourceDeviceSerialNumber SourceDeviceVID SourceDevicePID SourceDescription
SourceURLRatingCode SourceURLWebCategory
TargetURL TargetShareName TargetHash TargetSigned TargetSigner
TargetParentProcessSigned TargetParentProcessSigner TargetParentProcessName TargetParentProcessHash
TargetName TargetPath TargetFileSize TargetModifyTime TargetAccessTime TargetCreateTime
TargetDeviceDisplayName TargetDeviceSerialNumber TargetDeviceVID TargetDevicePID TargetDescription
Cleanable TaskName APIName FirstAttemptedAction FirstActionStatus SecondAttemptedAction SecondActionStatus
Topic AttackVectorType AccessRequested DurationBeforeDetection NaturalLangDescription Direction
""".split()

DEFAULT_CONFIG = {  # type: Dict[str, Any]
    "epo_url": "https://epo.example.local:8443",
    "username": "svc_arcsight",
    "password_b64": "",          # base64-encoded password (create with --encode-password)
    "password": "",              # DEPRECATED: plain text, supported for backward compatibility only
    "password_env": "EPO_PASSWORD",
    "verify_tls": True,          # true = verify the ePO certificate, false = do not verify (insecure)
    "ca_cert": "",               # CA file (.pem) that signed the ePO cert; empty = system CAs
    # "events"   = target EPOEvents -> ALL threat events (recommended)
    # "extended" = target EPExtendedEvent -> also hashes/paths/rules, but ONLY events
    #              that have extended data (mainly Endpoint Security). Optionally run both
    #              as separate configurations with different state/output directories.
    "mode": "events",
    "page_size": 1000,
    "start_index": 1,            # first AutoID to fetch (inclusive), or "latest" = newest AutoID in ePO
    "extra_where": "",           # optional extra filter, ePO syntax, e.g. (eq EPOEvents.TenantId 1)
    "strip_table_prefix": True,  # "EPOEvents.ThreatName" -> "ThreatName" (required by the parser)
    "omit_empty_values": True,   # leave out fields that are null, "" or "null" (the parser fails on null)
    # Relative paths (here and in the config file) are relative to the script's directory
    "output_dir": "epo_events",
    "state_file": "epo_state.json",
    "timeout": 120,
    "max_retries": 6,
    "max_pages": 0,              # 0 = unlimited per run
    # Files in output_dir that ArcSight has read and renamed (Folder Follower "Rename" action)
    # are deleted when older than this many minutes. 0 = never delete.
    "processed_cleanup_minutes": 60,
    "processed_cleanup_pattern": "*.json.processed",
    "lock_stale_seconds": 6 * 3600,
    "lock_file": "",             # empty = <state file name>.lock in the script's directory
    # --- Enrichment (according to ArcSight's ePO mapping) ------------------------------
    # The ePO server is added to every event: ServerHostName -> dvchost, ServerIPAddress -> dvc,
    # LoadBalanceHttpPort -> spt. Empty = host from epo_url, IP via DNS, port omitted.
    "server_host_name": "",
    "server_ip_address": "",
    "load_balance_http_port": "",
    # System properties looked up per AgentGUID (Systems table) -> oldFileId/Name/Path/Permission/Type
    "enrich_systems": True,
    "system_columns": ["SystemSerialNumber", "EmailAddress", "PlatformID",
                       "SystemManufacturer", "SystemModel", "UserName"],
    # --- User names ----------------------------------------------------------------------
    # true: the real user -> EffectiveTargetUserName (duser), the system account ->
    # EffectiveSourceUserName (suser). Two different real users are left as they are.
    "normalize_users": True,
    # true: when an event has no real user, the logged-on user of the system is used
    # (EPOComputerProperties.UserName, written as LoggedOnUserName)
    "use_logged_on_user": True,
    # Where the device of the event is looked up, in this order: TargetHostName ("Threat
    # Target Host Name", system name or IP), TargetIPV4, AnalyzerHostName (the reporting
    # system), AgentGUID (the reporting agent). When a device is found in ePO but has no
    # registered user, the lookup stops (no user is taken from another device).
    "user_lookup_order": ["TargetHostName", "TargetIPV4", "AnalyzerHostName", "AgentGUID"],
    # Account names treated as system accounts (case-insensitive, * and ? wildcards,
    # \ and / are equivalent: write NT AUTHORITY/* for NT AUTHORITY\SYSTEM etc.)
    # true: DOMAIN\user -> user in *UserName and DOMAIN in *NtDomain (not for system accounts)
    "split_domain": True,
    "system_user_patterns": ["SYSTEM", "*/SYSTEM", "NT AUTHORITY/*", "NT INSTANS/*", "NT-MYNDIGHET/*",
                             "NT-AUTORITÄT/*", "AUTORITE NT/*", "AUTORITÉ NT/*",
                             "LOCAL SERVICE", "NETWORK SERVICE", "LOCALSERVICE", "NETWORKSERVICE",
                             "root", "N/A", "unknown", "-", "*$"],
    # Event description ("Name") looked up per ThreatEventID -> CEF name
    "enrich_event_names": True,
    "event_desc_language": "0409",   # 0409 = English
    # Product code in Analyzer -> product name for CatalogProductName (deviceCustomString3), as the
    # ePO SmartConnector writes it. The longest matching prefix wins (case-insensitive); without
    # a match the parser uses AnalyzerName.
    "product_names": {
        "ENDP_AM": "Endpoint Security Threat Prevention",
        "ENDP_FW": "Endpoint Security Firewall",
        "ENDP_WP": "Endpoint Security Web Control",
        "ENDP_ATP": "Endpoint Security Adaptive Threat Protection",
        "ENDP_GS": "Endpoint Security Platform",
    },
    # --- Log file ------------------------------------------------------------------------
    "log_file": "",              # empty = epo_fetch_events.log in the script's directory
    "log_level": "INFO",         # DEBUG, INFO, WARNING or ERROR (--debug always logs DEBUG)
    "log_max_mb": 100,           # rotate when the file is larger than this (MB)
    "log_backups": 1,            # rotated generations kept: .1 (.2, .3 ...); the oldest is deleted
}


# --------------------------------------------------------------------------- helpers

SECRET_KEYS = ("password", "password_b64")
DEBUG_BODY_CHARS = 2000      # how much of each HTTP response is shown with --debug


def masked(cfg: dict) -> dict:
    """Copy of the config with passwords masked (for printing)."""
    return {k: ("***" if k in SECRET_KEYS and v else v)
            for k, v in cfg.items() if not k.startswith("_")}


def short(text: Any, limit: int = DEBUG_BODY_CHARS) -> str:
    text = str(text)
    return text if len(text) <= limit else "{} ... [{} more characters]".format(text[:limit], len(text) - limit)


def atomic_write_json(path: Path, data: Any) -> None:
    """Writes to <name>.json.part and renames atomically, so ArcSight (wildcard *.json)
    never reads a half-written file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    log.debug("Wrote %s (%d bytes, via %s)", path, path.stat().st_size, tmp.name)


def remove_file(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def load_state(path: Path) -> Dict[str, Any]:
    if path.exists():
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
        log.debug("Read state file %s: %s", path, state)
        return state
    log.debug("State file %s does not exist", path)
    return {}


def script_path(value: Any) -> str:
    """A path from the config: ~ is expanded and a relative path is made relative to the
    script's directory (not the current directory). Empty stays empty."""
    v = str(value or "").strip()
    if not v:
        return v
    p = Path(os.path.expanduser(v))
    return str(p if p.is_absolute() else SCRIPT_DIR / p)


def cli_path(value: str) -> Path:
    """A path typed on the command line: relative to the current directory, as usual."""
    return Path(os.path.expanduser(value)).resolve()


def resolve_config_paths(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Resolves all path settings against the script's directory (see script_path)."""
    for key in PATH_KEYS:
        cfg[key] = script_path(cfg.get(key))
    v = cfg.get("verify_tls")                 # old format: CA path in verify_tls
    if isinstance(v, str) and ("/" in v or "\\" in v or v.lower().endswith((".pem", ".crt", ".cer"))):
        cfg["verify_tls"] = script_path(v)
    return cfg


def find_config_file(explicit: Optional[str]) -> Optional[Path]:
    """--config FILE: as typed (current directory), otherwise in the script's directory.
    Without --config: CONFIG_CANDIDATES in the script's directory only."""
    if explicit:
        p = cli_path(explicit)
        if p.is_file():
            return p
        alt = SCRIPT_DIR / os.path.expanduser(explicit)
        if not Path(explicit).is_absolute() and alt.is_file():
            return alt
        return p                              # does not exist: the caller reports it
    for name in CONFIG_CANDIDATES:
        log.debug("Looking for config: %s %s", SCRIPT_DIR / name,
                  "(found)" if (SCRIPT_DIR / name).is_file() else "(not found)")
        if (SCRIPT_DIR / name).is_file():
            return SCRIPT_DIR / name
    return None


def lock_path(cfg: Dict[str, Any]) -> Path:
    """The lock file: lock_file from the config, otherwise <state file name>.lock in the
    directory of this script (not the current directory), e.g. epo_state.lock. Named after
    the state file so that two configurations with different state files do not block
    each other."""
    explicit = str(cfg.get("lock_file") or "").strip()
    if explicit:
        return Path(script_path(explicit))
    return SCRIPT_DIR / (Path(str(cfg["state_file"])).stem + ".lock")


class Lock:
    def __init__(self, path: Path, stale_seconds: int):
        self.path, self.stale = path, stale_seconds

    def __enter__(self):
        if self.path.exists() and time.time() - self.path.stat().st_mtime > self.stale:
            log.warning("Taking over stale lock file %s", self.path)
            remove_file(self.path)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            log.error("Another run is in progress (lock file %s exists). Aborting.", self.path)
            sys.exit(2)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        log.debug("Acquired lock file %s (pid %d)", self.path, os.getpid())
        return self

    def __exit__(self, *exc):
        remove_file(self.path)
        log.debug("Released lock file %s", self.path)


def epo_ipv4(val: Any) -> Any:
    """ePO stores IPv4 as a signed integer with an offset of 2^31 (e.g. 1177773067 = 198.51.100.11).
    Returns dotted notation; values that are already formatted are left untouched."""
    if isinstance(val, bool) or val is None:
        return val
    try:
        n = (int(val) + 2**31) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return val
    return ".".join(str((n >> s) & 0xFF) for s in (24, 16, 8, 0))


def epo_mac(val: Any) -> Any:
    """ePO stores MACs without separators ("005056a1b2c3") or with - / :.
    Returns ArcSight format "00:50:56:A1:B2:C3"; empty/invalid -> None (field left empty)."""
    if val is None:
        return None
    hexchars = re.sub(r"[^0-9A-Fa-f]", "", str(val))
    if len(hexchars) != 12 or set(hexchars) == {"0"}:
        return None
    return ":".join(hexchars[i:i + 2] for i in range(0, 12, 2)).upper()


def epo_bool(val: Any) -> Any:
    """ThreatHandled may arrive as true/false, 1/0 or "True"/"False" -> "true"/"false"."""
    if val is None or val == "":
        return None
    if isinstance(val, str):
        return "true" if val.strip().lower() in ("true", "1", "yes") else "false"
    return "true" if bool(val) else "false"


def is_empty_value(val: Any) -> bool:
    """True for null, an empty/whitespace string and the string "null" (any case)."""
    if val is None:
        return True
    if isinstance(val, str):
        v = val.strip()
        return not v or v.lower() == "null"
    return False


def normalize(row: dict, strip: bool, omit_empty: bool = True) -> dict:
    """Decodes IPv4 fields, normalizes MAC addresses and ThreatHandled, and strips the
    table prefix ("EPOEvents.X" -> "X"). On a name clash "Table_X" is kept.
    With omit_empty, fields that are null, "" or "null" are left out: the ArcSight parser
    treats a missing field as empty, while null makes typed tokens fail."""
    out = {}  # type: Dict[str, Any]
    for key, val in row.items():
        if omit_empty and is_empty_value(val):
            continue
        if key.endswith("IPV4"):
            val = epo_ipv4(val)
        elif key.endswith("MAC"):
            val = epo_mac(val)
        elif key.endswith("ThreatHandled"):
            val = epo_bool(val)
        if omit_empty and is_empty_value(val):     # e.g. an invalid MAC becomes None
            continue
        short = key.split(".", 1)[-1] if strip else key
        if short in out:
            short = key.replace(".", "_")
        out[short] = val
    return out


# --------------------------------------------------------------------------- ePO API

def as_bool(val: Any) -> bool:
    if isinstance(val, str):
        v = val.strip().lower()
        if v in ("true", "yes", "1", "ja", "on"):
            return True
        if v in ("false", "no", "0", "nej", "off"):
            return False
        raise ValueError("Invalid boolean value: {!r} (use true or false)".format(val))
    return bool(val)


def normalize_epo_url(url: Any) -> str:
    """Adds https:// when the scheme is missing ("epo01:8443" -> "https://epo01:8443") and
    validates the URL. Raises ValueError for an invalid URL."""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("epo_url is empty")
    fixed = raw if "://" in raw else "https://" + raw
    parts = urllib.parse.urlparse(fixed)
    if parts.scheme not in ("https", "http"):
        raise ValueError("epo_url must start with https:// (got {!r})".format(raw))
    if not parts.hostname:
        raise ValueError("epo_url has no host name (got {!r})".format(raw))
    try:
        parts.port  # raises ValueError for a non-numeric port
    except ValueError:
        raise ValueError("epo_url has an invalid port (got {!r})".format(raw))
    if fixed != raw:
        log.warning("epo_url %r has no scheme, using %s - add https:// in the config to "
                    "remove this warning", raw, fixed)
    return fixed.rstrip("/")


def as_bool_safe(val: Any) -> bool:
    try:
        return as_bool(val)
    except ValueError:
        return False


def tls_verify_setting(cfg: dict) -> Any:
    """Translates verify_tls/ca_cert into the requests 'verify' parameter:
        verify_tls=false              -> False (no verification, warning logged)
        verify_tls=true, ca_cert=""   -> True  (system CA store)
        verify_tls=true, ca_cert=file -> file  (verify against the given CA)
    Backward compatible: a path in verify_tls is treated as ca_cert."""
    verify = cfg.get("verify_tls", True)
    ca_cert = (cfg.get("ca_cert") or "").strip()
    if isinstance(verify, str) and ("/" in verify or "\\" in verify
                                    or verify.lower().endswith((".pem", ".crt", ".cer"))):
        ca_cert, verify = verify.strip(), True   # old format: path in verify_tls

    if not as_bool(verify):
        log.warning("TLS verification is DISABLED (verify_tls=false) - use for testing only.")
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:  # noqa: BLE001
            pass
        return False
    if ca_cert:
        if not Path(ca_cert).is_file():
            raise RuntimeError("ca_cert file does not exist: {}".format(ca_cert))
        log.info("Verifying TLS against CA file %s", ca_cert)
        return ca_cert
    log.debug("Verifying TLS against the system CA store (requests/certifi)")
    return True


class EpoClient:
    def __init__(self, cfg: dict, password: str):
        self.cfg = cfg
        self.base = cfg["epo_url"].rstrip("/") + "/remote/"
        self.url = self.base + "core.executeQuery"
        self.s = requests.Session()
        self.s.auth = (cfg["username"], password)
        # verify is passed with EVERY call: requests ignores Session.verify when
        # REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE is set in the environment.
        self.verify = cfg["_tls_verify"] if "_tls_verify" in cfg else tls_verify_setting(cfg)
        self.n = 0
        log.debug("EpoClient: base URL %s, user %s, TLS verify=%r", self.base, cfg["username"], self.verify)
        for var in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            if os.environ.get(var):
                log.debug("Environment variable %s=%s", var, os.environ[var])

    def get(self, url: str, params: dict, timeout: float) -> requests.Response:
        self.n += 1
        n = self.n
        if log.isEnabledFor(logging.DEBUG):
            log.debug("HTTP #%d -> GET %s (timeout %ss)", n, url, timeout)
            for k, v in params.items():
                log.debug("HTTP #%d    param %-8s = %s", n, k, short(v, 400))
            log.debug("HTTP #%d    full URL: %s", n, short(requests.Request("GET", url, params=params).prepare().url, 600))
        t0 = time.time()
        try:
            resp = self.s.get(url, params=params, timeout=timeout, verify=self.verify)
        except Exception as exc:
            log.debug("HTTP #%d <- exception after %.2fs: %r", n, time.time() - t0, exc)
            raise
        if log.isEnabledFor(logging.DEBUG):
            log.debug("HTTP #%d <- %d %s, %.2fs, %d bytes, Content-Type: %s", n, resp.status_code,
                      resp.reason, time.time() - t0, len(resp.content), resp.headers.get("Content-Type"))
            log.debug("HTTP #%d    response headers: %s", n, dict(resp.headers))
            log.debug("HTTP #%d    response: %s", n, short(resp.text))
        return resp

    def query(self, params: dict) -> List[dict]:
        cfg, delay = self.cfg, 2.0
        for attempt in range(1, cfg["max_retries"] + 1):
            try:
                resp = self.get(self.url, params, cfg["timeout"])
            except (requests.ConnectionError, requests.Timeout) as exc:
                wait = delay
                log.debug("Attempt %d failed: %r", attempt, exc)
                log.warning("Network error (%s), attempt %d/%d, waiting %.0fs", exc, attempt, cfg["max_retries"], wait)
            else:
                if resp.status_code == 401:
                    raise RuntimeError("401 Unauthorized - check user/password and API permissions in ePO")
                if resp.status_code == 429 or resp.status_code >= 500:
                    ra = resp.headers.get("Retry-After")
                    wait = float(ra) if ra and ra.isdigit() else delay
                    log.warning("HTTP %d, attempt %d/%d, waiting %.0fs", resp.status_code, attempt, cfg["max_retries"], wait)
                else:
                    resp.raise_for_status()
                    return self._parse(resp.text)
            time.sleep(wait)
            delay = min(delay * 2, 300)
        raise RuntimeError(f"Gave up after {cfg['max_retries']} attempts")

    @staticmethod
    def _parse(text: str) -> List[dict]:
        # ePO responds "OK:\r\n<json>" on success, otherwise e.g. "Error 1 :\r\n<text>"
        body = text.strip()
        if not body.startswith("OK:"):
            raise RuntimeError("ePO returned an error: " + " ".join(body.split())[:500])
        data = json.loads(body[3:].strip() or "[]")
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected response from ePO: {str(data)[:300]}")
        log.debug("Response parsed: %d rows%s", len(data),
                  ", columns: " + ", ".join(data[0].keys()) if data and isinstance(data[0], dict) else "")
        return data


def product_name(code: Any, table: Dict[str, str]) -> Optional[str]:
    """Product code (Analyzer, e.g. ENDP_AM_1070) -> product name from product_names.
    The longest matching prefix wins, case-insensitive. None when nothing matches."""
    if is_empty_value(code) or not isinstance(table, dict):
        return None
    c = str(code).strip().upper()
    best = None
    for prefix, name in table.items():
        p = str(prefix).strip().upper()
        if p and c.startswith(p) and not is_empty_value(name) and (best is None or len(p) > len(best[0])):
            best = (p, str(name))
    return best[1] if best else None


def dat_number(val: Any) -> Any:
    """AnalyzerDATVersion "10567.0000" -> 10567 (integer for cn2)."""
    m = re.match(r"\s*(\d+)", str(val)) if val not in (None, "") else None
    return int(m.group(1)) if m else None


def host_keys(name: Any) -> List[str]:
    """Lookup keys for a system name: 'PC01.dom.local' -> ['pc01.dom.local', 'pc01'];
    'DOM\\PC01' -> ['pc01']. Case-insensitive."""
    if is_empty_value(name):
        return []
    n = str(name).strip().lower().replace("/", "\\").split("\\")[-1]
    keys = [n]
    if "." in n and not n.replace(".", "").isdigit():    # not an IP address
        keys.append(n.split(".", 1)[0])
    return keys


# System-property columns written under another name (avoids confusion with the event's users)
SYSTEM_COLUMN_RENAME = {"UserName": "LoggedOnUserName"}


def compile_user_patterns(patterns: Any) -> List[str]:
    """Validates system_user_patterns: a list of non-empty strings. Returns them lower-cased
    with \\ replaced by /. Raises ValueError."""
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p.strip() for p in patterns):
        raise ValueError("system_user_patterns must be a list of account names/patterns, "
                         "e.g. [\"SYSTEM\", \"NT AUTHORITY/*\"]")
    return [p.strip().replace("\\", "/").lower() for p in patterns]


def is_system_user(name: Any, patterns: List[str]) -> bool:
    if is_empty_value(name):
        return False
    v = str(name).strip().replace("\\", "/").lower()
    return any(fnmatch.fnmatchcase(v, p) for p in patterns)


def resolve_users(ev: dict, cfg: dict, strip: bool) -> dict:
    """Sets EffectiveSourceUserName (system/process account) and EffectiveTargetUserName
    (real user) and UserNameRule describing the choice. The original fields are kept.
      * both SourceUserName and TargetUserName are real (different) users -> unchanged
      * otherwise: target = the real user from TargetUserName, SourceUserName or (if allowed)
        LoggedOnUserName; source = the system account from SourceUserName/TargetUserName"""
    pre = "" if strip else "EPOEvents."
    patterns = cfg["_user_patterns"]
    src, dst = ev.get(pre + "SourceUserName"), ev.get(pre + "TargetUserName")
    src = None if is_empty_value(src) else str(src).strip()
    dst = None if is_empty_value(dst) else str(dst).strip()
    logged_on = None
    if as_bool(cfg.get("use_logged_on_user", True)):
        # ePO may list several users ("DOM\\alice,DOM\\bob"): keep all real ones, in order
        users = []
        for u in str(ev.get("LoggedOnUserName") or "").split(","):
            u = u.strip()
            if u and not is_empty_value(u) and not is_system_user(u, patterns) and u not in users:
                users.append(u)
        logged_on = ", ".join(users) or None

    def real(u: Optional[str]) -> bool:
        return u is not None and not is_system_user(u, patterns)

    if real(src) and real(dst):
        out_src, out_dst, rule = src, dst, "unchanged (two real users)"
    else:
        if real(dst):
            out_dst, from_dst = dst, "TargetUserName"
        elif real(src):
            out_dst, from_dst = src, "SourceUserName"
        elif logged_on:
            out_dst = logged_on
            from_dst = "LoggedOnUserName({})".format(ev.get("LoggedOnUserSource", "?"))
        else:
            out_dst, from_dst = dst, "TargetUserName" if dst else None
            if ev.get("LoggedOnUserSource", "").startswith("none found"):
                from_dst = "{} ({})".format(from_dst or "-", ev["LoggedOnUserSource"])
        if is_system_user(src, patterns):
            out_src, from_src = src, "SourceUserName"
        elif is_system_user(dst, patterns) and out_dst != dst:
            out_src, from_src = dst, "TargetUserName"
        elif src is not None and src != out_dst:
            out_src, from_src = src, "SourceUserName"
        else:
            out_src, from_src = None, None
        rule = "source={} target={}".format(from_src or "-", from_dst or "-")
    for key, val in (("EffectiveSourceUserName", out_src), ("EffectiveTargetUserName", out_dst)):
        if val is not None:
            ev[key] = val
    ev["UserNameRule"] = rule
    return ev


def split_user_domains(ev: dict, cfg: dict) -> dict:
    """DOMAIN\\user in EffectiveSourceUserName/EffectiveTargetUserName -> user stays in the
    *UserName field, DOMAIN goes to EffectiveSourceNtDomain/EffectiveTargetNtDomain.
    Several users ("DOM\\a, DOM\\b") are split only when they all have the same domain.
    System accounts (NT AUTHORITY\\SYSTEM, NT INSTANS\\SYSTEM ...) are left whole, because the
    part before the backslash is not a domain there."""
    patterns = cfg["_user_patterns"]
    for side in ("Source", "Target"):
        key = "Effective{}UserName".format(side)
        val = ev.get(key)
        if is_empty_value(val) or "\\" not in str(val):
            continue
        parts = [u.strip() for u in str(val).split(",") if u.strip()]
        if any(is_system_user(u, patterns) or "\\" not in u for u in parts):
            continue                     # system account or a user without domain: leave whole
        split = [[x.strip() for x in u.split("\\", 1)] for u in parts]
        domains = {d.lower() for d, _ in split}
        if len(domains) != 1 or not all(d and u for d, u in split):
            continue                     # several users from different domains: leave whole
        ev[key] = ", ".join(u for _, u in split)
        ev["Effective{}NtDomain".format(side)] = split[0][0]
    return ev


class Enricher:
    """Adds fields that do not exist in EPOEvents:
       * the ePO server: ServerHostName, ServerIPAddress, LoadBalanceHttpPort (from config/DNS)
       * system properties per AgentGUID: SystemSerialNumber, EmailAddress, PlatformID, ... (EPOComputerProperties)
       * event description per ThreatEventID: Name (EPOEventFilterDesc)
       * AnalyzerDATVersionNum (integer part of AnalyzerDATVersion)
    The lookups are separate queries (no join), so no events are lost for systems that
    have been removed from ePO. If a lookup fails, a warning is logged and fetching continues."""

    def __init__(self, cfg: dict, client: "EpoClient"):
        self.cfg, self.client = cfg, client
        self.loaded = False
        self.static = {}          # type: Dict[str, Any]
        self.systems = {}         # type: Dict[str, Dict[str, Any]]   (by AgentGUID)
        self.users_by_host = {}   # type: Dict[str, str]              (system name -> users)
        self.hosts_known = set()  # type: set                         (all system names in ePO)
        self.users_by_ip = {}     # type: Dict[str, str]              (IP address -> users)
        self.ips_known = set()    # type: set
        self.internal_cols = []   # type: List[str]                   (fetched only for the lookup)
        self.with_node_name = True
        self.event_names = {}     # type: Dict[str, str]
        self.system_cols_ok = []  # type: List[str]
        self.status = {}          # type: Dict[str, str]

    # -- loading -------------------------------------------------------------------
    def load(self) -> None:
        if self.loaded:
            return
        self.loaded = True
        self._load_static()
        if as_bool(self.cfg.get("enrich_systems", True)) and (
                self.cfg.get("system_columns") or as_bool_safe(self.cfg.get("use_logged_on_user", True))):
            self._load_systems()
        else:
            self.status["systems"] = "disabled in config"
        if as_bool(self.cfg.get("enrich_event_names", True)):
            self._load_event_names()
        else:
            self.status["event_names"] = "disabled in config"

    def _load_static(self) -> None:
        url = urllib.parse.urlparse(self.cfg["epo_url"])
        host = (self.cfg.get("server_host_name") or url.hostname or "").strip()
        ip = (self.cfg.get("server_ip_address") or "").strip()
        if not ip and host:
            try:
                ip = socket.gethostbyname(host)
            except OSError as exc:
                log.warning("Could not resolve the IP of the ePO server %s (%s); ServerIPAddress left empty", host, exc)
        port = str(self.cfg.get("load_balance_http_port") or "").strip()
        if host:
            self.static["ServerHostName"] = host
        if ip:
            self.static["ServerIPAddress"] = ip
        if port:
            self.static["LoadBalanceHttpPort"] = int(port) if port.isdigit() else port
        self.status["server"] = ", ".join("{}={}".format(k, v) for k, v in self.static.items()) or "no values"
        log.debug("ePO server fields: %s", self.static)

    def _systems_query(self, cols: List[str]) -> List[dict]:
        base = ["EPOLeafNode.AgentGUID"] + (["EPOLeafNode.NodeName"] if self.with_node_name else [])
        sel = " ".join(base + ["EPOComputerProperties." + c for c in cols])
        return self.client.query({"target": "EPOLeafNode", "select": "(select {})".format(sel),
                                  ":output": "json"})

    def _load_systems(self) -> None:
        cols = list(self.cfg["system_columns"])
        self.internal_cols = []
        if as_bool_safe(self.cfg.get("use_logged_on_user", True)):
            for c in ("UserName", "IPAddress"):    # needed to find the user of the device
                if c not in cols:
                    cols.append(c)
                    if c != "UserName":
                        self.internal_cols.append(c)
        try:
            rows = self._systems_query(cols)
        except Exception as exc:  # noqa: BLE001
            log.debug("Systems lookup with all columns failed (%s), testing column by column", exc)
            try:
                self._systems_query([])
            except Exception as exc_n:  # noqa: BLE001
                self.with_node_name = False
                log.warning("EPOLeafNode.NodeName cannot be fetched (%s); users cannot be looked up "
                            "by TargetHostName, only by AgentGUID", short(exc_n, 200))
            ok_cols = []
            for col in cols:
                try:
                    self._systems_query([col])
                    ok_cols.append(col)
                except Exception as exc2:  # noqa: BLE001
                    log.warning("Column EPOComputerProperties.%s cannot be fetched and is skipped: %s",
                                col, short(exc2, 200))
            cols = ok_cols
            if not cols:
                self.status["systems"] = "FAILED (no columns could be fetched)"
                return
            try:
                rows = self._systems_query(cols)
            except Exception as exc3:  # noqa: BLE001
                log.warning("Systems lookup failed: %s", short(exc3, 300))
                self.status["systems"] = "FAILED: " + short(exc3, 200)
                return
        for r in rows:
            guid = str(r.get("EPOLeafNode.AgentGUID") or "").strip().lower()
            if not guid:
                continue
            vals = {SYSTEM_COLUMN_RENAME.get(c, c): r.get("EPOComputerProperties." + c)
                    for c in cols if c not in self.internal_cols}
            self.systems[guid] = {k: v for k, v in vals.items() if not is_empty_value(v)}
        for r in rows:                   # system name -> registered users (for TargetHostName)
            users = r.get("EPOComputerProperties.UserName")
            self.hosts_known.update(host_keys(r.get("EPOLeafNode.NodeName")))
            ip = str(r.get("EPOComputerProperties.IPAddress") or "").strip()
            if ip and not is_empty_value(ip):
                self.ips_known.add(ip)
                if not is_empty_value(users) and ip not in self.users_by_ip:
                    self.users_by_ip[ip] = str(users).strip()
            for name in host_keys(r.get("EPOLeafNode.NodeName")):
                if not is_empty_value(users) and name not in self.users_by_host:
                    self.users_by_host[name] = str(users).strip()
        self.system_cols_ok = cols
        self.status["systems"] = "{} systems, columns: {}{}".format(
            len(self.systems), ", ".join(cols),
            "" if self.with_node_name else " (no NodeName: no lookup by TargetHostName)")
        log.info("Systems lookup: %s", self.status["systems"])

    def _load_event_names(self) -> None:
        lang = str(self.cfg.get("event_desc_language") or "0409")
        params = {"target": "EPOEventFilterDesc",
                  "select": "(select EPOEventFilterDesc.EventId EPOEventFilterDesc.Name)",
                  "where": '(where (eq EPOEventFilterDesc.Language "{}"))'.format(lang),
                  ":output": "json"}
        try:
            rows = self.client.query(params)
        except Exception as exc:  # noqa: BLE001
            log.warning("Lookup of event descriptions (Name) failed, name falls back to "
                        "ThreatName: %s", short(exc, 300))
            self.status["event_names"] = "FAILED: " + short(exc, 200)
            return
        for r in rows:
            eid, name = r.get("EPOEventFilterDesc.EventId"), r.get("EPOEventFilterDesc.Name")
            if eid not in (None, "") and name:
                self.event_names[str(eid)] = name
        self.status["event_names"] = "{} event descriptions (language {})".format(len(self.event_names), lang)
        log.info("Event descriptions: %s", self.status["event_names"])

    # -- applying ------------------------------------------------------------------
    def _lookup_device_users(self, ev: dict, pre: str, guid: str) -> None:
        """Sets LoggedOnUserName/LoggedOnUserSource from the first device in user_lookup_order
        that is found in ePO. A device that is found but has no registered (real) user stops
        the search, so users are never taken from an unrelated device."""
        patterns = self.cfg["_user_patterns"]

        def has_real(users: Any) -> bool:
            return not is_empty_value(users) and any(
                u.strip() and not is_system_user(u.strip(), patterns) for u in str(users).split(","))

        misses = []
        for source in self.cfg.get("user_lookup_order") or []:
            if source == "AgentGUID":
                if not guid or guid not in self.systems:
                    misses.append("AgentGUID not found in ePO" if guid else "no AgentGUID")
                    continue
                found, users, label = True, self.systems[guid].get("LoggedOnUserName"), "AgentGUID"
            else:
                value = ev.get(pre + source)
                if is_empty_value(value):
                    misses.append("no " + source)
                    continue
                value = str(value).strip()
                label = "{} {}".format(source, value)
                keys = host_keys(value)
                if source == "TargetIPV4" and not self.ips_known:
                    misses.append(label + " cannot be checked (no IPAddress from ePO)")
                    continue
                if value in self.ips_known or value in self.users_by_ip:
                    found, users = True, self.users_by_ip.get(value)
                elif source != "TargetIPV4" and any(k in self.hosts_known for k in keys):
                    found = True
                    users = next((self.users_by_host[k] for k in keys if k in self.users_by_host), None)
                else:
                    found, users = False, None
                if not found:
                    misses.append(label + " not found in ePO")
                    continue
            if has_real(users):
                ev["LoggedOnUserName"] = users
                # a fallback device is marked with why the earlier ones were not used
                ev["LoggedOnUserSource"] = label + (" (fallback: {})".format("; ".join(misses))
                                                    if any(not m.startswith("no ") for m in misses) else "")
                return
            misses.append(label + " has no registered user")
            break                        # the device was identified: do not use another device
        if misses:
            ev["LoggedOnUserSource"] = "none found: " + "; ".join(misses)

    def apply(self, ev: dict, strip: bool) -> dict:
        pre = "" if strip else "EPOEvents."
        for k, v in self.static.items():
            ev.setdefault(k, v)
        guid = str(ev.get(pre + "AgentGUID") or "").strip().lower()
        # Users registered on the device of the event - only when the event has no real user
        if "LoggedOnUserName" not in ev and as_bool_safe(self.cfg.get("use_logged_on_user", True)):
            patterns = self.cfg["_user_patterns"]
            if not any(not is_empty_value(ev.get(pre + k)) and not is_system_user(ev.get(pre + k), patterns)
                       for k in ("SourceUserName", "TargetUserName")):
                self._lookup_device_users(ev, pre, guid)
        if guid and guid in self.systems:
            for k, v in self.systems[guid].items():
                if k != "LoggedOnUserName" and not is_empty_value(v):
                    ev.setdefault(k, v)
        eid = ev.get(pre + "ThreatEventID")
        if eid not in (None, "") and str(eid) in self.event_names:
            ev.setdefault("Name", self.event_names[str(eid)])
        product = product_name(ev.get(pre + "Analyzer"), self.cfg.get("product_names") or {})
        if product:
            ev.setdefault("CatalogProductName", product)
        num = dat_number(ev.get(pre + "AnalyzerDATVersion"))
        if num is not None:
            ev["AnalyzerDATVersionNum"] = num
        return ev


def build_params(cfg: dict, cursor: int, upper: Optional[int] = None) -> dict:
    cols = [f"EPOEvents.{c}" for c in COLUMNS_EPOEVENTS]
    if cfg["mode"] == "extended":
        target = "EPExtendedEvent"
        cols += [f"EPExtendedEvent.{c}" for c in COLUMNS_EXTENDED]
    elif cfg["mode"] == "events":
        target = "EPOEvents"
    else:
        raise ValueError("mode must be 'events' or 'extended'")

    cond = f"(gt EPOEvents.AutoID {int(cursor)})"
    top = int(cfg["page_size"])
    if upper is not None:                    # --fetch-id: cursor < AutoID <= upper
        cond = f"(and {cond} (lt EPOEvents.AutoID {int(upper) + 1}))"
        top = max(1, min(top, int(upper) - int(cursor)))
    if cfg["extra_where"]:
        cond = f"(and {cond} {cfg['extra_where']})"

    return {
        "target": target,
        "select": f"(select (top {top}) {' '.join(cols)})",
        "where": f"(where {cond})",
        "order": "(order (asc EPOEvents.AutoID))",
        ":output": "json",
    }


# --------------------------------------------------------------------------- main logic

def prepare_events(rows: List[dict], cfg: dict, enricher: "Enricher", cursor: int,
                   upper: Optional[int] = None) -> List[dict]:
    """Normalizes, filters (cursor < AutoID [<= upper]), sorts, removes duplicates and enriches."""
    id_key = "AutoID" if cfg["strip_table_prefix"] else "EPOEvents.AutoID"
    omit = as_bool(cfg.get("omit_empty_values", True))
    events = [normalize(r, cfg["strip_table_prefix"], omit) for r in rows]
    if rows and log.isEnabledFor(logging.DEBUG):
        log.debug("First row raw:        %s", short(json.dumps(rows[0], ensure_ascii=False)))
        log.debug("First row normalized: %s", short(json.dumps(events[0], ensure_ascii=False)))
    before = len(events)
    events = [e for e in events if int(e[id_key]) > cursor and (upper is None or int(e[id_key]) <= upper)]
    if len(events) != before:
        log.debug("Filtered out %d rows outside AutoID %d < x%s", before - len(events), cursor,
                  "" if upper is None else " <= {}".format(upper))
    events.sort(key=lambda e: int(e[id_key]))
    seen, unique = set(), []
    for e in events:                     # duplicates (same AutoID) are removed
        if e[id_key] not in seen:
            seen.add(e[id_key])
            unique.append(e)
    if len(unique) != len(events):
        log.debug("Removed %d duplicates", len(events) - len(unique))
    if not unique:
        return unique
    enricher.load()                      # loaded only once there are events
    unique = [enricher.apply(e, cfg["strip_table_prefix"]) for e in unique]
    if as_bool(cfg.get("normalize_users", True)):
        unique = [resolve_users(e, cfg, cfg["strip_table_prefix"]) for e in unique]
    else:                                # the parser reads Effective*: copy the originals
        pre = "" if cfg["strip_table_prefix"] else "EPOEvents."
        for e in unique:
            for raw, eff in (("SourceUserName", "EffectiveSourceUserName"),
                             ("TargetUserName", "EffectiveTargetUserName")):
                if not is_empty_value(e.get(pre + raw)):
                    e[eff] = e[pre + raw]
    if as_bool(cfg.get("split_domain", True)):
        unique = [split_user_domains(e, cfg) for e in unique]
    if log.isEnabledFor(logging.DEBUG):
        log.debug("First row enriched:   %s", short(json.dumps(unique[0], ensure_ascii=False)))
    return unique


def write_events_file(out_dir: Path, cfg: dict, client: "EpoClient", events: List[dict],
                      suffix: str = "", extra_meta: Optional[dict] = None) -> Path:
    """Writes one page atomically as {"meta": {...}, "events": [...]} and returns the path."""
    id_key = "AutoID" if cfg["strip_table_prefix"] else "EPOEvents.AutoID"
    first, last = int(events[0][id_key]), int(events[-1][id_key])
    now = datetime.now(timezone.utc)
    fname = out_dir / f"epo_{cfg['mode']}_{first:012d}_{last:012d}_{now:%Y%m%dT%H%M%SZ}{suffix}.json"
    meta = {"source": client.url, "collector_version": __version__,
            "target_mode": cfg["mode"], "first_auto_id": first,
            "last_auto_id": last, "count": len(events), "fetched_at": now.isoformat()}
    meta.update(extra_meta or {})
    atomic_write_json(fname, {"meta": meta, "events": events})
    return fname


def parse_id_spec(spec: str) -> List[List[int]]:
    """'5' -> [[5,5]], '1-3' -> [[1,3]], '1-3,7,10-12' -> [[1,3],[7,7],[10,12]].
    Overlapping/adjacent ranges are merged. Raises ValueError for invalid input."""
    ranges = []
    for part in str(spec).replace(" ", "").split(","):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m:
            raise ValueError("invalid id {!r}: use ID, FROM-TO or a comma-separated list, "
                             "e.g. 15392277 or 1-3 or 1-3,7".format(part))
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if a < 1 or b < a:
            raise ValueError("invalid range {!r}: FROM must be >= 1 and <= TO".format(part))
        ranges.append([a, b])
    if not ranges:
        raise ValueError("no id given")
    ranges.sort()
    merged = [ranges[0]]
    for a, b in ranges[1:]:
        if a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def fetch_ids(cfg: dict, password: str, spec: str) -> int:
    """--fetch-id: fetches exactly the given AutoIDs into output_dir. The state file is NOT
    read or changed, so the normal incremental fetching is not affected."""
    ranges = parse_id_spec(spec)
    wanted = sum(b - a + 1 for a, b in ranges)
    out_dir = Path(cfg["output_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    log.info("Fetching AutoID %s (%d id%s) into %s - the state file is not changed",
             ", ".join(str(a) if a == b else "{}-{}".format(a, b) for a, b in ranges),
             wanted, "" if wanted == 1 else "s", out_dir)
    client = EpoClient(cfg, password)
    enricher = Enricher(cfg, client)
    id_key = "AutoID" if cfg["strip_table_prefix"] else "EPOEvents.AutoID"
    found = set()
    files = 0
    for start, end in ranges:
        cursor = start - 1
        while cursor < end:
            log.debug("--- Fetching AutoID > %d and <= %d", cursor, end)
            params = build_params(cfg, cursor, upper=end)
            top = int(re.search(r"\(top (\d+)\)", params["select"]).group(1))
            rows = client.query(params)
            events = prepare_events(rows, cfg, enricher, cursor, upper=end)
            if not events:
                break
            fname = write_events_file(out_dir, cfg, client, events, suffix="_fetchid",
                                      extra_meta={"fetch_id": spec})
            files += 1
            ids = [int(e[id_key]) for e in events]
            found.update(ids)
            log.info("AutoID %d-%d (%d events) -> %s", ids[0], ids[-1], len(events), fname.name)
            if ids[-1] <= cursor:
                log.error("Cursor did not advance, aborting.")
                break
            cursor = ids[-1]
            if len(rows) < top:              # short page = the range is done
                break
    missing = wanted - len(found)
    if missing:
        miss = []
        for a, b in ranges:
            for i in range(a, b + 1):
                if i not in found:
                    miss.append(i)
                    if len(miss) >= 20:
                        break
            if len(miss) >= 20:
                break
        log.warning("%d of %d AutoIDs not found in ePO (deleted, not yet existing, or filtered by "
                    "extra_where/mode): %s%s", missing, wanted, ", ".join(map(str, miss)),
                    " ..." if missing > len(miss) else "")
    log.info("Done: %d of %d events in %d files.", len(found), wanted, files)
    return len(found)


def parse_start_index(val: Any) -> Any:
    """start_index: a positive integer or "latest". Returns int or "latest"; raises ValueError."""
    if isinstance(val, str) and val.strip().lower() == "latest":
        return "latest"
    try:
        n = int(str(val).strip())
    except (TypeError, ValueError):
        raise ValueError("start_index must be a number (e.g. 1) or \"latest\" (got {!r})".format(val))
    if n < 1:
        raise ValueError("start_index must be >= 1 (got {})".format(n))
    return n


def get_latest_auto_id(cfg: dict, client: "EpoClient") -> Optional[dict]:
    """Newest event in ePO for the configured mode and extra_where:
    {"auto_id": int, "received": str, "detected": str} or None if the table is empty."""
    target = "EPExtendedEvent" if cfg["mode"] == "extended" else "EPOEvents"
    params = {
        "target": target,
        "select": "(select (top 1) EPOEvents.AutoID EPOEvents.ReceivedUTC EPOEvents.DetectedUTC)",
        "order": "(order (desc EPOEvents.AutoID))",
        ":output": "json",
    }
    if cfg["extra_where"]:
        params["where"] = "(where {})".format(cfg["extra_where"])
    rows = client.query(params)
    if not rows:
        return None
    r = rows[0]
    return {"auto_id": int(r.get("EPOEvents.AutoID")), "received": r.get("EPOEvents.ReceivedUTC"),
            "detected": r.get("EPOEvents.DetectedUTC")}


def fetch_latest_id(cfg: dict, password: str) -> bool:
    """--fetch-latest-id: prints the newest AutoID and how to start from it."""
    client = EpoClient(cfg, password)
    latest = get_latest_auto_id(cfg, client)
    if latest is None:
        print("No events found in ePO (target {}{}).".format(
            "EPExtendedEvent" if cfg["mode"] == "extended" else "EPOEvents",
            ", extra_where " + cfg["extra_where"] if cfg["extra_where"] else ""))
        return False
    print("Latest AutoID: {}".format(latest["auto_id"]))
    flog.info("Latest AutoID in ePO: %s (received %s)", latest["auto_id"], latest["received"])
    print("  received by ePO: {}".format(latest["received"]))
    print("  detected:        {}".format(latest["detected"]))
    state = load_state(Path(cfg["state_file"]))
    if "last_auto_id" in state:
        print("  state file:      last fetched AutoID {} -> approx. {} events not fetched yet".format(
            state["last_auto_id"], max(0, latest["auto_id"] - int(state["last_auto_id"]))))
    else:
        print("  state file:      none yet (first run starts from start_index = {})".format(cfg["start_index"]))
    print()
    print("To start from this event on the first run, set in the config file:")
    print('  "start_index": {},'.format(latest["auto_id"]))
    print('or let the script look it up itself on the first run:')
    print('  "start_index": "latest",')
    print("(start_index is only used while there is no state file; delete {} to start over.)".format(
        cfg["state_file"]))
    return True


def check_cleanup_pattern(pattern: Any) -> str:
    """The clean-up pattern must not match unread or half-written files. Raises ValueError."""
    p = str(pattern or "").strip()
    if not p or "/" in p or "\\" in p:
        raise ValueError("processed_cleanup_pattern must be a file name pattern such as "
                         "\"*.json.processed\" (got {!r})".format(pattern))
    for probe in ("epo_events_000000000001_000000000002_20260101T000000Z.json",
                  "epo_events_000000000001_000000000002_20260101T000000Z.json.part",
                  "epo_events_000000000001_000000000002_20260101T000000Z_fetchid.json"):
        if fnmatch.fnmatch(probe, p):
            raise ValueError("processed_cleanup_pattern {!r} would also delete files ArcSight has not "
                             "read yet ({}) - use e.g. \"*.json.processed\"".format(p, probe.rsplit("_", 1)[-1]))
    return p


def cleanup_processed(cfg: dict) -> int:
    """Deletes files in output_dir that match processed_cleanup_pattern and are older than
    processed_cleanup_minutes. Only files directly in output_dir, never directories.
    Returns the number of deleted files."""
    try:
        minutes = float(cfg.get("processed_cleanup_minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    if minutes <= 0:
        log.debug("Clean-up of processed files is off (processed_cleanup_minutes = 0)")
        return 0
    pattern = check_cleanup_pattern(cfg.get("processed_cleanup_pattern"))
    out_dir = Path(cfg["output_dir"])
    if not out_dir.is_dir():
        return 0
    limit = time.time() - minutes * 60
    deleted = kept = freed = 0
    for f in out_dir.iterdir():
        if not fnmatch.fnmatch(f.name, pattern):
            continue
        try:
            st = f.lstat()
            if not f.is_file() or f.is_symlink():
                continue
            if st.st_mtime >= limit:
                kept += 1
                continue
            f.unlink()
            deleted += 1
            freed += st.st_size
            log.debug("Deleted %s (%.0f min old)", f.name, (time.time() - st.st_mtime) / 60)
        except FileNotFoundError:
            continue                      # removed by someone else meanwhile
        except OSError as exc:
            log.warning("Could not delete %s: %s", f, exc)
    if deleted:
        log.info("Clean-up: deleted %d processed file(s) older than %g min from %s (%.1f MB), %d newer kept",
                 deleted, minutes, out_dir, freed / 1048576.0, kept)
    else:
        log.debug("Clean-up: no processed files older than %g min (%d newer)", minutes, kept)
    return deleted


def run(cfg: dict, password: str, start_override: Optional[int]) -> int:
    out_dir, state_path = Path(cfg["output_dir"]), Path(cfg["state_file"])
    out_dir.mkdir(parents=True, exist_ok=True)
    cleanup_processed(cfg)

    state = load_state(state_path)
    client = EpoClient(cfg, password)
    if start_override is not None:
        cursor = start_override - 1          # "from" (inclusive) -> gt (start-1)
        log.info("Start index set manually: AutoID >= %d", start_override)
    elif "last_auto_id" in state:
        cursor = int(state["last_auto_id"])
        log.info("Continuing after AutoID %d (last run %s)", cursor, state.get("last_run"))
    elif parse_start_index(cfg["start_index"]) == "latest":
        latest = get_latest_auto_id(cfg, client)
        if latest is None:
            cursor = 0
            log.info("No state, start_index=latest: ePO has no events yet, starting from AutoID >= 1")
        else:
            cursor = latest["auto_id"] - 1
            log.info("No state, start_index=latest: starting from the newest AutoID %d (received %s)",
                     latest["auto_id"], latest["received"])
    else:
        cursor = int(parse_start_index(cfg["start_index"])) - 1
        log.info("No state, starting from AutoID >= %d", cursor + 1)

    enricher = Enricher(cfg, client)
    id_key = "AutoID" if cfg["strip_table_prefix"] else "EPOEvents.AutoID"
    pages = total = 0

    log.debug("Output directory: %s, state file: %s, mode: %s, page_size: %s",
              out_dir.resolve(), state_path.resolve(), cfg["mode"], cfg["page_size"])
    while True:
        log.debug("--- Fetching page %d: AutoID > %d", pages + 1, cursor)
        rows = client.query(build_params(cfg, cursor))
        events = prepare_events(rows, cfg, enricher, cursor)
        if not events:
            log.info("No more events.")
            break
        fname = write_events_file(out_dir, cfg, client, events)
        first, last = int(events[0][id_key]), int(events[-1][id_key])
        now = datetime.now(timezone.utc)
        atomic_write_json(state_path, {"last_auto_id": last, "last_file": fname.name,
                                       "last_run": now.isoformat()})
        pages += 1
        total += len(events)
        log.info("Page %d: AutoID %d-%d (%d events) -> %s", pages, first, last, len(events), fname.name)

        if last <= cursor:
            log.error("Cursor did not advance, aborting.")
            break
        log.debug("State updated: last_auto_id=%d", last)
        cursor = last
        if len(rows) < int(cfg["page_size"]):   # short page = everything fetched
            log.debug("Page had %d < page_size %s rows -> everything fetched", len(rows), cfg["page_size"])
            break
        if cfg["max_pages"] and pages >= cfg["max_pages"]:
            log.info("max_pages=%d reached, the rest is fetched on the next run.", cfg["max_pages"])
            break

    log.info("Done: %d events in %d files. Last AutoID: %d", total, pages, cursor)
    return total


def check_connection(cfg: dict, password: str) -> bool:
    """Tests step by step: network/TLS -> login -> query permission -> enrichment. Fetches no
    events and writes no files. Returns True if everything works."""
    client = EpoClient(cfg, password)
    timeout = min(int(cfg["timeout"]), 30)
    ok = True

    def result(name: str, passed: bool, detail: str) -> None:
        print("  [{}] {:<22} {}".format("OK  " if passed else "FAIL", name, detail))
        (flog.info if passed else flog.error)("check-connection: %s %s: %s", "OK" if passed else "FAIL", name, detail)

    print("Checking connection to {} as '{}'".format(cfg["epo_url"], cfg["username"]))
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if proxy:
        print("  (NOTE: HTTPS_PROXY={} is set; add the ePO host to NO_PROXY if it should not go via the proxy)".format(proxy))

    # 1-2. Network, TLS and login via core.help (harmless command that requires login)
    try:
        resp = client.get(client.base + "core.help", {":output": "json"}, timeout)
    except requests.exceptions.SSLError as exc:
        result("TLS certificate", False, "{}".format(exc))
        print("      -> Set ca_cert to the path of the CA certificate (.pem) that signed the ePO cert, "
              "or verify_tls to false to test without verification.")
        return False
    except requests.ConnectionError as exc:
        result("Network", False, "{}".format(exc))
        print("      -> Check epo_url (host and port, normally 8443), DNS and firewall.")
        return False
    except requests.Timeout:
        result("Network", False, "Timeout after {}s".format(timeout))
        return False
    except requests.exceptions.RequestException as exc:   # InvalidSchema, InvalidURL, ...
        result("URL", False, "{}".format(exc))
        print("      -> Check epo_url in the config, e.g. \"https://epo01.example.local:8443\".")
        return False
    result("Network + TLS", True, "HTTP {} from {}".format(resp.status_code, client.base))

    if resp.status_code == 401:
        result("Login", False, "401 Unauthorized - wrong user/password, or the account lacks API access")
        return False
    if resp.status_code != 200 or not resp.text.strip().startswith("OK:"):
        result("Login", False, "HTTP {}: {}".format(resp.status_code, resp.text.strip()[:200]))
        return False
    result("Login", True, "Basic auth accepted")

    # 3. Permission to run queries: latest event in each table
    targets = [("EPOEvents", "EPOEvents")]
    if cfg["mode"] == "extended":
        targets.append(("EPExtendedEvent", "EPExtendedEvent"))
    latest = None
    for target, label in targets:
        params = {
            "target": target,
            "select": "(select (top 1) EPOEvents.AutoID EPOEvents.ReceivedUTC)",
            "order": "(order (desc EPOEvents.AutoID))",
            ":output": "json",
        }
        try:
            resp = client.get(client.url, params, timeout)
            rows = EpoClient._parse(resp.text)
        except Exception as exc:  # noqa: BLE001
            result("Query " + label, False, str(exc)[:300])
            print("      -> The account needs permission to run queries against Threat Events in ePO.")
            ok = False
            continue
        if rows:
            auto_id = rows[0].get("EPOEvents.AutoID")
            result("Query " + label, True, "Latest AutoID {} (received {})".format(
                auto_id, rows[0].get("EPOEvents.ReceivedUTC")))
            if target == "EPOEvents":
                latest = int(auto_id)
        else:
            result("Query " + label, True, "Permission OK, but the table is empty")

    # 4. Enrichment (ePO server, system properties, event descriptions)
    enricher = Enricher(cfg, client)
    enricher.load()
    result("ePO server fields", bool(enricher.static), enricher.status.get("server", ""))
    for key, label in (("systems", "System properties"), ("event_names", "Event descriptions")):
        st = enricher.status.get(key, "")
        result(label, not st.startswith("FAILED"), st)
    if enricher.status.get("systems", "").startswith("FAILED") or \
            enricher.status.get("event_names", "").startswith("FAILED"):
        print("      -> Enrichment is optional: fetching still works, but those fields stay empty.")
        print("         Check table/column names with: --describe EPOComputerProperties")

    # Status of the incremental fetch
    state = load_state(Path(cfg["state_file"]))
    if latest is not None:
        if "last_auto_id" in state:
            print("  State: last fetched AutoID {} -> approx. {} new events waiting".format(
                state["last_auto_id"], max(0, latest - int(state["last_auto_id"]))))
        else:
            if parse_start_index(cfg["start_index"]) == "latest":
                print("  State: no previous fetch; the first run starts from the newest AutoID {} "
                      "(start_index = latest)".format(latest))
            else:
                print("  State: no previous fetch; the first run starts from AutoID {} "
                      "(start_index or --start-index). Newest is {}, see --fetch-latest-id".format(
                          cfg["start_index"], latest))
    print("Result: " + ("the connection works." if ok else "the connection has problems, see above."))
    (flog.info if ok else flog.error)("check-connection: %s", "the connection works" if ok else "problems found")
    return ok


def describe_table(cfg: dict, password: str, table: str) -> None:
    """--describe: shows columns and related tables of an ePO table (core.listTables)."""
    client = EpoClient(cfg, password)
    params = {"table": table} if table and table != "*" else {}
    resp = client.get(client.base + "core.listTables", params, min(int(cfg["timeout"]), 60))
    print(resp.text.strip())


PLACEHOLDER = "CHANGE-ME"


def basic_config_template() -> Dict[str, Any]:
    """Basic config written by --create-config-file. Keys starting with _ are comments.
    Fields marked REQUIRED must be filled in; the rest are optional with sensible defaults."""
    d = DEFAULT_CONFIG
    return {
        "_info": "Basic config for epo_fetch_events.py {}. Fields marked REQUIRED must be filled in, "
                 "OPTIONAL fields can be left as they are. Keys starting with _ are comments. "
                 "All settings: see epo_config.example.json or --help.".format(__version__),

        "_epo_url": "REQUIRED - address of the ePO server incl. https:// and port, e.g. "
                    "https://epo01.example.local:8443",
        "epo_url": "https://{}:8443".format(PLACEHOLDER),

        "_username": "REQUIRED - ePO account with permission to run queries against Threat Events. "
                     "Domain account: DOMAIN\\user",
        "username": "",

        "_password_b64": "REQUIRED (unless the password_env variable is set) - base64-encoded password, "
                         "create with: ./epo_fetch_events.py --encode-password",
        "password_b64": "",

        "_password_env": "OPTIONAL - environment variable read before password_b64. Empty = not used",
        "password_env": d["password_env"],

        "_verify_tls": "OPTIONAL - true = verify the ePO TLS certificate (recommended), false = do not verify",
        "verify_tls": d["verify_tls"],

        "_ca_cert": "OPTIONAL - CA certificate (.pem) that signed the ePO cert. Empty = system CA store",
        "ca_cert": d["ca_cert"],

        "_start_index": "OPTIONAL - first AutoID fetched on the very first run (no state file yet). "
                        "A number, or \"latest\" = start from the newest event in ePO "
                        "(see --fetch-latest-id)",
        "start_index": d["start_index"],

        "_output_dir": "OPTIONAL - directory for the JSON files read by the ArcSight Folder Follower",
        "output_dir": d["output_dir"],

        "_state_file": "OPTIONAL - file where the last fetched AutoID is stored",
        "state_file": d["state_file"],

        "_mode": "OPTIONAL - events = all threat events, extended = also hashes/paths/rules (fewer events)",
        "mode": d["mode"],

        "_page_size": "OPTIONAL - number of events per call/file",
        "page_size": d["page_size"],

        "_processed_cleanup_minutes": "OPTIONAL - delete *.json.processed files (read by ArcSight) in "
                                      "output_dir older than this many minutes. 0 = never",
        "processed_cleanup_minutes": d["processed_cleanup_minutes"],

        "_log_level": "OPTIONAL - level in the log file epo_fetch_events.log next to the script: "
                      "DEBUG, INFO, WARNING or ERROR",
        "log_level": d["log_level"],

        "_log_max_mb": "OPTIONAL - rotate the log file when it is larger than this many MB",
        "log_max_mb": d["log_max_mb"],

        "_log_backups": "OPTIONAL - rotated generations to keep (.1, .2 ...); the oldest is deleted",
        "log_backups": d["log_backups"],
    }


def create_config_file(target: str, force: bool) -> None:
    """--create-config-file: writes basic_config_template() to target (chmod 600).
    An existing file is never overwritten without confirmation (or --force)."""
    path = cli_path(target)
    if path.exists():
        if path.is_dir():
            print("ERROR: {} is a directory. Give a file name, e.g. {}/epo_config.json".format(path, path),
                  file=sys.stderr)
            sys.exit(2)
        print("WARNING: {} already exists ({} bytes, modified {}).".format(
            path, path.stat().st_size,
            datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")), file=sys.stderr)
        if force:
            print("--force given: overwriting.", file=sys.stderr)
        elif sys.stdin.isatty():
            answer = input("Overwrite it? The current content is lost. [y/N]: ").strip().lower()
            if answer not in ("y", "yes", "j", "ja"):
                print("Nothing written.", file=sys.stderr)
                sys.exit(1)
        else:
            print("Nothing written. Use --force to overwrite, or give another file name.", file=sys.stderr)
            sys.exit(1)

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    fd = os.open(str(tmp), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(basic_config_template(), fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(str(tmp), str(path))
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass

    print("Created {} (permissions 600).".format(path))
    print("Fill in the REQUIRED fields:")
    print("  epo_url       https://<your-epo-server>:8443")
    print("  username      ePO account")
    print("  password_b64  value from: {} --encode-password".format(Path(sys.argv[0]).name))
    print("Then test with: {} --config {} --check-connection".format(Path(sys.argv[0]).name, path))


def validate_required(cfg: Dict[str, Any]) -> None:
    """Stops with a clear error if a REQUIRED field is missing or still has the placeholder."""
    problems = []
    if not str(cfg.get("epo_url") or "").strip() or PLACEHOLDER in str(cfg.get("epo_url")):
        problems.append("epo_url is not set (e.g. https://epo01.example.local:8443)")
    if not str(cfg.get("username") or "").strip() or PLACEHOLDER in str(cfg.get("username")):
        problems.append("username is not set")
    if problems:
        src = cfg.get("_config_path") or "the config"
        for p in problems:
            log.error("REQUIRED field missing in %s: %s", src, p)
        sys.exit(2)


def log_settings(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Validates the log settings: {"path", "level", "max_bytes", "backups"}. Raises ValueError."""
    raw_path = str(cfg.get("log_file") or "").strip()
    path = Path(script_path(raw_path)) if raw_path else SCRIPT_DIR / LOG_FILE_NAME
    level = str(cfg.get("log_level") or "INFO").strip().upper()
    if level == "WARN":
        level = "WARNING"
    if level not in LOG_LEVELS:
        raise ValueError("log_level must be one of {} (got {!r})".format(", ".join(LOG_LEVELS), cfg.get("log_level")))
    try:
        max_mb = float(str(cfg.get("log_max_mb")).strip())
    except (TypeError, ValueError):
        raise ValueError("log_max_mb must be a number of megabytes (got {!r})".format(cfg.get("log_max_mb")))
    if not 1 <= max_mb <= 100000:
        raise ValueError("log_max_mb must be between 1 and 100000 (got {})".format(cfg.get("log_max_mb")))
    try:
        backups = int(str(cfg.get("log_backups")).strip())
    except (TypeError, ValueError):
        raise ValueError("log_backups must be a whole number (got {!r})".format(cfg.get("log_backups")))
    if not 1 <= backups <= 99:
        raise ValueError("log_backups must be between 1 and 99 (got {})".format(backups))
    return {"path": path, "level": level, "max_bytes": int(max_mb * 1024 * 1024), "backups": backups}


def setup_file_logging(cfg: Dict[str, Any], debug: bool,
                       buffer: Optional[logging.handlers.MemoryHandler],
                       start_msg: str = "") -> Optional[logging.Handler]:
    """Adds a RotatingFileHandler (rotates at max_bytes, keeps .1 ... .N, deletes the oldest).
    Messages buffered before the config was read are written first. If the file cannot be
    opened, a warning is shown and the script continues without a log file."""
    root = logging.getLogger()
    try:
        st = log_settings(cfg)
    except ValueError as exc:
        if buffer:
            root.removeHandler(buffer)
            buffer.close()
        log.error("Config: %s", exc)
        sys.exit(2)
    level = logging.DEBUG if debug else getattr(logging, st["level"])
    try:
        st["path"].parent.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            str(st["path"]), maxBytes=st["max_bytes"], backupCount=st["backups"], encoding="utf-8")
    except OSError as exc:
        if buffer:
            root.removeHandler(buffer)
            buffer.close()
        log.warning("Cannot write the log file %s (%s) - continuing without a log file", st["path"], exc)
        return None
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-7s [%(process)d] %(message)s" if level > logging.DEBUG else
        "%(asctime)s %(levelname)-7s [%(process)d] [%(funcName)s] %(message)s"))
    root.addHandler(handler)
    root.setLevel(min(root.level, level))
    flog.addHandler(handler)
    flog.setLevel(logging.DEBUG)
    if start_msg:
        flog.info(start_msg)
    if buffer:
        # MemoryHandler.flush() bypasses the target's level, so filter the buffer first
        buffer.buffer = [r for r in buffer.buffer if r.levelno >= level]
        buffer.setTarget(handler)
        buffer.flush()
        root.removeHandler(buffer)
        buffer.close()
    log.debug("Log file %s (level %s, rotate at %d MB, %d backup(s))", st["path"],
              logging.getLevelName(level), st["max_bytes"] // (1024 * 1024), st["backups"])
    return handler


def verify_config_file(target: Optional[str]) -> bool:
    """--verify-config-file: checks a config file without connecting to ePO.
    Prints [OK]/[WARN]/[ERROR] per check and returns True when there are no errors."""
    counts = {"OK": 0, "WARN": 0, "ERROR": 0}

    def say(level: str, key: str, msg: str) -> None:
        counts[level] += 1
        print("  [{:<5}] {:<22} {}".format(level, key, msg))

    # --- which file
    path = find_config_file(target)
    if path is None:
        print("No config file found in {} ({}). Give the file: --verify-config-file FILE".format(
            SCRIPT_DIR, ", ".join(CONFIG_CANDIDATES)))
        return False
    print("Verifying config file {}".format(path))

    # --- file and JSON syntax
    if not path.exists():
        say("ERROR", "file", "does not exist")
        return False
    if not path.is_file():
        say("ERROR", "file", "is not a regular file")
        return False
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        say("ERROR", "file", "cannot be read: {}".format(exc))
        return False
    try:
        raw = json.loads(text)
    except ValueError as exc:
        lineno, colno = getattr(exc, "lineno", None), getattr(exc, "colno", None)
        say("ERROR", "JSON syntax", str(exc))
        if lineno:
            line = text.splitlines()[lineno - 1] if lineno <= len(text.splitlines()) else ""
            print("           line {}: {}".format(lineno, line))
            print("           {}^".format(" " * (len("line {}: ".format(lineno)) + (colno or 1) - 1)))
            if "\\" in line:
                print("           Hint: backslashes must be doubled in JSON, e.g. \"DOMAIN\\\\user\"")
        _verify_summary(counts)
        return False
    if not isinstance(raw, dict):
        say("ERROR", "JSON syntax", "the file must contain a JSON object { ... }")
        _verify_summary(counts)
        return False
    say("OK", "JSON syntax", "valid JSON object")

    # --- permissions
    if os.name == "posix":
        mode = path.stat().st_mode & 0o777
        has_pw = bool(raw.get("password_b64") or raw.get("password"))
        if mode & 0o077 and has_pw:
            say("WARN", "permissions", "{:o} - contains a password but is readable by others, "
                "run: chmod 600 {}".format(mode, path))
        else:
            say("OK", "permissions", "{:o}".format(mode))

    # --- unknown keys (typos)
    cfg_keys = {k: v for k, v in raw.items() if not k.startswith("_")}
    for key in sorted(set(cfg_keys) - set(DEFAULT_CONFIG)):
        close = difflib.get_close_matches(key, list(DEFAULT_CONFIG), n=1, cutoff=0.6)
        say("WARN", key, "unknown key, ignored" + (" - did you mean \"{}\"?".format(close[0]) if close else ""))
    cfg = dict(DEFAULT_CONFIG)
    cfg.update({k: v for k, v in cfg_keys.items() if k in DEFAULT_CONFIG})
    resolve_config_paths(cfg)
    say("OK", "base directory", "{} (relative paths in the config are relative to it)".format(SCRIPT_DIR))

    def given(key: str) -> bool:
        return key in cfg_keys

    # --- REQUIRED: epo_url
    url = str(cfg_keys.get("epo_url") or "").strip()
    if not url:
        say("ERROR", "epo_url", "REQUIRED - missing or empty")
    elif PLACEHOLDER in url:
        say("ERROR", "epo_url", "REQUIRED - still the placeholder {!r}".format(url))
    else:
        fixed = url if "://" in url else "https://" + url
        parts = urllib.parse.urlparse(fixed)
        try:
            port = parts.port
        except ValueError:
            port = -1
        if parts.scheme not in ("http", "https"):
            say("ERROR", "epo_url", "must start with https:// (got {!r})".format(url))
        elif not parts.hostname:
            say("ERROR", "epo_url", "has no host name (got {!r})".format(url))
        elif port == -1:
            say("ERROR", "epo_url", "invalid port (got {!r})".format(url))
        elif "://" not in url:
            say("WARN", "epo_url", "no scheme, https:// is added automatically -> {}".format(fixed))
        elif parts.scheme == "http":
            say("WARN", "epo_url", "uses http:// - the password is sent unencrypted, use https://")
        else:
            say("OK", "epo_url", url)
        if parts.path.strip("/") and parts.scheme in ("http", "https"):
            say("WARN", "epo_url", "contains a path ({}) - normally only https://host:port".format(parts.path))

    # --- REQUIRED: username
    user = str(cfg_keys.get("username") or "").strip()
    if not user:
        say("ERROR", "username", "REQUIRED - missing or empty")
    elif PLACEHOLDER in user:
        say("ERROR", "username", "REQUIRED - still the placeholder")
    else:
        say("OK", "username", user)

    # --- REQUIRED: password (one of the sources)
    env_name = str(cfg.get("password_env") or "")
    pw_ok = pw_bad = False
    if env_name and os.environ.get(env_name):
        say("OK", "password_env", "${} is set in this environment (used first)".format(env_name))
        pw_ok = True
    elif env_name:
        say("OK", "password_env", "${} is not set here - password_b64 is used".format(env_name))
    if cfg_keys.get("password_b64"):
        try:
            pw = decode_password(cfg_keys["password_b64"])
            if pw:
                say("OK", "password_b64", "valid base64 ({} characters decoded)".format(len(pw)))
                pw_ok = True
            else:
                say("ERROR", "password_b64", "decodes to an empty password")
        except ValueError:
            say("ERROR", "password_b64", "not valid base64 - create it with --encode-password")
            pw_bad = True
    if cfg_keys.get("password"):
        say("WARN", "password", "plain-text password - switch to password_b64 (--encode-password)")
        pw_ok = True
    if not pw_ok and not pw_bad:
        say("ERROR", "password_b64", "REQUIRED - no password configured (password_b64 empty and ${} "
            "not set). Without a terminal the script cannot ask for it".format(env_name or "<password_env>"))

    # --- TLS
    try:
        verify = as_bool(cfg["verify_tls"]) if not (
            isinstance(cfg["verify_tls"], str) and ("/" in cfg["verify_tls"] or "\\" in cfg["verify_tls"])) else True
        ca = str(cfg.get("ca_cert") or "").strip()
        if isinstance(cfg["verify_tls"], str) and ("/" in cfg["verify_tls"] or "\\" in cfg["verify_tls"]):
            ca = cfg["verify_tls"]
            say("WARN", "verify_tls", "contains a path (old format) - move it to ca_cert and set verify_tls to true")
        if not verify:
            say("WARN", "verify_tls", "false - the ePO certificate is NOT verified (testing only)")
        else:
            say("OK", "verify_tls", "true")
        if ca:
            if not verify:
                say("OK", "ca_cert", "{} (not used while verify_tls is false)".format(ca))
            elif not Path(ca).is_file():
                say("ERROR", "ca_cert", "file does not exist: {}".format(ca))
            else:
                head = Path(ca).read_text(encoding="utf-8", errors="replace")[:4096]
                if "BEGIN CERTIFICATE" in head:
                    say("OK", "ca_cert", ca)
                else:
                    say("WARN", "ca_cert", "{} does not look like a PEM certificate (no BEGIN CERTIFICATE)".format(ca))
        elif verify:
            say("OK", "ca_cert", "empty - the system CA store is used")
    except ValueError as exc:
        say("ERROR", "verify_tls", str(exc))

    # --- fetching
    try:
        si = parse_start_index(cfg["start_index"])
        say("OK", "start_index", "latest (newest AutoID in ePO)" if si == "latest" else str(si))
    except ValueError as exc:
        say("ERROR", "start_index", str(exc))
    if cfg["mode"] in ("events", "extended"):
        say("OK", "mode", cfg["mode"])
    else:
        say("ERROR", "mode", "must be \"events\" or \"extended\" (got {!r})".format(cfg["mode"]))

    def int_check(key: str, low: int, high: Optional[int] = None, warn_above: Optional[int] = None) -> None:
        val = cfg[key]
        if isinstance(val, bool) or not isinstance(val, int):
            try:
                val = int(str(val).strip())
                say("WARN", key, "is a string ({!r}), write it as a number without quotes".format(cfg[key]))
            except ValueError:
                say("ERROR", key, "must be a whole number (got {!r})".format(cfg[key]))
                return
        if val < low or (high is not None and val > high):
            say("ERROR", key, "must be between {} and {} (got {})".format(low, high if high else "...", val))
        elif warn_above is not None and val > warn_above:
            say("WARN", key, "{} is large - responses from ePO may be slow or time out".format(val))
        elif given(key):
            say("OK", key, str(val))

    int_check("page_size", 1, 100000, warn_above=10000)
    int_check("timeout", 1, 3600)
    int_check("max_retries", 1, 100)
    int_check("max_pages", 0)
    int_check("lock_stale_seconds", 60)

    if cfg["extra_where"]:
        ew = str(cfg["extra_where"]).strip()
        if ew.count("(") != ew.count(")"):
            say("ERROR", "extra_where", "unbalanced parentheses: {}".format(ew))
        elif not (ew.startswith("(") and ew.endswith(")")):
            say("ERROR", "extra_where", "must be an ePO expression in parentheses, e.g. (eq EPOEvents.TenantId 1)")
        else:
            say("OK", "extra_where", ew)

    try:
        if as_bool(cfg["omit_empty_values"]):
            if given("omit_empty_values"):
                say("OK", "omit_empty_values", "true")
        else:
            say("WARN", "omit_empty_values", "false - null values are written and ArcSight logs parse "
                "errors for typed tokens (IPAddress, Integer, MacAddress)")
    except ValueError as exc:
        say("ERROR", "omit_empty_values", str(exc))
    try:
        if as_bool(cfg["strip_table_prefix"]):
            say("OK", "strip_table_prefix", "true")
        else:
            say("WARN", "strip_table_prefix", "false - the ArcSight parser expects true (fields without "
                "the EPOEvents. prefix)")
    except ValueError as exc:
        say("ERROR", "strip_table_prefix", str(exc))

    # --- directories and files
    def dir_check(key: str, directory: Path, create_ok: bool = True) -> None:
        if directory.is_dir():
            if os.access(str(directory), os.W_OK):
                say("OK", key, "{} (exists, writable)".format(directory))
            else:
                say("ERROR", key, "{} exists but is not writable for this user".format(directory))
            return
        if directory.exists():
            say("ERROR", key, "{} exists but is not a directory".format(directory))
            return
        parent = directory.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        if create_ok and os.access(str(parent), os.W_OK):
            say("OK", key, "{} (does not exist yet, will be created)".format(directory))
        else:
            say("ERROR", key, "{} does not exist and cannot be created ({} not writable)".format(directory, parent))

    dir_check("output_dir", Path(str(cfg["output_dir"])))
    state_path = Path(str(cfg["state_file"]))
    dir_check("state_file", state_path.parent)
    if state_path.is_file():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            if "last_auto_id" in st:
                say("OK", "state_file", "{} - last fetched AutoID {} (start_index is not used)".format(
                    state_path, st["last_auto_id"]))
            else:
                say("WARN", "state_file", "{} has no last_auto_id".format(state_path))
        except ValueError as exc:
            say("ERROR", "state_file", "{} is not valid JSON ({}) - the next run fails".format(state_path, exc))
    lock = lock_path(cfg)
    if not lock.parent.is_dir() or not os.access(str(lock.parent), os.W_OK):
        say("ERROR", "lock file", "{} cannot be created ({} is not writable)".format(lock, lock.parent))
    elif given("lock_file"):
        say("OK", "lock_file", str(lock))
    if lock.exists():
        age = int(time.time() - lock.stat().st_mtime)
        say("WARN", "lock file", "{} exists ({} s old) - a run is in progress or was killed".format(lock, age))

    # --- user names
    for key in ("normalize_users", "use_logged_on_user", "split_domain"):
        try:
            as_bool(cfg[key])
            if given(key):
                say("OK", key, str(cfg[key]).lower())
        except ValueError as exc:
            say("ERROR", key, str(exc))
    try:
        pats = compile_user_patterns(cfg["system_user_patterns"])
        if given("system_user_patterns"):
            say("OK", "system_user_patterns", "{} pattern(s)".format(len(pats)))
    except ValueError as exc:
        say("ERROR", "system_user_patterns", str(exc))
    order = cfg.get("user_lookup_order")
    allowed = ("TargetHostName", "TargetIPV4", "AnalyzerHostName", "AgentGUID")
    if not isinstance(order, list) or not order or any(o not in allowed for o in order):
        say("ERROR", "user_lookup_order", "must be a list with one or more of {} (got {!r})".format(
            ", ".join(allowed), order))
    elif given("user_lookup_order"):
        say("OK", "user_lookup_order", ", ".join(order))

    # --- product names
    pn = cfg.get("product_names")
    if not isinstance(pn, dict) or not all(isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
                                           for k, v in pn.items()):
        say("ERROR", "product_names", "must be an object {\"PRODUCT_CODE_PREFIX\": \"Product name\", ...}")
    elif given("product_names"):
        say("OK", "product_names", "{} product code(s)".format(len(pn)))

    # --- clean-up of processed files
    try:
        mins = float(cfg["processed_cleanup_minutes"])
        if mins < 0:
            raise ValueError
        pat = check_cleanup_pattern(cfg["processed_cleanup_pattern"])
        say("OK", "processed clean-up", "off" if mins == 0 else
            "{} older than {:g} min in output_dir".format(pat, mins))
    except (TypeError, ValueError) as exc:
        say("ERROR", "processed clean-up", str(exc) if str(exc) else
            "processed_cleanup_minutes must be a number >= 0 (got {!r})".format(cfg["processed_cleanup_minutes"]))

    # --- log file
    try:
        lst = log_settings(cfg)
        say("OK", "log_level", lst["level"])
        if given("log_max_mb") or given("log_backups"):
            say("OK", "log rotation", "at {} MB, {} generation(s)".format(cfg["log_max_mb"], lst["backups"]))
        lp = lst["path"]
        if lp.is_file():
            if os.access(str(lp), os.W_OK):
                say("OK", "log_file", "{} (exists, writable)".format(lp))
            else:
                say("ERROR", "log_file", "{} exists but is not writable for this user".format(lp))
        elif lp.parent.is_dir() and os.access(str(lp.parent), os.W_OK):
            say("OK", "log_file", "{} (will be created)".format(lp))
        else:
            say("WARN", "log_file", "{} cannot be created - the script runs without a log file".format(lp))
    except ValueError as exc:
        say("ERROR", "log settings", str(exc))

    # --- enrichment
    for key in ("enrich_systems", "enrich_event_names"):
        try:
            as_bool(cfg[key])
            if given(key):
                say("OK", key, str(cfg[key]).lower())
        except ValueError as exc:
            say("ERROR", key, str(exc))
    cols = cfg["system_columns"]
    if not isinstance(cols, list) or not all(isinstance(c, str) and c.strip() for c in cols):
        say("ERROR", "system_columns", "must be a list of column names, e.g. [\"SystemSerialNumber\"]")
    elif given("system_columns"):
        say("OK", "system_columns", ", ".join(cols) if cols else "(empty - no system properties)")
    lang = str(cfg["event_desc_language"])
    if not re.fullmatch(r"[0-9A-Fa-f]{4}", lang):
        say("ERROR", "event_desc_language", "must be a 4-digit language code like \"0409\" (got {!r})".format(lang))
    elif given("event_desc_language"):
        say("OK", "event_desc_language", lang)
    sip = str(cfg.get("server_ip_address") or "").strip()
    if sip:
        try:
            ipaddress.ip_address(sip)
            say("OK", "server_ip_address", sip)
        except ValueError:
            say("ERROR", "server_ip_address", "not a valid IP address: {!r}".format(sip))
    port = str(cfg.get("load_balance_http_port") or "").strip()
    if port:
        if port.isdigit() and 1 <= int(port) <= 65535:
            say("OK", "load_balance_http_port", port)
        else:
            say("ERROR", "load_balance_http_port", "must be a port number 1-65535 (got {!r})".format(port))

    _verify_summary(counts)
    return counts["ERROR"] == 0


def _verify_summary(counts: Dict[str, int]) -> None:
    if counts["ERROR"]:
        print("Result: {} error(s), {} warning(s) - fix the errors before running.".format(
            counts["ERROR"], counts["WARN"]))
    elif counts["WARN"]:
        print("Result: the config is valid, {} warning(s). Test the connection with --check-connection.".format(
            counts["WARN"]))
    else:
        print("Result: the config is valid. Test the connection with --check-connection.")


CONFIG_CANDIDATES = ["epo_config.json", "epo_config.example.json", "config.example.json"]


def load_config(explicit: Optional[str]) -> Dict[str, Any]:
    """Starts from DEFAULT_CONFIG and applies the values from the config file.
    Without --config, CONFIG_CANDIDATES are searched (in order) in the script directory
    and the current directory. If none is found, the defaults in the script are used.
    Keys missing from the file get their default value."""
    cfg = dict(DEFAULT_CONFIG)
    path = find_config_file(explicit)
    if explicit and not path.is_file():
        log.error("The config file %s does not exist (also looked in %s).", explicit, SCRIPT_DIR)
        sys.exit(2)

    if path is None:
        log.warning("No config file found in %s (%s), using the defaults in the script.",
                    SCRIPT_DIR, ", ".join(CONFIG_CANDIDATES))
        return resolve_config_paths(cfg)

    with open(str(path), encoding="utf-8") as fh:
        text = fh.read()
    try:
        user_cfg = json.loads(text)
    except ValueError as exc:
        lineno = getattr(exc, "lineno", None)
        log.error("Invalid JSON in %s: %s", path, exc)
        if lineno:
            line = text.splitlines()[lineno - 1]
            log.error("  line %d: %s", lineno, line)
            log.error("  %s^", " " * (len("line %d: " % lineno) + getattr(exc, "colno", 1) - 1))
            if "\\" in line:
                log.error("  Hint: backslashes must be doubled in JSON, e.g. \"DOMAIN\\\\user\" "
                          "or \"C:\\\\ArcSight\\\\ca.pem\" (or use / in paths).")
        sys.exit(2)
    if not isinstance(user_cfg, dict):
        log.error("%s must contain a JSON object { ... }", path)
        sys.exit(2)
    # Keys starting with "_" are comments and are silently ignored
    user_cfg = {k: v for k, v in user_cfg.items() if not k.startswith("_")}
    unknown = sorted(set(user_cfg) - set(DEFAULT_CONFIG))
    if unknown:
        log.warning("Unknown keys in %s are ignored: %s", path, ", ".join(unknown))
    cfg.update({k: v for k, v in user_cfg.items() if k in DEFAULT_CONFIG})
    log.info("Read config from %s", path)
    log.debug("Values from the file: %s", masked(user_cfg))
    cfg["_config_path"] = str(path)
    resolve_config_paths(cfg)
    if (user_cfg.get("password") or user_cfg.get("password_b64")) and os.name == "posix":
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            log.warning("%s contains a password but is readable by others (permissions %o). "
                        "Run: chmod 600 %s", path, mode, path)
    return cfg


def encode_password(plain: str) -> str:
    return base64.b64encode(plain.encode("utf-8")).decode("ascii")


def decode_password(encoded: str) -> str:
    try:
        return base64.b64decode("".join(str(encoded).split()), validate=True).decode("utf-8")
    except (binascii.Error, ValueError) as exc:
        raise ValueError("password_b64 is not valid base64 ({}). Create the string with "
                         "--encode-password".format(exc))


def encode_password_interactive() -> None:
    """--encode-password: prompts for the password (twice) and prints the config line."""
    if sys.stdin.isatty():
        pw1 = getpass.getpass("Password to encode: ")
        pw2 = getpass.getpass("Repeat the password: ")
        if pw1 != pw2:
            print("The passwords do not match.", file=sys.stderr)
            sys.exit(2)
    else:  # e.g. echo -n 'secret' | ./epo_fetch_events.py --encode-password
        pw1 = sys.stdin.readline().rstrip("\r\n")
    if not pw1:
        print("Empty password.", file=sys.stderr)
        sys.exit(2)
    print('Add this line to the config file:\n\n  "password_b64": "{}",\n'.format(encode_password(pw1)))
    print("Protect the file: chmod 600 <config file>   (base64 is encoding, not encryption)")


def get_password(cfg: dict) -> str:
    """Environment variable -> config file "password_b64" -> ("password") -> interactive prompt."""
    env_name = cfg.get("password_env") or ""
    src = cfg.get("_config_path", "")
    if env_name and os.environ.get(env_name):
        log.info("Using password from environment variable %s", env_name)
        return os.environ[env_name]
    if cfg.get("password_b64"):
        try:
            pw = decode_password(cfg["password_b64"])
        except ValueError as exc:
            log.error("%s: %s", src, exc)
            sys.exit(2)
        log.info("Using password (password_b64) from config file %s", src)
        return pw
    if cfg.get("password"):
        log.warning("%s has the password in plain text (password). Switch to password_b64, "
                    "create the string with --encode-password", src)
        return str(cfg["password"])
    if sys.stdin.isatty():
        return getpass.getpass("Password for {}@ePO: ".format(cfg["username"]))
    log.error("Password missing: set \"password_b64\" in the config file (create with --encode-password) "
              "or set the environment variable %s", env_name)
    sys.exit(2)


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Incrementally fetches Trellix ePO threat events into JSON files. "
                    "Version {}".format(__version__),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Password (in this order):
  1. the environment variable in password_env (default EPO_PASSWORD)
  2. "password_b64" in the config file (base64 encoded)
  3. prompt in the terminal

Create the string for "password_b64":
  %(prog)s --encode-password
      prompts for the password and prints the config line (recommended)
  echo -n 'MyPassword' | base64
      Linux, do not forget -n (otherwise a newline is encoded as well)
  python3 -c "import base64,getpass; print(base64.b64encode(getpass.getpass().encode()).decode())"

Add it to the config file, e.g.:
  "password_b64": "TXlQYXNzd29yZA==",

NOTE: base64 only hides the password from casual view - protect the file with chmod 600.""")
    ap.add_argument("--version", action="version",
                    version="%(prog)s {} ({})".format(__version__, __author__))
    ap.add_argument("--config", help="JSON config file (relative to the current directory, otherwise the "
                    "script's directory). Without it, " + ", ".join(CONFIG_CANDIDATES)
                    + " is searched in the script's directory")
    ap.add_argument("--start-index", type=int, help="Fetch from this AutoID (inclusive, ignores the state)")
    ap.add_argument("--fetch-id", metavar="ID",
                    help="Fetch exactly these AutoIDs and exit: one id (15392277), a range (1-3) or a "
                         "comma-separated list (1-3,7). Written to output_dir like normal files; "
                         "the state file is not changed")
    ap.add_argument("--fetch-latest-id", action="store_true",
                    help="Show the newest AutoID in ePO and how to set start_index to it, then exit")
    ap.add_argument("--output-dir", metavar="DIR",
                    help="Write the JSON files to DIR instead of output_dir in the config (this run only)")
    ap.add_argument("--check-connection", action="store_true",
                    help="Only test network, TLS, login, query permission and enrichment against ePO "
                         "(fetches no events, writes no files). Exit 0 = OK, 1 = error")
    ap.add_argument("--describe", metavar="TABLE",
                    help="Show columns and related tables of an ePO table, e.g. EPOEvents "
                         "or EPOComputerProperties (* = all tables)")
    ap.add_argument("--verify-config-file", nargs="?", const="", metavar="FILE",
                    help="Check a config file without connecting to ePO: JSON syntax, REQUIRED fields, "
                         "values, files/directories and permissions. Without FILE: --config or the "
                         "default search. Exit 0 = valid, 1 = errors")
    ap.add_argument("--create-config-file", nargs="?", const=str(SCRIPT_DIR / "epo_config.json"), metavar="FILE",
                    help="Create a basic config file with the REQUIRED fields marked and exit "
                         "(default file: epo_config.json in the script's directory). Warns and asks "
                         "before overwriting an existing file")
    ap.add_argument("--force", action="store_true",
                    help="With --create-config-file: overwrite an existing file without asking")
    ap.add_argument("--encode-password", action="store_true",
                    help="Create the base64 string for password_b64 in the config file and exit")
    ap.add_argument("--debug", "-v", "--verbose", dest="debug", action="store_true",
                    help="Print everything the script does: config, every HTTP call (URL, parameters, "
                         "status, response time, response), normalization, file and state writes. "
                         "Passwords are masked")
    args = ap.parse_args()

    if args.create_config_file:
        create_config_file(args.create_config_file, args.force)
        return
    if args.verify_config_file is not None:
        sys.exit(0 if verify_config_file(args.verify_config_file or args.config) else 1)
    if args.encode_password:
        encode_password_interactive()
        return

    root = logging.getLogger()
    console = logging.StreamHandler(sys.stdout if args.debug else sys.stderr)
    if args.debug:
        console.setLevel(logging.DEBUG)
        console.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s [%(funcName)s] %(message)s"))
    else:
        console.setLevel(logging.INFO)
        console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root.addHandler(console)
    root.setLevel(logging.DEBUG)   # handlers filter; lowered to what is needed after the log file is set up
    # Messages logged before the config (and so the log file) is known are buffered
    buffer = logging.handlers.MemoryHandler(capacity=10000, flushLevel=logging.CRITICAL + 1)
    buffer.setLevel(logging.DEBUG)
    root.addHandler(buffer)
    if args.debug:
        logging.getLogger("urllib3").setLevel(logging.DEBUG)   # connections, TLS, proxy
        log.debug("Debug mode. epo_fetch_events %s, Python %s, requests %s, script %s",
                  __version__, sys.version.split()[0], requests.__version__, Path(__file__).resolve())
        log.debug("Arguments: %s", vars(args))

    cfg = load_config(args.config)
    root.setLevel(console.level)
    setup_file_logging(cfg, args.debug, buffer, "=== Start epo_fetch_events {}: {} (config {})".format(
        __version__, " ".join(sys.argv[1:]) or "incremental fetch", cfg.get("_config_path", "defaults")))
    if args.output_dir:
        cfg["output_dir"] = str(cli_path(args.output_dir))
    try:
        cfg["start_index"] = parse_start_index(cfg["start_index"])
        cfg["_user_patterns"] = compile_user_patterns(cfg["system_user_patterns"])
        as_bool(cfg["normalize_users"]); as_bool(cfg["use_logged_on_user"]); as_bool(cfg["split_domain"])
        if float(cfg["processed_cleanup_minutes"]) < 0:
            raise ValueError("processed_cleanup_minutes must be >= 0 (0 = off)")
        check_cleanup_pattern(cfg["processed_cleanup_pattern"])
        if not isinstance(cfg["product_names"], dict):
            raise ValueError("product_names must be an object {\"PRODUCT_CODE_PREFIX\": \"Product name\"}")
        if not isinstance(cfg["user_lookup_order"], list) or not cfg["user_lookup_order"] or any(
                o not in ("TargetHostName", "TargetIPV4", "AnalyzerHostName", "AgentGUID")
                for o in cfg["user_lookup_order"]):
            raise ValueError("user_lookup_order must be a list with TargetHostName, TargetIPV4, "
                             "AnalyzerHostName and/or AgentGUID (got {!r})".format(cfg["user_lookup_order"]))
    except ValueError as exc:
        log.error("Config: %s", exc)
        sys.exit(2)
    if args.fetch_id and args.start_index is not None:
        log.error("--fetch-id and --start-index cannot be combined")
        sys.exit(2)
    if args.fetch_id:
        try:
            parse_id_spec(args.fetch_id)
        except ValueError as exc:
            log.error("--fetch-id: %s", exc)
            sys.exit(2)
    validate_required(cfg)
    try:
        cfg["epo_url"] = normalize_epo_url(cfg["epo_url"])
    except ValueError as exc:
        log.error("Config: %s", exc)
        sys.exit(2)
    try:
        cfg["_tls_verify"] = tls_verify_setting(cfg)
    except (ValueError, RuntimeError) as exc:
        log.error("TLS setting: %s", exc)
        sys.exit(2)

    log.debug("Effective config (defaults + file): %s", masked(cfg))
    password = get_password(cfg)
    log.debug("Password loaded (%d characters)", len(password))

    if args.check_connection:
        sys.exit(0 if check_connection(cfg, password) else 1)
    if args.describe:
        describe_table(cfg, password, args.describe)
        return
    if args.fetch_latest_id:
        try:
            sys.exit(0 if fetch_latest_id(cfg, password) else 1)
        except Exception as exc:  # noqa: BLE001
            log.error("--fetch-latest-id failed: %s", exc)
            sys.exit(1)
    if args.fetch_id:
        try:
            found = fetch_ids(cfg, password, args.fetch_id)
        except Exception:
            log.exception("--fetch-id failed.")
            sys.exit(1)
        sys.exit(0 if found else 1)

    lock = lock_path(cfg)
    log.debug("Lock file: %s", lock)
    with Lock(lock, cfg["lock_stale_seconds"]):
        try:
            run(cfg, password, args.start_index)
        except Exception:
            log.exception("The run failed; the state points to the last successful page.")
            sys.exit(1)


if __name__ == "__main__":
    _t0 = time.time()
    _code = 0
    try:
        main()
    except SystemExit as _exc:
        _code = _exc.code if isinstance(_exc.code, int) else (0 if _exc.code is None else 1)
        raise
    except KeyboardInterrupt:
        _code = 130
        flog.warning("Interrupted (Ctrl-C)")
        raise
    except Exception:
        _code = 1
        flog.exception("Unexpected error")
        raise
    finally:
        if flog.handlers:
            flog.info("=== End: exit code %s, %.1f s", _code, time.time() - _t0)
