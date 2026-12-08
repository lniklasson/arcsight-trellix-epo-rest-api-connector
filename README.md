# Trellix ePO → ArcSight

Fetches threat events from **Trellix ePolicy Orchestrator (on-prem)** via the Web API into
local JSON files, plus an **ArcSight JSON Folder Follower parser** that maps the fields to CEF.

| File | Description |
|---|---|
| `epo_fetch_events.py` | Incremental fetching of events from ePO into JSON files |
| `trellix_epo.jsonparser.properties` | ArcSight FlexConnector parser (JSON Folder Follower) |
| `epo_config.example.json` | Example config with an explanation of every setting |
| `epo_config.sample.json` | Complete, filled-in config showing what a finished `epo_config.json` looks like |

## Features

- `core.executeQuery` against ePO with basic auth (`https://<epo>:8443/remote/`)
- Incremental fetching: continues after the last fetched `EPOEvents.AutoID` (state file)
- Pagination with `top N` + `AutoID > x`, retry/backoff on 429/5xx/network errors, lock file
  (`<state file name>.lock` in the script's directory, or `lock_file`)
- Atomic writes (`.json.part` → `.json`), so ArcSight never reads half-written files
- Normalization: IPv4 (ePO integer → dotted notation), MAC (`00:11:22:AA:BB:CC`), ThreatHandled
- Fields that are `null`, empty or `"null"` are left out of the JSON files (`omit_empty_values`),
  so the ArcSight parser does not log errors for typed tokens
- Enrichment according to ArcSight's ePO mapping: the ePO server, system properties per
  AgentGUID, event description per ThreatEventID (separate lookups, no join)
- Python 3.6+, the only dependency is `requests`

## Getting started

```bash
pip install requests            # Python 3.6: pip install "requests==2.27.1"
./epo_fetch_events.py --create-config-file   # basic epo_config.json, REQUIRED fields marked
# or: cp epo_config.sample.json epo_config.json && chmod 600 epo_config.json

./epo_fetch_events.py --encode-password      # create the value for "password_b64"
# edit epo_config.json: epo_url, username, password_b64, ca_cert, output_dir ...

./epo_fetch_events.py --verify-config-file   # check the config (offline)
./epo_fetch_events.py --check-connection     # test network, TLS, login, permissions
./epo_fetch_events.py --fetch-latest-id      # newest AutoID in ePO (optional)
./epo_fetch_events.py --start-index 1        # first run (or set "start_index": "latest")
./epo_fetch_events.py                        # afterwards, e.g. from cron
```

Example cron entry (every 5 minutes):

```
*/5 * * * * /opt/trellix/epo_fetch_events.py >/dev/null 2>&1      # logs to epo_fetch_events.log next to the script
```

All values in `epo_config.sample.json` are placeholders (host names, IP, account and the
password `ChangeMe!` encoded as base64) and must be replaced with your own.

### Directories

Everything is based on the directory where `epo_fetch_events.py` is located, not on the
directory it is started from (important for cron): the config file is searched for there,
and relative paths in the config (`output_dir`, `state_file`, `lock_file`, `log_file`,
`ca_cert`) are relative to it. The log file and the lock file are created there by default.
Paths typed on the command line (`--config`, `--output-dir`, `FILE`) are relative to the
current directory; `--config` falls back to the script's directory.

## Options

| Option | Description |
|---|---|
| `--config FILE` | Config file. Without it, `epo_config.json`, `epo_config.example.json`, `config.example.json` are searched |
| `--start-index N` | Fetch from AutoID N (ignores the state) |
| `--fetch-id ID` | Fetch exactly these AutoIDs: `15392277`, `1-3` or `1-3,7`. The state file is not changed |
| `--fetch-latest-id` | Show the newest AutoID in ePO and the `start_index` line to start from it |
| `--output-dir DIR` | Write the JSON files to DIR instead of `output_dir` (this run only) |
| `--check-connection` | Test connection, login, query permission and enrichment. Exit 0 = OK |
| `--describe TABLE` | Show columns/related tables in ePO, e.g. `EPOComputerProperties` |
| `--create-config-file [FILE]` | Create a basic config (default `epo_config.json`, chmod 600) with the REQUIRED fields marked. Warns and asks before overwriting an existing file |
| `--verify-config-file [FILE]` | Check a config offline: JSON syntax, REQUIRED fields, values, files/directories, misspelled keys, permissions. Exit 0 = valid, 1 = errors |
| `--force` | With `--create-config-file`: overwrite an existing file without asking |
| `--encode-password` | Create the base64 string for `password_b64` |
| `--debug` | Print everything the script does (passwords are masked) |
| `--version` | Show the version |

Required fields: `epo_url`, `username` and a password (`password_b64` or the `password_env`
variable). The script stops with a clear error if `epo_url` or `username` is missing.

### Where the first run starts

`start_index` is only used while there is no state file. Set it to a number to start from that
AutoID, or to `"latest"` to skip the history and start from the newest event in ePO:

```json
"start_index": "latest",
```

`--fetch-latest-id` shows the newest AutoID if you prefer to set a fixed number.

### Fetching specific events

`--fetch-id` re-fetches single events or ranges, e.g. to resend events to ArcSight or to
inspect them. The files get the suffix `_fetchid.json`. They are written to `output_dir`
(and picked up by ArcSight, which may create duplicates there) unless `--output-dir` is given:

```bash
./epo_fetch_events.py --fetch-id 15392277                       # one event
./epo_fetch_events.py --fetch-id 15392277-15392280              # four events
./epo_fetch_events.py --fetch-id 1-3,7 --output-dir /tmp/epo    # inspect without ArcSight
```

AutoIDs that do not exist in ePO are reported as a warning. Exit code 1 if none was found.

## Product name (deviceCustomString3)

Like the ePO SmartConnector, `deviceCustomString3` gets the product name derived from the
product code in `Analyzer`, e.g. `ENDP_AM_1070` → `Endpoint Security Threat Prevention`
instead of `Trellix Endpoint Security`. The table is `product_names` in the config (product
code prefix → name, longest prefix wins); without a match `AnalyzerName` is used. A
`product_names` in your config replaces the whole default table.

## User names

ePO often stores the real user in `SourceUserName` and `SYSTEM` / `NT AUTHORITY\SYSTEM` in
`TargetUserName`, and some event types (e.g. Adaptive Threat Protection) only have `SYSTEM`.
The script therefore sets two extra fields that the parser maps:

| CEF field | Value |
|---|---|
| `destinationUserName` | the real user: from `TargetUserName` or `SourceUserName`; when the event has no real user (e.g. Adaptive Threat Protection Block with user `system`), all users registered on the system in `TargetHostName` ("Threat Target Host Name", `EPOComputerProperties.UserName`), comma-separated |
| `sourceUserName` | the system/process account (`SYSTEM`, `NT AUTHORITY\SYSTEM`, ...) |

An account in the form `DOMAIN\user` is split: `DOMAIN` goes to `sourceNtDomain` /
`destinationNtDomain` and `user` to `sourceUserName` / `destinationUserName` (`split_domain`).
System accounts such as `NT AUTHORITY\SYSTEM` or `NT INSTANS\SYSTEM` are not split, since the
part before the backslash is not a domain there.

When an event has no real user (only `SYSTEM`, `NT AUTHORITY\SYSTEM` or nothing), the device of
the event is looked up in the order of `user_lookup_order`:

1. `TargetHostName` ("Threat Target Host Name") - by ePO system name (`EPOLeafNode.NodeName`,
   also for an FQDN) or, if it is an IP address, by `EPOComputerProperties.IPAddress`
2. `TargetIPV4` - by IP address
3. `AnalyzerHostName` - the reporting system
4. `AgentGUID` - the reporting agent

A device that is found in ePO but has no registered user stops the search, so no user is taken
from an unrelated device. `UserName` and `IPAddress` are always fetched for this, even when they
are not in `system_columns`. `LoggedOnUserSource` in Additional Data shows which device was used,
marks fallbacks (e.g. `AnalyzerHostName SRV02 (fallback: TargetHostName 10.1.2.3 not found in
ePO)`) and says why no user was found. Several users with the same domain are written as one domain plus the user names.

Events with two different real users are left unchanged. The original `SourceUserName`,
`TargetUserName`, `LoggedOnUserName` and `UserNameRule` (what was done) are kept in
Additional Data. Settings: `normalize_users`, `use_logged_on_user` (needs `"UserName"` in
`system_columns`) and `system_user_patterns` (which names count as system accounts).

## Log file

Every run writes short information to `epo_fetch_events.log` in the same directory as the
script: start and end (with exit code and duration), where fetching started, each page
written, warnings and errors. Passwords are never logged.

The file is rotated automatically. With the defaults it is rotated at 100 MB into
`epo_fetch_events.log.1`; at the next rotation the old `.1` is deleted.

| Setting | Default | Description |
|---|---|---|
| `log_file` | `""` | Path of the log file. Empty = `epo_fetch_events.log` next to the script |
| `log_level` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. `--debug` always logs DEBUG |
| `log_max_mb` | `100` | Rotate when the file is larger than this many MB |
| `log_backups` | `1` | Generations kept (`.1`, `.2` ...). The oldest is deleted |

If the log file cannot be written, a warning is shown and the script runs without it.

## Password

Read in this order: environment variable `EPO_PASSWORD` → `password_b64` in the config → terminal prompt.
Base64 is encoding, not encryption – protect the config file with `chmod 600`.
`epo_config.json` is listed in `.gitignore` and must never be committed.

## ArcSight

1. Copy `trellix_epo.jsonparser.properties` to `<ARCSIGHT_HOME>/current/user/agent/flexagent/`
2. Install a **JSON Folder Follower** connector with Configuration File `trellix_epo`
3. Point the folder at `output_dir`, wildcard `*.json`
4. Set "Action upon reaching EOF" to **Rename** (suffix `.processed`). The script deletes
   `*.json.processed` files older than `processed_cleanup_minutes` (default 60, 0 = off) at the
   start of each run, so `output_dir` does not grow. Unread `.json` files are never deleted.

The parser follows ArcSight's mapping table for ePO (e.g. dvc/dvchost = the ePO server,
cs1–cs5, cn1–cn2, oldFile* = system properties, severity 0–2 High / 3–4 Medium / 5–7 Low).
Fields without a natural CEF field go to Additional Data. See the comments in the parser.

## License

MIT – see [LICENSE](LICENSE).
