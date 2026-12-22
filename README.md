# CoPilot Searches Hunt Pack — Svette (Front 8, Dec 22, 2026)

15 saved-search YAML hunts in **CoPilot Searches custom-rule format**
(schema `"1.0"`, per https://docs.socfortress.co/power-features/copilot-searches-custom-rules).
Layout matches the loader exactly: YAML under `detections/**`, nested folders allowed —
this folder can become (or be copied into) the GitHub custom-rules repo registered per
customer in **Agents → CoPilot Searches → Custom repos**.

Every file validated locally: required keys present, `schema_version` a quoted string,
`graylog` block contains only `query`, no forbidden `search:`/`parameters:` blocks,
unique UUID per hunt, aggregation rules legal (`field` only with `distinct_count`),
no leading-wildcard queries, every term field-scoped (Taylor's two Graylog gotchas).

## The hunts

| # | File | Source | Sev / Risk | What a hit means |
|---|------|--------|-----------|------------------|
| 1 | `detections/custom/windows/encoded-powershell-hidden-window.yaml` | Taylor Sep 2026 demo rule (fresh UUID) | high / 75 | Encoded or hidden-window PowerShell ran — decode before judging |
| 2 | `detections/custom/windows/certutil-download-decode-lolbin.yaml` | Taylor Aug 2026 chain (certutil→PS→payload), stage 1 | high / 80 | Chain stage 1 — pivot to children/files within 30 min |
| 3 | `detections/custom/windows/execution-from-user-writable-path.yaml` | Prefetch-proves-execution pattern | medium / 65 | Binary ran from Downloads/AppData/Temp — confirm with Velociraptor Prefetch |
| 4 | `detections/custom/network/sysmon3-lolbin-outbound-network.yaml` | Estate blind spot: Sysmon 3 never alerts | high / 70 | LOLBin egress (agg: ≥3 distinct dst IPs/day/host+image) |
| 5 | `detections/custom/windows/powershell-suspicious-parent.yaml` | Estate blind spot: child-PowerShell visibility | high / 80 | PowerShell spawned by Office/browser/mshta/script host |
| 6 | `detections/custom/windows/rule-92021-powershell-delete-volume.yaml` | Estate flag: 92021 fired 3,480× Dec 21 | medium / 55 | Per-host daily 92021 count >500 — loop, cleanup script, or wiper precursor |
| 7 | `detections/custom/windows/event-4688-commandline-drift.yaml` | Estate blind spot: 4688/Sysmon-1 correlation baseline | medium / 60 | 4688 arriving WITH command line = audit/agent config drift (expected: zero) |
| 8 | `detections/custom/windows/clickfix-lure-execution-shape.yaml` | Playbook 3 (ClickFix, rules 220100–220111) | high / 85 | Lure-shaped remote-payload execution, rule hit or not |
| 9 | `detections/custom/windows/ransomware-precursor-commands.yaml` | Playbook 1 | critical / 95 | Shadow-copy/recovery tampering — isolate first |
| 10 | `detections/custom/windows/lsass-memory-access.yaml` | Playbook 4 (Sysmon 10) | critical / 90 | Non-system process opened LSASS — assume identities exposed |
| 11 | `detections/custom/windows/rogue-remote-access-tool-execution.yaml` | Playbook 5 | high / 75 | AnyDesk/TeamViewer/RustDesk/ScreenConnect/Splashtop ran (only Tendril is approved) |
| 12 | `detections/custom/windows/scheduled-task-persistence-creation.yaml` | Taylor capsule #4 | high / 70 | Task created (4698 / schtasks) — judge by the task's action |
| 13 | `detections/custom/windows/rogue-local-admin-creation.yaml` | Taylor capsule #5 | high / 85 | Account created / added to Administrators (4720/4732 / net.exe) |
| 14 | `detections/custom/network/miner-pool-stratum-indicators.yaml` | Playbook 6 | high / 80 | Pool DNS (Sysmon 22) or stratum string — suspend, keep the config |
| 15 | `detections/custom/windows/cross-host-hash-sibling-sweep.yaml` | clone-detective SIBLINGS logic | high / 70 | Same LOLBin hash on ≥2 hosts/day — campaign shape; one situation, not per-host cases |

Each YAML carries its own purpose, expected-hit meaning and triage note in
`description`, analyst guidance in `how_to_implement`, and tuning notes in
`known_false_positives` — the table above is only the index.

## Load procedure (staged — NOT executed by Front 8)

See `../walton-8-hunts.md` §3. Summary: publish this `detections/` tree to a
GitHub repo Giovanni controls → fine-grained PAT (Contents: read+write, that repo
only) → register per customer under Agents → CoPilot Searches → Custom repos
(Test first) → confirm the customer's Graylog stream ID is the real 24-char hex
ObjectId → Backtest each hunt (7-day default) and fix any L4 field-existence
warnings → only then Provision the noisy ones (4, 6, 15) as scheduled alerts.

**Field-name caveat:** queries use the estate's Graylog field names as seen in
Taylor's demo rule (`data_win_system_eventID`, `data_win_eventdata_*`, `message`)
plus pipeline-stamped `rule_id`/`agent_name`. Hunt 15's aggregation field
(`data_win_eventdata_hashes`) is the one name not directly evidenced — the
backtest L4 check exists precisely to catch this; adjust there if the estate
pipeline renames it. Nothing in this pack was run against VM 132/134.
