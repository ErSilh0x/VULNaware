## Scheduling

| Job            | Runs every | Setting | Default |
|----------------|---|---|---|
| Scanner import | 5 min | `scheduling.scanner_import_interval_minutes` | `5` |
| Feed ingestion | 6 h | *lowest* `feeds.<name>.cadence_hours` of the enabled feeds | `6` (CISA KEV) |
| Prioritisation | 60 min | `scheduling.prioritise_interval_minutes` | `60` |
| Notifications  | 1 h | `scheduling.notify_interval_hours` | `1` |
| ITSM ticketing | 4 h | `scheduling.itsm_interval_hours` | `4` |

**Every job also runs once immediately when the `worker` starts.** Without that, a restart would
leave the pipeline idle for a full interval — up to 6 hours for feeds. This is why the README's
"Getting started" restarts the `worker` after `db init`: the first run happened before the
schema existed and failed.

**Scanner import** (every 5 min) does four things per tick, in order: optionally pull a fresh
export from the MaxPatrol VM API (only when
`scanner.maxpatrol.api.enabled` is true), import every `*.csv` in the MaxPatrol drop folder,
import every `*.csv` in the custom-CSV drop folder, then optionally export every scan in a
configured Nessus folder (only when `scanner.nessus.api.enabled` is true) and import every
`*.csv` in the Nessus drop folder. Successfully imported files are deleted unless
`scanner.delete_after_import` is `false`. Similar for `Greenbone/OpenVAS`.

After each source finishes, the import **reconciles**: findings that source no longer reports
are deleted, so stored data reflects what the scanner currently sees rather than accumulating
vulnerabilities that were probably fixed. Anything already notified or ticketed is kept. All
files for a source in one tick count as a single snapshot, and the reconcile is skipped
entirely when the run looks partial — a file that failed, any row-level errors, a run that
produced no findings, or (Nessus only) an API export where some scans failed while others
succeeded — so a truncated export never wipes live data.

**Feed ingestion** is two-tier, so the single job interval doesn't force every feed onto the
same cadence. The job wakes at the *shortest* cadence among enabled feeds, then each feed runs
only if its own `cadence_hours` has elapsed since its last success:

| Feed | Setting | Shipped value |
|---|---|---|
| CISA KEV | `feeds.cisa_kev.cadence_hours` | `6` |
| VulnCheck KEV | `feeds.vulncheck_kev.cadence_hours` | `12` |
| VulnCheck NVD++ | `feeds.vulncheck_nvd.cadence_hours` | `12` |
| FSTEC BDU | `feeds.fstec_bdu.cadence_hours` | `12` |

With these values the job fires every 6 h; CISA KEV refreshes on each pass and the others on
every other pass. Disabling a feed removes it from the minimum, so switching CISA KEV off
lengthens the job interval to 12 h.

A successful feed run **triggers prioritisation immediately** rather than waiting for the
hourly tick: a CVE that just entered KEV makes every finding against it actionable — findings
that were stored but never sent now qualify, and already-notified ones need their notification
gate re-opened. The vulnerability cards themselves still go out on the next notify tick.


### Controlling the schedule

All five settings are plain integers in `config.yaml`, so change them with the console and
restart the worker (the schedule is built once at startup and is not re-read):

```bash
python run_config.py
#   (config)> set scheduling.prioritise_interval_minutes 15
#   (config)> set scheduling.notify_interval_hours 2
#   (config)> set feeds.cisa_kev.cadence_hours 4
#   (config)> save

docker compose --profile full restart worker
```

Cron expressions are interpreted in `timezone` (default `UTC`) — the same setting that drives
log timestamps and every rendered timestamp, so a job that fires at 03:00 also *logs* at 03:00.

A value below `1` is rejected by the console, and the worker clamps it back to the default if a
hand-edited `config.yaml` slips one through — APScheduler silently reads `hours=0` as a
*one-second* interval, which would hammer the database every tick.

Jobs cannot overlap or pile up. Each is registered with `max_instances=1` and `coalesce=True`
(a backlog of missed runs collapses into one), a 5-minute misfire grace window, and a
PostgreSQL advisory lock as a second line of defence — so a prioritisation pass that takes
longer than its interval simply causes the next tick to be skipped rather than run twice.

When a job fails it fires an ops health alert (`scanner_import_error`, `scanner_export_error_*`,
`feed_run_error`, `feed_stale`, `feed_degraded`, `prioritisation_error`, `notification_error`,
`itsm_error`, `ai_error`, `ai_degraded`).
Each event type alerts **once**, then stays silent — however long the condition persists — until
a later tick observes it has cleared, at which point exactly one ✅ recovery notice is sent and
the event type is free to alert again. There is no repeat interval to configure: a permanent
failure (an expired credential, a renamed scan folder) would otherwise re-alert forever on some
arbitrary cadence, and a transient one recovers on its own within a tick or two anyway. A worker
restart forgets which alerts are active, which just costs one extra message.