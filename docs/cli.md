# Command reference

← [README](../README.md)

## Local diagnostics

Use the same `--config PATH` option as `status`. These commands perform no
fetches or deliveries and never migrate databases. Database commands open the
source read-only; backups write only a new destination. Version comparison works
without configuration or a database.

```sh
cornicen db backup --output /backups/cornicen.db
cornicen report --watch proxy --group open --format jsonl
cornicen version compare 3.14.0rc1 3.14.0 --scheme python
cornicen explain CVE-2026-4321 --watch proxy
cornicen outbox list
cornicen outbox list --failed
cornicen status --json
cornicen watch check --file /config/draft.toml --strict --days 90
```

- `db backup --output PATH`: copy the existing database through SQLite's backup
  API, including committed WAL data, into a private mode-0600 staging file beside
  PATH. Check the copy with `PRAGMA quick_check`, then publish without overwriting
  any destination (including the source). Failure exits 1 and removes only this
  invocation's staging file. The backup contains SQLite state only; back up the
  watch list, configuration and alias files separately. Backups contain private
  inventory and should stay local.
- `report [--watch WATCH_ID ...] [--group GROUP ...] [--format {text,jsonl}]`:
  intersect the selected watches and groups. Watch IDs match without regard to
  case. Repeat either filter to select multiple values. Groups are
  `baseline-affected`, `baseline-exploited`, `open`, `not-affected` and
  `dead-letters`, in that order. Add `--group unknown` to
  list unknown applicability on current watches where the stored exploited flag
  is clear. This opt-in group adds a best-effort reason to each row. Active accepts are listed with their
  annotation and counted separately from other unknown pairs.
  Watch filters exclude dead
  letters because those rows have no watch ID. Text (the default) keeps the
  existing headings and reports filtered counts. JSONL emits row objects,
  adding `schema_version: 1` and `group` to the existing fields, ordered within
  each group by watch/CVE (or source/CVE for dead letters).
  The EOL coverage notice goes to stderr in JSONL mode.
  Coverage follows `--watch` filters regardless of group filters or recorded matches.
  Exports contain private inventory and should stay local.
- `version compare LEFT RIGHT --scheme {semver,dotted,debian,python,opaque}`:
  print exactly `less`, `equal`, `greater` or `unknown`. Decidable results exit 0;
  unknown exits 1; argument errors exit 2. This command loads no configuration
  and opens no database. Opaque equality normalizes case and whitespace like
  applicability evaluation; it does not remove the identity-only set (U+00AD,
  U+200B, U+200E, U+200F, U+202A–U+202E, U+2060, U+2066–U+2069, U+FEFF).
  This compares literal versions, not CNA range
  coverage, support status or whether an upgrade fixes a CVE.

Alerts append `CVE title` (one line, at most 160 characters) and `CNA CVSS score`.
The score is the highest numeric retained CNA base score used for digest ordering;
ADP scores are excluded. Missing title/score values, including old queued bodies,
show `unknown`; a valid score of 0.0 remains visible. Existing fields retain their
order, and EOL remains the leading warning. Urgency and digest ordering do not change.

- `explain CVE_ID --watch WATCH_ID` shows the effective watch version/scheme,
  applicability, exploitation, evidence, confidence and alias-map version.
  If the current watch definitions or alias rules differ from what the daemon
  applied, it says so and labels the stored pair as applied state. If the
  database lacks either fingerprint, it prints `applied configuration unknown`.
  Identity misses exit 0;
  unknown watches, unavailable retained records and an unreadable configured `versions_path` exit 1. Missing data is
  unknown, never a safe result.
- `outbox list [--failed]` prints pending rows as JSON lines followed by
  `Pending rows: N`. Rows include ID, watch/CVE or operational component,
  urgency, reasons, enqueue/due times, attempts, retry time and `eligible_at`
  (`max(due_at, next_attempt_at or due_at)`), ordered by eligibility then ID.
  `--failed` selects attempts greater than zero. Dirty rows say `awaiting
  revalidation`; displayed scheduling may change after revalidation. Health
  and baseline rows remain visible. An empty queue exits 0; unavailable DBs exit 1.
- `status --json` emits one object with `schema_version` (1),
  `available`, `container_healthy`, `sources`, `baseline_complete` and
  `reconcile_at`. Each source has `state`, sanitized `detail`, `cursor` and
  `content_time`. Flags are booleans; absent cursor/time/reconciliation values
  are null. An unavailable database emits false availability/health, empty
  sources, false baseline completion and null reconciliation, then exits 1.
  Available status exits 0 even when unhealthy; use `container_healthy` for
  monitoring. Since 0.2.0 it also has `adapters`: one object per vendor
  adapter with its `setting`, `gate`, `gate_name` and `effective` state (all adapters stay
  disabled until their gate is met). EOL coverage metadata is described below. Health assessments and
  exit codes do not change. In both status formats, watch-list health stays
  unhealthy until a rejected file is successfully applied and pending retries
  are resolved. A watch-list record that reaches five failed attempts is
  listed in the local health detail with its last error.
- `watch check [--file PATH] [--strict]` validates the candidate file only for
  this invocation. It works without a database. Explicit `--file` or `--strict`
  preflight prints detailed local validation errors; plain `watch check` keeps
  its sanitized validation errors. `--strict` exits 1 for identity collisions, alias-map
  warnings or CPython scheme warnings; default warnings exit 0. Invalid files exit 1 in either mode.
  Neither mode rewrites the active file or persists validation problems.
  `watch check` previews CVE List evidence only and can differ from a live pair decided by vendor advisories.

With `versions_path` set, `status` and `report` read the versions file and watch
list from disk. Restart the daemon to use changed versions for matching.
Successful text output labels watches whose confirmations are older
than `versions_stale_days`. JSON status adds a `versions_unconfirmed` array of
watch IDs and confirmation times, and JSONL report appends a separate object
with that array. A report with no rows emits no JSONL unless it has that object.
Report freshness covers every matched watch, even with `--watch`.
An invalid versions file or one that no longer fits the watch list uses the
unreadable-watch-list path. Status and report omit acceptance data and freshness.
If a database open or read fails, status and report discard partial output,
including watch IDs, acceptance details, and freshness. With `versions_path`
set, database exceptions are reported by class only. An unavailable JSON
status result uses empty acceptance and release-check defaults.

`status`, text `report`, and `watch check` print this line for each `eol = true`
watch, prefixed with its watch ID:

```text
WATCH_ID: coverage limited: the vendor issues no advisories for unsupported versions; absence of alerts is not evidence of safety
```

`status --json` adds `"eol_coverage_limited": ["WATCH_ID", ...]` to its object;
the field is omitted when there are no EOL watches.
`report --format jsonl` writes the human notice lines to stderr. Report coverage
respects `--watch`, applies regardless of `--group`, and includes watches with
no recorded matches. Notices use the current watch file; status and report omit
coverage when that file cannot be loaded, preserving their existing availability.
`watch check --file` reports the candidate file's EOL watches.
This notice creates no events or notifications and changes no health state or exit code.

Stored CVEs use the [projection documented in the spec](spec.md#66-stored-cve-projection):
metadata, affected products/versions, title, CNA short name and CNA/ADP CVSS.
Descriptions, references and other unused material are discarded. Startup
migrates existing records in resumable batches of 128; freed SQLite pages are
reused without automatically shrinking the existing file. Matching, diagnostics
and notifications use the retained fields.

## Accept entry diagnostics

`accept_warn_days` in `cornicen.toml` is a positive integer, default 180. It
controls the `watch check` warning for far-future `until` dates.

After `reconcile:`, text `status` prints each entry as:

```text
accepted: proxy/CVE-2026-0001 until 2027-03-01 — active; held 1; Module not built
accepted: 1 active, 0 lapsed, 0 unknown watch
```

A version-change entry shows `until version change`; an entry with both conditions
shows `until <date> or version change`. States are `active`,
`lapsed-date`, `lapsed-version` and `unknown-watch`. JSON status adds an `accepted`
array of `{watch_id, cve, reason, until, version, state, held}`; dates are
`YYYY-MM-DD` strings or null. Existing fields and `schema_version: 1` remain.
A loaded watch list with no accept entries emits `accepted: []`.
An unreadable watch file prints `accepted: not checked (watch list unreadable)`
in text and omits the JSON key. Exit codes do not change.

`report` keeps its groups and rows. When the watch list loads, each pair row
adds `accepted`: null or `{reason, until, version, state}`. Its text summary
excludes active, non-exploited accepted pairs from affected/open counts and
counts them as `Accepted (not alerting): N`. Exploited pairs remain counted and
show their acceptance. "Exploited" here is the stored pair flag, which CISA SSVC
Exploitation `active` does not set, so a pair that alerts for that reason alone
is still counted as accepted. With no accept entries, pair rows still have `accepted: null`;
dead-letter rows never have this field. If the watch list cannot load, pair rows
omit it. The text summary keeps its legacy shape when there are no accept entries.
JSONL rows and the optional final `versions_unconfirmed` object use schema version 1.
An unreadable watch list, including when the versions file is invalid or no
longer fits the list, prints `accepted: not applied (watch list unreadable)`
on stderr in both formats, preserving the legacy text report on stdout.

Reasons in status and watch-check text replace control characters with spaces,
collapse whitespace and are capped at 160 characters.

`watch check` lists each entry's state and reason, followed by `accept warning:`
lines for unknown watches, lapsed entries, long dates and matches nothing.
Stored-record applicability uses the candidate watches when `--file` is given;
matching is marked not checked without a database. `--strict` also exits 1 for
accept warnings. Malformed accept entries reject the entire file with a labelled
`watch validation error: accept entry N (<cve>/<watch>): <problem>`.
`outbox list` includes the held row's `accepted` body metadata for auditing.

Deploy 0.1.6 before installing a watch file containing `[[accept]]`; v0.1.5
rejects that table. See [accept entry format and limits](watch-lists.md#accept-entries).

## CVE List coverage

`cornicen status` reports the CVE List coverage check separately from feed
health. Its counts distinguish records that are absent locally from records
that are stale vs end of day. The per-day result shows the content time of the
asset that covered the day. The activation poll registers the previous closed
UTC day, even if it runs midday, and does not backfill older days. Later polls
register each newly closed UTC day.
Counts include open days and completed days among the last 14 closed UTC dates.
The check does not write records.

`cornicen gap ack DATE` clears an expired day without fetching or checking it.
Use a UTC date in `YYYY-MM-DD` format. The command exits 1 if no expired day
matches. Health is reassessed on the next poll. Expired days also clear on
their own 14 days after expiry.

## Minute heartbeat

Each successful minute cycle logs one JSON line. Existing keys `time`, `sources`,
`ingested`, `events`, `sent` and `pending` retain their shapes.

With `versions_path` set, `versions_unconfirmed` counts current watches whose
confirmation from the startup file is older than `versions_stale_days`.

`health_details` values are filtered to Cornicen's vocabulary, integers and ISO
times; withheld text appears as `[redacted]`. Keys that fail the same boundary
are dropped. The always-present integer `health_details_withheld` counts dropped
keys (normally 0). Loaded watch inventory is also withheld, including vocabulary
fragments of at least four characters. Integers of three or more digits and ISO
dates and times are withheld when they equal or contain a loaded watch value;
one- and two-digit integers always pass. Record IDs after `Dead-letter records:`,
`Missing stored record:` and `Declared record missing or invalid:` are withheld
through the end of the text. Punctuation-only tokens and leading or trailing
punctuation runs peeled from a core are kept only when exactly one character
long, independently of inventory. The exact marker always passes through.

Failed-cycle lines filter `error`, `message`, `health_error` and `health_message`;
withheld exception type names become `Exception`. The `run` startup failure line
uses the same filter, with loaded watches when available. Before watch loading
succeeds it uses no inventory. Argument errors for `run` print only a fixed usage
line to stderr and exit 2. Operator commands retain their detailed output.
Additional objects expose aggregate monitoring values:

- `report`: `affected`, `exploited_unknown`, `open`, `dead_letters` and `accepted`
  are integer counts matching the unfiltered text report Summary. Active accepts
  exclude non-exploited pairs from affected/open totals and count them as accepted;
  no accept entries means `accepted: 0`. Counts are recomputed every cycle from
  pairs and dead letters using the engine's loaded inventory. A counting failure
  makes all five values null.
- `github`: `auth` is `token`, `none`, `token-rejected`, `token-unusable` or
  `unknown`. `limit` and `remaining` are integers; `reset` and `observed_at` are
  integer UTC epoch seconds. These four values are null without valid stored
  rate-limit metadata. Values come from the last stored GitHub response, with no
  additional request. A status failure emits `auth: "unknown"` and four nulls.
- `cvelist_gap`: integers for `days_complete`, `days_open`, `days_undecided`,
  `days_expired`, `found_stale`, `found_absent`, `covered`, `deleted`, and
  `invalid`. Open days include expired days that have not cleared. Record
  counts are per day, so the same record can count on more than one day.

The new objects contain no watch IDs, products, CVE IDs or diagnostic free text.

## Acceptance self-test

`cornicen selftest` reads `acceptance_list_path` and
`acceptance_watchlist_path` from the config and opens the store read-only.
Configure both paths or neither. `acceptance_interval_days` is a positive integer,
default 7, for the daemon's scheduled checks. Checks are off by default.
The watch file holds pinned versions. The list uses `[[expect]]` entries with
`watch_id` and `cve`. Only AFFECTED passes; UNKNOWN with KEV is a regression.
Missing records print `could not check`. Suppressions are ignored.

Each line is `<watch_id> <cve>: pass`, `regression (<state>)`, or
`could not check`, followed by a count summary. An identity miss uses `no_match`
as its state. Exit codes are 0 for all pass, 1 for regression, 3 for any
could-not-check, and 2 for command errors, including unconfigured acceptance.
Exit 3 takes priority over 1. The command writes no health or metadata.
See [scheduled acceptance checks](testing.md#scheduled-acceptance-self-test)
for daemon scheduling, health alerts and retention holds.

### Private command failures

Command failure lines name file roles and parser line/column or entry indexes
where available, without paths, file text or operator arguments. Every command
filters untrusted text through the public vocabulary and loaded inventory. Fixed
roles, reasons and integer positions remain visible. Unknown config keys are
counted with a fixed documentation hint; their names are never shown. `watch check` validation retains valid
watch IDs, while suppressing paths and other private text. Operator inventory
views are unchanged. See [privacy](privacy.md#command-failure-diagnostics).

### Adapter maintenance (v0.5.0)

`cornicen adapter rebaseline NAME` re-enumerates the adapter's cached resources
and staged work. It advances the current completeness cursor only after a
complete result. Success acknowledges existing gap rows without deleting them;
historical completeness continues to report the permanent gap. While coverage is
incomplete, a source with several required parts can still accept missing members
from staged work: it then prints `Coverage unchanged` and acknowledges no gap. Existing event
keys and pending notifications are preserved. Failure exits 1 and does not
acknowledge the gap. No adapter is effective in v0.5.0; this local maintenance
command does not enable one or fetch new resources.

Text `status` shows each adapter's gate and installation setting, for example
`msrc: disabled: gate M not met (setting off)`. An enabled setting still says
disabled while its release gate is unmet. The single `github:` line retains
CVE-source authentication/rate status and appends `advisory adapter:` with the
gate and setting. These are separate uses of the same service.

## Draft watches from a package list

`cornicen watch import --format {pip,rpm,dpkg,cyclonedx,spdx} --out DRAFT INPUT` reads one
operator-supplied inventory and creates a new file. Use a directory you control.
It never replaces an existing file. The draft is written beside the destination
under a temporary name that includes the destination's name, so a destination
file name longer than about 230 characters cannot be published (the same limit
as `db backup`).
**Choose a different path from the configured live watch list, including aliases
to that path.** A running daemon picks up a file placed there. Import does not
read configuration, query the host inventory, open the database, run a package
manager, follow references, or use the network.

Supply a UTF-8 file with at most 10,000 items. A leading BOM is accepted.
NUL bytes are rejected. For pip, rpm and dpkg, the file limit is 2 MiB.
LF separates physical lines, one trailing CR is stripped, and the last line
may end at EOF. Blank lines and lines beginning with `#` after optional ASCII
spaces or tabs do not count as items.

- **pip** accepts `NAME==VERSION` after trimming outer ASCII spaces. The name
  begins and ends with an ASCII letter or digit and can contain periods,
  underscores and hyphens. Versions contain ASCII digits in one or more
  dot-separated components. A trailing backslash marks that item and the next
  physical line (if an item) as continuations. Includes, options, direct
  references and other unsupported forms become stubs.
- **rpm** takes exactly two tab-separated fields from
  `rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n'`. The name may
  contain ASCII letters, digits and `._+-`. The epoch is numeric or literal
  `(none)`. Version and release are nonempty strings of ASCII letters, digits
  and `._+`, separated by one hyphen.
- **dpkg** takes tab-separated binary name and Debian version from
  `dpkg-query -W`, or binary name, source name and version from
  `dpkg-query -W -f='${binary:Package}\t${source:Package}\t${Version}\n'`.
  Every item becomes a commented stub for review.
- **cyclonedx** reads one CycloneDX 1.4, 1.5 or 1.6 JSON document. It numbers
  objects in `components` from 1, visiting each component before its children
  and then moving to its next sibling. Children count even if the parent
  becomes a stub. `metadata` is not used to collect items, but it is still
  subject to strict JSON checks, including duplicate-key rejection.
- **spdx** reads one SPDX 2.3 JSON document. It numbers objects in `packages`
  from 1 in list order. It looks for `purl` references in `externalRefs`
  regardless of their category. Identical locator strings count as one purl.

For both JSON formats, the file limit is 16 MiB and the nesting limit is
64 arrays or objects, counting the document object as level 1. A missing
`components` or `packages` list means no items there. The draft marks SBOM
items by item number and text items by physical line number. The first
representable pin for a package supplies the spelling and version. Later
pins become stubs.

SBOM stubs give one reason per item. Only the item's name, version field
and selected purl can appear in the comment.

| Reason | When it appears |
|---|---|
| `no purl` | There is no purl to use. |
| `purl not valid` | A purl or locator is not a string, or the purl syntax is invalid. |
| `more than one purl` | An SPDX package has different purl locator strings. |
| `qualifier or subpath not supported` | A subpath is present or a qualifier is not allowed for the purl type. |
| `no version` | The purl has no version. |
| `version field not valid` | The item's version field is present but is not a string. |
| `purl and version disagree` | The item's version field does not match the purl version or, for rpm, the full epoch, version and release. |
| `purl type not mapped: TYPE` | The purl type has no mapping. |
| `name not in the supported form` | The purl name or namespace does not fit the mapping. |
| `version not in the supported form` | The purl version or rpm epoch does not fit the mapping. |
| `Debian packages are not mapped` | The item reaches the Debian package mapping. |
| `cannot be written as a watch` | The draft entry does not pass watch-list validation. |
| `same package and version as item N` | Item N claims the package and emits the same version string. |
| `another version of the package on item N` | Item N claims the package and emits a different version string. |

Exit 0 prints `items N, watches W, stubs S`, including when all items are
stubs. Exit 1 indicates a read, validation or publication failure. An existing
destination prevents publication. Argparse uses exit 2 for invalid arguments.

Known failures do not print item details or paths. JSON read failures do not
print a position. No draft is published on failure.

- For any format: `input file not readable`, `input is not UTF-8`,
  `input contains NUL`, `draft validation failed`,
  `draft destination not writable`.
- For text: `input exceeds 2 MiB`, `input exceeds 10000 items at line N`.
- For JSON: `input exceeds 16 MiB`, `input has a duplicate JSON key`,
  `input has a non-finite number`, `input is not valid JSON`,
  `input nests too deeply`, `input has an unpaired surrogate`,
  `input exceeds 10000 items`.
- For CycloneDX: `input is not a CycloneDX document`,
  `unsupported CycloneDX version`, `components not a list of objects`.
- For SPDX: `input is not an SPDX document`, `unsupported SPDX version`,
  `packages not a list of objects`.

Draft IDs are placeholders. Keep the live ID when replacing a package-only
watch. Choose a fresh, unused ID when replacing a live `match` or
`product_only` watch. With stored state, `watch check --file DRAFT --strict`
rejects ID reuse with “package only watch requires a new id”.
