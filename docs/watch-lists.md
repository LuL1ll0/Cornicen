# Writing and tuning a watch list

← [README](../README.md)

## Watch entries and matching rules

Each `[[watch]]` needs a stable `id`, display `name`, at least one identity
in `match`, `product_only` or `package`, a `version`, and a comparison `scheme`.
Changing a name keeps its identity;
changing a version re-matches stored records. Use `semver`, numeric `dotted`,
`debian`, CPython `python`, or equality-only `opaque`. Comparator ranges such as
`">=1.0.0, <2.0.0"` are supported. Declare `eol = true` for unsupported versions.
`status`, `report`, and `watch check` then show the watch ID and
"coverage limited: the vendor issues no advisories for unsupported versions; absence of alerts is not evidence of safety".
Status JSON exposes these IDs in `eol_coverage_limited`; report JSONL sends the
human notice to stderr. `watch check --file` reports the candidate file's EOL watches. See the
[command reference](cli.md). This notice does not change health, exit codes, or notifications.

`product_only` is an explicit loose match across vendors and caps applicability at
unknown. Prefer scoped identities. Identity normalisation removes U+00AD, U+200B, U+200E, U+200F, U+202A–U+202E, U+2060, U+2066–U+2069 and U+FEFF before NFKC, casefolding and whitespace collapse. It preserves U+200C/U+200D, variation selectors, Hangul fillers and U+034F. Opaque versions use plain NFKC, casefolding and whitespace collapse without this removal set. Punctuation is kept. Placeholder products never match;
a placeholder vendor can match a real product by name only through `product_only`.
For CPython use `python`, which orders three numeric components and optional
`aN`, `bN` or `rcN` pre-releases. Other PEP 440 forms remain unknown.
`watch check` prints a `scheme warning` for a CPython watch with another scheme,
unless it is a distribution package watch with `osv` selectors.
If a CNA entry has a row the scheme cannot compare, another row can still prove
the version affected. Nothing else in that entry can then rule it out, so the
result is otherwise unknown.
Synology DSM build/update strings can use `debian`.
For point watches only, a numeric wildcard start with a non-wildcard upper bound textually in the same line (`5.4.*` below `5.4.12`) becomes that line's first release (`5.4.0`), while a version in the line below that release stays unknown;
other wildcards, `unspecified` bounds and prose remain unknown.
When a version is outside every affected range a CNA entry lists and all
comparisons are decidable, `defaultStatus: affected` yields **unknown**, with
evidence “outside every range the CNA listed; the CNA's default says affected”.
This rule applies equally before, between and after the listed ranges.
Explicit status rows and covering ranges take precedence. An entry with no
affected ranges retains its existing default behavior. Range watches evaluate
all allowed versions: any affected cell yields **affected**, and every cell must
be excluded to return **not affected**. Starts of `0`, `0.0`, `0.0.0` or `*` in
explicit ranges mean unbounded below and never enter version ranking or lookup.
Across matching entries, an affected result wins. An unknown result wins over
an exclusion inferred only from another entry's history.
History inference requires an omitted/unknown default, decidable rows and
transitions, no covering row, and affected history starting at zero or `*`
(or an upper-bounded comparator unbounded below). Explicit unaffected rows and
unaffected defaults retain their precedence. Undecidable comparisons stay unknown.
The versioned built-in alias map accounts for spelling variants; extend it with
a local `aliases_path` containing `version` and `[[alias]]` groups of `identities`.
Changes to effective alias groups, including local edits, re-check stored CVEs
at the next start, including during bootstrap. The first start after upgrading
also re-checks retained CVEs when no alias fingerprint is stored. Version-only
edits do nothing. Resulting alerts use the ordinary digest and urgent rules.

Validate before starting (no database is needed), then inspect the stored CVEs
after bootstrap before trusting your identities:

```sh
docker compose run --rm cornicen python -m cornicen watch check
```

```sh
docker compose exec cornicen python -m cornicen watch check --days 90
docker compose exec cornicen python -m cornicen report
```

`watch check` validates the whole file, reports collisions including aliases,
and prints matched and near-miss CVEs per watch.
`watch check` previews CVE List evidence only and can differ from a live pair decided by vendor advisories.
Matches are affected or unknown
with exploitation evidence. Near misses include excluded or unknown versions
and shared vendor or product names. The window uses the CVE publication time,
falling back to local ingestion time. It performs no fetches; an empty database
cannot establish coverage and reports "no records ingested yet". Open a near-miss
CVE record to find the CNA's vendor and product spelling, then add that scoped
identity to `match` or a local alias group. For example, F5 publishes nginx as
`F5:NGINX Open Source`; the built-in aliases connect it to `nginx:nginx` and
`f5:nginx`, while keeping `F5:NGINX Plus` separate. The example inventory uses
real CNA identities for nginx, OpenWrt, nginx-ui and Jellyfin. Review near
misses after tuning to check coverage.
Collisions are reported without rejecting an otherwise valid list by default.

The running scheduler reloads on file modification. Startup also compares the
file with the last applied watch list stored in SQLite and re-matches changes
before sending any queued notifications. Removing and re-adding a watch with the
same `id` can repeat an already-delivered alert (a known, low-impact limitation). Likewise, if a
re-match started during bootstrap fails and only succeeds after bootstrap completes, that
snapshot match is sent as its own alert and is missing from the baseline summary. A rejected reload keeps the
previous list and marks `watchlist` unhealthy until a valid reload. Mounting a
directory read-only at `/config` instead of individual files can help editors
that replace files atomically make changes visible in an existing container.

`report` prints a one-line count summary, then JSON-lines items under these headings:

- **Baseline: affected** — affected pairs recorded during baseline.
- **Baseline: exploited (unknown version)** — baseline pairs with unknown applicability and known exploitation.
- **Open matches** — affected or exploited unknown-version pairs outside baseline.
- **Not affected (recorded, no alert)** — pairs recorded as not affected, including baseline pairs.
- **Dead letters** — records that exhausted retries.

Pair items include their alias map version. Groups do not overlap; unknown pairs
without known exploitation are omitted from the default report. Use
`cornicen report --group unknown` to list them for the current watches.
`status` reports source health, a sanitised last source error, and reconciliation. `healthcheck` exits 0 when
healthy and 1 otherwise, including when the database is unavailable.
Run locally on Python 3.11+ with `PYTHONPATH=src python3 -m cornicen --config
/path/to/cornicen.toml status`. Runtime dependencies are standard library only.

## Versions file

Set `versions_path` in `cornicen.toml` to a UTF-8 TOML file of at most 1 MiB.
Add one entry per watch whose installed version you want to supply.

```toml
[[installed]]
watch = "examplepkg"
version = "93.4.2"
confirmed = 2099-01-02T03:04:05Z
```

Each entry takes exactly these three keys. Watch IDs match without regard to
case and must be unique in the file. Give a single installed version valid for
the watch and an unquoted confirmation time with a UTC offset. An empty file
is valid.

The daemon reads the versions file at startup. Restart it to apply edits.
Removing an entry restores that watch's declared version at the next start.
Removing `versions_path` restores all declared versions at the next start.
The daemon checks for watch-list changes on the first cycle, including a save
after the startup read. An invalid save is reported and the loaded list stays
in use. When the watch list reloads, the daemon applies the versions entries it
read at startup.
It ignores an entry naming no declared watch until the watch list includes it.

A bad versions file refuses the start before Cornicen opens the database.
The message uses fixed wording such as `Cannot read versions file`,
`Invalid versions file` or `Invalid versions file entry 1` for the first entry.

Successful `status` and `report` read both files from disk. Their text output
shows `version unconfirmed: examplepkg (since 2099-01-02)` when a matched
entry's confirmation is older than `versions_stale_days`. The setting accepts
whole days from 1 to 3650 and defaults to 14. The label is informational.
The heartbeat counts unconfirmed watches using the entries loaded at startup.

## Accept entries

An `[[accept]]` records an explicit decision to hold alerts for one watch/CVE
pair. It does not alter matching or ingest state. For example:

```toml
[[accept]]
cve = "CVE-2026-0001"
watch = "proxy"
reason = "Module not built"
until = 2027-03-01

[[accept]]
cve = "CVE-2026-0002"
watch = "proxy"
reason = "Local fix applied to this version"
until_version_change = true
version = "1.25.3"
```

CVE IDs are case-insensitive, use ASCII digits, and are stored uppercase.
Watch IDs use `[A-Za-z0-9._-]{1,64}`. Each entry requires a nonempty reason (at most 200
characters after trimming) and at least one lapse condition. `until` accepts a
TOML date or a quoted `YYYY-MM-DD`; it includes that entire date in the configured
`timezone`. `until_version_change = true` requires `version`, which must exactly
match the watch's version string to stay active. `version` is invalid without
that condition. With both conditions, whichever lapses first releases the pair.
Unknown keys, malformed entries and duplicate CVE/watch pairs reject the whole
file; duplicate watch IDs in pairs are compared without case.

Only ordinary new-match or acceptance-lapsed rows are held. They remain pending
in the outbox, with `accepted.held = true`, normal urgency and a due time rolled
forward to the next digest on refresh. High EPSS does not break through: it is a
probability, not evidence of exploitation. A KEV listing or CISA SSVC Exploitation
`active` on an affected match breaks through. The alert includes
`Accepted: <reason> (until <date or version
change>) — alerting anyway: KEV listed` (or `exploited`). Corrections, health
messages and the baseline summary are never held. A held pair that clears sends
no correction because it was never notified.

Date expiry, a version change or removing an entry releases a held row for the
next digest under ordinary urgency rules. Its alert includes `Acceptance lapsed
(<why>): <reason>`. A lapsed entry also creates a notice for an active pair that
was previously notified or classified as baseline. There is **one lapse notice
per episode**. A pair that broke through on KEV still gets its one lapse notice
when the entry later lapses. Extending an entry and lapsing it again in that same
episode does not produce another notice. Reasons in notifications have control characters
replaced with spaces, collapsed whitespace and a 160-character cap.
Removing a watch drops its pending rows, held ones included, as it always has.
Re-adding the watch re-matches it, and an entry that is still active holds the
new row again.

The scheduler reloads accept edits without a restart or re-match. A rejected
reload retains both the previous watches and accept entries. New entries affect
pending rows on their next refresh, at the latest when due. `watch check` lists
entry states and warns about unknown watches, lapsed entries, dates more than
`accept_warn_days` away (default 180), and entries matching no stored affected
or unknown-and-exploited record. Without a database, matching is marked **not
checked**. Unknown watches are ignored by the engine. Warnings do not reject the
file; `--strict` exits 1 for them. Version-change-only entries never warn as long.

Deploy **0.1.6 before copying a watch list with accept entries**: v0.1.5 rejects
`[[accept]]` as an unknown table.

Command failures use watch or accept entry indexes without inventory text.
`watch check` validation lines retain valid IDs to locate the entry, but omit
unknown keys, paths and invalid version constraint text. TOML failures report
the file role and line/column when available. See
[private command failures](privacy.md#command-failure-diagnostics).

## Latest-release checks (opt-in per watch)

Add these optional fields to a watch to receive a normal digest item saying
“you are behind” when its upstream has a newer release:

```toml
latest_release = "github:example-org/widget"
release_tag_prefix = "v"   # optional; stripped before comparison
```

There is no default list. Without `latest_release`, nothing is checked.
The provider prefix is required; only `github:` is supported. Owner and repository
must use GitHub's character set; URLs, extra paths and other providers reject
the watch list without echoing the value. A prefix requires `latest_release`
and must be nonempty printable ASCII without spaces, at most 100 characters.

This is a privacy choice: each enabled check tells GitHub which repository you
run. The request carries the repository path only, never the watched version.
With the optional GitHub token it is tied to your account as well as your IP.
See [privacy](privacy.md). Status shows only how many watches have checks enabled.

Each repository is fetched at most once per day, shared across watches and
restarts, using the existing GitHub token, ETags and rate budget. The watch's
own scheme compares the tag after removing the optional prefix. Unparseable
tags, draft releases, prereleases and repositories without releases mean “could
not compare”; they never mean “behind”. Range watches whose version cannot be
compared also remain unknown. Fetch failures mark only `releases` unhealthy.

One `release_behind` event is recorded per watch and latest tag. A newer tag
can send another item. Updating the watched version to the latest clears any
pending item silently. These items appear in that watch's digest block at normal
priority, never urgent. Tags are upstream text and stay out of stdout, heartbeat,
status and health detail.

Release checks run on one background worker after the cycle flush. The scheduler
records completed results on a later tick, in its own transaction. After ten
seconds an unfinished check makes `releases` unhealthy; CVE ingestion and delivery
continue. A running check is never duplicated, even if DNS never returns. A
restart retries any check whose results were not committed.

## CNA package selectors

Set `package` to an array of up to 20 inline tables. Each table contains
`collection_url` and `package_name`, matching the CNA's `collectionURL` and
`packageName`. A package-only watch cannot use `github` or `osv` selectors.
See the [package watch example](../README.md#watch-lists).

Cornicen never fetches the collection URL. It checks that the identifier is
1–500 ASCII characters without spaces or controls. It accepts HTTP and HTTPS
with a hostname made of dot-separated labels of up to 63 letters, digits or
hyphens. Labels cannot start or end with a hyphen. Usernames, ports and IPv6
literals are not accepted. Percent signs must start two-digit hex escapes.
The scheme and host are lowercased. Trailing slashes are ignored only if
there is no query or fragment. The path, query and fragment otherwise keep
their spelling and case, including an empty `?` or `#` delimiter.

A package name must be 1–200 characters after trimming and cannot contain
control or format characters. Names such as `null` are allowed. For comparison
Cornicen removes the identity-ignorable characters listed above, applies NFC
without compatibility folding, folds case, and collapses whitespace. Duplicate
selectors after normalisation are rejected.

Only the highest matching tier decides a plain CNA result. In order, the tiers
are exact vendor and product, package with no usable vendor or product, loose
product name, and package with a usable vendor and product. The second tier
evaluates the CNA's versions like an exact match. The fourth reports presence
only and leaves applicability unknown because those versions describe the
named product's builds. KEV still uses its existing identity rules.

Package selectors do not affect vendor-advisory decisions. If a watch also
has a legacy identity and takes the advisory route for a record, only that
route's existing evidence rules apply. Combining package evidence with
vendor-advisory precedence is deferred.

Cornicen uses package selectors only on the plain CVE List route.
A package-only watch needs a fresh ID if the store still has watch state under that ID, unless the previous watch with it was already package-only.
On a rejected reload, the current list stays active.

The acceptance self-test previews CVE List evidence only and can differ from a live pair decided by vendor advisories.

### Package selectors from an SBOM

`watch import` takes package identity only from the package URL (purl). It
does not infer it from a name, group or CPE field. It also ignores dependency
relationships and vulnerability data in the SBOM.

| Purl type | Package name and collection selectors | Version scheme | Allowed qualifiers |
|---|---|---|---|
| `pypi` | Name and its normalized spelling at `https://pypi.python.org` and `https://pypi.org`, plus the same project paths as pip import | `dotted` | None |
| `rpm` | Name at `https://access.redhat.com/downloads/content/package-browser` and `https://packages.fedoraproject.org`. The namespace is ignored. Both origins are guesses. | `opaque`, with the epoch as written or `(none)` before the version and release | `epoch`, `arch`, `distro`, `upstream`. Only `epoch` changes the watch. |
| `maven` | `GROUP:ARTIFACT` at `https://repo.maven.apache.org/maven2` and `https://repo1.maven.org/maven2` | `dotted` | `type=jar` only |
| `npm` | `NAME` or `@SCOPE/NAME` at `https://registry.npmjs.org` and `https://www.npmjs.com` | `semver` | None |

Other types become stubs, including `deb`. Subpaths are not supported.
Grouping and matching fold case in package names for all types, so Maven
coordinates that differ only in case count as the same package. Collection
URL paths remain case-sensitive.

Most SBOM matches tell you that a CVE names your package. They do not
tell you whether your version is affected. A match that only names the
package has an `unknown` result. If the CVE is not known to be exploited,
it shows under `report --group unknown` and can appear in the digest's
unknown section. If it is known to be exploited, it can alert. Write a
`match` line by hand for precise coverage.

The 16 MiB and 10,000-item caps limit input size, not memory use.
Parsing a dense 16 MiB JSON array of empty objects used about 450 MB of
memory in one measurement.

## GitHub selectors

The optional `github` array adds exact repository, ecosystem and package selectors.
A watch still needs `match` or `product_only`. Package spellings are explicit aliases:

```toml
github = [{ repository = "examplecorp/widget-engine", ecosystem = "other", package = "Widget Engine" }]
```

Selectors alone do not enable the adapter; gate G remains unmet in this release.

## Cisco relationship platforms

A watch can optionally declare the platform on which its component is installed:

```toml
platform = { vendor = "Cisco", product = "Contoso Sample Relay Gateway" }
```

The table requires exactly `vendor` and `product`, both nonempty strings without
placeholder values; the vendor cannot contain `:`. Both strings are normalised
like match identities, with no alias expansion for platform comparison.
Only Cisco relationship evidence honours this field; every other source ignores
it. Direct component assertions also ignore it. A matching supported
`installed_on` assertion can decide applicability; an omitted platform yields
unknown, and a different platform makes that assertion inapplicable. Unsupported
relationships remain unknown when the component version is covered. Platforms
do not separate watch collisions. Editing a platform re-matches that watch's
stored evidence. Cisco remains disabled until its release gate is met.

OSV selectors match an ecosystem and source package exactly, including the release:

```toml
osv = [{ecosystem = "Debian:12", package = "examplessl"}]
```

Use `scheme = "debian"` for Debian packages. With an OSV selector, a Debian
version such as `93.0.11-1~deb12u1` is a literal version. At most 20 selectors
are allowed; duplicate selectors are rejected. Ecosystems and packages retain
their spelling and case. Raspberry Pi OS means Debian base coverage only.

### Separate Debian watches

Give the Debian package its own watch ID. Keep `osv` off the upstream watch.
A Debian fix could otherwise silence an upstream match. A CVE record that
names the Debian package can also match the Debian watch.

```toml
[[watch]]
id = "lantern"
name = "Lantern"
match = ["invented:lantern"]
version = "7.2"
scheme = "dotted"

[[watch]]
id = "lantern-debian"
name = "Lantern (Debian package)"
match = ["debian:examplessl"]
version = "7.2-1+deb13u1"
scheme = "debian"
osv = [{ecosystem = "Debian:13", package = "examplessl"}]
```

A single CVE can alert on both watches. An upstream false alarm needs its own
accept entry.

- Both watches share the daily digest. A send failure retries the whole digest.
  ntfy delivers the whole digest. A Discord webhook can cut it off and still
  mark every item sent.
- Both watches share the cycle. An urgent alert can wait for the Debian
  download to finish. An error while judging a Debian item can also hold up
  the cycle's other work.
- A Debian watch can keep an old rejected CVE record in the database longer.
  If CISA adds that CVE to KEV later, the upstream watch sees the retained
  rejection and skips the unknown alert.

## Reviewing imported package watches

For a pip pin, W is the winning spelling, L its lowercase spelling, and P is
L with each run of hyphens, underscores or periods replaced by one hyphen.
The importer emits the following combinations and removes duplicate selector
pairs after normalisation.

| Collection URL | Package names |
|---|---|
| `https://pypi.python.org` | W, P |
| `https://pypi.org` | W, P |
| `https://pypi.org/project/{W}` | W, P |
| `https://pypi.org/project/{L}` | W, P |
| `https://pypi.org/project/{P}` | W, P |

This gives 3 to 10 selectors. Package-name matching folds case. Project paths
preserve case, punctuation and escapes. Other mixed-case paths, alternate
punctuation, unrelated project segments, other registries, and query or
fragment variants can therefore miss. A trailing slash on these URLs matches.
The watch stores the bare dotted version.

**Expect low coverage from PyPI selectors alone.** Few CVE records name a PyPI
collection URL; most Python package vulnerabilities are published under a
vendor and product name instead. A full CVE List snapshot from November 2026
held 368 such entries in 418,606 records, and a real 93-package environment
reached none of them, while a control list of packages that do appear there
reached 129 records. Treat an imported pip watch as a starting point: add a
`match` entry with the vendor and product the CVE records use for any package
you care about. [Writing `match` lines for the packages you run](onboarding.md)
walks through a pip and a Debian example.

RPM drafts guess two possible origins, the Red Hat package-browser root and
the Fedora packages root. Review both against the actual package origin.
Per-package paths can miss. The watch stores the EVR exactly as printed,
including its epoch. Opaque comparison normalises case and whitespace and
compares for equality. It cannot order RPM releases. An identical untyped EVR
on a vendorless row can resolve affected. A typed RPM row or one with a usable
vendor and product yields unknown for this package-only watch.

In snapshot `cve_2026-11-03_2000Z`, 2 of 418,606 records named a Debian
package URL. The importer leaves Debian items for manual review. For example,
an operator who has independently verified the upstream project and package
identity could write this watch for an invented Debian-installed package.

```toml
[[watch]]
id = "fictional-lib-upstream"
name = "Fictional Lib"
version = "93.4.2"
scheme = "dotted"
package = [
  { collection_url = "https://git.example.invalid/fictional-lib", package_name = "fictional-lib" },
  { collection_url = "https://access.redhat.com/downloads/content/package-browser", package_name = "fictional-lib" },
]
```

The dotted version describes the upstream release. The Red Hat selector adds
identity evidence only where that collection and package name match. A dotted
watch cannot order Red Hat EVRs. Debian backports can fix a vulnerability
while retaining the upstream version and produce a false positive. For Debian
advisories, consider a hand-written `osv` selector on a scoped identity watch.
