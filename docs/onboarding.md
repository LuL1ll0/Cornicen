# Writing `match` lines for the packages you run

← [README](../README.md)

`watch import` drafts a watch list from a package list, but the draft reaches
very little. This page shows how to turn a draft into watches that give
version-checked alerts. Every product, vendor and version below is invented.

Run the commands as `cornicen ...` or `python -m cornicen ...`. In Compose, use
`docker compose exec cornicen python -m cornicen ...` and paths the container
can see. `/data` is writable there.

## Why the draft is not enough

- `watch import --format pip` writes PyPI selectors for supported numeric pins.
  In the measured 93-package environment those selectors reached 0 CVE records.
  The snapshot held 368 CNA entries naming a PyPI collection URL in 418,606
  records.
- Two records named a Debian package URL. `watch import --format dpkg` writes
  stubs rather than mapping those packages.
- When a package selector is the only match for an entry that names both a
  usable vendor and product, Cornicen knows the package was named but leaves
  version applicability unknown.

Add a scoped `match` for the vendor and product the CNA uses. Then Cornicen can
check comparable versions.

## Which identity to use

| Field | Use it when | What you get |
|---|---|---|
| `match` | You know the CNA's vendor and product spelling. This is the default choice. | The CNA's versions are checked against yours: affected, not affected or unknown. |
| `package` | The CNA names a collection URL and package name. Keep it next to `match`. | Without a usable vendor and product, the versions are checked. With both, "package named", applicability unknown. |
| `product_only` | The CNA's vendor is a placeholder such as `n/a`, so no `vendor:product` can match. | A loose match across vendors. Applicability is capped at unknown. |
| `osv` | A Debian release and source package. Needs `match` or `product_only`. | Off in this release (gate D is not met), so it adds nothing yet. |

`match` is an array of `vendor:product` strings. Each has one colon and no
placeholder part. Case and repeated whitespace are ignored. Keep the CNA's
punctuation. Add a second spelling only when you have seen the CNA use it.

## Find the spelling a CNA uses

Do this after the first bootstrap, so the database holds records.

1. Guess. Put the package name in `match` as the product, or as the vendor, and
   save the file.
2. Run `cornicen watch check --days 90`. Each watch gets a line like
   `ID: matched CVE-...; near misses CVE-...`, with `none` for an empty list.
   The lists hold CVE IDs, not vendor or product names. Near misses can
   include records that name a package from one of your `package` selectors
   under a usable collection URL, and records that share a vendor or product
   with your `match` or its aliases when both of the CNA's names are usable.
3. Open a near-miss record on cve.org. In the CNA container, read the
   `affected` list: the `vendor` and `product` fields, and `collectionURL` and
   `packageName` when present. If the entry describes your product and both
   names are usable, copy them into `match` as `vendor:product`. If the vendor
   is a placeholder such as `n/a`, use a `package` selector, or `product_only`
   for a usable product name.
4. Run `cornicen explain CVE-ID --watch ID`. A resolved record gets `Current
   decision` and `Evidence` lines. `Current decision: identity miss; no
   identity match` means none of the watch's selectors matched the record.
   There is no `Evidence` line.

`explain` reads the configured watch list and applies `versions_path` when set. To
inspect a candidate without making it live, run `cornicen --config
REVIEW_CONFIG explain CVE-ID --watch ID`. Point `watchlist_path` in that
separate config at the candidate and keep the same database.

If no near misses appear, search for the package name on cve.org. `--days`
defaults to 90. A larger value widens the window over stored records only.

## Example: a pip package

The pip list holds one line, `fictional-media==8.2.1`.

```sh
cornicen watch import --format pip --out pip-draft.toml pip.txt
```

The draft is a package-only watch (shortened here; the real one has more
selectors):

```toml
[[watch]]
id = "pip-00001-fictional-media"
name = "fictional-media"
version = "8.2.1"
scheme = "dotted"
[[watch.package]]
collection_url = "https://pypi.org"
package_name = "fictional-media"
```

Suppose the published `CVE-2099-0001` is stored and falls inside the check window. Its only
CNA `affected` entry names this package at one of the draft's collection URLs
and also names a usable vendor and product. With no KEV entry,
`cornicen watch check --file pip-draft.toml` lists it as a near miss.
If your config points to the draft, `cornicen explain CVE-2099-0001 --watch
pip-00001-fictional-media` prints `Evidence: Package identity match only;
version applicability unknown`. Say the CNA's affected entry reads vendor
`Fictional Media Labs` and product `Fictional Media Kit`. Write:

```toml
[[watch]]
id = "media"
name = "fictional-media"
match = ["Fictional Media Labs:Fictional Media Kit"]
version = "8.2.1"
scheme = "dotted"
[[watch.package]]
collection_url = "https://pypi.org"
package_name = "fictional-media"
```

Notes:

- Put watch-level keys such as `match` before the first `[[watch.package]]` of
  that watch. A `match` key inside a package selector is rejected with `package
  selector requires collection_url and package_name`.
- Keep the package selectors. A scoped `match` wins when both match. The
  selectors can still check versions when the CNA gives no usable vendor or
  product.
- A pip draft uses `dotted`. Use `python` for three numeric parts with
  optional `aN`, `bN` or `rcN` pre-releases.

## Example: a Debian package

List binary name, source name and version, then import. Run `dpkg-query` on the
Debian system you want to inventory:

```sh
dpkg-query -W -f='${binary:Package}\t${source:Package}\t${Version}\n' > dpkg.txt
cornicen watch import --format dpkg --out debian-draft.toml dpkg.txt
```

Each nonblank, non-comment line becomes a commented stub such as `name
examplevpn, version 1:4.0.2-3example1, source examplevpn-src`. Search for the
source name first.

The binary version has three parts: epoch `1`, upstream `4.0.2`, and Debian
revision `3example1`. If the CNA uses plain numeric versions for the upstream
product, use the upstream release your build is based on:

```toml
[[watch]]
id = "vpn"
name = "Example VPN daemon (Debian package)"
match = ["Example VPN Project:examplevpn"]
version = "4.0.2"
scheme = "dotted"
```

Do not test the example's range with the binary version.
`cornicen version compare 1:4.0.2-3example1 4.0.5 --scheme debian` prints
`greater`, because an omitted epoch counts as zero. Take a CNA `affected` entry
whose `defaultStatus` is `unaffected` and whose only `versions` row is
`{"version":"4.0.0","lessThan":"4.0.5","status":"affected"}`. The upstream
watch reports `affected`; a watch with the binary version and
`scheme = "debian"` reports `not_affected`. Without that default, the binary
watch reports `unknown`.

**Backports.** A distribution can fix a CVE without changing the upstream
version. Cornicen sees only `4.0.2`, so it can report a patched package as
affected. Read your distribution's security tracker for the CVE. If your
package carries the fix, add an `[[accept]]` table to the same watch-list file:

```toml
[[accept]]
cve = "CVE-2099-0003"
watch = "vpn"
reason = "Fixed in the distribution build 4.0.2-3example1"
until_version_change = true
version = "4.0.2"
```

For a version-based hold, `version` must equal the watch's effective version.
The daemon uses the installed version it loaded at startup from
`versions_path`, if that file lists the watch; otherwise it uses the watch's
own `version`. An upgrade that leaves the effective version unchanged does not
end the hold. `watch check` reads the declared versions, so
`watch check` can show a hold as active after it has lapsed in the daemon. For a
date-only hold, use `until = 2027-03-01` in place of `until_version_change`
and `version`. With both conditions, the first to lapse ends the hold.

The entry can hold new-match and acceptance-lapsed notifications. A KEV or
exploited match alerts anyway and says `alerting anyway`. So does an affected
match with CISA SSVC Exploitation `active`. `watch check` lists the accept entry separately and leaves the match
unchanged.

An `osv` selector takes the feed's exact Debian release identifier as
`ecosystem` and the source package name as `package`. It uses the full Debian
version with `scheme = "debian"`. Add it to a separate watch for the Debian
package. Keep `osv` off any watch that also names the upstream product, because
a Debian fix could silence its upstream match. The Lantern example shows both
watch entries and how they share a digest, cycle and retained CVE records.
The Debian adapter is off in this release.
[Separate Debian watches](watch-lists.md#separate-debian-watches) ·
[Debian adapter](adapters.md#debian-via-osv)

## Check the result

Save the watch entries you have edited in `reviewed.toml`, apart from your
live watch list.

```sh
cornicen watch check --file reviewed.toml --strict
cornicen watch check --file reviewed.toml --days 90
```

`--file` selects the candidate watch list for this run. It still uses the
configured alias map and database. `--strict` exits 1 for collisions, alias
warnings or accept warnings. Invalid watch files exit 1 in either mode. A near
miss by itself does not change the exit code. When you are satisfied, put the
watches in your live watch list. The running scheduler re-reads it when it
changes.

## Draft IDs

IDs in a draft (`pip-00001-fictional-media`) are placeholders. Rename them
before the watch goes live.

Adding package selectors to a watch that keeps its `match` does not trigger the
package-only ID rule. For a package-only watch, keep the ID if the previous
watch with that ID was already package-only. Otherwise choose a fresh ID if the
store still has watch state under the old one. `watch check --file` rejects
that reuse with `package only watch requires a new id`, even without
`--strict`. Full rules:
[Draft watches from a package list](cli.md#draft-watches-from-a-package-list).
