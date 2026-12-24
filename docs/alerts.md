# How alerts are decided

This page holds the alerting details the [README](../README.md) summarises:
when a known match alerts again, what the SSVC line means, how the
unknown-applicability section is sized, how failed fetches are retried, and how
the CVE List coverage check works. The full design is in the
[design spec](spec.md).

## Urgent or digest

Anything listed in CISA's Known Exploited Vulnerabilities catalog (KEV),
affected with CISA SSVC Exploitation `active`, or affected with an EPSS score at
or above the threshold (10% by default), goes out at once. Everything else waits
for one daily digest, most severe first. Unknowns are shown as unknown:
"KEV: not listed" means not listed, not "not exploited".

If a new-match alert is still waiting when its affected match becomes unknown,
it stays queued. The alert shows the current Match line, followed by
“Was affected” with the last affected evidence saved for that alert and the
message “can no longer tell; treat as affected until checked”. The digest shows
the item in full. Both an edit to your watch list and a matching-rule upgrade
can produce this marked notice. An active acceptance can still hold it, and a
current KEV listing can make it urgent. If KEV no longer lists the CVE, the
notice leaves out the “KEV added” reason. The stored row drops it at the next
saved refresh, and that reason's event key is kept.
If the match becomes affected again before delivery, the extra line drops
away. If it clears before delivery, the waiting alert is removed.

## EPSS rises on a known match

A match you have already been told about alerts once more if its EPSS score
later rises to the threshold. It can alert again only after the score falls
below 80% of the threshold (the default) and then climbs back. Matches already
urgent for KEV or SSVC active exploitation don't send this alert. The settings
are in [the install guide](install.md).

## SSVC decisions

Alerts show CISA Vulnrichment's SSVC exploitation, automatable and technical
impact decisions when available. Missing points say `unknown`; without an
assessment the line says `SSVC: not assessed`. SSVC alone does not alert on an
unknown applicability result. On upgrade, a one-time full snapshot refreshes
stored SSVC data; projection health reads `incomplete` until it finishes.

## Unknown applicability in the digest

Some matches can't be decided because the CNA's versions don't compare under
your scheme, only the product name matched, or a vendor advisory lists no
versions. Unknown matches without a KEV listing or a waiting alert that
previously read affected don't alert. The daily digest ends with a short
section that counts unknowns by watch and says why. The README shows an example.

The section rides only on a digest that is going out anyway, so it never sends
a message by itself. It shows up to eight watches and three CVEs each. It is
shortened or left out where it would push a digest that would otherwise fit
past the channel's size limit. `cornicen report --group unknown` lists every
such pair at any time.

The reasons are best-effort. They are read from the stored evidence text, so an
unusual CNA record can show a less specific reason (`CNA says unknown` or
`other`). A CNA record can never show as a vendor advisory.

## Failed fetches

After a failed or incomplete CVE List, KEV or EPSS fetch, Cornicen retries after
2, 5 and 15 minutes, then at the source's normal interval. Each delay starts
when that poll finishes and is capped at the normal interval. A successful fetch
resets the sequence. When GitHub defers a CVE List retry, Cornicen keeps the
retry step and checks again at its normal polling deadline.

If a poll raises, Cornicen immediately rolls back open work, records the source
failure, attempts the source's due health notices in oldest-first order and logs
the error before polling peers. The source stays due for the next scheduler tick.
A second source that raises in that tick also stays due, without a second poll
failure notice. A slow peer can delay the start of the next tick.
The same log line includes the first error recording or delivering a notice.
If the health write fails, the tick ends. After it commits, Cornicen tries the
remaining due notices and polls peers even if delivery or acknowledgment fails.
Each notice attempted inline is excluded from later flushes in the same tick.
Two limits: a due notice stored under the older health key format is sent by
the engine's flush, after peers poll; and an error raised by the notifier
itself schedules a retry without appearing on the poll's log line.

Other due sources keep their normal polls, health notices and schedules. The
engine runs its full cycle, including retries, acceptance lapses, release checks,
the gap audit and delivery. A later failure is reported under its own component.
When a poll raises, Cornicen omits errors closing a peer's temporary spool from
the log. On that tick, Cornicen skips engine and scheduler recovery and the
deadman ping. A successful engine cycle still produces the usual status line.
The status line counts the engine cycle's events and sends, excluding inline
poll notices.

This isolation covers exceptions raised inside `poll()`. An exception while the
engine reads a lazy record iterator can still fail the cycle. Polls share a
database connection and must finish their transactions before returning. A poll
that leaves an explicit transaction open can lose its writes in another poll's
rollback or include later work in its transaction.

A second source that raises may already have committed autocommit writes
during its poll. Those writes survive rollback. Time spent on inline notice
delivery delays later polls and can move their retry deadlines,
which start when each peer finishes polling.

## CVE List coverage check

On its first poll, Cornicen registers only the previous closed UTC day, even
if it starts midday. Later polls register each newly closed UTC day.

Once a closed UTC day is covered by the CVE List cursor, Cornicen compares the
files touched by that day's first commit with their upstream versions at the end
of the day. `cornicen status` and the heartbeat show what's absent or stale in
the local store for open days and completed days among the last 14 closed UTC
dates. The check does not repair records, move the cursor, or prove
which release missed a record. Only days that go unchecked for three days or
expire raise a health notice. A typical day takes three GitHub API calls plus a
few raw file reads and needs no token.
