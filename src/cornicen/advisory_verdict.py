# script-purpose: Resolve Debian per-CVE votes and route records by indexed advisory lookups.
# script-class: pipeline-tool
# script-trigger: Engine advisory evaluation and CLI explain.
# script-tests: tests/test_debian_start.py
"""Read scoped evidence and return its verdict. No network access or writes.

Library API, no command entry point or exit codes.
"""
import json

from cornicen import advisory, cnascope
from cornicen.applicability import Result, State
from cornicen.osv import OSV_SOURCES
from cornicen.validate import CVE_ID


OSV_PREFIX = 'osv-selector:'
OSV_END = 'osv-selector;'  # the first string after every one with the prefix


def matching_owners(db, identity, watch, aliases, scope=None, equivalents=()):
    """Return {(source, source_id): own} for the advisories in advisory.matching_rows.

    own is true when one of the matching rows carries this identity. A whole
    export is evaluated against every watch, and one notice can list thousands
    of CVEs with the same packages. This identity's rows almost always settle
    it, so its siblings are read only when they do not.
    """
    scope = scope or {}

    def matches(rows):
        return any(advisory.scope_matches(row, scope, equivalents)
                   and advisory.evaluate_row(row, watch, aliases) is not None for row in rows)

    own = {}
    for row in advisory.rows_for(db, identity):
        own.setdefault((row['source'], row['source_id']), []).append(row)
    owners = {}
    for owner, rows in own.items():
        if matches(rows):
            owners[owner] = True
        elif matches(_siblings(db, owner, watch)):
            owners[owner] = False
    return owners


def _siblings(db, owner, watch):
    """Yield an advisory's rows, without the packages this watch cannot match."""
    if owner[0] not in OSV_SOURCES:
        # Elsewhere the prefix is an ordinary vendor name, as in advisory.osv_row.
        yield from db.execute('SELECT * FROM advisory_evidence WHERE source=? AND source_id=?', owner)
        return
    yield from db.execute('SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package<?',
                          (*owner, OSV_PREFIX))
    yield from db.execute('SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package>=?',
                          (*owner, OSV_END))
    for package in dict.fromkeys(f'{OSV_PREFIX}{s.ecosystem}#{s.package}' for s in watch.osv):
        yield from db.execute('SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package=?',
                              (*owner, package))


def route(db, identity, watch, aliases, scope=None, equivalents=()):
    """Return advisory.route using the indexed lookup above."""
    if matching_owners(db, identity, watch, aliases, scope, equivalents):
        return 'advisory'
    if (db.execute('SELECT 1 FROM meta WHERE k=?', (advisory.history_key(identity, watch),)).fetchone()
            and db.execute('SELECT 1 FROM pairs WHERE watch_id=? AND record_id=?', (watch.id, identity)).fetchone()):
        return 'advisory'
    return 'v1'


def metadata(db, identity, watch, aliases, scope=None, equivalents=(), decoded=None):
    """Return advisory.metadata for a watch, reading only its owners' records.

    decoded reuses each record for a caller that writes none between calls.
    """
    owners = set(matching_owners(db, identity, watch, aliases, scope, equivalents))
    if not owners:
        history = db.execute('SELECT v FROM meta WHERE k=?', (advisory.history_key(identity, watch),)).fetchone()
        owners = {tuple(owner) for owner in json.loads(history[0])} if history else set()
    decoded = {} if decoded is None else decoded
    for owner in sorted(owners):
        if owner not in decoded:
            row = db.execute('SELECT json FROM advisories WHERE source=? AND source_id=?', owner).fetchone()
            data = json.loads(row[0]) if row else None
            decoded[owner] = data, frozenset(advisory.identities(data)) if data else frozenset()
        data, identities = decoded[owner]
        if data and (identity in identities or (
                identity == advisory.parent_id(data) and advisory.has_identity(db, identity))):
            return data
    return None


def debian_verdict(db, identity, watch, aliases, *, record=None, kev=None, scope=None, equivalents=()):
    """Return a verdict when a Debian answer supersedes its membership row."""
    if not watch.osv or not CVE_ID.fullmatch(identity):
        return None
    scope = scope or {}
    rows = [row for row in advisory.rows_for(db, identity)
            if advisory.scope_matches(row, scope, equivalents)]
    answers, membership = set(), []
    for index, row in enumerate(rows):
        if advisory.osv_row(row) and advisory._osv_selector(row, watch):
            selector = row['source'], row['package']
            if 'product_id' in json.loads(row['provenance']):
                answers.add(selector)
            else:
                membership.append((index, selector))
    omitted = {index for index, selector in membership if selector in answers}
    if omitted:
        return _resolve_scoped((row for index, row in enumerate(rows) if index not in omitted),
                               watch, aliases, record, kev, scope, equivalents)
    return None


def _resolve_scoped(rows, watch, aliases, record, kev, scope, equivalents):
    """Combine the remaining votes using the ordinary CNA precedence rules."""
    cna = [vote for vote in cnascope.scoped_verdicts(record, watch, aliases)
           if advisory.scope_matches(dict(release=vote.release, platform=vote.platform), scope, equivalents)]
    evidence, states = [], []
    for row in rows:
        state = advisory.evaluate_row(row, watch, aliases)
        if state is None or state is advisory.ABSTAIN:
            continue
        evidence.append(f"{row['source']}: {state.value}")
        decisive = [vote.state for vote in cna if vote.authoritative
                    and advisory.same_scope(row, vote, aliases, equivalents, scheme=watch.scheme)]
        states.append(advisory.aggregate(decisive) if decisive else state)
    states.extend(vote.state for vote in cna)
    evidence.extend(vote.evidence for vote in cna)
    state = advisory.aggregate(states)
    return Result(state, bool(kev), '; '.join(evidence), 'medium' if state == State.UNKNOWN else 'high')
