"""script-purpose: Freeze the generic diagnostic vocabulary from source literals.
script-class: generator
script-trigger: Manual regeneration and the vocabulary gate.
script-tests: tools/test-gen-vocabulary.py, tools/test-t3a-owner-vocabulary.py

Read Cornicen source and write vocabulary.py, or compare it with --check.
Exit 0 on success, 1 for stale generated output, or 2 for invalid arguments.
"""

import argparse
import ast
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
PUNCTUATION = '.,;:!?()[]{}<>"\''
EXCEPTIONS = (
    'OperationalError', 'IntegrityError', 'DatabaseError', 'JSONDecodeError',
    'HTTPError', 'URLError', 'TOMLDecodeError', 'SSLError', 'TimeoutError',
    'InterfaceError', 'DataError', 'InternalError', 'ProgrammingError',
    'NotSupportedError', 'BadZipFile', 'LargeZipFile', 'IncompleteRead',
    'RemoteDisconnected', 'HTTPException', 'InvalidURL', 'SSLCertVerificationError',
)
# Words whose source literal is gone; frozen fixtures still pin the full list.
RETIRED = (r'^>]+)>;\s*rel="next', 'digest,fetched_at')
FIXED_PROTOCOL_LITERALS = {
    'render.py': frozenset(('CISA required action: ', 'requiredAction',
                            'CISA forensic triage: ', 'forensicTriage')),
}
# Part A's structured status, reload and explain values have their own
# provenance. They must not make arbitrary exception text more permissive.
STRUCTURED_DIAGNOSTIC_LITERALS = {
    'adapterstore.py': frozenset((
        'debian:unconfirmed', "DELETE FROM meta WHERE k='debian:last_attempt'",
        'result not confirmed', 'Debian health commit failed (%s)',
        'Debian health settlement failed (%s)',
    )),
    'sources/osv_debian.py': frozenset(('unconfirmed',)),
    'osv.py': frozenset(('GIT', 'repo')),
    'advisory_verdict.py': frozenset((
        'osv-selector;',
        'SELECT * FROM advisory_evidence WHERE source=? AND source_id=?',
        'SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package<?',
        'SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package>=?',
        'SELECT * FROM advisory_evidence WHERE source=? AND source_id=? AND package=?',
    )),
    'store.py': frozenset((
        'CREATE INDEX IF NOT EXISTS identity_redirects_new ON identity_redirects(new_id, old_id)',
        'CREATE INDEX IF NOT EXISTS affected_latches_record ON affected_latches(record_id)',
        'CREATE INDEX IF NOT EXISTS advisory_evidence_package ON advisory_evidence(source, source_id, package)',
        """CREATE INDEX IF NOT EXISTS advisory_history_identity
                ON meta(json_extract(substr(k,18), '$[1]')) WHERE k GLOB 'advisory_history:*'""",
    )),
    'sources/cvelist.py': frozenset((
        'CVE List fetch failed at %s: %s', 'processing', 'listing page ', ' attempt ', ' of ',
        'end-of-day tag lookup', 'pinned snapshot tag lookup',
        'delta asset download', 'snapshot asset download',
    )),
    'cli.py': frozenset((
        'matching configuration differs from what the daemon applied',
        # The watch check scheme warning.
        'cpython', 'python', 'scheme warning: ', ': CPython watches need scheme = "python"; "',
        '" does not order CPython pre-releases, so a match can read unknown or be wrong',
    )),
    'engine.py': frozenset(('_decoded_advisories', 'watchlist_rejected', 'retries', 'rejected+retries',
                         'health_episode:watchlist', 'last_error:watchlist',
                         'deferred_recovery:', 'No watch-list work pending', 'unclear')),
    'render.py': frozenset(('retries', 'rejected+retries', 'Watchlist work still pending',
                            'Watchlist reload rejected and watchlist work still pending',
                            'unclear', 'Was affected: ',
                            ' — can no longer tell; treat as affected until checked')),
    'scheduler.py': frozenset(('watchlist_rejected', 'watch list apply failed (')),
}
STRUCTURED_DIAGNOSTIC_CLASSES = {
    'model.py': frozenset(('DeferredPoll',)),
    'sources/cvelist.py': frozenset(('_FetchStep',)),
    'diagnostics.py': frozenset(('CycleFailure',)),
    'watchlist.py': frozenset(('_ValidatedDocument',)),
}


def generate(root=ROOT):
    words = {name.casefold() for name in EXCEPTIONS + RETIRED}
    for path in sorted((root / 'src/cornicen').rglob('*.py')):
        if path.name == 'vocabulary.py':
            continue
        relative = path.relative_to(root / 'src/cornicen').as_posix()
        # Structured audit output has fixed text and typed fields. Its
        # protocol must not broaden the generic diagnostic allowlist.
        if relative in {
            'versionsfile.py', 'importer.py', 'gap_protocol.py', 'sources/cvelist_gap.py',
            'advice.py',
        }:
            continue
        fixed_literals = (FIXED_PROTOCOL_LITERALS.get(relative, frozenset())
                          | STRUCTURED_DIAGNOSTIC_LITERALS.get(relative, frozenset()))
        fixed_classes = STRUCTURED_DIAGNOSTIC_CLASSES.get(relative, ())
        tree = ast.parse(path.read_text(encoding='utf-8'))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if (node.body and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)):
                    docstrings.add(id(node.body[0].value))
            if isinstance(node, ast.ClassDef) and node.name not in fixed_classes:
                words.add(node.name.casefold())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str) or id(node) in docstrings:
                continue
            if node.value in fixed_literals:
                continue
            for token in node.value.split():
                core = token.strip(PUNCTUATION)
                if (core.isascii() and re.search('[A-Za-z]', core)
                        and not re.search(r'CVE-\d|GHSA-', core, re.IGNORECASE)):
                    words.add(core.casefold())
    return ('# Generated by tools/gen_vocabulary.py; do not edit.\n\nWORDS = frozenset({\n'
            + ''.join(f'    {word!r},\n' for word in sorted(words)) + '})\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    target = ROOT / 'src/cornicen/vocabulary.py'
    generated = generate()
    if args.check:
        return 0 if target.exists() and target.read_text(encoding='utf-8') == generated else 1
    target.write_text(generated, encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
