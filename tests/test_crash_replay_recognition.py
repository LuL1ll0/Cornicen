from collections import defaultdict
from hashlib import sha256
import unittest
from unittest.mock import patch

from cornicen.engine import Engine
from tests.replay_v11 import crash_replay, harness
from tests.replay_v11.fixture_adapter import ValidationBackend


# Uninterrupted crash points captured before commit recognition was enforced.
POINT_DIGESTS = {
    'aggregate': '0250fe14dc0368e258d0793e37a40159ed900d25e487c47fee6fc311db495c49',
    'alias_episode': '853436c10418d250746aaf35e51dec524dd6df1b2b68c6fa7c8308c70dc2885f',
    'audits': '93ffee1e1e3450845bfacb0d5c5b7116a50be9591cd9769495e202cd2b91f08a',
    'bad_member': '0ee901bb9516ea7febcd0b6371283723f51fa7faa65f0eabfc7f36525b5bc06e',
    'baseline_is_local': '87c80cc46815cb4e95d5808721f3830f8d3bebd85e822adf38af6ee3b0910454',
    'boundary': '58498054681bd68ea5765426cb2a831c8de9c43368f1bf165840dc7769c71e94',
    'cisco_bad_member': 'cb4b08ded59c66894de732f14d4ecbf69aa521367f5174f181b18a36c3dd0818',
    'cisco_inventory': 'b9780029ec00821a3485a4d005154a9680585ec93870c939f2fc37e5bdb971c1',
    'cisco_platform': '8f805a1a0c6a98e37ea256d7e930108198a2408a894e9442c8abeaf886bdf56f',
    'csaf': 'b39dcf9c2aad77b4b68fe74dd3ac90f8c3fb12799b310297a5d0d559b9d853f0',
    'csaf_inventory': '18a518cc16b2a3e239a7a90ab5a6c8a40a9907f059dde8f60e0cd5866e3d87c8',
    'debian_aggregate': '639292b74574f6e059b981ca48e4fdc59e460ccd3537d121158443e7c2b2d665',
    'debian_boundary': '62531cbaf07deb0b31544a1f5794b9a8f43695c0e181ba6955eae58d6ce47e2b',
    'debian_bounds': '69207fcb8001773d87fb142474459dffa0aa5368639e7c38d1e85d8b67815933',
    'debian_exports': '8559091601da98c0e4f42f43ab4b3998128323060fe8f6269d334ba914c8d50b',
    'debian_split': '3b8bc8a2229e00c298663720562b0b6de50fec6740583495ff7480d2304a5e38',
    'empty_enumeration': 'ada0908c4429d2e4fbc8837703020aa2b6c85a87c2d88e821471b456c423df1f',
    'github_empty': 'e8d1a85f374502bcd6115c1ddb8b2758e17926d2ba9797f50b4b84ea23eef7c1',
    'github_null_cve_fix': '8d35fd9a86b93b41a04dc294abe046989c43a9bad2b356c59e2a24b10cfd0197',
    'github_pages': '2699b9fee1bf9a3ee6c1f30bc20e734367bad8efc18c537e9613dfb104273acc',
    'late_identity': '3fd902d3732f8f5fde3bf0e9a648bce53f1914d2426a0d433c0c846169131b5e',
    'msrc_bootstrap': '7c92f0ea8b7381c8d12ababab3901764d29254f45468c5ad39582938babb6d0c',
    'rebaseline_gap': '32e644b7cd948f56b8329c5c5618b8139039ab8110099fbf86aaa363b9ed8e8c',
    'split': '15b625df430ce3fe5674c069dba0a532a6846eb217f1fe58d4e29e713b8dc7b1',
    'synology_boundary_empty': '032ba46f3b2770d3e4eefd1f787cdfde6dc3d306bf19861b8d22fb2a7cdcf456',
    'synology_boundary_html': '032ba46f3b2770d3e4eefd1f787cdfde6dc3d306bf19861b8d22fb2a7cdcf456',
    'synology_boundary_malformed': '032ba46f3b2770d3e4eefd1f787cdfde6dc3d306bf19861b8d22fb2a7cdcf456',
    'synology_guid_variant': 'edc1ef7ca1f32d0878efacae7aa371dfff531f01af2367f8caf8e3d71a510ed7',
    'synology_t1t2': '959390b68d8723809d2aee807f27a054e80a1bd812129bb79c725e6f543b133a',
    'synology_t3t4': '403cb8f35ce240c22ea53677b0a46696c9a9182800fcaea1b8695c6fc3514bf5',
    'synthetic_github_identifier': '4abc293c67aaeb707bec8360693a8ccbad58c0282ff0df6a077f844b6690118b',
    'synthetic_identifier': '0a1edf4fc73d8723bf69e3fbc2c558a84f18ded74306453062fd83d1ea069dfb',
    'synthetic_optional': 'c872cabce8a152a10e162497f23ab5b74651b9d4bf63cfae9235e66b96df9ca7',
    'withdrawal_reissue': '8e6741e38513b17924bfbc27ed60d52d3924b9c74e782b31d34afb0bab4661fb',
}


def point_digest(points):
    # Keep each site's position within its function stable when lines move.
    parsed = []
    lines = defaultdict(set)
    for point in points:
        kind, site, side = point.split(':')
        file, function, line = site.split('/')
        key = file, function
        parsed.append((kind, key, int(line), side))
        lines[key].add(int(line))
    ordinals = {key: {line: i for i, line in enumerate(sorted(sites), 1)}
                for key, sites in lines.items()}
    canonical = '\n'.join(f'{kind}:{file}/{function}/{ordinals[file, function][line]}:{side}'
                          for kind, (file, function), line, side in parsed)
    return sha256(canonical.encode()).hexdigest()


def run_suite():
    # The baseline harness exposed only individual runs.
    names = sorted(path.name.removesuffix('.input.jsonl')
                   for path in harness.SCENARIOS.glob('*.input.jsonl'))
    return getattr(crash_replay, 'run_all',
                   lambda: {name: crash_replay.run(name) for name in names})()


def fictional_transaction(store):
    with store.transaction():
        pass


class CrashReplayRecognitionTests(unittest.TestCase):
    def test_unknown_transaction_names_scenario_and_function(self):
        action = ValidationBackend.action

        def action_with_transaction(backend, row):
            if 'cycle' in row:
                fictional_transaction(backend.store)
            return action(backend, row)

        with patch.object(ValidationBackend, 'action', action_with_transaction):
            with self.assertRaisesRegex(AssertionError, r'boundary.*fictional_transaction'):
                crash_replay.run('boundary')

    def test_second_transaction_in_recognised_function(self):
        isolated = Engine._isolated

        def _isolated(engine, *args, **kwargs):
            result = isolated(engine, *args, **kwargs)
            with engine.store.transaction():
                pass
            return result

        _isolated.__code__ = _isolated.__code__.replace(
            co_filename=isolated.__code__.co_filename)
        with patch.object(Engine, '_isolated', _isolated):
            with self.assertRaisesRegex(AssertionError, r'aggregate.*_isolated.*expected 1.*observed 2'):
                crash_replay.run('aggregate')

    def test_empty_skip_reason(self):
        file = 'src/cornicen/sources/github_advisories.py'
        skips = getattr(crash_replay, 'SKIPPED_SITES', {})
        with patch.object(crash_replay, 'SKIPPED_SITES',
                          skips | {(file, 'set_hold', 1): (('github',), '')}, create=True):
            with self.assertRaisesRegex(AssertionError, r'set_hold.*empty.*reason'):
                run_suite()

    def test_unreached_entries_name_the_site(self):
        file = 'fictional_media.py'
        entries = (
            ('SKIPPED_SITES', (file, 'fictional_skip', 1), (('foundation',), 'fictional fixture')),
            ('SITE_COUNTS', (file, 'fictional_count'), 1),
        )
        for table, key, value in entries:
            with self.subTest(table=table):
                original = getattr(crash_replay, table, {})
                with patch.object(crash_replay, table, original | {key: value}, create=True):
                    with self.assertRaisesRegex(AssertionError, rf'unreached.*{key[1]}'):
                        run_suite()

    def test_crash_points_match_unmodified_harness(self):
        runs = run_suite()
        self.assertEqual(runs.keys(), POINT_DIGESTS.keys())
        for name, replay in runs.items():
            with self.subTest(scenario=name):
                self.assertEqual(point_digest(replay.points), POINT_DIGESTS[name])

    def test_additional_adapter_timelines_through_crash_wrapper(self):
        for name in ('csaf_inventory', 'synology_boundary_empty',
                     'synology_boundary_html', 'synology_boundary_malformed'):
            with self.subTest(scenario=name):
                replay = crash_replay.run(name)
                expected = harness.load_expected(name)
                harness.assert_notifications(replay.result, expected)
                for row in expected:
                    harness.assert_line(replay.result, row, expected)

    def test_unlisted_skip_is_rejected_when_site_count_matches(self):
        key = ('src/cornicen/sources/github_advisories.py', 'set_hold', 1)
        skips = crash_replay.SKIPPED_SITES.copy()
        del skips[key]
        with patch.object(crash_replay, 'SKIPPED_SITES', skips):
            with self.assertRaisesRegex(AssertionError, r'github_.*set_hold.*unrecognised skip'):
                crash_replay.run('github_empty')

    def test_skip_entry_with_empty_family_list_is_rejected(self):
        key = ('fictional_media.py', 'fictional_skip', 1)
        skips = crash_replay.SKIPPED_SITES | {key: ((), 'Write fictional fixture state')}
        with patch.object(crash_replay, 'SKIPPED_SITES', skips):
            with self.assertRaisesRegex(AssertionError, r'unreached skip entry .*fictional_skip.*no families'):
                run_suite()

    def test_inventory_interrupts_the_second_debian_stage(self):
        points = [
            'debian_stage_members:fictional_media.py/stage/1:before',
            'debian_stage_members:fictional_media.py/stage/1:after',
            'debian_stage_members:fictional_media.py/stage/2:before',
            'debian_stage_members:fictional_media.py/stage/2:after',
        ]

        def replay(name, crash_index=None, *, inventory=None):
            family = {'csaf': 'msrc', 'cisco_platform': 'cisco',
                      'synology_t3t4': 'synology'}.get(name, 'debian')
            stage_points = [point.replace('debian_', f'{family}_') for point in points]
            ticks = [None] * len(stage_points)
            if name in ('debian_exports', 'synology_t3t4'):
                stage_points.append(f'{family}__accept_batch:fictional_media.py/accept/3:after')
                ticks.append(next(row['t'] for row in harness.load_timeline(name) if 'command' in row))
            return crash_replay.CrashRun(None, {}, stage_points, False, point_ticks=ticks)

        with patch.object(crash_replay, 'run', side_effect=replay) as run, \
                patch.object(crash_replay.CommitInventory, 'check_complete'):
            crash_replay.run_all()
        interruptions = [args for args, _ in run.call_args_list
                         if len(args) == 2 and args[0] == 'debian_exports']
        self.assertEqual(interruptions[0], ('debian_exports', 3))

    def test_rejected_site_does_not_inject_a_crash(self):
        points = crash_replay.run('aggregate').points
        index = next(i for i, point in enumerate(points) if point.startswith('record:'))
        rejected = points[index].split(':')[1]
        observe = crash_replay.CommitInventory.observe
        interrupted = []

        def reject(inventory, name, family, frame, kind):
            file = crash_replay.source_file(frame.f_code.co_filename).rsplit('/', 1)[-1]
            if f'{file}/{frame.f_code.co_name}/{frame.f_lineno}' == rejected:
                return 'fictional rejected commit'
            return observe(inventory, name, family, frame, kind)

        class ObservedCrash(crash_replay.Crash):
            def __init__(self, point):
                super().__init__(point)
                interrupted.append(point)

        with patch.object(crash_replay.CommitInventory, 'observe', reject), \
                patch.object(crash_replay, 'Crash', ObservedCrash):
            with self.assertRaisesRegex(AssertionError, 'fictional rejected commit'):
                crash_replay.run('aggregate', crash_index=index)
        self.assertEqual(len(interrupted), 1)
        self.assertNotIn(rejected, interrupted[0])
