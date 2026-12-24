import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HARNESS = Path('tests/replay_v11/crash_replay.py')
EXISTING = tuple('tests.test_task' + name for name in
                 ('1_a', '1_b2', '2_b2', '3_b2', '4_b2', '6_b2'))
RECOGNITION = 'tests.test_crash_replay_recognition'
RECOGNITION_COUNT = 10
LEGACY_HARNESS = Path('tests/crash_replay_review_legacy.py')


def load_harness(name, path, source=None):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(path.read_text() if source is None else source, str(path), 'exec'),
             module.__dict__)
    finally:
        del sys.modules[name]
    return module


def scenarios():
    from tests.replay_v11.harness import SCENARIOS

    return sorted(path.name.removesuffix('.input.jsonl')
                  for path in SCENARIOS.glob('*.input.jsonl'))


def run_all(module):
    if hasattr(module, 'run_all'):
        return module.run_all()
    return {name: module.run(name) for name in scenarios()}


def scratch_tree():
    scratch = TemporaryDirectory(dir=ROOT, prefix='fictional-replay-')
    try:
        tree = Path(scratch.name)
        for name in ('src', 'tests', 'docs', 'tools'):
            shutil.copytree(ROOT / name, tree / name, ignore=shutil.ignore_patterns('__pycache__'))
        for name in ('README.md', 'pyproject.toml'):
            shutil.copy2(ROOT / name, tree / name)
        (tree / 'tmp').mkdir()
    except BaseException:
        scratch.cleanup()
        raise
    return scratch


def child(tree, *args):
    return subprocess.run([sys.executable, *args], cwd=tree, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=os.environ | {'PYTHONPATH': 'src', 'PYTHONDONTWRITEBYTECODE': '1',
                                            'TMPDIR': str(tree / 'tmp')})


def test_count(result):
    match = re.search(r'^Ran (\d+) tests? in ', result.stdout, re.MULTILINE)
    if match is None:
        raise AssertionError(result.stdout)
    return int(match[1])


def replace(source, before, after):
    if source.count(before) != 1:
        raise AssertionError(f'Expected one source fragment {before!r}')
    return source.replace(before, after)
