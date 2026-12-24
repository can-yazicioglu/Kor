#!/usr/bin/env python3
"""Run the demo's Python tests with the standard library only.

The Quick start needs Python 3.10 or later and no packages. The model training and
evaluation tests need the packages in requirements.txt, so this runner blocks those
packages, which selects the same tests whether they are installed or not, and runs every
other test that the unittest discover commands of CI find in tests/ and app/tests/. It
fails when a test module that is not listed as a training test cannot be imported without
those packages or skips itself because they are missing, when a listed one runs without
them, and when the tests import a module from an installed package. Tests that start their
own Python processes are only checked in an environment without packages, as CI runs them.
"""
import fnmatch
import importlib
import os
from pathlib import Path
import sys
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
# The test folders and file patterns of the CI commands: the default pattern of unittest discover
# for tests/ and -p 'test_*.py' for app/tests/.
FOLDERS = {'tests': 'test*.py', 'app/tests': 'test_*.py'}
# The import names of the packages in requirements.txt and requirements-optional.txt.
TRAINING_PACKAGES = frozenset({'joblib', 'matplotlib', 'numpy', 'pandas', 'sklearn', 'xgboost'})
# The test modules that need them. CI runs these in its full environment.
TRAINING_TESTS = frozenset({
    'tests/test_model_tuning.py',
    'tests/test_models.py',
    'tests/test_password_policy_evaluation.py',
    'tests/test_reliability_evaluation.py',
    'tests/test_tuned_release.py',
    'tests/test_tuning_artifacts.py',
})


def block_training_packages():
    # An import of a name that maps to None fails with ModuleNotFoundError, as for a missing package.
    for name in TRAINING_PACKAGES:
        sys.modules[name] = None


def blocked_import(error):
    """Whether this error is the failed import of a training package."""
    return isinstance(error, ModuleNotFoundError) and (error.name or '').partition('.')[0] in TRAINING_PACKAGES


def skipped_without_package(skip):
    """Whether a test module skipped itself because a training package is missing.

    Such a module catches the ImportError and raises unittest.SkipTest from it or while handling it."""
    errors, seen = [skip], set()
    while errors:
        error = errors.pop()
        if error is None or id(error) in seen:
            continue
        seen.add(id(error))
        if blocked_import(error):
            return True
        errors += [error.__cause__, error.__context__]
    return False


def packages_with_tests(top, pattern):
    """The packages in top that unittest discover would load test modules from.

    discover goes from top only into folders that have an __init__.py, and in them loads the
    modules whose names match the pattern."""
    found = []
    folders = [path for path in top.iterdir() if (path / '__init__.py').is_file()]
    while folders:
        folder = folders.pop()
        if any(fnmatch.fnmatch(path.name, pattern) for path in folder.glob('*.py')):
            found.append(folder)
        folders.extend(path for path in folder.iterdir() if (path / '__init__.py').is_file())
    return sorted(found)


def skipped_module(name, reason):
    """A test that reports a test module that skipped itself, as unittest discover does."""
    @unittest.skip(reason)
    def test(self):
        pass
    return type('ModuleSkipped', (unittest.TestCase,), {name: test})(name)


def load(loader):
    """Load the tests that run without the training packages.

    Returns the suite, the test files that need the training packages and the problems found."""
    suite = unittest.TestSuite()
    needs_packages = set()
    not_loaded = set()
    problems = []
    for folder, pattern in FOLDERS.items():
        top = ROOT / folder
        # unittest discover also loads the tests of packages in these folders. This script does not.
        for package in packages_with_tests(top, pattern):
            problems.append(f'{package.relative_to(ROOT).as_posix()} is a package, whose tests this script would '
                            'leave out. Keep the test modules directly in the test folders.')
        sys.path.insert(0, str(top))
        for path in sorted(top.glob(pattern)):
            name = path.relative_to(ROOT).as_posix()
            try:
                module = importlib.import_module(path.stem)
            except ModuleNotFoundError as error:
                if blocked_import(error):
                    needs_packages.add(name)
                    continue
                problems.append(f'{name} cannot be imported:\n{traceback.format_exc()}')
                not_loaded.add(name)
                continue
            except unittest.SkipTest as skip:
                if skipped_without_package(skip):
                    needs_packages.add(name)
                    continue
                suite.addTest(skipped_module(path.stem, str(skip)))
                not_loaded.add(name)
                continue
            except Exception:
                problems.append(f'{name} cannot be imported:\n{traceback.format_exc()}')
                not_loaded.add(name)
                continue
            loaded = Path(module.__file__).resolve()
            if loaded != path.resolve():
                problems.append(f'{name} has the same module name as {loaded.as_posix()}, which was loaded instead.')
                continue
            suite.addTests(loader.loadTestsFromModule(module))
    for name in sorted(needs_packages - TRAINING_TESTS):
        problems.append(f'{name} needs a training package, which the demo must run without. '
                        'If it is a training test, add it to TRAINING_TESTS in scripts/stdlib_tests.py.')
    for name in sorted(TRAINING_TESTS - needs_packages - not_loaded):
        problems.append(f'{name} is listed in TRAINING_TESTS but runs without the training packages. '
                        'Remove it from that list, so that it runs here too.')
    return suite, needs_packages, problems


def installed_packages(before):
    """Names of the modules imported since start-up from an installed package."""
    found = []
    for name, module in list(sys.modules.items()):
        location = getattr(module, '__file__', None)
        if name in before or not location:
            continue
        parts = Path(location).resolve().parts
        if 'site-packages' in parts or 'dist-packages' in parts:
            found.append(name)
    return sorted(found)


def main():
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    before = set(sys.modules)
    block_training_packages()
    suite, needs_packages, problems = load(unittest.TestLoader())
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    imported = installed_packages(before)
    if imported:
        problems.append('The tests imported modules from installed packages: ' + ', '.join(imported) + '.')
    print(f'{result.testsRun} tests ran with the standard library only, {len(result.skipped)} of them skipped. '
          f'Left out {len(needs_packages)} test modules that need the training packages.')
    for problem in problems:
        print(f'Problem: {problem}', file=sys.stderr)
    return 0 if result.wasSuccessful() and not problems else 1


if __name__ == '__main__':
    sys.exit(main())
