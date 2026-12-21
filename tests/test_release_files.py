"""Release files keep their exact bytes in a Git checkout on every system.

The preflight, the reliability policy's binding to the model file and the frozen
tuning protocol compare exact bytes with recorded SHA-256 digests. Git for Windows
converts LF to CRLF on checkout by default, which made a clone on Windows fail the
preflight and left the demo without scores. The preflight also named files with
backslashes on Windows, so it failed there whatever the line endings.
"""
import importlib.util
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('kor_preflight', ROOT/'scripts/preflight.py')
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)

# Settings under which Git writes CRLF on checkout: the default of Git for Windows,
# and core.eol=crlf, which applies to every file that the attributes mark as text.
CONVERTING = (('-c', 'core.autocrlf=true'), ('-c', 'core.autocrlf=false', '-c', 'core.eol=crlf'))
GENERAL_FAILURE = ('Preflight failed: required files, checksums or runtime readiness differ. '
                   'No demo was published.\n')


def git(*args, stdin=None):
    result = subprocess.run(['git', *args], cwd=ROOT, input=stdin, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'git {" ".join(args)} failed: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout


def stored_bytes(objects):
    """The bytes of each object as the repository stores them, read with one git cat-file --batch."""
    names = sorted(set(objects))
    output = git('cat-file', '--batch', stdin=''.join(name + '\n' for name in names).encode())
    stored, position = {}, 0
    for name in names:
        end = output.index(b'\n', position)
        size = int(output[position:end].split()[2])
        stored[name] = output[end + 1:end + 1 + size]
        position = end + 1 + size + 1
    return stored


class GitCheckoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ROOT/'.git').exists():
            raise unittest.SkipTest('Needs a Git checkout of this repository, not a downloaded archive.')
        if shutil.which('git') is None:
            raise unittest.SkipTest('Needs Git.')

    def test_checkouts_that_convert_line_endings_keep_every_file_byte_for_byte(self):
        # Each entry is "<mode> <object> <stage>\t<path>".
        entries = [entry.split(b'\t', 1) for entry in git('ls-files', '--stage', '-z').split(b'\0') if entry]
        objects = {path.decode(): info.split()[1].decode() for info, path in entries}
        stored = stored_bytes(objects.values())
        for config in CONVERTING:
            with self.subTest(config=' '.join(config[1::2])), tempfile.TemporaryDirectory() as folder:
                git(*config, 'checkout-index', '--all', f'--prefix={Path(folder).as_posix()}/')
                changed = [path for path, name in objects.items() if (Path(folder)/path).read_bytes() != stored[name]]
                self.assertEqual(changed, [], 'Git changed these files on checkout. .gitattributes must keep them as stored.')

    def test_files_added_later_are_stored_with_lf_unless_they_are_raw_bytes(self):
        body = b'{"rule": "travel"}\r\n{"rule": "vpn"}\r\n'

        def stored(path):
            # hash-object --path converts the bytes as git add would at that path, without storing them.
            return git('-c', 'core.safecrlf=false', 'hash-object', '--stdin', f'--path={path}', stdin=body)

        def unconverted(content):
            return git('hash-object', '--stdin', stdin=content)

        self.assertEqual(stored('src/runtime/added.py'), unconverted(body.replace(b'\r\n', b'\n')))
        for path in ('native/fuzz/corpus/json/added.json', 'models/added.joblib', 'data/added.gz',
                     'app/added.png', 'app/added.gif'):
            with self.subTest(path=path):
                self.assertEqual(stored(path), unconverted(body))


class PreflightTest(unittest.TestCase):
    def setUp(self):
        self.copy_release_files()

    def copy_release_files(self):
        """Copy the release files and the manifest, all that the preflight reads, into a new folder."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.copy = Path(folder.name)
        for path in [*preflight.files(), preflight.MANIFEST]:
            target = self.copy/path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

    def run_preflight(self):
        return subprocess.run([sys.executable, str(self.copy/'scripts/preflight.py')], cwd=self.copy,
                              capture_output=True, text=True, timeout=300)

    def convert(self, name, edit=b''):
        """Write a release file as a checkout that converts line endings would, perhaps edited too."""
        path = self.copy/name
        path.write_bytes((path.read_bytes() + edit).replace(b'\n', b'\r\n'))

    def test_a_copy_of_the_release_files_passes(self):
        result = self.run_preflight()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['release_files'], len(preflight.files()))

    def test_files_with_windows_line_endings_get_a_message_that_says_so(self):
        names = sorted(path.relative_to(ROOT).as_posix() for path in preflight.files() if b'\n' in path.read_bytes())
        for name in names:
            self.convert(name)
        result = self.run_preflight()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr,
                         f'Preflight failed: {len(names)} release files, such as {names[0]}, have Windows line endings '
                         '(CRLF) instead of LF, so their checksums differ. Git for Windows converts line endings like '
                         'this on checkout by default. Clone the repository again: its .gitattributes keeps LF in new '
                         'clones. No demo was published.\n')
        self.assertEqual(result.stdout, '')

    def test_one_file_with_windows_line_endings_is_named(self):
        self.convert('app/company.html')
        result = self.run_preflight()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr,
                         'Preflight failed: The release file app/company.html has Windows line endings (CRLF) instead '
                         'of LF, so its checksum differs. Git for Windows converts line endings like this on checkout '
                         'by default. Clone the repository again: its .gitattributes keeps LF in new clones. No demo '
                         'was published.\n')

    def test_other_changes_keep_the_general_message(self):
        # The line endings explain a failure only when every difference from the manifest comes from them.
        def edit():
            path = self.copy/'src/runtime/risk.py'
            path.write_bytes(path.read_bytes() + b'# edited\n')

        def change_version():
            path = self.copy/'outputs/release_manifest.json'
            path.write_text(json.dumps({**json.loads(path.read_text()), 'version': 'els-release-manifest-v0'}))

        changes = {'another file edited': edit,
                   'another file deleted': lambda: (self.copy/'src/runtime/risk.py').unlink(),
                   'a file added': lambda: (self.copy/'app/added.js').write_bytes(b'// added\n'),
                   'another manifest version': change_version}
        for crlf in (False, True):
            for change, apply in changes.items():
                with self.subTest(change=change, crlf=crlf):
                    self.copy_release_files()
                    if crlf:
                        self.convert('app/company.html')
                    apply()
                    result = self.run_preflight()
                    self.assertEqual((result.returncode, result.stderr), (1, GENERAL_FAILURE))
        with self.subTest(change='the CRLF file edited too'):
            self.copy_release_files()
            self.convert('app/company.html', edit=b'<!-- edited -->\n')
            result = self.run_preflight()
            self.assertEqual((result.returncode, result.stderr), (1, GENERAL_FAILURE))

    def test_release_names_use_forward_slashes_on_every_system(self):
        self.assertEqual(preflight.release_name(PureWindowsPath(r'C:\Kor\app\company.html'), PureWindowsPath(r'C:\Kor')),
                         'app/company.html')
        self.assertEqual(preflight.release_name(PurePosixPath('/srv/Kor/src/runtime/risk.py'), PurePosixPath('/srv/Kor')),
                         'src/runtime/risk.py')

    def test_the_manifest_matches_where_paths_use_backslashes(self):
        class WindowsStylePath:
            """A release file whose path from the root renders with backslashes, as on Windows."""
            def __init__(self, path):
                self.path = path

            def relative_to(self, root):
                return PureWindowsPath(*self.path.relative_to(root).parts)

            def read_bytes(self):
                return self.path.read_bytes()

        release = [WindowsStylePath(path) for path in preflight.files()]
        with patch.object(preflight, 'files', lambda: release):
            computed = preflight.manifest()
        self.assertEqual(computed, json.loads(preflight.MANIFEST.read_text()))


if __name__ == '__main__':
    unittest.main()
