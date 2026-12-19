#!/usr/bin/env python3
"""Install the C library the way other projects use it, and build programs against the copies.

For a static and for a shared build, the script configures native/, runs its ctest tests and
installs it with cmake --install --prefix under a temporary folder, away from the prefix it was
configured with. It then checks:

- the installed files, and that the header is the one in include/kor/,
- for the shared library, its name libkor_score.so.MAJOR.MINOR and that the functions it exports
  are exactly the ones the header declares,
- for the static library, that every other global symbol has hidden visibility, so a shared
  library built from it does not export the internal helpers either,
- that the pkg-config file names the install prefix, and the configured prefix when DESTDIR
  stages the files, and that its flags are plain paths into the install,
- that tests/example.c builds against the installed copy with find_package(kor_score) and with
  pkg-config, and prints the expected result for one feature line, and that the header builds as
  C++17 when a C++ compiler is found, in a program that checks that kor_version() and
  kor_version_number() of the installed library give the header's version,
- that the versions of the pkg-config file and the CMake package are KOR_VERSION_* of the header,
  and that the CMake package accepts a request for its own major and minor version and refuses
  one for another minor version,
- for the shared library, that the Python ctypes version check in native/README.md loads it and
  reads its version, accepts a stub library of another patch version and refuses stub libraries
  of another major or minor version,
- that the installed kor-score accepts the committed model and policy and that --version prints
  the header's version,
- that the installed kor-score and shared library pass tools/check_hardening.py.

It also checks that include/kor/score.h marks every function it declares with KOR_API, that the
C API example in native/README.md is the code in tests/example.c, and that tests/example.c builds
in a project that adds native/ with add_subdirectory(), without kor's tests or install rules, and
handles a scored, an abstained and a refused line there.

    python native/tools/check_install.py
    CC=clang CXX=clang++ python native/tools/check_install.py --keep /tmp/kor-install-check

It needs cmake, ctest, pkg-config, and readelf and nm from GNU binutils, on an ELF platform such
as Linux, where LD_LIBRARY_PATH finds the shared library. CC and CXX choose the compilers as they
do for CMake, and CMAKE_GENERATOR may name a single or a multi-configuration generator.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "native"
HEADER = NATIVE / "include" / "kor" / "score.h"
EXAMPLE = NATIVE / "tests" / "example.c"
CONSUMER = NATIVE / "tests" / "consumer"
README = NATIVE / "README.md"
HARDENING = NATIVE / "tools" / "check_hardening.py"
MODEL = ROOT / "models" / "demo_model.json"
POLICY = ROOT / "models" / "reliability_policy.json"
# The three lines of the command line example in native/README.md.
EXAMPLE_LINE = (
    '{"attempts_2m": 12, "attempts_1h": 40, "distinct_accounts_2m": 9, "failed_ratio_24h": 1, '
    '"hour_deviation": 11.5, "typical_weekday": 0, "geo_velocity_kmh": 4800.5, '
    '"network_familiarity": "unfamiliar", "asn_category": "vpn", "device_managed": 0, "device_new": 1}'
)
EXAMPLE_OUTPUT = "risk 54: Login attempts in 2 minutes: positive model contribution (+6.20)\ncalibrated 13: review\n"
ABSTAINED_LINE = '{"attempts_2m": 1}'
ABSTAINED_OUTPUT = "no score: review_unscored\n"
REFUSED_LINE = '{"attempts_2m": 1,}'
REFUSED_ERROR = "line refused: input is not strict UTF-8 JSON or repeats an object key\n"
CXX_PROGRAM = """#include <cstdio>
#include <kor/score.h>

int main()
{
    // The library that runs must report the version of the header that this program was built with.
    if (kor_version_number() != KOR_VERSION_NUMBER) {
        return 1;
    }
    return std::printf("%s %s\\n", kor_status_string(KOR_OK), kor_version()) < 0 ? 1 : 0;
}
"""


class CheckError(Exception):
    """A step failed and the rest of that build's checks cannot run."""


class Checker:
    def __init__(self, work: Path):
        self.work = work
        self.failures: list[str] = []
        self.passed = 0

    def check(self, condition: bool, message: str) -> bool:
        if condition:
            self.passed += 1
        else:
            self.failures.append(message)
            print(f"FAIL: {message}", file=sys.stderr)
        return condition

    def attempt(self, command, *, cwd: Path | None = None, env: dict | None = None,
                what: str) -> subprocess.CompletedProcess:
        """Run a command whose exit code the caller checks."""
        try:
            return subprocess.run(
                [str(part) for part in command], cwd=cwd, env=env, capture_output=True, text=True, check=False
            )
        except OSError as error:
            raise CheckError(f"{what} could not start: {error}") from error

    def run(self, command, *, cwd: Path | None = None, env: dict | None = None, what: str) -> str:
        completed = self.attempt(command, cwd=cwd, env=env, what=what)
        if completed.returncode != 0:
            output = (completed.stdout + completed.stderr).strip()
            raise CheckError(f"{what} exited with {completed.returncode}:\n{output[-4000:]}")
        return completed.stdout


def header_facts() -> tuple[str, set[str], set[str]]:
    """Return the version, the functions that the public header declares and the ones it marks with KOR_API."""
    text = HEADER.read_text(encoding="utf-8")
    parts = []
    for part in ("MAJOR", "MINOR", "PATCH"):
        match = re.search(rf"^#define KOR_VERSION_{part} ([0-9]+)$", text, re.MULTILINE)
        if match is None:
            raise SystemExit(f"{HEADER} does not define KOR_VERSION_{part}")
        parts.append(match.group(1))
    # Without comments and preprocessor lines, a function declaration is the text from the previous
    # ;, { or } to its own ;, however it is split over lines.
    code = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.DOTALL)
    code = re.sub(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", " ", code, flags=re.MULTILINE)
    declarations = re.findall(r"([^;{}]*?\b(kor_\w+)\s*\([^;{}]*\))\s*;", code)
    declared = {name for _, name in declarations}
    marked = {name for statement, name in declarations if statement.split()[0] == "KOR_API"}
    if not declared:
        raise SystemExit(f"{HEADER} declares no function")
    return ".".join(parts), declared, marked


def readme_ctypes_check() -> str | None:
    """The Python block of the README's section on use from another project that checks the version."""
    readme = README.read_text(encoding="utf-8")
    section = readme.split("\n### Use from another project\n", 1)[-1].split("\n## ", 1)[0]
    blocks = re.findall(r"```python\n(.*?)```", section, re.DOTALL)
    blocks = [block for block in blocks if "kor_version_number" in block]
    return blocks[0] if len(blocks) == 1 else None


def readme_example_matches() -> bool:
    """Whether every C block of the README's C API section that defines score_one is in example.c."""
    readme = README.read_text(encoding="utf-8")
    section = readme.split("\n## C API\n", 1)[-1].split("\n## ", 1)[0]
    blocks = [block for block in re.findall(r"```c\n(.*?)```", section, re.DOTALL) if "score_one(" in block]
    example = EXAMPLE.read_text(encoding="utf-8")
    return len(blocks) == 1 and blocks[0] in example


def cache_value(build: Path, name: str) -> str:
    for line in (build / "CMakeCache.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}:"):
            return line.split("=", 1)[1]
    raise CheckError(f"{name} is not in {build / 'CMakeCache.txt'}")


def installed_files(prefix: Path) -> set[str]:
    return {path.relative_to(prefix).as_posix() for path in prefix.rglob("*") if not path.is_dir()}


def pc_prefix(path: Path) -> str | None:
    """The prefix variable of a pkg-config file, or None."""
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("prefix="):
            return line[len("prefix="):]
    return None


def program(build: Path, name: str) -> Path:
    """Where a single or a multi-configuration generator put a Release program."""
    multi = build / "Release" / name
    return multi if multi.exists() else build / name


def link_target(path: Path) -> str | None:
    """The target of a symbolic link, or None when path is not one."""
    return os.readlink(path) if path.is_symlink() else None


def defined_symbols(checker: Checker, library: Path) -> set[str]:
    """Names of the functions and objects that a shared library exports."""
    output = checker.run(["nm", "-D", "--defined-only", library], what="nm -D")
    return {fields[-1] for fields in (line.split() for line in output.splitlines()) if len(fields) >= 3}


def static_visibility(checker: Checker, library: Path) -> dict[str, set[str]]:
    """Visibility of each defined global or weak symbol in the members of a static library."""
    output = checker.run(["readelf", "-sW", library], what="readelf -sW")
    seen: dict[str, set[str]] = {}
    for line in output.splitlines():
        fields = line.split()
        # Num: Value Size Type Bind Vis Ndx Name
        if len(fields) == 8 and fields[0].endswith(":") and fields[4] in ("GLOBAL", "WEAK") and fields[6] != "UND":
            seen.setdefault(fields[7], set()).add(fields[5])
    return seen


def library_path_env(folder: Path) -> dict[str, str]:
    """The environment with folder first on LD_LIBRARY_PATH. The folders already there stay after it,
    because the Python interpreter itself may need them."""
    kept = os.environ.get("LD_LIBRARY_PATH", "")
    return dict(os.environ, LD_LIBRARY_PATH=str(folder) + (os.pathsep + kept if kept else ""))


def check_ctypes(checker: Checker, version: str, libdir: Path, c_compiler: str | None) -> None:
    """Run the ctypes version check of the README against the installed shared library, and against stub
    libraries that report other versions, of which it must accept only another patch version."""
    snippet = readme_ctypes_check()
    if not checker.check(snippet is not None, "native/README.md has no single ctypes version check"):
        return
    script = checker.work / "ctypes_version.py"
    script.write_text(f"{snippet}\nprint(kor.kor_version().decode(), kor.kor_version_number())\n", encoding="utf-8")
    major, minor, patch = (int(part) for part in version.split("."))
    output = checker.run([sys.executable, "-I", script], env=library_path_env(libdir),
                         what="shared ctypes version check")
    number = major * 10000 + minor * 100 + patch
    checker.check(output == f"{version} {number}\n", f"shared: the ctypes version check printed {output!r}")
    if c_compiler is None:
        return
    stubs = [(major, minor, patch + 1 if patch < 99 else patch - 1, True), (major, minor + 1, 0, False),
             (major + 1, minor, 0, False)]
    if minor > 0:
        stubs.append((major, minor - 1, 0, False))
    for stub_major, stub_minor, stub_patch, accept in stubs:
        text = f"{stub_major}.{stub_minor}.{stub_patch}"
        number = stub_major * 10000 + stub_minor * 100 + stub_patch
        folder = checker.work / "ctypes-stubs" / text
        folder.mkdir(parents=True)
        source = folder / "stub.c"
        source.write_text(
            f'const char *kor_version(void) {{ return "{text}"; }}\n'
            f"int kor_version_number(void) {{ return {number}; }}\n",
            encoding="utf-8",
        )
        checker.run([*c_compiler.split(), "-shared", "-fPIC", source, "-o", folder / "libkor_score.so"],
                    what=f"stub library {text}")
        done = checker.attempt([sys.executable, "-I", script], env=library_path_env(folder),
                               what=f"ctypes version check of {text}")
        if accept:
            passed = done.returncode == 0 and done.stdout == f"{text} {number}\n"
        else:
            last = (done.stderr.strip().splitlines() or [""])[-1]
            passed = done.returncode != 0 and done.stdout == "" and last.startswith("RuntimeError")
        checker.check(
            passed,
            f"shared: the ctypes version check {'refused' if accept else 'accepted'} a library of version {text}: "
            f"exit {done.returncode}, {(done.stdout + done.stderr).strip()[-300:]!r}",
        )


def compiler(variable: str, default: str) -> str | None:
    name = os.environ.get(variable, "").strip() or default
    return name if shutil.which(name.split()[0]) else None


def check_kind(checker: Checker, kind: str, version: str, api: set[str]) -> None:
    shared = kind == "shared"
    build, prefix = checker.work / f"build-{kind}", checker.work / f"prefix-{kind}"
    major, minor, _ = version.split(".")
    configure = ["cmake", "-S", NATIVE, "-B", build, "-DCMAKE_BUILD_TYPE=Release", "-DKOR_WERROR=ON",
                 f"-DBUILD_SHARED_LIBS={'ON' if shared else 'OFF'}"]
    if shared:
        # Debian and Ubuntu put libraries for the /usr prefix two folders deep (lib/<triplet>).
        configure.append("-DCMAKE_INSTALL_PREFIX=/usr")
    checker.run(configure, what=f"{kind} configure")
    checker.run(["cmake", "--build", build, "--parallel", "--config", "Release"], what=f"{kind} build")
    checker.run(["ctest", "--output-on-failure", "-C", "Release"], cwd=build, what=f"{kind} ctest")
    checker.run(["cmake", "--install", build, "--prefix", prefix, "--config", "Release"], what=f"{kind} install")

    libdir = cache_value(build, "CMAKE_INSTALL_LIBDIR")
    includedir = cache_value(build, "CMAKE_INSTALL_INCLUDEDIR")
    bindir = cache_value(build, "CMAKE_INSTALL_BINDIR")
    cmake_dir = f"{libdir}/cmake/kor_score"
    expected = {
        f"{includedir}/kor/score.h",
        f"{bindir}/kor-score",
        f"{libdir}/pkgconfig/kor_score.pc",
        f"{cmake_dir}/kor_scoreConfig.cmake",
        f"{cmake_dir}/kor_scoreConfigVersion.cmake",
        f"{cmake_dir}/kor_scoreTargets.cmake",
        f"{cmake_dir}/kor_scoreTargets-release.cmake",
    }
    soname = f"libkor_score.so.{major}.{minor}"
    if shared:
        expected |= {f"{libdir}/libkor_score.so", f"{libdir}/{soname}", f"{libdir}/libkor_score.so.{version}"}
    else:
        expected.add(f"{libdir}/libkor_score.a")
    found = installed_files(prefix)
    checker.check(
        found == expected, f"{kind}: the installed files differ from the expected ones in {sorted(found ^ expected)}"
    )
    installed_header = prefix / includedir / "kor" / "score.h"
    checker.check(
        installed_header.is_file() and installed_header.read_bytes() == HEADER.read_bytes(),
        f"{kind}: the installed header is missing or differs from include/kor/score.h",
    )

    if shared:
        library = prefix / libdir / f"libkor_score.so.{version}"
        dynamic = checker.run(["readelf", "-dW", library], what="readelf -dW")
        checker.check(f"Library soname: [{soname}]" in dynamic, f"shared: the library's SONAME is not {soname}")
        checker.check(
            link_target(prefix / libdir / "libkor_score.so") == soname
            and link_target(prefix / libdir / soname) == f"libkor_score.so.{version}",
            "shared: the library links are not libkor_score.so -> SONAME -> versioned file",
        )
        exported = defined_symbols(checker, library)
        checker.check(
            exported == api,
            f"shared: exports {sorted(exported - api)} beyond the API and misses {sorted(api - exported)}",
        )
    else:
        visibility = static_visibility(checker, prefix / libdir / "libkor_score.a")
        public = {name for name, kinds in visibility.items() if kinds != {"HIDDEN"}}
        checker.check(public == api, f"static: symbols {sorted(public ^ api)} differ from the API in visibility")
        checker.check(
            all(visibility.get(name) == {"DEFAULT"} for name in api),
            "static: an API function does not have default visibility",
        )

    # The pkg-config file gets the install's own prefix, and DESTDIR keeps the configured one.
    configured = cache_value(build, "CMAKE_INSTALL_PREFIX")
    pc_file = prefix / libdir / "pkgconfig" / "kor_score.pc"
    checker.check(pc_prefix(pc_file) == str(prefix), f"{kind}: the pkg-config file names {pc_prefix(pc_file)}")
    stage = checker.work / f"stage-{kind}"
    checker.run(["cmake", "--install", build, "--config", "Release"], env=dict(os.environ, DESTDIR=str(stage)),
                what=f"{kind} DESTDIR install")
    staged = pc_prefix(Path(f"{stage}{configured}") / libdir / "pkgconfig" / "kor_score.pc")
    checker.check(staged == configured, f"{kind}: with DESTDIR the pkg-config file names {staged}, not {configured}")

    pkg_env = dict(os.environ, PKG_CONFIG_PATH=str(pc_file.parent))
    pkg_version = checker.run(["pkg-config", "--modversion", "kor_score"], env=pkg_env, what="pkg-config").strip()
    checker.check(pkg_version == version, f"{kind}: pkg-config reports version {pkg_version}, the header {version}")
    cflags = checker.run(["pkg-config", "--cflags", "kor_score"], env=pkg_env, what="pkg-config --cflags").split()
    libs_command = ["pkg-config", "--libs", "kor_score"] + ([] if shared else ["--static"])
    libs = checker.run(libs_command, env=pkg_env, what="pkg-config --libs").split()
    checker.check(cflags == [f"-I{prefix / includedir}"], f"{kind}: pkg-config --cflags gives {cflags}")
    expected_libs = [f"-L{prefix / libdir}", "-lkor_score"] + ([] if shared else ["-lm"])
    checker.check(libs == expected_libs, f"{kind}: pkg-config --libs gives {libs}")
    run_env = library_path_env(prefix / libdir) if shared else None

    c_compiler = compiler("CC", "cc")
    if checker.check(c_compiler is not None, "no C compiler found for the pkg-config program"):
        built = checker.work / f"example-pkg-config-{kind}"
        checker.run(
            [*c_compiler.split(), "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Wshadow", "-Wconversion",
             "-Werror", EXAMPLE, *cflags, "-o", built, *libs],
            what=f"{kind} pkg-config compile",
        )
        output = checker.run([built, MODEL, POLICY, EXAMPLE_LINE], env=run_env, what=f"{kind} pkg-config program")
        checker.check(output == EXAMPLE_OUTPUT, f"{kind}: the pkg-config program printed {output!r}")
        needed = checker.run(["readelf", "-dW", built], what="readelf -dW")
        checker.check(
            (f"Shared library: [{soname}]" in needed) == shared,
            f"{kind}: the pkg-config program {'does not need' if shared else 'needs'} {soname}",
        )

    consumer = checker.work / f"consumer-{kind}"
    checker.run(
        ["cmake", "-S", CONSUMER, "-B", consumer, f"-DCMAKE_PREFIX_PATH={prefix}", f"-DKOR_EXPECTED_VERSION={version}",
         "-DCMAKE_BUILD_TYPE=Release"],
        what=f"{kind} find_package configure",
    )
    checker.run(["cmake", "--build", consumer, "--config", "Release"], what=f"{kind} find_package build")
    output = checker.run([program(consumer, "consumer_example"), MODEL, POLICY, EXAMPLE_LINE],
                         what=f"{kind} find_package program")
    checker.check(output == EXAMPLE_OUTPUT, f"{kind}: the find_package program printed {output!r}")
    # SameMinorVersion: a request for the same major and minor version is met, any other minor is not.
    requests = {f"{major}.{minor}": True, f"{major}.{int(minor) + 1}": False}
    if int(minor) > 0:
        requests[f"{major}.{int(minor) - 1}"] = False
    for requested, accept in requests.items():
        attempt = checker.attempt(
            ["cmake", "-S", CONSUMER, "-B", checker.work / f"consumer-{kind}-{requested}",
             f"-DCMAKE_PREFIX_PATH={prefix}", f"-DKOR_EXPECTED_VERSION={requested}"],
            what=f"{kind} find_package {requested}",
        )
        checker.check(
            (attempt.returncode == 0) == accept,
            f"{kind}: find_package {'refused' if accept else 'accepted'} a request for version {requested}",
        )

    cxx_compiler = compiler("CXX", "c++")
    if cxx_compiler is None:
        print(f"{kind}: no C++ compiler found, the C++ header check was skipped")
    else:
        source, built = checker.work / f"header-{kind}.cpp", checker.work / f"header-cxx-{kind}"
        source.write_text(CXX_PROGRAM, encoding="utf-8")
        checker.run(
            [*cxx_compiler.split(), "-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-Werror", source, *cflags,
             "-o", built, *libs],
            what=f"{kind} C++ compile",
        )
        output = checker.run([built], env=run_env, what=f"{kind} C++ program")
        checker.check(output == f"ok {version}\n", f"{kind}: the C++ program printed {output!r}")

    if shared:
        # The run-time check of the README, for a program that loads the library by another name.
        check_ctypes(checker, version, prefix / libdir, c_compiler)

    tool = checker.run(
        [prefix / bindir / "kor-score", "--verify", "--policy", POLICY, MODEL], what=f"{kind} installed kor-score"
    )
    checker.check('"policy_version":"' in tool, f"{kind}: the installed kor-score did not report the policy")
    shown = checker.run([prefix / bindir / "kor-score", "--version"], what=f"{kind} installed kor-score --version")
    checker.check(shown == f"kor-score {version}\n", f"{kind}: the installed kor-score --version printed {shown!r}")

    hardened = [prefix / bindir / "kor-score"] + ([prefix / libdir / f"libkor_score.so.{version}"] if shared else [])
    done = checker.attempt([sys.executable, HARDENING, *hardened], what=f"{kind} check_hardening.py")
    checker.check(
        done.returncode == 0,
        f"{kind}: check_hardening.py exited with {done.returncode}:\n{(done.stdout + done.stderr).strip()}",
    )


def check_subdirectory(checker: Checker) -> None:
    """Build tests/example.c in a project that adds native/ with add_subdirectory()."""
    build = checker.work / "consumer-subdirectory"
    checker.run(
        ["cmake", "-S", CONSUMER, "-B", build, f"-DKOR_SOURCE_DIR={NATIVE}", "-DCMAKE_BUILD_TYPE=Release"],
        what="add_subdirectory configure",
    )
    checker.run(["cmake", "--build", build, "--parallel", "--config", "Release"], what="add_subdirectory build")
    listed = checker.run(["ctest", "-N", "-C", "Release"], cwd=build, what="add_subdirectory ctest -N")
    checker.check("Total Tests: 0" in listed, "add_subdirectory: the project got kor's tests")
    prefix = checker.work / "prefix-subdirectory"
    checker.run(["cmake", "--install", build, "--prefix", prefix, "--config", "Release"],
                what="add_subdirectory install")
    installed = installed_files(prefix) if prefix.exists() else set()
    checker.check(not installed, f"add_subdirectory: the project installs {sorted(installed)}")
    built = program(build, "consumer_example")
    for line, code, stdout, stderr in (
        (EXAMPLE_LINE, 0, EXAMPLE_OUTPUT, ""),
        (ABSTAINED_LINE, 0, ABSTAINED_OUTPUT, ""),
        (REFUSED_LINE, 1, "", REFUSED_ERROR),
    ):
        done = checker.attempt([built, MODEL, POLICY, line], what="add_subdirectory program")
        checker.check(
            (done.returncode, done.stdout, done.stderr) == (code, stdout, stderr),
            f"add_subdirectory: for {line} the program exited with {done.returncode} and printed "
            f"{done.stdout!r} and {done.stderr!r}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--keep", type=Path, help="work in this new folder and keep it, instead of a temporary one")
    args = parser.parse_args()
    missing = [tool for tool in ("cmake", "ctest", "pkg-config", "readelf", "nm") if shutil.which(tool) is None]
    if missing:
        raise SystemExit(f"check_install.py needs {', '.join(missing)}, which cannot be found")
    version, api, marked = header_facts()
    if args.keep is not None:
        args.keep.mkdir(parents=True, exist_ok=False)
        work = args.keep.resolve()
    else:
        temporary = tempfile.TemporaryDirectory(prefix="kor-install-check-")
        work = Path(temporary.name)
    checker = Checker(work)
    checker.check(marked == api, f"include/kor/score.h declares {sorted(api - marked)} without KOR_API")
    checker.check(readme_example_matches(), "the C API example in native/README.md is not the code in tests/example.c")
    try:
        check_subdirectory(checker)
    except CheckError as error:
        checker.check(False, f"add_subdirectory: {error}")
    for kind in ("static", "shared"):
        try:
            check_kind(checker, kind, version, api)
        except CheckError as error:
            checker.check(False, f"{kind}: {error}")
    print(
        f"version {version}, {len(api)} API functions, {checker.passed} checks passed, "
        f"{len(checker.failures)} failed"
    )
    return 1 if checker.failures else 0


if __name__ == "__main__":
    sys.exit(main())
