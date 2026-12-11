#!/usr/bin/env python3
"""Check that programs and shared libraries carry the protections of a KOR_HARDEN build.

    python3 native/tools/check_hardening.py native/build/kor-score
    python3 native/tools/check_hardening.py --no-fortify native/build-debug/kor-score

For each ELF file, the script reads the header, program headers, dynamic section, notes and dynamic
symbols with readelf from GNU binutils, without running the file, and checks:

- that a program is a position-independent executable, which address space layout randomization
  can move. A file of type EXEC, with an interpreter or with the PIE flag is a program, and any
  other file of type DYN is a shared library,
- that the code needs no text relocations, which would make it writable while it is relocated,
- full RELRO: a GNU_RELRO segment and immediate binding (BIND_NOW, or the NOW flag), so that the
  global offset table is read-only once the file is loaded,
- a non-executable stack: a GNU_STACK segment without the execute flag,
- the stack protector: an import of __stack_chk_fail or __stack_chk_guard,
- fortified libc calls: an import of a __*_chk function, for a file that needs glibc's libc.so.6.
  The compiler calls the plain function where it can prove that a call stays within its buffer,
  so a fortified file whose every call is proven safe imports no __*_chk function. kor-score and
  the shared library import several. --no-fortify leaves this check out, for Debug builds, which
  are not fortified,
- for x86, the IBT and SHSTK properties that -fcf-protection=full marks.

The stack protector and fortified calls are read from the imports, so they are not checked in a
statically linked file, and the output says so. Stack clash protection, strict flexible arrays and
AArch64 branch protection are not checked. Sanitizer builds are not hardened builds: for example,
the sanitizer runtimes lack the CET marking. The script exits with 0 when every check passed, 1 when
a check failed, and 2 when readelf is missing or a file cannot be read or is not an ELF program or
shared library.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path


class ReadError(Exception):
    """readelf could not read a file."""


@dataclass
class ElfFacts:
    elf_type: str = ""
    machine: str = ""
    interpreter: bool = False
    relro: bool = False
    stack_flags: str | None = None
    dynamic: dict[str, list[str]] = field(default_factory=dict)
    imports: set[str] = field(default_factory=set)
    x86_features: set[str] = field(default_factory=set)


def readelf(options: list[str], path: Path) -> str:
    try:
        completed = subprocess.run(
            ["readelf", *options, "-W", str(path)], capture_output=True, text=True, check=False,
            env=dict(os.environ, LC_ALL="C"),
        )
    except OSError as error:
        raise ReadError(f"readelf could not start: {error}") from error
    if completed.returncode != 0:
        raise ReadError(f"readelf {' '.join(options)} exited with {completed.returncode}: "
                        f"{completed.stderr.strip()[-2000:]}")
    return completed.stdout


def read_facts(path: Path) -> ElfFacts:
    facts = ElfFacts()
    for line in readelf(["--file-header", "--program-headers"], path).splitlines():
        fields = line.split()
        if line.startswith("  Type:"):
            facts.elf_type = fields[1]
        elif line.startswith("  Machine:"):
            facts.machine = line.split(":", 1)[1].strip()
        elif fields and fields[0] == "INTERP":
            facts.interpreter = True
        elif fields and fields[0] == "GNU_RELRO" and len(fields) >= 8:
            # Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align, where Flg may hold spaces.
            facts.relro = facts.relro or int(fields[5], 16) > 0
        elif fields and fields[0] == "GNU_STACK" and len(fields) >= 8:
            # When a header appears twice, the last one counts, as in the kernel and the loader.
            facts.stack_flags = "".join(fields[6:-1])
    for line in readelf(["--dynamic"], path).splitlines():
        match = re.match(r"\s*0x[0-9a-f]+ \(([A-Z0-9_]+)\)\s*(.*)$", line)
        if match:
            facts.dynamic.setdefault(match.group(1), []).append(match.group(2).strip())
    for line in readelf(["--dyn-syms"], path).splitlines():
        fields = line.split()
        # Num: Value Size Type Bind Vis Ndx Name, where Name may end in @VERSION (n).
        if len(fields) >= 8 and fields[0].endswith(":") and fields[6] == "UND":
            facts.imports.add(fields[7].split("@", 1)[0])
    for line in readelf(["--notes"], path).splitlines():
        match = re.search(r"x86 feature: (.*)$", line)
        if match:
            facts.x86_features |= {part.strip() for part in match.group(1).split(",")}
    return facts


def needed(facts: ElfFacts) -> list[str]:
    return [re.sub(r"^Shared library: \[(.*)\]$", r"\1", entry) for entry in facts.dynamic.get("NEEDED", [])]


def checks(facts: ElfFacts, fortify: bool) -> list[tuple[str, bool | str]]:
    """The name and result of each check, where a string result says why the check does not apply."""
    results: list[tuple[str, bool | str]] = []
    flags = facts.dynamic.get("FLAGS", [""])[-1].split()
    flags_1 = facts.dynamic.get("FLAGS_1", [""])[-1].split()
    if facts.elf_type == "EXEC" or facts.interpreter or "PIE" in flags_1:
        results.append(("position-independent executable", facts.elf_type == "DYN"))
    results.append(("no text relocations", "TEXTREL" not in facts.dynamic and "TEXTREL" not in flags))
    bind_now = "BIND_NOW" in facts.dynamic or "BIND_NOW" in flags or "NOW" in flags_1
    results.append(("full RELRO", facts.relro and bind_now))
    results.append(("non-executable stack", facts.stack_flags is not None and "E" not in facts.stack_flags))
    if facts.imports:
        results.append(("stack protector", bool(facts.imports & {"__stack_chk_fail", "__stack_chk_guard"})))
    else:
        results.append(("stack protector", "the file imports nothing"))
    if fortify and "libc.so.6" in needed(facts):
        results.append(("fortified libc calls", any(re.fullmatch(r"__\w+_chk", name) for name in facts.imports)))
    elif fortify:
        results.append(("fortified libc calls", "the file does not need glibc's libc.so.6"))
    if facts.machine in ("Advanced Micro Devices X86-64", "Intel 80386"):
        results.append(("CET marking (IBT and SHSTK)", {"IBT", "SHSTK"} <= facts.x86_features))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--no-fortify", action="store_true", help="do not require fortified libc calls")
    parser.add_argument("files", nargs="+", type=Path, help="ELF programs and shared libraries")
    args = parser.parse_args()
    if shutil.which("readelf") is None:
        print("check_hardening.py needs readelf from GNU binutils, which cannot be found", file=sys.stderr)
        return 2
    passed = failed = skipped = 0
    for path in args.files:
        try:
            facts = read_facts(path)
        except ReadError as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 2
        if facts.elf_type not in ("EXEC", "DYN"):
            print(f"{path}: not an ELF program or shared library (type {facts.elf_type or 'unknown'})",
                  file=sys.stderr)
            return 2
        for name, result in checks(facts, not args.no_fortify):
            if isinstance(result, str):
                skipped += 1
                print(f"NOT CHECKED: {path}: {name}, because {result}")
            elif result:
                passed += 1
            else:
                failed += 1
                print(f"FAIL: {path}: {name}", file=sys.stderr)
    count = len(args.files)
    summary = f"{count} {'file' if count == 1 else 'files'}, {passed} checks passed, {failed} failed"
    print(summary + (f", {skipped} not checked" if skipped else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
