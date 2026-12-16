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
- for x86, the IBT and SHSTK properties that -fcf-protection=full marks,
- for AArch64, the landing pads and return address signing that -mbranch-protection=standard
  compiles in: every global function of default or protected visibility defined in the file must
  start with a landing pad for branch target identification (BTI c, BTI jc, or PACIASP or PACIBSP,
  which also sign the return address), and at least one of them must start with PACIASP or PACIBSP,
  as a function that calls another does. Such a function can be called from another file, so the
  compiler gives each one a landing pad, while a function that is only called directly may have
  none. The C library's start code, which is the entry point of a program and the INIT and FINI
  functions, is left out, and so are functions of hidden visibility, which the linker can leave
  global, as it does for some functions of the C library's static parts. For these two checks the
  script reads the symbol table, or the dynamic symbols of a stripped shared library, and the first
  instruction of each function. A statically linked program holds the C library's own functions,
  and a stripped program has no symbols for its functions, so for them the two checks report that
  they do not apply,
- for AArch64, the BTI property, without which the processor does not enforce the landing pads.
  The linker sets it only when every object linked into the file has it. Where the C library's
  start code in the file has no landing pad, the C library was not built for BTI and its start
  files leave the property out, as on Ubuntu 24.04. The output then says that the check does not
  apply, instead of failing.

The stack protector and fortified calls are read from the imports, so they are not checked in a
statically linked file, and the output says so. Stack clash protection and strict flexible arrays
are not checked. Sanitizer builds are not hardened builds: for example, the sanitizer runtimes lack
the CET marking. The script exits with 0 when every check passed, 1 when a check failed, and 2 when
readelf is missing or a file cannot be read or is not an ELF program or shared library.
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


# The first instructions of a function at which an indirect call may arrive when the processor
# enforces branch target identification: BTI c, BTI jc, and PACIASP and PACIBSP, which sign the
# return address and also count as BTI c. AArch64 instructions are little-endian in either byte
# order of data.
AARCH64_LANDING_PADS = {0xD503245F, 0xD50324DF, 0xD503233F, 0xD503237F}
AARCH64_SIGNING = {0xD503233F, 0xD503237F}

# Num: Value Size Type Bind Vis Ndx Name, where Vis may be followed by a bracketed note such as
# [VARIANT_PCS] and Name may end in @VERSION (n).
SYMBOL = re.compile(r"\s*\d+:\s+([0-9a-f]+)\s+\S+\s+(\w+)\s+(\w+)\s+(\w+)(?:\s+\[[^\]]*\])*\s+(\w+)\s+([^\s@]+)")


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
    entry: int = 0
    # The address, file offset and size in the file of each executable LOAD segment.
    code: list[tuple[int, int, int]] = field(default_factory=list)
    aarch64_features: set[str] = field(default_factory=set)
    # The global and weak functions of default or protected visibility that the file defines, by
    # name and address, for AArch64 files.
    functions: list[tuple[str, int]] = field(default_factory=list)
    # The first instruction at each address of interest that lies in an executable segment.
    first_words: dict[int, int] = field(default_factory=dict)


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
        elif line.startswith("  Entry point address:"):
            facts.entry = int(fields[3], 16)
        elif fields and fields[0] == "INTERP":
            facts.interpreter = True
        elif fields and fields[0] == "LOAD" and len(fields) >= 8 and "E" in "".join(fields[6:-1]):
            facts.code.append((int(fields[2], 16), int(fields[1], 16), int(fields[4], 16)))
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
        match = re.search(r"AArch64 feature: (.*)$", line)
        if match:
            facts.aarch64_features |= {part.strip() for part in match.group(1).split(",")}
    if facts.machine == "AArch64":
        facts.functions = global_functions(readelf(["--syms"], path))
        addresses = {address for _, address in facts.functions} | start_code(facts, everything=True)
        facts.first_words = read_words(path, facts.code, addresses)
    return facts


def global_functions(listing: str) -> list[tuple[str, int]]:
    """The global and weak functions of default or protected visibility defined in the symbol table,
    or in the dynamic symbols when the file has no symbol table, as a stripped file has not."""
    tables: dict[str, list[tuple[str, int]]] = {}
    table = None
    for line in listing.splitlines():
        match = re.match(r"Symbol table '([^']*)'", line)
        if match:
            table = tables.setdefault(match.group(1), [])
            continue
        match = SYMBOL.match(line)
        if table is not None and match and match.group(2) == "FUNC" and match.group(3) in ("GLOBAL", "WEAK") \
                and match.group(4) in ("DEFAULT", "PROTECTED") and match.group(5) != "UND":
            table.append((match.group(6), int(match.group(1), 16)))
    return tables[".symtab"] if ".symtab" in tables else tables.get(".dynsym", [])


def read_words(path: Path, code: list[tuple[int, int, int]], addresses: set[int]) -> dict[int, int]:
    """The 32-bit little-endian word at each address that lies in an executable segment of the file."""
    words: dict[int, int] = {}
    try:
        with path.open("rb") as file:
            for address in sorted(addresses):
                for start, offset, size in code:
                    if start <= address and address + 4 <= start + size:
                        file.seek(offset + address - start)
                        data = file.read(4)
                        if len(data) == 4:
                            words[address] = int.from_bytes(data, "little")
                        break
    except OSError as error:
        raise ReadError(f"the file cannot be read: {error}") from error
    return words


def is_program(facts: ElfFacts) -> bool:
    flags_1 = facts.dynamic.get("FLAGS_1", [""])[-1].split()
    return facts.elf_type == "EXEC" or facts.interpreter or "PIE" in flags_1


def start_code(facts: ElfFacts, everything: bool = False) -> set[int]:
    """The addresses of the C library's start code: the INIT and FINI functions and, in a program,
    the entry point. everything adds the entry point of any file, for reading the code there."""
    addresses = set()
    for tag in ("INIT", "FINI"):
        for value in facts.dynamic.get(tag, []):
            try:
                addresses.add(int(value.split()[0], 16))
            except (IndexError, ValueError):
                pass
    if everything or is_program(facts):
        addresses.add(facts.entry)
    return addresses


def aarch64_checks(facts: ElfFacts) -> list[tuple[str, bool | str]]:
    """The branch protection checks for an AArch64 file."""
    results: list[tuple[str, bool | str]] = []
    excluded = start_code(facts)
    first = [(name, facts.first_words[address]) for name, address in facts.functions
             if address not in excluded and address in facts.first_words]
    pads = "BTI landing pads at the start of global functions"
    signing = "return address signing (PAC)"
    if is_program(facts) and not needed(facts):
        reason = "the program is statically linked, so the C library's own functions are in it"
        results.append((pads, reason))
        results.append((signing, reason))
    elif first:
        missing = sorted({name for name, word in first if word not in AARCH64_LANDING_PADS})
        if missing:
            more = f" and {len(missing) - 3} more" if len(missing) > 3 else ""
            pads += f", missing at {', '.join(missing[:3])}{more}"
        results.append((pads, not missing))
        results.append((signing, any(word in AARCH64_SIGNING for _, word in first)))
    else:
        reason = "the file has no symbols for global functions in its code"
        results.append((pads, reason))
        results.append((signing, reason))
    if "BTI" in facts.aarch64_features:
        results.append(("BTI marking", True))
    elif any(facts.first_words.get(address) not in AARCH64_LANDING_PADS
             for address in excluded if address in facts.first_words):
        results.append(("BTI marking", "the C library's start code in the file has no landing pads, so the C "
                                       "library was not built for BTI and the linker leaves the marking out"))
    else:
        results.append(("BTI marking", False))
    return results


def needed(facts: ElfFacts) -> list[str]:
    return [re.sub(r"^Shared library: \[(.*)\]$", r"\1", entry) for entry in facts.dynamic.get("NEEDED", [])]


def checks(facts: ElfFacts, fortify: bool) -> list[tuple[str, bool | str]]:
    """The name and result of each check, where a string result says why the check does not apply."""
    results: list[tuple[str, bool | str]] = []
    flags = facts.dynamic.get("FLAGS", [""])[-1].split()
    flags_1 = facts.dynamic.get("FLAGS_1", [""])[-1].split()
    if is_program(facts):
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
    if facts.machine == "AArch64":
        results.extend(aarch64_checks(facts))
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
