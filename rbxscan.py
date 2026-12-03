#!/usr/bin/env python3
"""rbxscan - find backdoors and suspicious code in Roblox place/model files.

Scans .rbxlx / .rbxmx (XML) place and model files, plus loose .lua / .luau
files and whole folders (e.g. a Rojo project), and reports scripts that use
patterns commonly found in free-model backdoors and malicious plugins.

No dependencies beyond the Python 3.8+ standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict, field
from typing import Iterable, Iterator, List, Optional

__version__ = "1.0.0"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SCRIPT_CLASSES = {"Script", "LocalScript", "ModuleScript"}
LUA_EXTENSIONS = (".lua", ".luau")
PLACE_EXTENSIONS = (".rbxlx", ".rbxmx")
BINARY_EXTENSIONS = (".rbxl", ".rbxm")


@dataclass
class Rule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern
    advice: str


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


RULES: List[Rule] = [
    Rule("remote-require", "high", "require() with a numeric asset id",
         _r(r"\brequire\s*\(\s*[\d\s+\-*/]{5,}\)"),
         "Loads code from the Roblox library at runtime. The real code is not in your game and can change at any time. Remove it unless you know exactly what that asset is."),
    Rule("obfuscated-require", "high", "require() with a computed / hidden id",
         _r(r"\brequire\s*\(\s*(tonumber\s*\(|string\.|\(|[\"']\s*\d|[a-z_]\w*\s*\.\.)"),
         "require() called with a value built at runtime. Backdoors do this to hide the asset id they load."),
    Rule("loadstring", "high", "loadstring() usage",
         _r(r"\bloadstring\s*\("),
         "Runs a string as code. Almost never needed in a game; very common in backdoors."),
    Rule("discord-webhook", "high", "Discord webhook URL",
         _r(r"discord(app)?\.com/api/webhooks"),
         "Data is being sent to a Discord webhook. Check what is sent; stolen-model loggers use this."),
    Rule("fenv-lookup", "high", "Global looked up through getfenv()[...]",
         _r(r"\bgetfenv\s*\([^)]*\)\s*\["),
         "Fetching globals by name through the environment table hides calls like require from simple searches."),
    Rule("getfenv", "medium", "getfenv / setfenv usage",
         _r(r"\b(get|set)fenv\s*\("),
         "Environment tampering. Used to hide globals like require or to hijack other scripts."),
    Rule("http-post", "medium", "HttpService request",
         _r(r"\b(PostAsync|GetAsync|RequestAsync)\s*\("),
         "The script talks to an external server. Make sure you know which one and why."),
    Rule("insert-service", "medium", "InsertService:LoadAsset",
         _r(r"\bLoadAsset(Version)?\s*\("),
         "Inserts assets from the library at runtime - a common way to pull in hidden scripts."),
    Rule("char-escape-obfuscation", "medium", "Long escaped byte string",
         _r(r"(\\\d{2,3}){12,}"),
         "Long runs of \\ddd escapes usually hide text such as an asset id or URL."),
    Rule("string-char-obfuscation", "medium", "string.char obfuscation",
         _r(r"string\.char\s*\(\s*\d+\s*(,\s*\d+\s*){8,}\)"),
         "Building strings from many char codes is a common way to hide what code does."),
    Rule("string-reverse", "low", "string.reverse on a literal",
         _r(r"(string\.reverse\s*\(\s*[\"']|[\"']\s*\)\s*:\s*reverse\s*\()"),
         "Reversed literals are sometimes used to hide ids or URLs."),
    Rule("main-module", "low", "MainModule reference",
         _r(r"\bMainModule\b"),
         "MainModule is the name used by required library modules; check where it comes from."),
    Rule("suspicious-name", "low", "Script name used by known viruses",
         _r(r"^(vaccine|virus|infected|anti[- ]?lag|fix|spread|weld)$"),
         "Classic free-model virus names. Inspect it even if the code looks harmless."),
]

LONG_LINE_LIMIT = 1500


@dataclass
class Finding:
    file: str
    script: str
    script_class: str
    line: int
    rule: str
    severity: str
    title: str
    snippet: str
    advice: str = field(repr=False)


@dataclass
class ScriptSource:
    file: str
    path: str
    class_name: str
    name: str
    source: str


# ---------------------------------------------------------------- loading

def _item_props(item: ET.Element) -> ET.Element:
    props = item.find("Properties")
    return props if props is not None else ET.Element("Properties")


def _prop_text(props: ET.Element, prop_name: str) -> Optional[str]:
    for child in props:
        if child.get("name") == prop_name:
            return child.text or ""
    return None


def iter_xml_scripts(file_path: str) -> Iterator[ScriptSource]:
    """Yield every script inside an .rbxlx / .rbxmx file, with its full path."""
    tree = ET.parse(file_path)
    root = tree.getroot()

    def walk(item: ET.Element, parent_path: str) -> Iterator[ScriptSource]:
        class_name = item.get("class", "?")
        props = _item_props(item)
        name = _prop_text(props, "Name") or class_name
        path = f"{parent_path}.{name}" if parent_path else name
        if class_name in SCRIPT_CLASSES:
            source = _prop_text(props, "Source") or ""
            yield ScriptSource(file_path, path, class_name, name, source)
        for child in item.findall("Item"):
            yield from walk(child, path)

    for top in root.findall("Item"):
        yield from walk(top, "")


def iter_sources(target: str) -> Iterator[ScriptSource]:
    if os.path.isdir(target):
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "node_modules"]
            for fn in sorted(filenames):
                yield from iter_sources(os.path.join(dirpath, fn))
        return
    lower = target.lower()
    if lower.endswith(PLACE_EXTENSIONS):
        yield from iter_xml_scripts(target)
    elif lower.endswith(LUA_EXTENSIONS):
        with open(target, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        base = os.path.basename(target)
        name = base.rsplit(".", 1)[0]
        for suffix in (".server", ".client"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
        cls = "LocalScript" if ".client." in base else "Script" if ".server." in base else "ModuleScript"
        yield ScriptSource(target, target, cls, name, src)
    elif lower.endswith(BINARY_EXTENSIONS):
        print(f"[skip] {target}: binary {os.path.splitext(target)[1]} files are not supported. "
              f"In Studio use File > Save As and pick the XML format (.rbxlx / .rbxmx).", file=sys.stderr)


# ---------------------------------------------------------------- scanning

def _snippet(line: str, start: int, width: int = 120) -> str:
    line = line.strip()
    if len(line) <= width:
        return line
    begin = max(0, min(start, len(line) - width))
    return ("…" if begin else "") + line[begin:begin + width] + "…"


def scan_script(script: ScriptSource) -> List[Finding]:
    findings: List[Finding] = []
    for rule in RULES:
        if rule.id == "suspicious-name":
            if rule.pattern.search(script.name.strip()):
                findings.append(Finding(script.file, script.path, script.class_name, 0, rule.id,
                                        rule.severity, rule.title, script.name, rule.advice))
            continue
        for lineno, line in enumerate(script.source.splitlines(), 1):
            if line.lstrip().startswith("--"):
                continue
            m = rule.pattern.search(line)
            if m:
                findings.append(Finding(script.file, script.path, script.class_name, lineno, rule.id,
                                        rule.severity, rule.title, _snippet(line, m.start()), rule.advice))
    for lineno, line in enumerate(script.source.splitlines(), 1):
        if len(line) > LONG_LINE_LIMIT:
            findings.append(Finding(script.file, script.path, script.class_name, lineno, "very-long-line",
                                    "medium", f"Line is {len(line)} characters long",
                                    _snippet(line, 0),
                                    "Huge single lines are typical of obfuscated code. Normal scripts don't look like this."))
    return findings


def scan(targets: Iterable[str]) -> tuple[List[Finding], int]:
    findings: List[Finding] = []
    count = 0
    for target in targets:
        if not os.path.exists(target):
            raise FileNotFoundError(target)
        for script in iter_sources(target):
            count += 1
            findings.extend(scan_script(script))
    worst: dict = {}
    for f in findings:
        key = (f.file, f.script)
        worst[key] = max(worst.get(key, 0), SEVERITY_ORDER[f.severity])
    findings.sort(key=lambda f: (-worst[(f.file, f.script)], f.file, f.script,
                                 -SEVERITY_ORDER[f.severity], f.line))
    return findings, count


# ---------------------------------------------------------------- output

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
RESET = "\033[0m"


def print_report(findings: List[Finding], scripts: int, color: bool) -> None:
    def c(sev: str, text: str) -> str:
        return f"{COLORS[sev]}{text}{RESET}" if color else text

    if not findings:
        print(f"Scanned {scripts} script(s). No suspicious patterns found.")
        return
    last_script = None
    for f in findings:
        key = (f.file, f.script)
        if key != last_script:
            print(f"\n{f.script}  [{f.script_class}]  ({f.file})")
            last_script = key
        where = f"line {f.line}" if f.line else "name"
        print(f"  {c(f.severity, f.severity.upper()):<8} {where:<10} {f.title}")
        print(f"           {f.snippet}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}
    print(f"\nScanned {scripts} script(s): "
          f"{c('high', str(counts['high']) + ' high')}, "
          f"{c('medium', str(counts['medium']) + ' medium')}, "
          f"{c('low', str(counts['low']) + ' low')}.")
    print("Run with --explain to see what each finding means.")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="rbxscan", description="Scan Roblox places, models and Luau files for backdoors.")
    ap.add_argument("paths", nargs="+", help=".rbxlx/.rbxmx files, .lua/.luau files, or folders")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--min-severity", choices=["low", "medium", "high"], default="low",
                    help="hide findings below this level (default: low)")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "never"], default="high",
                    help="exit with code 1 if a finding at this level or above exists (default: high)")
    ap.add_argument("--explain", action="store_true", help="print advice for every rule that matched")
    ap.add_argument("--no-color", action="store_true", help="disable colored output")
    ap.add_argument("--version", action="version", version=f"rbxscan {__version__}")
    args = ap.parse_args(argv)

    try:
        findings, scripts = scan(args.paths)
    except FileNotFoundError as e:
        print(f"rbxscan: no such file or folder: {e}", file=sys.stderr)
        return 2
    except ET.ParseError as e:
        print(f"rbxscan: could not read XML file: {e}", file=sys.stderr)
        return 2

    min_level = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= min_level]

    if args.json:
        print(json.dumps({"scripts_scanned": scripts, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print_report(findings, scripts, color=sys.stdout.isatty() and not args.no_color)
        if args.explain and findings:
            print("\nWhat these mean:")
            seen = set()
            for f in findings:
                if f.rule not in seen:
                    seen.add(f.rule)
                    print(f"  - {f.title}: {f.advice}")

    if args.fail_on != "never" and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
