"""Read a deliberately small, direct-include subset of target SDK headers.

This is a source audit, not a preprocessor or a type checker. Keep these names
out of legacy short-name/global maps, even for the macOS verifier.
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Callable, Optional


class InterfaceError(ValueError):
    def __init__(self, loc: str, reason: str):
        super().__init__(f"{loc}: SDK interface: {reason}")
        self.loc = loc


_TARGET = r"(?:win64|macos)_\w+"
_NAME = r"[A-Za-z_]\w*"
_HEADER = re.compile(rf"mts_sdk/({_TARGET})/({_NAME})\.h")
_QUALIFIED = re.compile(rf"(?<![\w:])(?:::)?mts::sdk::{_TARGET}::{_NAME}::{_NAME}\b")
_LITERAL = r"(0[xX][\w']+)"
_INTEGER = re.compile(r"inline\s+constexpr\s+(?:std::)?(?:uint32_t|uintptr_t)\s+"
                      rf"({_NAME})\s*=\s*{_LITERAL}\s*;")
_STRONG = re.compile(r"inline\s+constexpr\s+(?:(?:::)?mts::sdk::)?(FuncRva|ByteOffset|VtableSlot)\s+"
                     rf"({_NAME})\s*\{{\s*([\w']+)\s*\}}\s*;")
_ACCESSOR = {"FuncRva": "rva", "ByteOffset": "bytes", "VtableSlot": "slot"}
_ACCESS = re.compile(r"\s*\.\s*(\w+)\s*\(\s*\)")
# Keep type names for source/visibility checks. Clang owns the actual prototype.
_ALIAS = re.compile(rf"using\s+({_NAME})\s*=\s*[\w: *&<>]+\s*\(\s*(?:__fastcall\s*)?"
                    r"\*\s*\)\s*\([^;{}()]*\)\s*(?:noexcept\s*)?;")
_DIRECTIVE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*(?:<([^>\n]+)>|"([^"\n]+)")[ \t]*$', re.M)
_CONDITIONAL = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|endif)\b", re.M)
_STRINGS = re.compile(r'R"([^\s()\\]{0,16})\(.*?\)\1"|"(?:\\.|[^"\\])*"|(?<!\w)\'(?:\\.|[^\'\\])*\'', re.S)


def _read_header(path: Path, namespace: str, strip_comments, parse_int, loc: str):
    try:
        text = strip_comments(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError) as exc:
        raise InterfaceError(loc, f"cannot read {namespace} ({type(exc).__name__})") from exc

    def fail(pos, reason):
        line = text.count("\n", 0, pos) + 1
        raise InterfaceError(loc, f"mts_sdk/{path.parent.name}/{path.name}:{line}: {reason}")

    head = re.match(r"\s*#\s*pragma\s+once[ \t]*\n"
                    r"(?:\s*#\s*include[ \t]*(?:<(?:cstdint|cstddef|stdint\.h|stddef\.h|mts_sdk/units\.h)>"
                    r'|"mts_sdk/units\.h")[ \t]*\n)*\s*', text)
    ns = re.compile(r"namespace\s+" + re.escape(namespace) + r"\s*\{\s*").match(text, head.end() if head else 0)
    if not head or not ns:
        fail(head.end() if head else 0, f"expected #pragma once, type includes and namespace {namespace}")

    decls = {}
    pos = ns.end()
    while pos < len(text) and text[pos] != "}":
        m = _INTEGER.match(text, pos) or _STRONG.match(text, pos) or _ALIAS.match(text, pos)
        if not m:
            fail(pos, "unsupported declaration")
        strong = m.re is _STRONG
        name = namespace + "::" + (m[2] if strong else m[1])
        if name in decls:
            fail(pos, f"duplicate definition of {name}")
        if strong and ("mts_sdk/units.h" not in head[0] or not (path.parent.parent / "units.h").is_file()):
            fail(pos, f"{m[1]} requires mts_sdk/units.h")
        accessor = _ACCESSOR[m[1]] if strong else None
        value = None
        if m.re is not _ALIAS:
            value = parse_int(m[3] if strong else m[2])
            if value is None or not 0 <= value <= 0xffffffff or (not value and accessor in (None, "rva")):
                fail(pos, f"invalid literal for {name}")
        decls[name] = (value, accessor)
        pos = re.compile(r"\s*").match(text, m.end()).end()
    if not decls or text[pos:].strip() != "}":
        fail(pos, "expected declarations in a single namespace")
    return decls


def load_interface_rvas(
    files: dict[Path, str], target: str, strip_comments: Callable[[str], str],
    parse_int: Callable[[str], Optional[int]],
) -> dict[str, int]:
    """Input is the module's comment-stripped source by file, before concatenation."""
    if not any(re.search(rf"(?:mts_sdk[/\\]|sdk::){_TARGET}", text) for text in files.values()):
        return {}
    cpp = next((p for p in files if p.suffix == ".cpp"), None)
    if cpp is None:
        raise InterfaceError(next(iter(files)).name + ":1", "missing consuming translation unit")
    mt = cpp.parent.parent if cpp.parent.name == "src" else cpp.parent.parent.parent
    root = mt / "sdk/include"
    declarations = {}
    visible = {path: {} for path in files}
    siblings = {}
    masked = {}
    for path, text in files.items():
        # A quoted include starts outside a string. Mask literals, including
        # multiline raw strings, before inspecting scope or consumer tokens.
        code = _STRINGS.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), text)
        masked[path] = code
        for inc in _DIRECTIVE.finditer(text):
            raw = inc[1] or inc[2]
            if "#" not in code[inc.start():inc.end()]:
                continue
            sibling = path == cpp and inc[2] and raw in {p.name for p in files if p != cpp}
            match = _HEADER.fullmatch(raw)
            if not sibling and not match and not re.search(rf"mts_sdk[/\\]{_TARGET}", raw):
                continue
            before = code[:inc.start()]
            line = before.count("\n") + 1
            loc = f"{path.name}:{line}"
            depth = sum(-1 if m[1] == "endif" else 1 for m in _CONDITIONAL.finditer(before))
            if depth or before.count("{") != before.count("}") or before.rstrip("\n").endswith("\\"):
                raise InterfaceError(loc, "expected unconditional global include")
            if sibling:
                siblings.setdefault(cpp.with_name(raw), inc.start())
                continue
            if not match or match[1] != target:
                raise InterfaceError(loc, f"expected mts_sdk/{target}/<domain>.h, got {raw}")
            header = root / raw
            if inc[2] and (path.parent / raw).exists():
                raise InterfaceError(loc, f"local file shadows {raw}")
            if header.resolve() != root.resolve() / raw:
                raise InterfaceError(loc, f"redirected header {raw}")
            if header not in declarations:
                ns = f"mts::sdk::{target}::{match[2]}"
                declarations[header] = _read_header(header, ns, strip_comments, parse_int, loc)
            visible[path].setdefault(header, inc.start())

    for path, pos in siblings.items():
        for header in visible[path]:
            visible[cpp][header] = min(pos, visible[cpp].get(header, pos))

    owners = {name: h for h, decls in declarations.items() for name in decls}
    names = {name.split("::")[-1] for name in owners}
    # A macro can redirect any component of a qualified SDK namespace
    # while leaving the literal tokens seen by this source audit intact.
    namespace_parts = {target} | {header.stem for header in declarations}
    rvas = {}
    for path, code in masked.items():
        def error(pos, reason):
            line = code.count("\n", 0, pos) + 1
            raise InterfaceError(f"{path.name}:{line}", reason)

        if path != cpp and visible[path] and path not in siblings:
            error(min(visible[path].values()), f"{path.name} is not included by {cpp.name}")
        # Require complete names. A short name in the consuming pair could be
        # an old definition, shadow, macro or shorthand. Do not guess which.
        shadow = re.search(r"\bnamespace\s+mts\s*=|\b(?:class|struct|using)\s+mts\b"
                           r"|#\s*define\s+(?:mts|sdk)\b", code)
        if shadow:
            error(shadow.start(), "shadowed SDK namespace")
        for macro in re.finditer(r"#\s*define\s+(\w+)\b(?!\()", code):
            if macro[1] in namespace_parts:
                error(macro.start(), "shadowed SDK namespace")
        for ref in re.finditer(r"(?:::)?\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*", code):
            name = ref[0].removeprefix("::")
            if not _QUALIFIED.fullmatch(name) and name.split("::")[-1] not in names:
                continue
            header = owners.get(name)
            if header not in visible[path] or visible[path][header] >= ref.start():
                error(ref.start(), f"unresolved or shadowed name {name}, expected prior {target} include and full name")
            value, expected = declarations[header][name]
            if value is not None:
                accessor = _ACCESS.match(code, ref.end())
                if expected != (accessor[1] if accessor else None):
                    error(ref.start(), f"incorrect unit accessor for {name}")
                if expected in (None, "rva"):
                    rvas[name] = value
    return rvas
