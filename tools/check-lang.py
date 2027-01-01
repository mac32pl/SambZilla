#!/usr/bin/env python3
"""Sprawdza src/lang.c: czy kazdy tekst z polska litera albo podany do U()/T()/N_()/wlog()/glog()... ma
tlumaczenie, czy wzorce printf sie zgadzaja i czy w tabeli nie ma zbednych wpisow ani powtorzonych liter menu."""
import pathlib, re, sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
MACROS = {"APPNAME": "SambZilla", "APPVER": "1.0", "GW_NAME": "SAMBZILLA"}
TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_]\w*|\s+|.', re.S)
CALL = {"U", "T", "N_", "wlog", "wlogf_st", "slog", "glog", "glogx"}
POLISH = re.compile("[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")
# teksty celowo nietlumaczone
IGNORE = {""}

def strings(path):
    """(linia, napis, funkcja) dla kazdego literalu po sklejeniu sasiednich i rozwinieciu makr"""
    line, out, cur, stack, prev = 1, [], None, [], None
    for m in TOKEN.finditer(path.read_text(encoding="utf-8")):
        t = m.group()
        part = None
        if t[0] == '"': part = t[1:-1]
        elif t in MACROS: part = MACROS[t]
        if part is not None:
            if cur: cur[1] += part
            else: cur = [line, part, next((f for f in reversed(stack) if f in CALL), None)]
        elif not (t.isspace() or t.startswith(("/*", "//"))):
            if cur: out.append(tuple(cur)); cur = None
            if t == "(": stack.append(prev)
            elif t == ")" and stack: stack.pop()
            elif t in ";{}": stack.clear()
            prev = t
        line += t.count("\n")
    return out

fmt = lambda s: re.findall(r"%[-0-9.]*l?[a-zA-Z%]", s)
err = 0
def bad(msg):
    global err
    err += 1
    print("BLAD:", msg)

text = [s for s in strings(SRC / "lang.c") if s[1] not in ("rt.h", "lang.h")]
table = {}
for (l, pl, _), (_, en, _) in zip(text[::2], text[1::2]):
    if pl in table: bad(f"lang.c:{l}: powtorzony wpis {pl!r}")
    if POLISH.search(en): bad(f"lang.c:{l}: polskie znaki w tekscie angielskim {en!r}")
    if fmt(pl) != fmt(en): bad(f"lang.c:{l}: inne wzorce: {pl!r} / {en!r}")
    if en.count("&") != pl.count("&"): bad(f"lang.c:{l}: inna liczba znakow &: {pl!r} / {en!r}")
    table[pl] = en

used = set()
for f in sorted(SRC.glob("*.c")):
    if f.name == "lang.c": continue
    for l, s, fn in strings(f):
        if s in table: used.add(s)
        elif s not in IGNORE and (POLISH.search(s) or fn in ("U", "T", "N_") or (fn and " " in s)):
            bad(f"{f.name}:{l}: brak tlumaczenia: {s!r}")
for s in table:
    if s not in used: bad(f"lang.c: nieuzywany wpis: {s!r}")
print(f"{len(table)} tekstow, bledow: {err}")
sys.exit(1 if err else 0)
