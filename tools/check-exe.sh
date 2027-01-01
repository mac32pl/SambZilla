#!/bin/sh
# Sprawdza, czy EXE nadaje sie dla Windows 95 i procesora 486.
set -eu
exe=$1
OD=${OBJDUMP:-i686-w64-mingw32-objdump}
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
$OD -d "$exe" > "$t/asm"
$OD -p "$exe" > "$t/hdr"
[ "$(wc -l < "$t/asm")" -gt 1000 ] || { echo "Pusty wynik deasemblacji"; exit 1; }
if grep -E '	(cmov|cpuid|rdtsc|rdrand|cmpxchg8b|fcomi|fucomi|fcmov|endbr)|%x?mm[0-7]' "$t/asm"; then
	echo "BLAD: instrukcje nowsze niz 486"; exit 1
fi
grep -Eq '^MajorSubsystemVersion[[:space:]]+4$' "$t/hdr" || { echo "BLAD: wersja podsystemu inna niz 4"; exit 1; }
# Tylko DLL obecne w kazdym Windows 95 (bez msvcrt.dll, Winsock 2 i comctl32 z IE).
dlls=$(sed -n 's/.*DLL Name: //p' "$t/hdr" | tr 'A-Z' 'a-z')
[ -n "$dlls" ] || { echo "Brak importow"; exit 1; }
for d in $dlls; do
	case $d in
	kernel32.dll|user32.dll|gdi32.dll|comctl32.dll|shell32.dll|wsock32.dll) ;;
	*) echo "BLAD: niedozwolona biblioteka $d"; exit 1;;
	esac
done
echo "OK: $exe" $dlls
