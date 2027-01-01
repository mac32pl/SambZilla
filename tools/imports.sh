# Wypisuje importy DLL i wersje z naglowka PE (do kontroli zgodnosci z Win95)
f=${1:-build/sambzilla.exe}
cp "$f" /tmp/_chk.exe
i686-w64-mingw32-objdump -p /tmp/_chk.exe > /tmp/_p.txt
grep -E "MajorOSystemVersion|MinorOSystemVersion|MajorSubsystemVersion|MinorSubsystemVersion|DllCharacteristics|^Subsystem" /tmp/_p.txt
awk '/DLL Name:/ {dll=$3; printf "\n%s:", dll; next} /^\t[0-9a-f]+\t +[0-9]+ +[A-Za-z_]/ {printf " %s", $3} END {print ""}' /tmp/_p.txt
