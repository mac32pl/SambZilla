# Szuka instrukcji niedostepnych na 486/Pentium (CMOV, FCOMI, MMX/SSE, CPUID/RDTSC)
f=${1:-build/sambzilla.exe}
cp "$f" /tmp/_cpu.exe
i686-w64-mingw32-objdump -d /tmp/_cpu.exe > /tmp/_d.txt
for pat in 'cmov' 'fu\?comip\?' 'xmm' '%mm[0-7]' 'cpuid' 'rdtsc'; do
  printf '%-12s %s\n' "$pat" "$(grep -c "$pat" /tmp/_d.txt)"
done
echo "funkcje z CMOV:"
awk '/^[0-9a-f]+ </ {fn=$2} /cmov/ {print fn}' /tmp/_d.txt | sort | uniq -c
