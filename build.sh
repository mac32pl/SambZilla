#!/bin/sh
# Budowanie SambZilla (cross-kompilacja mingw-w64 i686, bez CRT, cel: Windows 95 .. XP)
# Uzycie (w WSL/Linux):  sh build.sh
set -e
cd "$(dirname "$0")"
CC=${CC:-i686-w64-mingw32-gcc}
WINDRES=${WINDRES:-i686-w64-mingw32-windres}
STRIP=${STRIP:-i686-w64-mingw32-strip}
mkdir -p build

CFLAGS="-O2 -march=i486 -mtune=pentium -std=gnu99 -Wall -Wno-unused-function -Wno-pointer-sign \
 -ffreestanding -fno-builtin -fno-strict-aliasing -fno-stack-protector -fno-asynchronous-unwind-tables \
 -fno-tree-loop-distribute-patterns -fno-ident -DNDEBUG"
LDFLAGS="-nostdlib -nostartfiles -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -Wl,--enable-stdcall-fixup -s"
LIBS="-lkernel32 -luser32 -lgdi32 -lcomctl32 -lshell32 -lcomdlg32 -lwsock32 -lgcc"

CORE="src/rt.c src/lang.c src/crypto.c src/auth.c src/smb2.c"
GW="src/gw.c"

$WINDRES -i src/sambzilla.rc -o build/res.o
pids=
$CC $CFLAGS -o build/sambzilla.exe $CORE $GW src/ui.c src/gui.c build/res.o $LDFLAGS -Wl,-e,_WinMainCRTStartup@0 $LIBS &
pids="$pids $!"

# narzedzia testowe (konsolowe, ze zwyklym CRT mingw - tylko do testow na nowoczesnym systemie)
TCFLAGS="-O2 -std=gnu99 -Wall -Wno-pointer-sign -Wno-unused-function -fno-strict-aliasing -fno-builtin -fno-tree-loop-distribute-patterns"
$CC $TCFLAGS -o build/test_crypto.exe src/rt.c src/lang.c src/crypto.c src/auth.c tests/test_crypto.c -luser32 &
pids="$pids $!"
$CC $TCFLAGS -o build/smbcli.exe $CORE tests/smbcli.c -lwsock32 -luser32 &
pids="$pids $!"
$CC $TCFLAGS -o build/gwtest.exe $CORE $GW tests/gwtest.c -lwsock32 -luser32 &
pids="$pids $!"
for p in $pids; do wait $p; done
ls -l build/*.exe
