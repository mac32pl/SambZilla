#!/bin/sh
# Instaluje mingw na maszynie GitHub Actions. Uzycie: ci-toolchain.sh KATALOG_CACHE
# Paczki z cache instaluje bez sieci; inaczej pobiera je z limitem czasu
# i ponawia, omijajac powolny serwer lustrzany Azure.
set -u
cache=$1
limit=${TRY_TIMEOUT:-120}
tries=3
mirrors=${MIRRORS:-/etc/apt/apt-mirrors.txt}
archives=${ARCHIVES:-/var/cache/apt/archives}
pkgs='gcc-mingw-w64-i686-win32 binutils-mingw-w64-i686'
net='-o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20'

install_debs() {
	sudo timeout -k 10 "$limit" apt-get install -qy --no-install-recommends $net "$cache"/*.deb
}

if ls "$cache"/*.deb > /dev/null 2>&1; then
	echo "Kompilator z cache"
	install_debs && exit 0
	echo "::warning::Cache kompilatora nie pasuje, pobieram od nowa"
	rm -f "$cache"/*.deb
fi

mkdir -p "$cache"
sudo apt-get clean
n=1
while :; do
	echo "Pobieranie kompilatora, proba $n z $tries (limit $limit s)"
	# Przerwane paczki apt dokancza w nastepnej probie.
	if sudo timeout -k 10 60 apt-get update -q $net &&
		sudo timeout -k 10 "$limit" apt-get install -qy --download-only --no-install-recommends $net $pkgs &&
		cp "$archives"/*.deb "$cache"/ && install_debs; then
		exit 0
	fi
	rm -f "$cache"/*.deb
	[ "$n" -ge "$tries" ] && break
	n=$((n + 1))
	echo "::warning::Pobieranie kompilatora nie powiodlo sie lub trwalo za dlugo, ponawiam"
	[ -f "$mirrors" ] && sudo sed -i '/azure/d' "$mirrors"
	sleep "${PAUSE:-5}"
done
echo "::error::Nie udalo sie pobrac kompilatora"
exit 1
