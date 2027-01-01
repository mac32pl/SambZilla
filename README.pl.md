[English](README.md) | **Polski**

# SambZilla

Dwupanelowy klient plików w stylu FileZilla dla protokołów **SMB 2 i SMB 3**, działający na
**Windows 95, 98, ME, NT 4.0, 2000 i XP**. Pozwala ze starych maszyn łączyć się z nowoczesnymi
serwerami (Windows 10/11, Windows Server, Samba, NAS-y), które wyłączyły SMB1.

![Pobieranie pliku z serwera SMB 3.1.1 na Windows 98](docs/screenshots/transfer.png)

| Menedżer połączeń | Udział jako dysk sieciowy | Polski interfejs |
|---|---|---|
| ![Menedżer połączeń](docs/screenshots/site-manager.png) | ![Dysk sieciowy w Eksploratorze](docs/screenshots/network-drive.png) | ![Polskie menu na angielskim Windows 98](docs/screenshots/polish.png) |

Gotowy program `sambzilla.exe` jest w [wydaniach](https://github.com/mac32pl/SambZilla/releases). Nie wymaga instalacji.

## Funkcje

- Dialekty: SMB 2.0.2, 2.1, 3.0, 3.0.2, **3.1.1** (opcja „Wymagaj SMB 3.x” w menu Plik).
- Uwierzytelnianie NTLMv2 w SPNEGO, logowanie anonimowe (puste pola), `DOMENA\użytkownik`.
- Podpisywanie: AES-128-CMAC (SMB3) / HMAC-SHA256 (SMB2), integralność preauth SHA-512 (3.1.1).
- Szyfrowanie AES-128-CCM: automatycznie, gdy wymaga go serwer lub udział, albo wymuszone
  pole „Szyfruj”.
- Lista udziałów serwera (DCE/RPC `srvsvc`), przeglądanie katalogów, sortowanie po kolumnach.
- Pobieranie i wysyłanie plików oraz całych katalogów (rekurencyjnie), kolejka z postępem
  i prędkością, przerwanie transferu (Esc), zachowanie dat modyfikacji.
- Gdy plik istnieje: pytaj / nadpisz / pomiń / **wznów** (dokończenie przerwanego transferu).
- Tworzenie katalogów, zmiana nazwy (F2), usuwanie (Del; lokalnie do Kosza, zdalnie rekurencyjnie).
- Przeciąganie między panelami i upuszczanie plików z Eksploratora na panel zdalny.
- **Menedżer połączeń** (Plik > Menedżer połączeń, Ctrl+S): zapisane serwery z nazwą, portem,
  użytkownikiem, opcjonalnie hasłem, szyfrowaniem, wymogiem SMB 3, ścieżką zdalną (także w udziale
  ukrytym) i katalogiem lokalnym. Szybkie łączenie z menu Plik > Zapisane połączenia;
  „Zapisz bieżące połączenie” zapamiętuje to z paska szybkiego łączenia razem z bieżącą ścieżką.
- **Udziały ukryte**: udziały z `$` na końcu (C$, ADMIN$, `dane$`) są na liście oznaczone
  jako „Udział ukryty” (Widok > Pokaż ukryte udziały). Udział, którego serwer w ogóle nie ogłasza
  (np. Samba `browseable = no`), otworzysz przez Plik > Otwórz udział (Ctrl+U) albo wpisując
  `/nazwa` w polu ścieżki zdalnej. Do końca sesji pojawia się on na liście jako „Udział otwarty ręcznie”.
- Interfejs **angielski** (domyślny) albo **polski** z polskimi znakami, także na angielskim Windows 98
  (potrzebne są wtedy czcionki środkowoeuropejskie). Zmiana w menu View > Language działa od razu.
- Historia serwerów i ustawienia w `sambzilla.ini` obok programu. Gdy folder programu jest tylko
  do odczytu (np. CD), plik trafia do katalogu Windows.
- **Montowanie jako dysk sieciowy** (Plik > Montuj jako dysk sieciowy Windows): wbudowana lokalna
  bramka. SambZilla udaje mały serwer SMB1 o nazwie `SAMBZILLA` na `127.0.0.1:139` i każde żądanie
  sieci Microsoft tłumaczy na SMB 2/3 do prawdziwego serwera. Udziały są wtedy widoczne jako
  `\\SAMBZILLA\udział`: w Eksploratorze, w „Mapuj dysk sieciowy”, w `net use` i w programach DOS.
  Szczegóły poniżej.

## Wymagania

- Windows 95 (wersja detaliczna, bez dodatków) lub nowszy, zainstalowany protokół TCP/IP.
- Procesor 486 lub lepszy, kilka MB RAM.
- Program nie potrzebuje `msvcrt.dll`, Winsock 2 ani IE. Korzysta tylko z `kernel32`, `user32`,
  `gdi32`, `comctl32` 4.0, `shell32` i `wsock32` (Winsock 1.1).

## Użycie

1. W polu **Serwer** wpisz `host`, `host:port`, `host/udział` albo `\\host\udział`.
2. Podaj użytkownika (`nazwa` lub `DOMENA\nazwa`) i hasło, a potem kliknij **Połącz** (lub Enter, Alt+Z).
3. Bez podanego udziału zobaczysz listę udziałów. Dwuklik otwiera katalog, a na pliku uruchamia
   transfer do drugiego panelu. Backspace przechodzi katalog wyżej.
4. Prawy przycisk myszy w panelu: Pobierz / Wyślij, Utwórz katalog, Zmień nazwę, Usuń, Odśwież.
5. Udział ukryty: Ctrl+U i nazwa, np. `C$` (na Windows wymaga konta administratora tego
   komputera), albo ścieżka `/C$/Windows` w polu „Zdalna”.
6. Ctrl+S otwiera menedżer połączeń. Zaznacz wpis i kliknij **Połącz** (albo dwukliknij).
   Jeśli hasło nie jest zapisane, program o nie zapyta.


## Dysk sieciowy przez bramkę

1. Połącz się z serwerem (bramka używa tego samego konta, ma jednak własne połączenie, więc
   transfery w oknie SambZilla jej nie blokują).
2. Plik > **Montuj jako dysk sieciowy Windows (bramka)**. Program:
   - zaczyna nasłuchiwać na `127.0.0.1:139` (tylko lokalnie, inne komputery nie mają dostępu),
   - dopisuje do `LMHOSTS` (Win9x: `C:\WINDOWS\LMHOSTS`, NT: `system32\drivers\etc\lmhosts`)
     wiersz `127.0.0.1 SAMBZILLA #PRE` i wykonuje `nbtstat -R`,
   - jeśli w prawym panelu jesteś w udziale, proponuje zmapowanie go na wolną literę dysku
     i otwiera go w Eksploratorze.
3. Inne udziały mapujesz sam: `net use X: \\SAMBZILLA\nazwa` albo Eksplorator > Narzędzia >
   Mapuj dysk sieciowy. Pytanie o hasło można zbyć dowolnym hasłem. Bramka przyjmuje każde, bo
   słucha tylko na 127.0.0.1, a do serwera loguje się kontem z SambZilla.
4. Ponowny wybór tej samej pozycji menu (zaznaczonej) zatrzymuje bramkę. Zamknięcie programu
   również ją zatrzymuje, a zmapowane dyski przestają wtedy działać.

Czego nie ma: blokad zakresów i oplocków (żądania są potwierdzane, ale nie egzekwowane),
transakcji wieloczęściowych, nazwanych potoków poza listą udziałów (RAP). Na liście udziałów
w „Otoczeniu sieciowym” są tylko udziały dyskowe o nazwach do 12 znaków; dłuższe da się
zmapować ręcznie. Po zerwaniu połączenia z serwerem bramka łączy się ponownie przy następnym
żądaniu, ale pliki otwarte w tym momencie trzeba otworzyć jeszcze raz.

Nazwy plików idą w stronie kodowej OEM systemu (DOS); na polskim Win98 z CP852 polskie litery
działają wprost. Nazwa ze znakami spoza tej strony (np. `plik_ąę.txt` na angielskim Win98)
dostaje zastępczą nazwę zbudowaną z liter bez ogonków (`plik_ae.txt`, przy kolizji z
dopiskiem `~2`). Pod tą nazwą plik da się otwierać, kopiować i zmieniać, a bramka sama
tłumaczy ją na prawdziwą nazwę na serwerze. Programy DOS widzą tylko pliki o nazwach w formacie
8.3. Eksplorator i programy 32-bitowe widzą długie nazwy.

**Otwieranie plików dwuklikiem w Eksploratorze na Win9x.** Gdy Windows 9x uruchamia program,
którego katalogiem roboczym jest dysk bramki (Eksplorator robi tak przy otwieraniu dokumentu
z tego dysku), system ok. 55 s nie przyjmuje odpowiedzi bramki przez interfejs 127.0.0.1.
Kończy się to komunikatem „The directory name is invalid”. Bramka odpowiada od razu (zmierzone:
obsługa ok. 60 ms), ale `send()` w stosie TCP Win98 czeka, aż redirector zrezygnuje. Tak
działa sam system, a nie sama bramka. Obejścia: otwieraj pliki z poziomu programu
(Plik > Otwórz), z wiersza poleceń przy katalogu bieżącym na dysku lokalnym (`start Y:\plik.txt`)
albo skopiuj plik na dysk lokalny. Przeglądanie, kopiowanie i praca na plikach w Eksploratorze
działają normalnie.

Diagnostyka: wpis `GatewayTrace=1` w sekcji `[Options]` pliku `sambzilla.ini` włącza ślad
bramki. Każde żądanie i odpowiedź z czasami trafia do okna dziennika i do pliku
`%WINDIR%\GWTRACE.TXT`. Skrypt `tests/smb1replay.py host port udział` odtwarza sekwencję
żądań Eksploratora Win98 bez maszyny wirtualnej (przydatny razem z `gwtest`).

**Windows NT 4.0 / 2000 / XP**: port 139 zajmuje tam systemowa usługa NetBIOS, więc bramka
zwykle nie wystartuje (komunikat „Port 139 jest zajęty”). Obejście: wyłącz „NetBIOS przez
TCP/IP” albo zainstaluj kartę Microsoft Loopback. Nie zostało to przetestowane.

## Budowanie

Cross-kompilacja na Linuksie lub WSL (Ubuntu: `apt install gcc-mingw-w64-i686 binutils-mingw-w64-i686`):

```sh
sh build.sh
```

Powstają pliki:
- `build/sambzilla.exe`: właściwy program (bez CRT, PE z wersją podsystemu 4.0, kod dla i486),
- `build/test_crypto.exe`: wektory testowe kryptografii (RFC/FIPS/NIST/MS-NLMP),
- `build/smbcli.exe`: test integracyjny: `smbcli host port user hasło udział [-e] [-d 0x0300]`.
- `build/gwtest.exe`: bramka w konsoli: `gwtest host port user hasło ip_nasłuchu port_nasłuchu sekundy [-e] [-t]` (`-t` włącza ślad).

Narzędzia testowe są linkowane ze zwykłym CRT i służą tylko do testów na nowym systemie.
Skrypty kontrolne: `tools/check-exe.sh` pilnuje zgodności z Windows 95 i procesorem 486, `tools/check-lang.py`
kompletności tłumaczeń, `tools/imports.sh` wypisuje importy DLL, a `tools/cpucheck.sh` liczy instrukcje
niedostępne na 486.

GitHub Actions buduje program po każdej zmianie. Tag `v*` (zgodny z `APPVER` w `src/lang.h`) tworzy
wydanie z gotowym plikiem EXE.

## Stan testów

- Kryptografia: wszystkie wektory testowe zgodne.
- Na Sambie 4.19 przetestowano dialekty 2.0.2, 2.1, 3.0, 3.0.2 i 3.1.1: zapis i odczyt 300 KB
  z porównaniem danych, zmianę nazwy, usuwanie, katalogi i daty. Dla 3.1.1 również szyfrowanie
  całej sesji i udziału z `smb encrypt = required`.
- Angielski i polski interfejs sprawdzono na Windows 11 i na angielskim Windows 98 SE.
- GUI sprawdzono na Windows 11: połączenie, listowanie, wysyłanie, pobieranie i dialog nadpisywania.
- Windows 98 SE (angielski) na emulowanym i486DX2-66 z 64 MB RAM (86Box, sieć NAT): połączenie
  SMB 3.1.1 z podpisywaniem, lista udziałów, pobranie 300 KB z udziału wymagającego szyfrowania
  (ok. 1,2 s) i wysłanie go z powrotem, z identyczną sumą MD5 i zachowaną datą.
- Menedżer połączeń i udziały ukryte sprawdzono na Win98 SE w 86Box z Sambą: zapis wpisu
  z hasłem, odczyt po restarcie programu, połączenie prosto do `/ukryty$`, otwarcie udziału
  `browseable = no` przez Ctrl+U, oznaczenia na liście udziałów i filtr ukrytych udziałów.
  `smbcli` przechodzi pełny scenariusz na obu takich udziałach.
- Bramka (dysk sieciowy) na Win98 SE w 86Box z Sambą (SMB 3.1.1, podpisywanie): mapowanie
  `\\SAMBZILLA\UKRYTY$` z menu i otwarcie w Eksploratorze, `net use Y: \\SAMBZILLA\DANE`,
  `dir`, `copy` 300 KB z dysku sieciowego i z powrotem (`fc /b` bez różnic, MD5 po stronie
  Samby zgodne, data zachowana), `md`, kopiowanie do podkatalogu, `ren`, `del`, `rd`, długie
  nazwy w Eksploratorze. Raz zaraz po skopiowaniu `fc` zgłosił, że nie może otworzyć nowego pliku.
  Po ponownym uruchomieniu nie dało się tego powtórzyć. Plik `plik_ąę.txt` otwiera się
  pod nazwą zastępczą `plik_ae.txt` (`notepad Y:\plik_ae.txt`, `start Y:\plik_ae.txt`).
  Dwuklik w Eksploratorze na dysku bramki daje opisany wyżej 55-sekundowy przestój Win9x.
- **Nie testowano na Windows 95, ME, NT 4.0, 2000 i XP ani z serwerem Windows.** Dla nich importy
  i zestaw instrukcji zweryfikowano tylko statycznie.

## Ograniczenia

- Tylko NTLMv2. Nie ma Kerberosa, więc w domenie AD trzeba mieć włączone NTLM.
- Szyfrowanie tylko AES-128-CCM. Serwer skonfigurowany wyłącznie na AES-GCM / AES-256 odrzuci
  szyfrowane połączenie.
- Podpisy odpowiedzi serwera nie są weryfikowane (żądania są podpisywane). Odpowiedzi
  szyfrowane są uwierzytelniane znacznikiem CCM.
- Nazwy plików są wyświetlane w stronie kodowej systemu (Win9x nie ma Unicode). Operacje zdalne
  używają oryginalnych nazw UTF-16, ale nazwy spoza strony kodowej przy pobieraniu dostają `_`
  zamiast niedozwolonych znaków.
- Nie ma DFS, wielu kanałów ani wielu równoległych połączeń: kolejka jest wykonywana po kolei.
- Na FAT16/FAT32 obowiązują limity rozmiaru pliku tych systemów (2 GB / 4 GB).
- Zapisane hasło jest w `sambzilla.ini` tylko zaciemnione (XOR + hex), nie zaszyfrowane, bo Win9x
  nie ma bezpiecznego magazynu haseł. Każdy z dostępem do pliku może je odczytać. Domyślnie
  hasła nie są zapisywane.
- Windows Defender na Windows 10/11 może błędnie oznaczyć mały plik exe bez CRT jako zagrożenie
  (heurystyka ML). Build `-O2` w testach tego nie wywoływał, ale nie da się tego zagwarantować.

## Licencja

[MIT](LICENSE). SambZilla nie jest powiązana z projektami FileZilla ani Samba.
