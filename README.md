**English** | [Polski](README.pl.md)

# SambZilla

A two-pane, FileZilla-style file client for **SMB 2 and SMB 3** that runs on
**Windows 95, 98, ME, NT 4.0, 2000 and XP**. It lets old machines reach modern servers
(Windows 10/11, Windows Server, Samba, NAS boxes) that have SMB1 turned off.

![Downloading a file from an SMB 3.1.1 server on Windows 98](docs/screenshots/transfer.png)

| Site manager | Share as a network drive | Polish interface |
|---|---|---|
| ![Site manager](docs/screenshots/site-manager.png) | ![Network drive in Explorer](docs/screenshots/network-drive.png) | ![Polish menu on English Windows 98](docs/screenshots/polish.png) |

Download `sambzilla.exe` from [Releases](https://github.com/mac32pl/SambZilla/releases). There is nothing to install.

## Features

- Dialects SMB 2.0.2, 2.1, 3.0, 3.0.2 and **3.1.1** (File > Require SMB 3.x refuses SMB 2).
- NTLMv2 authentication, `DOMAIN\user`, anonymous logon (leave the fields empty).
- Signing with AES-128-CMAC (SMB 3) or HMAC-SHA256 (SMB 2), SHA-512 pre-authentication integrity (3.1.1).
- AES-128-CCM encryption, used when the server or share requires it or when you tick **Encrypt**.
- Uploads and downloads of files and whole folders, with a queue, progress, speed and preserved dates.
- If a file exists: ask, overwrite, skip or **resume**.
- Create folders, rename (F2), delete (Del), drag and drop between panes and from Explorer.
- **Site manager** (Ctrl+S) for saved servers.
- **Hidden shares**: `C$`, `ADMIN$` and the like are listed, and unadvertised ones
  (Samba `browseable = no`) open with Ctrl+U.
- **Mount as a network drive**: a built-in local gateway shows the server to Windows as `\\SAMBZILLA`.
- **English** interface, with optional **Polish** including proper diacritics, even on English Windows 98
  (needs Central European fonts). Switch in View > Language; it takes effect at once.

## Requirements

- Windows 95 or newer with TCP/IP installed, a 486 or better and a few MB of RAM.
- No `msvcrt.dll`, Winsock 2 or Internet Explorer needed. Only `kernel32`, `user32`, `gdi32`, `comctl32`,
  `shell32` and `wsock32` are used.

## Usage

1. In **Server** enter `host`, `host:port`, `host/share` or `\\host\share`.
2. Enter the user name and password and click **Connect**.
3. Without a share name you get the list of shares. Double-click opens a folder or transfers a file to the other
   pane. Backspace goes up.

Settings are kept in `sambzilla.ini` next to the program, or in the Windows folder if that location is read-only.

## Network drive through the gateway

File > **Mount as a Windows network drive (gateway)** starts a small SMB1 server on `127.0.0.1:139`
and translates every request to SMB 2/3. Other computers cannot connect to it. SambZilla adds the name
`SAMBZILLA` to `LMHOSTS` and offers to map the current share. You can also map shares yourself:

```bat
net use X: \\SAMBZILLA\share
```

If Windows asks for a password, any will do: the gateway signs in to the server with the account used in
SambZilla. Drives stop working when the gateway or the program is closed.

Things to know:

- Byte-range locks and oplocks are acknowledged but not enforced.
- Names outside the system's OEM code page get a simplified replacement (`plik_ąę.txt` becomes `plik_ae.txt`).
- On Windows 9x, **double-clicking a document on the gateway drive in Explorer** can stall for about 55 seconds
  and end with "The directory name is invalid". The Windows 9x network stack does not accept loopback replies
  while it starts a program from that drive. Open the file from within the program, or copy it to a local disk first.
  Browsing and copying work normally.
- On Windows NT 4.0, 2000 and XP port 139 is normally taken by the system, so the gateway will usually not start there.
- `GatewayTrace=1` under `[Options]` in `sambzilla.ini` logs every request to `%WINDIR%\GWTRACE.TXT`.

## Limitations

- NTLMv2 only, no Kerberos.
- AES-128-CCM only. Servers that accept nothing but AES-GCM or AES-256 refuse encrypted connections.
- Signatures on server replies are not verified (requests are signed). Encrypted replies are authenticated.
- No DFS or multichannel. The queue runs one transfer at a time.
- A saved password is only obfuscated in `sambzilla.ini`, **not encrypted**. Anyone who can read the file can
  recover it. Passwords are not saved by default.
- Windows Defender may wrongly flag small programs built without a C runtime.

## Testing status

- Tested on Windows 98 SE in 86Box (486DX2-66, 64 MB RAM) and on Windows 11, against Samba 4.19 with all the
  dialects listed above.
- **Not tested on Windows 95, ME, NT 4.0, 2000 or XP, nor against a Windows server.** For those systems only the
  imported functions and CPU instructions were checked.

## Building

On Linux or WSL:

```sh
sudo apt install gcc-mingw-w64-i686 binutils-mingw-w64-i686
sh build.sh
```

The program is written to `build/sambzilla.exe`, next to the test tools `test_crypto.exe`, `smbcli.exe` and
`gwtest.exe`. `tools/check-exe.sh` checks Windows 95 and 486 compatibility, `tools/check-lang.py` the translations.

GitHub Actions builds every change. Pushing a `v*` tag that matches `APPVER` in `src/lang.h` publishes a release
with the built EXE.

## License

[MIT](LICENSE). SambZilla is not affiliated with the FileZilla or Samba projects.
