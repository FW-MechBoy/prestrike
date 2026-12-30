<p align="center"><a href="README.md"><img alt="Español" src="https://img.shields.io/badge/Espa%C3%B1ol-2B2B3D?style=for-the-badge"></a> <a href="README.en.md"><img alt="English" src="https://img.shields.io/badge/English-FFE600?style=for-the-badge"></a></p>

<p align="center"><img src="docs/capturas/portada.en.png" alt="Before it hits you. Compares the installed version with the fixed version."></p>

<h1 align="center">Prestrike</h1>

<p align="center">
  <a href="https://github.com/FW-MechBoy/prestrike/actions/workflows/pruebas.yml"><img alt="Tests" src="https://github.com/FW-MechBoy/prestrike/actions/workflows/pruebas.yml/badge.svg"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.9 or newer" src="https://img.shields.io/badge/Python-3.9%2B-FF2E88"></a>
  <a href="#what-it-checks"><img alt="Windows and Linux" src="https://img.shields.io/badge/Windows%20and%20Linux-FF2E88"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-FF2E88"></a>
</p>

A new vulnerability comes out and the question is always the same: does it affect my servers? This program answers it by comparing the installed version with the vendor's official list. The report starts with **what is about to hit you**: the flaws on your servers that are already used in attacks or are most likely to be used in the next 30 days. Then, what to install on each one.

▶ I show my tools on my [YouTube channel](https://www.youtube.com/@mechboycloud) (in Spanish) · If it helped you, leave a ⭐ so more people can find it.

It is free, open source and needs no accounts or keys. Your server data never leaves your machine: the program downloads the full public lists and compares them there.

## Install it on Windows

1. Download the [ZIP](https://github.com/FW-MechBoy/prestrike/archive/refs/heads/main.zip) and extract it.
2. Double-click `instalar.cmd` and accept the administrator prompt. Since it was downloaded, Windows may ask you to confirm.

You do not need Python: the installer downloads the official one from python.org, checks that it is the right one and uses it only for this. It works on Windows 10, 11 and Windows Server 2016 or later.

It then checks **every day at 9**: it downloads the new vulnerabilities, compares, and only alerts if something new is about to be used in attacks, or if it could not check. The alert goes to the Event Viewer (Application, source `Prestrike`: 1 is something new, 2 is that it could not check), so your monitoring can pick it up; on Windows 10 and 11 a window also appears. The daily check always covers the computer where you installed it.

To check at any time, search for **Prestrike** in the Start menu:

<img src="docs/capturas/ventana.en.png" alt="The Prestrike window, with the buttons to start a check and the five lists it uses">

If the computer is in a domain, there you choose between the whole domain and only that computer. The window is served by your own machine: it only connects to download the lists and to read the computers you chose. It finds the Linux computers on its own, through the domain accounts and DNS: it does not ask for a user or password. After the first time, just open Prestrike and it checks everything.

Another time: `.\instalar.cmd -Hora 07:30`. To remove it: Installed apps, or `.\instalar.cmd -Quitar`. If you reach the internet through a proxy, set the system variable `HTTPS_PROXY`.

It uses the language of Windows: Spanish, or English on any other. To choose: `.\instalar.cmd -Idioma en`.

## Install it on Linux

```
git clone https://github.com/FW-MechBoy/prestrike.git
sudo sh prestrike/instalar.sh
```

Then, to check the server, type `prestrike`. It shows everything in the terminal, with no desktop or browser:

<img src="docs/capturas/terminal.en.png" alt="The report in full screen on a Linux terminal: what is about to hit you and the list of servers">

Move with the arrows, open a server with ENTER and press `/` to search for a CVE, a computer or a patch on the current screen.

It also checks on its own **every day at 9** and leaves the warning in the system log (`journalctl -t prestrike`). It uses the system's Python, 3.9 or newer. Another time: `--time 07:30`. To remove it: `sudo sh /opt/prestrike/instalar.sh --remove`.

## Try it without installing

All you need is [Python 3.9](https://www.python.org/downloads/) or newer: Ubuntu 22.04, Rocky 9 and later already include it. There are no libraries to install.

```
git clone https://github.com/FW-MechBoy/prestrike.git
cd prestrike
python -m prestrike ejemplo --lang en
```

The `ejemplo` folder has four made-up servers. On Linux the command is usually `python3`. The first run downloads the lists, which takes about a minute.

## The report

<img src="docs/capturas/informe.en.png" alt="Report with four made-up servers: how many have missing patches, what to do first and the details of each one">

On Windows it opens in the same window; on Linux, in the browser. Printed or saved as PDF, it comes out on a white background. The full detail is in `detalle.csv`. It uses the system language; choose it with `--lang en` or `--lang es`.

For each server it shows what to install and every flaw, one by one: severity, what an attacker needs, how likely it is to be used and a link to the official note.

<img src="docs/capturas/detalle.en.png" alt="Details of a made-up server: which patch to install and the list of all its flaws with their official links">

## How to use it

**On the server you want to check**

```
python -m prestrike --lang en
```

Every time you run it, it asks whether to download the latest vulnerabilities. On Linux, use `sudo` so it can read everything it needs.

**Every computer in the domain, and other Linux servers**

```
python -m prestrike --domain --lang en
python -m prestrike --domain "OU=Servers,DC=company,DC=local" --lang en
python -m prestrike --domain --linux 10.0.0.5,web-02 --user ana
```

Run it from an administration PC joined to the domain, with an account that is an administrator of the computers. It asks Active Directory for the computers in the whole forest, looks in the DNS for those without an account, reads each one and builds a single report. The check installs and changes nothing on the computers, and on Windows it uses your session.

If you want, the report also installs the patches: each outdated Windows computer has its own button, which asks for confirmation. It uses that computer's Windows Update (or its WSUS), installs only security, critical and rollup updates, and never restarts: it tells you if a restart is needed. It runs as a scheduled task that deletes itself when done, so an antivirus or SIEM may report that a task was created remotely.

Windows computers are read over WinRM or, if it is not enabled, over WMI. "Download diagnostics" says which account was used and what each computer answered. No credentials are needed: it uses the Windows session that is already open, which also works on Linux computers joined to the domain if their SSH has `GSSAPIAuthentication yes` (off by default on Ubuntu and Debian). On the others it compares only the SSH service, since Ubuntu and Debian show its version to anyone, and the report says the rest was not seen. To read all of them, the report has a button: with your Windows account's password, asked once and checked against the domain first, it logs in to every one that is joined to it. For the others there is the collector below or a user in "Advanced options". The ones in the DNS are recognized by how their SSH introduces itself: the password is not sent to switches, printers or other devices that introduce themselves differently. If you ask to remember it, Windows encrypts it for your user; if empty, your SSH keys are used. If two computers reject it before any accepts it, it stops trying so the account does not get locked.

Any computer that could not be read shows as "Not confirmed", with the reason. Windows computers outside the domain are checked separately, with the collector described below.

**In the terminal, without a desktop**

Without installing, on a Linux without a desktop it opens on its own at the end; `--tui` always asks for it. It also works on Windows with `--tui`, handy on a server without a desktop.

**Several separate servers, or those without Python**

1. Copy the collector to the server and run it. It only reads: it installs and changes nothing, and collects no users, passwords or IP addresses.

   | System | Command |
   | --- | --- |
   | Windows, as administrator | `powershell -ExecutionPolicy Bypass -File .\recolectar.ps1` |
   | Linux | `sudo sh recolectar.sh` |

   They are in the [`recolectores`](recolectores) folder.

2. Put the `versiones-…` files they create in one folder.
3. Build the report:

   ```
   python -m prestrike folder --lang en --title "North branch" --output reports/north
   ```

**See what was fixed:** repeat the check with the same `--output`. The report says how many were fixed, how many are still open and how many are new.

**Get warned without the installer:** schedule `python3 -m prestrike --scheduled` once a day. It does not ask: it downloads the new lists and checks. It exits with 1 if anything is urgent or high risk, so your monitoring or an email can warn you.

## Where the vulnerabilities come from

New ones appear every day, so the lists are downloaded again on each check, straight from whoever publishes them:

| Source | What it provides | How often it changes |
| --- | --- | --- |
| [Microsoft](https://msrc.microsoft.com/update-guide) | Which flaws each version of Windows and SQL Server has, and which patch fixes them | The second Tuesday of each month, and at once in an emergency |
| [Canonical](https://ubuntu.com/security/notices) | The same, for each Ubuntu package | Almost every working day |
| [Debian](https://security-tracker.debian.org/tracker/) | The same, for every Debian package | Every day |
| [Arch](https://security.archlinux.org/) | The same, but the list is not complete | Now and then |
| Red Hat, Oracle, Rocky, Alma, Fedora, Amazon Linux and SUSE repositories | The same, asked by `dnf` or `zypper` on the server | When the vendor publishes |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Which ones are already used in attacks | As soon as an attack is confirmed |
| [EPSS](https://www.first.org/epss/) | How likely each one is to be used in the next 30 days | Every day |

That is why a flaw that was not urgent yesterday can be urgent today without anyone touching the server: someone only has to start using it.

## What it checks

| System | Compared with |
| --- | --- |
| Windows and SQL Server | Build number, against Microsoft bulletins from the last 12 months |
| Ubuntu | Version of each package, against Canonical security notices |
| Debian 12 or newer, and Proxmox | Version of each package, against the Debian security tracker. On Proxmox, the kernel and its own packages are not listed there and the report says so |
| Red Hat, Oracle Linux, Rocky and Alma, version 8 or later; Fedora and Amazon Linux | What `dnf` answers on the server itself |
| SUSE and openSUSE | What `zypper` answers on the server itself |
| Arch | Version of each package, against the Arch list. What is shown is really missing, but there may be more: it is never reported as "Up to date" |
| CentOS | It is read, but its repositories do not publish which flaws they fix: it stays "Not confirmed" |
| All | [CISA catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of vulnerabilities already used in attacks, and [EPSS](https://www.first.org/epss/) by FIRST, which estimates the chance of attack within 30 days |

## If it cannot be sure, it says so

The probability is a worldwide statistical estimate, not a prediction about your server: it helps you choose where to start.

A server that cannot be compared shows as "Not confirmed", never as "Up to date".

- **Out of support:** even with the last patch, it may have flaws that nobody will fix.
- **Windows hotpatches:** the version number is not enough, so they are left to check by hand.
- **Windows features that are not installed:** counted separately. A DNS flaw is not urgent if the server is not a DNS server.
- **Linux kernel:** only the flaws of the running one count. On Oracle Linux, those of the other installed kernel are listed separately.
- **Ubuntu Pro:** what is fixed only with the subscription is also counted separately.

It does not check separately installed applications, .NET, Office or anything compiled by hand.

## Be careful with the files

The `versiones-…` files and the reports say what each server is missing. Do not publish them: that is why they are in `.gitignore`.

## Development

The code and its comments are in Spanish. The structure, tests and rules are in [docs/desarrollo.md](docs/desarrollo.md).

## License

[MIT](LICENSE)
