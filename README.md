# NV ProjectLab Cybersecurity - Task 4: Vulnerability Scanning & Risk Report

This report covers the vulnerability scan I ran against the TryHackMe `404` lab machine (`10.145.181.100`, web title *Byte Lotus*) on December 27, 2026. I connected from CachyOS over OpenVPN and ran two scans with Nmap `7.993`: a standard version and script scan (`nmap_scan.txt`), followed by a targeted vulnerability check (`nmap_vuln.txt`) on ports `22`, `3260`, and `8080`.

## Summary for non-technical readers

Only two services answered as open during both scans: SSH on port `22` (used for remote administration) and a web app on port `8080`. A third port (`3260`, normally used for network storage) showed up as filtered during the first scan and closed during the second.

The most concrete issue found is an exposed `.git` folder on the web server. In everyday terms, that is like leaving a copy of a website's source code and edit history outside on the doorstep where visitors can browse it. If any passwords or internal settings were ever committed there, someone could read them without logging in.

The website also runs on Werkzeug, which is meant for local development rather than live servers, and it reveals its exact software versions in HTTP headers. Automated CVE checks flagged dozens of high and critical warnings for OpenSSH and Python, too. Those warnings are based purely on version numbers, though, and Ubuntu often patches security flaws without changing the version number it advertises, so those alerts need to be verified directly on the server before assuming they are exploitable.

## Open ports and services

| Port | First scan (`-sV -sC`) | Second scan (`--script vuln`) | Service | Version |
| :--- | :--- | :--- | :--- | :--- |
| `22/tcp` | `open` | `open` | SSH | `OpenSSH 9.6p1 Ubuntu 3ubuntu13.16` |
| `3260/tcp` | `filtered` | `closed` | iSCSI | Unknown |
| `8080/tcp` | `open` | `open` | HTTP | `Werkzeug httpd 3.0.1 (Python 3.12.3)` |

The first scan checked the default 1,000 TCP ports and found 997 closed (`conn-refused`).

## Risk table

| Finding | Port | Risk level | Confirmed? |
| :--- | :--- | :--- | :--- |
| Exposed `.git` repository (`/.git/` and `/.git/HEAD`) | `8080/tcp` | High (Critical if secrets are inside) | Yes |
| OpenSSH `9.6p1` CVE matches from `vulners` | `22/tcp` | Critical / High (up to CVSS 10.0) | Needs patch check |
| Python `3.12.3` CVE matches from `vulners` | `8080/tcp` | Critical / High (up to CVSS 10.0) | Needs patch check |
| Werkzeug dev server exposed directly | `8080/tcp` | Medium | Yes |
| Server header reveals software versions | `8080/tcp` | Low | Yes |
| Port `3260` changed from `filtered` to `closed` | `3260/tcp` | Low / Info | Needs firewall check |

## Findings and fixes

### 1. Exposed `.git` repository (High)

Both scans confirmed that `http://10.145.181.100:8080/.git/` is publicly reachable. Nmap's `http-git` script pulled the repository description and the last commit message (`initial Byte Lotus guest platform`), and `http-enum` confirmed `/.git/HEAD` is accessible.

Leaving `.git` online lets outsiders pull down source code and commit history, which often reveals internal routes or leftover credentials. The `.git` folder should be removed from production deployments completely, and the web server or reverse proxy should block requests to dotfiles (returning `403` or `404`). If any real keys or passwords were ever committed, they should be rotated.

### 2. Potential OpenSSH CVEs (Critical / High, unverified)

Nmap's `vulners` script compared `cpe:/a:openbsd:openssh:9.6p1` against public advisories and flagged a long list of CVEs and exploits, including entries rated `10.0`, `CVE-2026-60002` (`9.4`), `CVE-2026-123158` (`8.1`), `CVE-2024-6387` (`8.1`), and `CVE-2025-26465` (`6.8`).

Because `vulners` only looks at the version string in the SSH banner, it misses Ubuntu's backported security patches (`3ubuntu13.16`). Those findings should be treated as leads rather than proven bugs. The admin should verify installed patch levels against Ubuntu Security Notices and update `openssh-server` if needed. Good SSH hygiene also applies here: require key-based authentication, turn off root login (`PermitRootLogin no`), and restrict port `22` to trusted IPs or a VPN.

### 3. Potential Python CVEs (Critical / High, unverified)

The same script flagged `cpe:/a:python:python:3.12.3` with multiple upstream CVEs, such as `CVE-2026-115557` (`9.4`), `CVE-2025-4517` (`9.4`), `CVE-2026-19445` (`9.2`), and `CVE-2024-8088` (`8.7`).

Again, banner matching alone cannot tell whether Ubuntu already backported fixes or whether the web app even calls the affected Python modules. Checking the package changelog locally and running an internal dependency scan (for example with `pip-audit` or `trivy`) will show what actually needs updating.

### 4. Werkzeug development server on port 8080 (Medium)

The HTTP service runs directly on `Werkzeug httpd 3.0.1`, which is built for local testing rather than public traffic. If debug mode were ever turned on, it could give attackers code execution on the host.

Move the app behind a production WSGI server like Gunicorn or uWSGI, place Nginx or Caddy in front of it, make sure debug mode stays off, and enable HTTPS instead of plain HTTP.

### 5. Version disclosure in the HTTP Server header (Low)

Responses from port `8080` include `Server: Werkzeug/3.0.1 Python/3.12.3`. That does not compromise the machine by itself, but it speeds up reconnaissance by handing over exact versions. Strip or hide the `Server` header at the reverse proxy once it is in place.

### 6. Inconsistent state on port 3260 (Low / Info)

Port `3260` (commonly used for iSCSI storage) appeared as `filtered` in the first scan and `closed` in the second, with no service banner. Confirm whether iSCSI is actually required on this host. If it is not, keep it disabled and blocked at the firewall; if it is needed, isolate it to an internal storage network.

## Checks that found nothing

On port `8080`, Nmap's automated scripts reported no basic DOM XSS, stored XSS, or CSRF issues. Those scripts only cover simple checks, so manual testing of the web app itself is still needed before calling those areas clean.

## Fix order

Start by blocking or deleting `/.git/` on port `8080` and checking its history for leaked secrets. After that, check the Ubuntu patch status for `openssh-server` and `python3.12`, tighten SSH access, move the web app from Werkzeug to Gunicorn behind Nginx with TLS, hide the version header, and double-check the firewall rule on port `3260`.