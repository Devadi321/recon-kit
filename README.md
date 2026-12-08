# Recon Kit

A small bug bounty recon suite in one binary. This is the "greater" project —
it combines the port scanner and the subdomain finder, and adds web
probing and directory brute-forcing, with a report file at the end.

## Commands

```sh
recon-kit subdomains <domain> [wordlist]  # find subdomains (81 built-in names)
recon-kit ports <host> [start] [end]      # scan ports (default 1-1024)
recon-kit web <host> [port]               # probe a website + brute-force paths
recon-kit full <domain> [wordlist]        # subdomains, then probe each one
recon-kit watch <host> [port]             # watch one host, report only changes
recon-kit watch-domain <domain> [wordlist]  # watch a domain, report only changes
```

## Automation — watch mode

`watch` saves a baseline on the first run, then only reports what changed:

```sh
recon-kit watch example.com
# first run:  "Baseline saved (8 items)."
# later runs: "NEW: path|200 /api" or "GONE: port|8000" or "No changes."
```

State lives in `recon-watch-<target>.state` (plain text, one item per line).

Run it on a schedule two ways:

```sh
# Loop mode: checks every 6 hours until you stop it (Ctrl+C)
recon-kit watch example.com --loop 21600

# Or cron on your Mac/VPS (every 6 hours)
0 */6 * * * /path/to/recon-kit watch example.com
```

This is the real bug bounty automation: a new subdomain or a newly opened
port on a target is often a fresh bug, and the watch catches it the day it
appears instead of you re-scanning by hand.

## What `web` does

1. GETs the homepage — reports the HTTP status, Server header and page title.
2. Tries 44 common paths (admin, robots.txt, .env, .git/HEAD, wp-admin,
   api, backup, secret.txt...) and reports anything that isn't a 404.
3. Saves a report to `recon-<host>.txt`.

## Limits (honest ones)

- **Plain HTTP only.** No TLS yet — HTTPS sites will show redirects. A TLS
  version needs an external crate (rustls).
- **DNS here lies.** On this VM the DNS resolver answers everything, so the
  subdomain commands stop with a wildcard warning instead of fake results.
  On your Mac with real DNS they work properly.

## The one rule

Only scan targets you own or have permission to test. In bug bounty, that
means targets in scope on HackerOne/Bugcrowd. Never scan random domains.

## On your Mac

```sh
cd recon-kit && cargo run --release -- full example.com
```
