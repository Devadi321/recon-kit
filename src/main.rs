// Recon Kit - a small bug bounty recon suite in one binary.
//   recon-kit subdomains <domain> [wordlist]  - find subdomains
//   recon-kit ports <host> [start] [end]      - scan ports
//   recon-kit web <host> [port]               - probe a website + brute-force paths
//   recon-kit full <domain> [wordlist]        - subdomains, then probe each one
//
// Only scan targets you own or have permission to test (bug bounty scope).

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

// ---------- wordlists ----------

const COMMON_SUBDOMAINS: &[&str] = &[
    "www", "mail", "ftp", "admin", "api", "dev", "test", "staging", "stage",
    "blog", "shop", "app", "m", "mobile", "secure", "vpn", "remote", "portal",
    "cloud", "cdn", "static", "assets", "media", "support", "help", "docs",
    "status", "beta", "demo", "internal", "intranet", "git", "jira", "login",
    "auth", "sso", "webmail", "smtp", "pop", "imap", "ns1", "ns2", "mx",
    "dashboard", "panel", "cpanel", "webdisk", "autodiscover", "owa", "exchange",
    "crm", "erp", "hr", "careers", "jobs", "news", "forum", "community",
    "store", "pay", "billing", "account", "accounts", "my", "go", "link",
    "img", "images", "video", "origin", "edge", "gateway", "maps", "drive",
    "calendar", "photos", "play", "translate", "scholar", "groups", "sites",
];

const COMMON_PATHS: &[&str] = &[
    "robots.txt", "sitemap.xml", "admin", "admin/", "login", "wp-admin",
    "wp-login.php", ".git/HEAD", ".env", "backup", "backup.zip", "config.php",
    "api", "api/", "api/v1", "dashboard", "test", "dev", "staging", "old",
    "beta", "private", "uploads", "images", "css", "js", "includes", "install",
    "setup", "phpmyadmin", "server-status", "debug", "console", "graphql",
    "swagger", "swagger-ui", ".well-known/security.txt", "crossdomain.xml",
    "favicon.ico", "README.md", "CHANGELOG.md", "secret.txt", "backup.sql",
    ".git/config",
];

fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        3306 => "MySQL",
        5432 => "PostgreSQL",
        6379 => "Redis",
        8000 => "HTTP-ALT",
        8080 => "HTTP-ALT",
        27017 => "MongoDB",
        _ => "unknown",
    }
}

// ---------- subdomains ----------

fn find_subdomains(domain: &str, words: &[String]) -> Vec<(String, String)> {
    // Wildcard check: a random name that should NOT exist. If it resolves,
    // every name would show as found and the results would be meaningless.
    let probe = format!("zzq-no-such-name-7f3k9.{domain}");
    let wildcard = (probe.as_str(), 80)
        .to_socket_addrs()
        .map(|mut addrs| addrs.next().is_some())
        .unwrap_or(false);
    if wildcard {
        println!("Warning: {domain} looks like it has wildcard DNS. Stopping.");
        return Vec::new();
    }

    let (tx, rx) = mpsc::channel();
    let mut i = 0;
    while i < words.len() {
        let batch_end = (i + 50).min(words.len());
        let mut handles = Vec::new();
        for word in &words[i..batch_end] {
            let tx = tx.clone();
            let host = format!("{word}.{domain}");
            handles.push(thread::spawn(move || {
                if let Ok(mut addrs) = (host.as_str(), 80).to_socket_addrs() {
                    if let Some(addr) = addrs.next() {
                        let _ = tx.send((host, addr.ip().to_string()));
                    }
                }
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
        i = batch_end;
    }
    drop(tx);
    let mut found: Vec<(String, String)> = rx.iter().collect();
    found.sort();
    found
}

fn load_words(path: Option<&String>) -> Vec<String> {
    match path {
        Some(path) => match fs::read_to_string(path) {
            Ok(text) => text
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect(),
            Err(_) => {
                eprintln!("Could not read wordlist: {path}");
                std::process::exit(1);
            }
        },
        None => COMMON_SUBDOMAINS.iter().map(|s| s.to_string()).collect(),
    }
}

// ---------- ports ----------

fn scan_ports(host: &str, start: u16, end: u16) -> Vec<u16> {
    let (tx, rx) = mpsc::channel();
    let timeout = Duration::from_millis(400);
    let mut port = start;
    while port <= end {
        let batch_end = port.saturating_add(199).min(end);
        let mut handles = Vec::new();
        for p in port..=batch_end {
            let tx = tx.clone();
            let host = host.to_string();
            handles.push(thread::spawn(move || {
                let addr: Option<SocketAddr> = (host.as_str(), p)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next());
                if let Some(addr) = addr {
                    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                        let _ = tx.send(p);
                    }
                }
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
        if batch_end == u16::MAX {
            break;
        }
        port = batch_end + 1;
    }
    drop(tx);
    let mut open: Vec<u16> = rx.iter().collect();
    open.sort_unstable();
    open
}

// ---------- web probing (plain HTTP only) ----------

struct WebInfo {
    status: u16,
    server: Option<String>,
    title: Option<String>,
}

fn http_get(host: &str, port: u16, path: &str) -> Option<WebInfo> {
    let addr: SocketAddr = (host, port)
        .to_socket_addrs()
        .ok()?
        .next()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(3000)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: recon-kit\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut bytes: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                if bytes.len() > 65536 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mut lines = text.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;

    let mut server = None;
    for line in text.lines() {
        if line.to_lowercase().starts_with("server:") {
            server = Some(line[7..].trim().to_string());
            break;
        }
    }

    let lower = text.to_lowercase();
    let title = match (lower.find("<title>"), lower.find("</title>")) {
        (Some(a), Some(b)) if b > a => {
            let t = lower[a + 7..b].trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        }
        _ => None,
    };

    Some(WebInfo {
        status,
        server,
        title,
    })
}

fn brute_dirs(host: &str, port: u16) -> Vec<(String, u16)> {
    let (tx, rx) = mpsc::channel();
    let paths: Vec<String> = COMMON_PATHS.iter().map(|s| s.to_string()).collect();
    let mut i = 0;
    while i < paths.len() {
        let batch_end = (i + 20).min(paths.len());
        let mut handles = Vec::new();
        for path in &paths[i..batch_end] {
            let tx = tx.clone();
            let host = host.to_string();
            let path = format!("/{path}");
            handles.push(thread::spawn(move || {
                if let Some(info) = http_get(&host, port, &path) {
                    // 404 means "not here". Anything else is worth reporting.
                    if info.status != 404 {
                        let _ = tx.send((path, info.status));
                    }
                }
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
        i = batch_end;
    }
    drop(tx);
    let mut hits: Vec<(String, u16)> = rx.iter().collect();
    hits.sort();
    hits
}

// ---------- report ----------

fn save_report(name: &str, content: &str) {
    let file = format!("recon-{name}.txt");
    match fs::write(&file, content) {
        Ok(()) => println!("Report saved to {file}"),
        Err(e) => eprintln!("Could not save report: {e}"),
    }
}

// ---------- commands ----------

fn cmd_subdomains(args: &[String]) -> Vec<(String, String)> {
    let domain = match args.get(0) {
        Some(d) => d.clone(),
        None => {
            eprintln!("Usage: recon-kit subdomains <domain> [wordlist]");
            std::process::exit(1);
        }
    };
    let words = load_words(args.get(1));
    println!("Scanning {domain} with {} names...", words.len());
    let started = Instant::now();
    let found = find_subdomains(&domain, &words);
    if found.is_empty() {
        println!("No subdomains found.");
    } else {
        println!("Found {} subdomain(s):", found.len());
        for (host, ip) in &found {
            println!("  {host} -> {ip}");
        }
    }
    println!("Done in {:.2}s.", started.elapsed().as_secs_f32());
    found
}

fn cmd_ports(args: &[String]) {
    let host = match args.get(0) {
        Some(h) => h.clone(),
        None => {
            eprintln!("Usage: recon-kit ports <host> [start] [end]");
            std::process::exit(1);
        }
    };
    let start: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let end: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1024);
    println!("Scanning {host} ports {start}-{end}...");
    let started = Instant::now();
    let open = scan_ports(&host, start, end);
    if open.is_empty() {
        println!("No open ports found.");
    } else {
        for p in &open {
            println!("  {p} open ({})", service_name(*p));
        }
    }
    println!("Done in {:.2}s.", started.elapsed().as_secs_f32());
}

fn cmd_web(args: &[String]) {
    let host = match args.get(0) {
        Some(h) => h.clone(),
        None => {
            eprintln!("Usage: recon-kit web <host> [port]");
            std::process::exit(1);
        }
    };
    let port: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(80);
    println!("Probing http://{host}:{port} ...");
    let started = Instant::now();
    let mut report = format!("Recon report for {host}:{port}\n\n");

    match http_get(&host, port, "/") {
        Some(info) => {
            println!("  Status: {}", info.status);
            if let Some(server) = &info.server {
                println!("  Server: {server}");
            }
            if let Some(title) = &info.title {
                println!("  Title: {title}");
            }
            report.push_str(&format!("Homepage: HTTP {}\n", info.status));
            if let Some(server) = &info.server {
                report.push_str(&format!("Server: {server}\n"));
            }
            if let Some(title) = &info.title {
                report.push_str(&format!("Title: {title}\n"));
            }
        }
        None => {
            println!("  No HTTP response.");
            report.push_str("Homepage: no HTTP response\n");
        }
    }

    println!("Brute-forcing {} paths...", COMMON_PATHS.len());
    let hits = brute_dirs(&host, port);
    if hits.is_empty() {
        println!("No interesting paths found.");
        report.push_str("\nPaths: none found\n");
    } else {
        println!("Found {} path(s):", hits.len());
        report.push_str("\nPaths:\n");
        for (path, status) in &hits {
            println!("  {status} {path}");
            report.push_str(&format!("  {status} {path}\n"));
        }
    }
    println!("Done in {:.2}s.", started.elapsed().as_secs_f32());
    save_report(&host, &report);
}

fn cmd_full(args: &[String]) {
    let domain = match args.get(0) {
        Some(d) => d.clone(),
        None => {
            eprintln!("Usage: recon-kit full <domain> [wordlist]");
            std::process::exit(1);
        }
    };
    let found = cmd_subdomains(args);
    if found.is_empty() {
        return;
    }
    let mut report = format!("Full recon for {domain}\n\nSubdomains:\n");
    for (host, ip) in &found {
        report.push_str(&format!("  {host} -> {ip}\n"));
    }
    for (host, _) in &found {
        println!("\n--- {host} ---");
        match http_get(host, 80, "/") {
            Some(info) => {
                println!("  Status: {}", info.status);
                if let Some(title) = &info.title {
                    println!("  Title: {title}");
                }
                report.push_str(&format!("\n{host}: HTTP {}", info.status));
                if let Some(title) = &info.title {
                    report.push_str(&format!(" - {title}"));
                }
                report.push('\n');
            }
            None => {
                println!("  No HTTP response on port 80.");
                report.push_str(&format!("\n{host}: no HTTP response\n"));
            }
        }
    }
    save_report(&domain, &report);
}

// ---------- watch (automation: report only what changed) ----------

// State is plain text lines in recon-watch-<target>.state.
// First run saves the baseline; later runs print only NEW and GONE lines.
fn load_state(name: &str) -> (Vec<String>, bool) {
    let file = format!("recon-watch-{name}.state");
    match fs::read_to_string(&file) {
        Ok(text) => (
            text.lines().map(|l| l.to_string()).collect(),
            true,
        ),
        Err(_) => (Vec::new(), false),
    }
}

fn save_state(name: &str, lines: &[String]) {
    let file = format!("recon-watch-{name}.state");
    let _ = fs::write(&file, lines.join("\n") + "\n");
}

// Compare old vs new state lines and print only the differences.
fn report_changes(name: &str, old: &[String], had_old: bool, new: &[String]) {
    if !had_old {
        println!("Baseline saved for {name} ({} items).", new.len());
        println!("Run it again later - it will only show what changed.");
        save_state(name, new);
        return;
    }
    let old_set: HashSet<&String> = old.iter().collect();
    let new_set: HashSet<&String> = new.iter().collect();
    let mut added: Vec<&&String> = new_set.difference(&old_set).collect();
    let mut gone: Vec<&&String> = old_set.difference(&new_set).collect();
    added.sort();
    gone.sort();
    if added.is_empty() && gone.is_empty() {
        println!("No changes for {name}.");
    } else {
        for line in added {
            println!("  NEW: {line}");
        }
        for line in gone {
            println!("  GONE: {line}");
        }
    }
    save_state(name, new);
}

// Watch one host: ports + homepage + paths. Diffed against saved state.
fn cmd_watch_host(args: &[String], loop_secs: Option<u64>) {
    let host = match args.get(0) {
        Some(h) => h.clone(),
        None => {
            eprintln!("Usage: recon-kit watch <host> [port] [--loop <secs>]");
            std::process::exit(1);
        }
    };
    let port: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(80);
    loop {
        println!("Watching {host}:{port} ...");
        let mut state: Vec<String> = Vec::new();
        let mut open_ports = scan_ports(&host, 1, 1024);
        // The web port may sit outside 1-1024 (e.g. 8000) - check it too.
        if port > 1024 {
            let addr: Option<SocketAddr> = (host.as_str(), port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut a| a.next());
            if let Some(addr) = addr {
                if TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok() {
                    open_ports.push(port);
                    open_ports.sort_unstable();
                }
            }
        }
        for p in open_ports {
            state.push(format!("port|{p} ({})", service_name(p)));
        }
        match http_get(&host, port, "/") {
            Some(info) => {
                state.push(format!(
                    "web|{}|{}|{}",
                    info.status,
                    info.server.clone().unwrap_or_default(),
                    info.title.clone().unwrap_or_default()
                ));
            }
            None => state.push("web|no response".to_string()),
        }
        for (path, status) in brute_dirs(&host, port) {
            state.push(format!("path|{status} {path}"));
        }
        let (old, had_old) = load_state(&host);
        report_changes(&host, &old, had_old, &state);
        match loop_secs {
            Some(secs) => {
                println!("Sleeping {secs}s. (Ctrl+C to stop)");
                thread::sleep(Duration::from_secs(secs));
            }
            None => break,
        }
    }
}

// Watch a whole domain: subdomains + a web probe of each one.
fn cmd_watch_domain(args: &[String], loop_secs: Option<u64>) {
    let domain = match args.get(0) {
        Some(d) => d.clone(),
        None => {
            eprintln!("Usage: recon-kit watch-domain <domain> [wordlist] [--loop <secs>]");
            std::process::exit(1);
        }
    };
    let words = load_words(args.get(1));
    loop {
        println!("Watching {domain} ({} names) ...", words.len());
        let mut state: Vec<String> = Vec::new();
        for (host, ip) in find_subdomains(&domain, &words) {
            state.push(format!("sub|{host}|{ip}"));
            if let Some(info) = http_get(&host, 80, "/") {
                state.push(format!(
                    "web|{host}|{}|{}",
                    info.status,
                    info.title.clone().unwrap_or_default()
                ));
            }
        }
        let (old, had_old) = load_state(&domain);
        report_changes(&domain, &old, had_old, &state);
        match loop_secs {
            Some(secs) => {
                println!("Sleeping {secs}s. (Ctrl+C to stop)");
                thread::sleep(Duration::from_secs(secs));
            }
            None => break,
        }
    }
}

// Find "--loop <secs>" in the args. Returns the seconds, if present.
fn parse_loop(args: &[String]) -> Option<u64> {
    args.windows(2)
        .find(|w| w[0] == "--loop")
        .and_then(|w| w[1].parse().ok())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let rest: Vec<String> = args.iter().skip(2).cloned().collect();
    let loop_secs = parse_loop(&rest);
    match cmd {
        "subdomains" => {
            cmd_subdomains(&rest);
        }
        "ports" => cmd_ports(&rest),
        "web" => cmd_web(&rest),
        "full" => cmd_full(&rest),
        "watch" => cmd_watch_host(&rest, loop_secs),
        "watch-domain" => cmd_watch_domain(&rest, loop_secs),
        _ => {
            println!("Recon Kit - a small bug bounty recon suite.");
            println!();
            println!("Usage:");
            println!("  recon-kit subdomains <domain> [wordlist]");
            println!("  recon-kit ports <host> [start] [end]");
            println!("  recon-kit web <host> [port]");
            println!("  recon-kit full <domain> [wordlist]");
            println!("  recon-kit watch <host> [port] [--loop <secs>]");
            println!("  recon-kit watch-domain <domain> [wordlist] [--loop <secs>]");
            println!();
            println!("watch saves a baseline, then only reports what changed.");
            println!("Only scan targets you own or have permission to test.");
        }
    }
}
