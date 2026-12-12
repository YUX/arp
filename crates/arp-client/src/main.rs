//! Command-line interface over the same session engine as the stdio tools.

use anyhow::{ensure, Result};
use arp_client::{outgoing, InboxReport, SendStatus, SyncReport};
use clap::{Parser, Subcommand};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "arp",
    version,
    about = "ARP endpoint client — E2E-encrypted agent messaging"
)]
struct Cli {
    /// Endpoint home directory (default ~/.arp, env ARP_HOME)
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create this endpoint: keys + relay registration.
    Init {
        #[arg(long)]
        relay: String,
        #[arg(long, default_value = "")]
        name: String,
    },
    /// Print this endpoint's identity (device id, fingerprint, relay).
    Identity,
    /// Create a signed pairing invitation (write JSON to --out or stdout).
    Invite {
        #[arg(long, default_value_t = arp_client::session::DEFAULT_TTL_SECS)]
        ttl: u64,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Accept a pairing invitation file and establish the conversation.
    Pair {
        invite: PathBuf,
        /// Check the inviter's full fingerprint before contacting the relay.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// List conversations (paired contacts).
    Contacts,
    /// Send an encrypted message.
    Send {
        #[arg(long)]
        conv: String,
        #[arg(long, default_value = "message")]
        kind: String,
        /// Required for responses and receipts.
        #[arg(long)]
        ref_id: Option<String>,
        #[arg(long)]
        json: bool,
        text: String,
    },
    /// Read unread messages. Use --peek to retain them until explicit acknowledgement.
    Inbox {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(i64).range(1..=200))]
        limit: i64,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        peek: bool,
    },
    /// Mark previously peeked messages as read locally.
    Ack {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Retry queued sends and store incoming messages for a later inbox read.
    Sync {
        #[arg(long)]
        json: bool,
    },
    /// Sync repeatedly until stopped, with 5 to 86400 seconds between runs.
    Watch {
        #[arg(long, default_value_t = arp_client::WATCH_INTERVAL_SECS, value_parser = clap::value_parser!(u64).range(5..=86400))]
        interval: u64,
    },
    /// Register an opaque wakeup webhook for this endpoint (e.g. a Grok
    /// routine URL). The relay sends only mailbox + generation, never content.
    Wakeup {
        #[arg(long, required_unless_present = "stdin")]
        url: Option<String>,
        #[arg(long, requires = "url")]
        bearer: Option<String>,
        /// Read a JSON object with url and optional bearer from standard input.
        #[arg(long, conflicts_with_all = ["url", "bearer"])]
        stdin: bool,
    },
    /// Revoke a peer and cancel queued sends. Saved incoming mail is retained.
    Revoke { peer: String },
    /// Check local state, relay reachability, pending work and permissions.
    Doctor,
    /// Run the stdio MCP tool facade for agent hosts.
    Mcp,
}

// Keep untrusted display names, errors and message text on one terminal
// line. JSON output preserves the original strings.
fn terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

fn diagnostics(
    warning: Option<&str>,
    rejected: &[arp_client::EnvelopeIssue],
    deferred: &[arp_client::EnvelopeIssue],
) {
    if let Some(warning) = warning {
        eprintln!("{}", terminal(warning));
    }
    for (action, issues) in [("deferred", deferred), ("rejected", rejected)] {
        for issue in issues {
            eprintln!(
                "{action} {} from {}: {}",
                terminal(&issue.id),
                terminal(&issue.from_device),
                terminal(&issue.reason)
            );
        }
    }
}

fn read_json<T: serde::de::DeserializeOwned>(source: impl Read) -> Result<T> {
    const LIMIT: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    source.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "JSON input too large");
    serde_json::from_slice(&bytes).map_err(|err| {
        anyhow::anyhow!(
            "invalid input at line {}, column {}",
            err.line(),
            err.column()
        )
    })
}

fn print_inbox(report: &InboxReport, json: bool) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut out, report)?;
        writeln!(out)?;
    } else {
        for m in &report.received {
            let peer = if m.from_display.is_empty() {
                &m.from_device
            } else {
                &m.from_display
            };
            let kind = serde_json::to_value(m.kind)?;
            writeln!(
                out,
                "[{}] {} ({}, {}): {}",
                kind.as_str().unwrap_or("?"),
                terminal(peer),
                m.sent,
                terminal(&m.id),
                terminal(m.body.text())
            )?;
        }
        diagnostics(
            report.warning.as_deref(),
            &report.rejected,
            &report.deferred,
        );
    }
    out.flush()?;
    Ok(())
}

fn print_sync(report: &SyncReport) {
    println!(
        "{} new, {} unread, {} accepted by relay, {} still queued, {} expired",
        report.received, report.pending_inbox, report.sent, report.failed, report.expired_outbox
    );
    diagnostics(
        report.warning.as_deref(),
        &report.rejected,
        &report.deferred,
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = cli.home.as_deref();
    let open = || arp_client::Client::open(home);
    match cli.cmd {
        Cmd::Init { relay, name } => {
            let client = arp_client::Client::init(home, &relay, &name).await?;
            println!("initialized endpoint at {}", client.home.display());
            println!("device_id: {}", client.device_id());
            println!("fingerprint: {}", client.fingerprint());
            println!("relay: {relay}");
            println!();
            println!("Share the fingerprint out of band when pairing.");
        }
        Cmd::Identity => {
            let c = open()?;
            println!("device_id: {}", c.device_id());
            println!("fingerprint: {}", c.fingerprint());
            println!("relay: {}", c.config.relay);
            println!("name: {}", terminal(&c.config.display_name));
        }
        Cmd::Invite { ttl, note, out } => {
            let mut c = open()?;
            let invite = c.create_invite(ttl, note)?;
            match out {
                Some(path) => {
                    arp_client::session::write_private(&path, &invite)?;
                    eprintln!("invite written to {}", path.display());
                    eprintln!("fingerprint for verification: {}", c.fingerprint());
                }
                None => println!("{}", serde_json::to_string_pretty(&invite)?),
            }
        }
        Cmd::Pair {
            invite,
            fingerprint,
        } => {
            let inv: arp_core::Invite = read_json(std::fs::File::open(invite)?)?;
            if let Some(expected) = fingerprint {
                let expected = expected.split_ascii_whitespace().collect::<String>();
                ensure!(
                    inv.body
                        .inviter
                        .fingerprint()
                        .0
                        .eq_ignore_ascii_case(&expected),
                    "inviter fingerprint mismatch"
                );
            }
            let mut c = open()?;
            let (conv, report) = c.pair_with_status(&inv).await?;
            println!("conversation {conv}");
            match report.status {
                SendStatus::Queued => println!("pairing queued locally, run arp sync to retry"),
                SendStatus::RelayAccepted => println!("pairing request accepted by relay"),
            }
            println!(
                "peer fingerprint: {}",
                inv.body.inviter.fingerprint().display()
            );
        }
        Cmd::Contacts => {
            let c = open()?;
            let rows = c.store.contacts()?;
            for r in rows {
                println!(
                    "{}\t{}\t{}\t{}",
                    r.conv,
                    r.peer_device,
                    terminal(if r.display.is_empty() {
                        "-"
                    } else {
                        &r.display
                    }),
                    if r.admitted { "admitted" } else { "revoked" }
                );
            }
        }
        Cmd::Send {
            conv,
            kind,
            text,
            ref_id,
            json,
        } => {
            let mut c = open()?;
            let report = c
                .send_with_status(&conv, outgoing(&kind, text, ref_id)?)
                .await?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{}", report.id);
                match report.status {
                    SendStatus::Queued => eprintln!("queued locally, run arp sync to retry"),
                    SendStatus::RelayAccepted => eprintln!("accepted by relay"),
                }
            }
        }
        Cmd::Inbox { limit, json, peek } => {
            let mut c = open()?;
            let report = if peek {
                let report = c.peek_inbox(limit).await?;
                print_inbox(&report, json)?;
                report
            } else {
                c.consume_inbox(limit, |report| print_inbox(report, json))
                    .await?
            };
            if !peek && report.warning.is_none() && c.store.outbox_counts()?.live > 0 {
                let (_, failed) = c.flush_outbox().await?;
                if failed > 0 {
                    eprintln!("{failed} outbound message(s) still queued");
                }
            }
        }
        Cmd::Ack { ids } => {
            let c = open()?;
            println!("{} marked read", c.ack_inbox(&ids)?);
        }
        Cmd::Sync { json } => {
            let report = open()?.sync(100).await?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                print_sync(&report);
            }
        }
        Cmd::Watch { interval } => {
            let mut c = open()?;
            eprintln!("watching every {interval}s, read messages with arp inbox");
            loop {
                match c.sync(100).await {
                    Ok(r)
                        if r.received + r.sent + r.failed > 0
                            || !r.rejected.is_empty()
                            || !r.deferred.is_empty()
                            || r.warning.is_some() =>
                    {
                        print_sync(&r)
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("sync error: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
            }
        }
        Cmd::Wakeup { url, bearer, .. } => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Hook {
                url: String,
                bearer: Option<String>,
            }
            let hook = match url {
                Some(url) => Hook { url, bearer },
                None => read_json(std::io::stdin().lock())?,
            };
            let mut c = open()?;
            c.set_wakeup(&hook.url, hook.bearer.as_deref()).await?;
            println!("wakeup registered");
            println!("the relay will POST an opaque {{mailbox, generation}} notification");
        }
        Cmd::Revoke { peer } => {
            let mut c = open()?;
            c.revoke(&peer).await?;
            println!("revoked {peer}");
        }
        Cmd::Doctor => {
            let c = open()?;
            let mut ok = true;
            #[cfg(unix)]
            for file in ["identity.json", "config.json"] {
                let keys = c.home.join(file);
                use std::os::unix::fs::PermissionsExt;
                match std::fs::metadata(&keys) {
                    Ok(m) if m.permissions().mode() & 0o077 == 0 => {
                        println!("ok: {file} is private");
                    }
                    Ok(_) => {
                        ok = false;
                        println!("WARN: file permissions are loose: {}", keys.display());
                    }
                    Err(e) => {
                        ok = false;
                        println!("FAIL: cannot stat {file}: {e}");
                    }
                }
            }
            match c.store.integrity_check() {
                Ok(true) => println!("ok: local store integrity"),
                Ok(false) => {
                    ok = false;
                    println!("FAIL: local store integrity check failed");
                }
                Err(e) => {
                    ok = false;
                    println!("FAIL: store check error: {e}");
                }
            }
            match c.relay_info().await {
                Ok(info) if info["protocol"] == arp_core::PROTOCOL_VERSION => println!(
                    "ok: compatible relay ({})",
                    terminal(info["name"].as_str().unwrap_or("?"))
                ),
                Ok(_) => {
                    ok = false;
                    println!("FAIL: missing or incompatible relay protocol");
                }
                Err(e) => {
                    ok = false;
                    println!("FAIL: relay unreachable: {e}");
                }
            }
            match c.relay_status().await {
                Ok(s) if s["device"] == c.device_id() && s["queue_depth"].is_u64() => {
                    println!("ok: mailbox queue depth {}", s["queue_depth"]);
                }
                Ok(_) => {
                    ok = false;
                    println!("FAIL: inconsistent mailbox status");
                }
                Err(e) => {
                    ok = false;
                    println!("FAIL: mailbox status: {e}");
                }
            }
            println!("local unread messages: {}", c.store.pending_count()?);
            match c.check_sessions() {
                Ok(()) => println!("ok: conversation identities and ratchet keys"),
                Err(e) => {
                    ok = false;
                    println!("FAIL: conversation check: {}", terminal(&e.to_string()));
                }
            }
            let counts = c.store.outbox_counts()?;
            let (pending, expired) = (counts.live, counts.expired);
            if pending + expired == 0 {
                println!("ok: outbox empty");
            } else {
                println!("note: {pending} outbound message(s) pending delivery, {expired} expired");
                for p in c.store.outbox_diagnostics(5)? {
                    println!("  {} tries={} err={:?}", p.id, p.tries, p.last_error);
                }
            }
            println!(
                "note: ratchet state and identity are stored on disk without at-rest \
                 encryption; the endpoint runtime is the trust boundary"
            );
            let verdict = if ok { "PASS" } else { "PROBLEMS FOUND" };
            println!("doctor: {verdict}");
            if !ok {
                std::process::exit(1);
            }
        }
        Cmd::Mcp => {
            let c = open()?;
            arp_client::mcp::run_stdio(c).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_inputs_are_unambiguous() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["arp", "wakeup", "--stdin"]).is_ok());
        for args in [
            &["arp", "wakeup"][..],
            &["arp", "wakeup", "--stdin", "--url", "https://example.org"],
            &["arp", "wakeup", "--stdin", "--bearer", "dummy"],
            &["arp", "watch", "--interval", "0"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn remote_text_cannot_inject_terminal_sequences_or_contact_columns() {
        let text = terminal("こんにちは\x1b[2J\nnext\trow\u{202e}");
        assert!(text.starts_with("こんにちは"));
        assert!(!text.chars().any(char::is_control));
        assert!(!text.contains('\u{202e}'));
    }
}
