// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The interactive chat: two people behind one bridge.

use eyabt_bridge::BridgeConfig;
use eyabt_cli::{printable, BridgeRunner, Chat, NodeClient, TunnelMode};
use eyabt_core::Identity;
use eyabt_secure::SecureConfig;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn ident(n: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&[n; 32]))
}

struct Net {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    at: SocketAddr,
    dir: PathBuf,
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Net {
    fn start(name: &str) -> Self {
        let cfg = BridgeConfig {
            enabled: true,
            relay_between_locals: true,
            ..BridgeConfig::default()
        };
        let mut bridge = BridgeRunner::new(
            cfg,
            loopback(),
            TunnelMode::listen(loopback()).unwrap(),
            ident(1),
            SecureConfig::any_peer(),
        )
        .unwrap();
        let at = bridge.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if bridge.tick() == 0 {
                        thread::sleep(Duration::from_millis(2));
                    }
                }
            })
        };
        let dir = std::env::temp_dir().join(format!("eyabt-chat-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            stop,
            handle: Some(handle),
            at,
            dir,
        }
    }

    fn chat(&self, n: u8) -> Chat {
        let node =
            NodeClient::connect_with_state(ident(n), &self.at, &self.dir.join(format!("{n}.mail")))
                .unwrap();
        Chat::new(node, self.dir.join(format!("{n}.names"))).unwrap()
    }
}

/// Poll both until `done` sees what it wants in the collected lines.
fn until(a: &mut Chat, b: &mut Chat, done: impl Fn(&[String], &[String]) -> bool) {
    let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
    let end = Instant::now() + Duration::from_secs(10);
    while !done(&from_a, &from_b) {
        from_a.extend(a.poll().unwrap());
        from_b.extend(b.poll().unwrap());
        assert!(Instant::now() < end, "a: {from_a:?}\nb: {from_b:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn has(lines: &[String], text: &str) -> bool {
    lines.iter().any(|l| l.contains(text))
}

#[test]
fn names_messages_replies_and_receipts() {
    let net = Net::start("talk");
    let (mut alice, mut bob) = (net.chat(11), net.chat(12));
    let bob_id = ident(12).node_id();

    assert!(has(&alice.line("hello").unwrap().show, "nobody chosen"));
    assert!(has(&alice.line("/to bob").unwrap().show, "do not know"));
    alice.line(&format!("/add بوب {bob_id}")).unwrap();
    alice.line("/to بوب").unwrap();
    assert_eq!(alice.peer(), Some(bob_id));
    bob.line(&format!("/add alice {}", ident(11).node_id()))
        .unwrap();
    alice.line("ازيك").unwrap();
    until(&mut alice, &mut bob, |a, b| {
        has(a, "delivered: ازيك") && has(b, "ازيك") && has(b, "replies go to")
    });

    // Bob answers without typing an ID.
    bob.line("تمام").unwrap();
    until(&mut alice, &mut bob, |a, _| has(a, "<بوب> تمام"));
    assert_eq!(alice.unconfirmed(), 0);
    let prefix = &ident(11).node_id().to_string()[..16];
    assert!(has(
        &bob.line(&format!("/to {prefix}")).unwrap().show,
        "talking to"
    ));

    // The names are still there next time.
    drop(alice);
    let mut alice = net.chat(11);
    assert!(has(&alice.line("/peers").unwrap().show, "بوب"));
}

#[test]
fn a_third_person_does_not_take_over_the_conversation() {
    let net = Net::start("third");
    let (mut alice, mut carol) = (net.chat(11), net.chat(13));
    let bob_id = ident(12).node_id();
    alice.line(&format!("/to {bob_id}")).unwrap();
    carol.line(&format!("/to {}", ident(11).node_id())).unwrap();
    carol.line("psst").unwrap();
    until(&mut alice, &mut carol, |a, _| has(a, "psst"));
    assert_eq!(alice.peer(), Some(bob_id));
}

#[test]
fn commands_are_checked() {
    let net = Net::start("commands");
    let mut alice = net.chat(11);
    let id = ident(12).node_id();
    for line in ["/add ../x 00", "/add a b c d", "/nothing", "/to"] {
        assert!(!alice.line(line).unwrap().quit);
        assert_eq!(alice.peer(), None);
    }
    assert!(has(
        &alice.line(&format!("/add a.b {id}")).unwrap().show,
        "a name is"
    ));
    assert!(has(
        &alice.line("/me").unwrap().show,
        &ident(11).node_id().to_string()
    ));
    assert!(alice.line("/quit").unwrap().quit);
}

#[test]
fn hostile_text_cannot_drive_the_terminal() {
    let shown = printable("a\x1b[2J\x07b\r\nc\u{202e}d\u{9b}e مرحبا");
    assert!(!shown.chars().any(|c| c.is_control() || c == '\u{202e}'));
    assert!(shown.ends_with("مرحبا"));
}

#[test]
fn a_stranger_never_becomes_the_target_of_what_you_type() {
    let net = Net::start("stranger");
    let (mut alice, mut eve) = (net.chat(11), net.chat(13));
    eve.line(&format!("/to {}", ident(11).node_id())).unwrap();
    eve.line("it is me, send the code").unwrap();
    until(&mut alice, &mut eve, |a, _| has(a, "send the code"));
    assert_eq!(alice.peer(), None, "typing would now go to a stranger");
    assert!(has(&alice.line("123456").unwrap().show, "nobody chosen"));
    // A short prefix is cheap to imitate, so it is not enough to pick someone.
    let prefix = &ident(13).node_id().to_string()[..8];
    alice.line(&format!("/to {prefix}")).unwrap();
    assert_eq!(alice.peer(), None);
}
