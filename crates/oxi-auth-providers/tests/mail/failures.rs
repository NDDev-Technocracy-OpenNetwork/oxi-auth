//! Which failures are worth another try, and what a stuck server does to the caller.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxi_auth_core::SecretString;
use oxi_auth_core::mail::{MailDelay, MailError, MailRefusal, MailSender};
use oxi_auth_providers::mail::SmtpServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::mailpit::{Encryption, Mailpit};
use crate::setup::{code_mail, sender};

fn later(reason: MailDelay, status: u16) -> MailError {
    MailError::Later {
        reason,
        status: Some(status),
    }
}

#[tokio::test]
async fn answers_of_the_server_decide_whether_to_try_again() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let ready = sender(server.settings());
    let unknown_recipient = MailError::Never {
        reason: MailRefusal::Recipient,
        status: Some(550),
    };
    for (stage, code, expected) in [
        ("Sender", 451, later(MailDelay::Deferred, 451)),
        ("Sender", 553, later(MailDelay::Sender, 553)),
        ("Recipient", 450, later(MailDelay::Deferred, 450)),
        ("Recipient", 550, unknown_recipient),
    ] {
        server.refuse(stage, code).await;
        let sent = ready.send(&code_mail("ru")).await;
        assert_eq!(sent, Err(expected), "{stage} {code}");
    }
    let wrong_password = SmtpServer {
        password: SecretString::new("wrong"),
        ..server.settings()
    };
    assert_eq!(
        sender(wrong_password).send(&code_mail("ru")).await,
        Err(later(MailDelay::Credentials, 535))
    );
    assert_eq!(server.count().await, 0);
}

#[tokio::test]
async fn a_closed_port_fails_at_once() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let free_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let start = Instant::now();
    let settings = SmtpServer {
        port: free_port,
        ..server.settings()
    };
    assert_eq!(
        sender(settings).send(&code_mail("ru")).await,
        Err(MailError::later(MailDelay::Unreachable))
    );
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_frozen_server_is_left_in_time_and_works_again_later() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let settings = SmtpServer {
        timeout: Duration::from_secs(1),
        max_concurrent: 1,
        ..server.settings()
    };
    let ready = sender(settings);
    server.pause();
    let start = Instant::now();
    // Both share one slot: waiting for it counts as well.
    let mails = [code_mail("ru"), code_mail("ru")];
    let (first, second) = tokio::join!(ready.send(&mails[0]), ready.send(&mails[1]));
    let elapsed = start.elapsed();
    server.unpause();
    let timed_out = Err(MailError::later(MailDelay::Timeout));
    assert_eq!((first, second), (timed_out, timed_out));
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");

    ready.send(&code_mail("ru")).await.unwrap();
    assert_eq!(server.count().await, 1);
}

/// A network that dies in the middle of a letter: passes `limit` bytes to the server, then only
/// swallows them. Reports when the client has closed the connection.
async fn dying_network(server_port: u16, limit: usize) -> (u16, oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (closed, was_closed) = oneshot::channel();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(("127.0.0.1", server_port))
            .await
            .unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        tokio::spawn(async move { tokio::io::copy(&mut from_server, &mut to_client).await });
        let mut buffer = vec![0; 1024];
        let mut passed = 0;
        while let Ok(read @ 1..) = from_client.read(&mut buffer).await {
            passed += read;
            if passed <= limit {
                to_server.write_all(&buffer[..read]).await.unwrap();
            }
        }
        assert!(passed > limit, "the letter has to be longer than {limit}");
        let _ = closed.send(());
    });
    (port, was_closed)
}

#[tokio::test]
async fn a_letter_cut_in_the_middle_closes_its_connection() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let (port, was_closed) = dying_network(server.smtp_port, 16 * 1024).await;
    let settings = SmtpServer {
        port,
        timeout: Duration::from_secs(2),
        ..server.settings()
    };
    let mut mail = code_mail("ru");
    mail.data = mail.data.text(
        "person_name",
        crate::test_text::get("large_mail_chunk").repeat(4_000),
    );
    assert_eq!(
        sender(settings).send(&mail).await,
        Err(MailError::later(MailDelay::Timeout))
    );
    tokio::time::timeout(Duration::from_secs(1), was_closed)
        .await
        .expect("the connection stayed open")
        .unwrap();
    assert_eq!(server.count().await, 0, "half a letter was accepted");
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Counts live connections from the client to the mail server without reading host tables.
async fn counting_proxy(server_port: u16) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (active_in, peak_in) = (Arc::clone(&active), Arc::clone(&peak));
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let now = active_in.fetch_add(1, Ordering::SeqCst) + 1;
            peak_in.fetch_max(now, Ordering::SeqCst);
            let guard = ActiveGuard(Arc::clone(&active_in));
            tokio::spawn(async move {
                let _guard = guard;
                if let Ok(mut server) = TcpStream::connect(("127.0.0.1", server_port)).await {
                    let _ = copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    (port, active, peak)
}

/// While the server is frozen no connection ends, so they can be counted without a race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_more_letters_at_once_than_allowed() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let (port, active, peak) = counting_proxy(server.smtp_port).await;
    let ready = sender(SmtpServer {
        port,
        max_concurrent: 3,
        timeout: Duration::from_secs(60),
        ..server.settings()
    });
    server.pause();
    let letters: Vec<_> = (0..60)
        .map(|_| {
            let ready = ready.clone();
            tokio::spawn(async move { ready.send(&code_mail("ru")).await })
        })
        .collect();
    let start = Instant::now();
    while active.load(Ordering::SeqCst) < 3 {
        assert!(start.elapsed() < Duration::from_secs(30), "too few letters");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Time for a fourth one to appear, if anything let it through.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(active.load(Ordering::SeqCst), 3);
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    server.unpause();
    for letter in letters {
        letter.await.unwrap().unwrap();
    }
    // Only the paused snapshot above is race-free: after unpausing, a new client slot can open
    // on the proxy before copy_bidirectional finishes tearing down the previous closed socket.
    assert_eq!(server.count().await, 60);
}
