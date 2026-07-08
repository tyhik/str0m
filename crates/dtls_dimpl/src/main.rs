//! `dtls_dimpl` — PQ-hybrid DTLS 1.3 PoC endpoint.
//!
//! Rust counterpart of the Mac `dtls_bssl` reference binary. Drives a dimpl
//! DTLS 1.3 instance (via str0m's `DtlsInstance` abstraction) over a connected
//! UDP socket, in either client or server role, with a selectable crypto
//! backend (aws-lc-rs or Windows CNG).
//!
//! Key exchange offers X25519MLKEM768 (0x11EC); against a peer pinned to the
//! hybrid, negotiation lands on it (directly or via HelloRetryRequest).
//!
//! Usage (mirrors `dtls_bssl`):
//!   dtls_dimpl server <port> [--mtu N] [--backend aws|cng]
//!   dtls_dimpl client <host> <port> [--mtu N] [--backend aws|cng]

use std::net::UdpSocket;
use std::time::Duration;
use std::time::Instant;

use str0m_proto::crypto::CryptoProvider;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::DtlsInstance;
use str0m_proto::crypto::dtls::DtlsOutput;

/// Largest buffer for a single DTLS record / datagram.
const BUF_SIZE: usize = 16 * 1024;

/// Application-data ping the client sends once the channel is up.
const PING_MSG: &[u8] = b"ping";
/// Application-data reply the server sends back.
const PONG_MSG: &[u8] = b"pong";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Aws,
    Cng,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

struct Args {
    role: Role,
    host: String,
    port: u16,
    mtu: Option<usize>,
    backend: Backend,
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         dtls_dimpl server <port> [--mtu N] [--backend aws|cng]\n  \
         dtls_dimpl client <host> <port> [--mtu N] [--backend aws|cng]"
    );
    std::process::exit(2);
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        usage();
    }

    let role = match argv[0].as_str() {
        "server" => Role::Server,
        "client" => Role::Client,
        _ => usage(),
    };

    let mut positionals: Vec<String> = Vec::new();
    let mut mtu: Option<usize> = None;
    let mut backend = Backend::Aws;

    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--mtu" => {
                i += 1;
                let v = argv.get(i).unwrap_or_else(|| usage());
                mtu = Some(v.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --mtu value: {v}");
                    std::process::exit(2);
                }));
            }
            "--backend" => {
                i += 1;
                backend = match argv.get(i).map(String::as_str) {
                    Some("aws") => Backend::Aws,
                    Some("cng") => Backend::Cng,
                    _ => {
                        eprintln!("invalid --backend value (expected aws|cng)");
                        std::process::exit(2);
                    }
                };
            }
            other if other.starts_with("--") => {
                eprintln!("unknown option: {other}");
                usage();
            }
            _ => positionals.push(argv[i].clone()),
        }
        i += 1;
    }

    let (host, port) = match role {
        Role::Server => {
            if positionals.len() != 1 {
                usage();
            }
            ("0.0.0.0".to_string(), parse_port(&positionals[0]))
        }
        Role::Client => {
            if positionals.len() != 2 {
                usage();
            }
            (positionals[0].clone(), parse_port(&positionals[1]))
        }
    };

    Args {
        role,
        host,
        port,
        mtu,
        backend,
    }
}

fn parse_port(s: &str) -> u16 {
    s.parse().unwrap_or_else(|_| {
        eprintln!("invalid port: {s}");
        std::process::exit(2);
    })
}

fn make_provider(backend: Backend) -> CryptoProvider {
    match backend {
        Backend::Aws => str0m_aws_lc_rs::default_provider(),
        Backend::Cng => {
            #[cfg(windows)]
            {
                str0m_wincrypto::default_provider()
            }
            #[cfg(not(windows))]
            {
                eprintln!("--backend cng is only available on Windows");
                std::process::exit(1);
            }
        }
    }
}

fn main() {
    let args = parse_args();

    let backend_name = match args.backend {
        Backend::Aws => "aws",
        Backend::Cng => "cng",
    };
    eprintln!(
        "dtls_dimpl: role={} backend={} mtu={:?}",
        match args.role {
            Role::Client => "client",
            Role::Server => "server",
        },
        backend_name,
        args.mtu,
    );

    if let Err(e) = run(&args) {
        eprintln!("dtls_dimpl: error: {e}");
        std::process::exit(1);
    }
}

fn run(args: &Args) -> std::io::Result<()> {
    let provider = make_provider(args.backend);
    let dtls_provider = provider.dtls_provider;

    let cert = dtls_provider
        .generate_certificate()
        .expect("backend cannot generate a certificate");

    let now = Instant::now();
    let mut instance = dtls_provider
        .new_dtls(&cert, now, DtlsVersion::Dtls13, args.mtu)
        .map_err(|e| std::io::Error::other(format!("new_dtls failed: {e:?}")))?;

    let socket = match args.role {
        Role::Client => {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.connect((args.host.as_str(), args.port))?;
            eprintln!("dtls_dimpl: connecting to {}:{}", args.host, args.port);
            instance.set_active(true);
            // Kick off the first client flight (ClientHello).
            instance
                .handle_timeout(Instant::now())
                .map_err(|e| std::io::Error::other(format!("handle_timeout: {e:?}")))?;
            socket
        }
        Role::Server => {
            let socket = UdpSocket::bind(("0.0.0.0", args.port))?;
            eprintln!("dtls_dimpl: listening on 0.0.0.0:{}", args.port);
            // Wait for the first datagram to learn the peer address.
            let mut rbuf = [0u8; BUF_SIZE];
            let (n, peer) = socket.recv_from(&mut rbuf)?;
            eprintln!("dtls_dimpl: peer {peer} connected");
            socket.connect(peer)?;
            instance.set_active(false);
            // Initialize server state (handshake random, timers) before the
            // first ClientHello is processed.
            instance
                .handle_timeout(Instant::now())
                .map_err(|e| std::io::Error::other(format!("handle_timeout: {e:?}")))?;
            instance
                .handle_packet(&rbuf[..n])
                .map_err(|e| std::io::Error::other(format!("handle_packet: {e:?}")))?;
            socket
        }
    };

    drive(&mut *instance, &socket, args.role)
}

/// State accumulated across a single `pump` cycle.
struct PumpState {
    just_connected: bool,
    rx: Vec<Vec<u8>>,
    closed: bool,
}

/// Drain all pending outputs until the cycle ends with `Timeout`.
///
/// Returns the next timer instant. Any received application data is copied into
/// `state.rx` (so the borrow on the poll buffer is released before the caller
/// reacts to it).
fn pump(
    instance: &mut dyn DtlsInstance,
    socket: &UdpSocket,
    buf: &mut [u8],
    state: &mut PumpState,
) -> std::io::Result<Instant> {
    loop {
        match instance.poll_output(buf) {
            DtlsOutput::Packet(p) => {
                socket.send(p)?;
            }
            DtlsOutput::Timeout(t) => return Ok(t),
            DtlsOutput::Connected => {
                state.just_connected = true;
                println!("CONNECTED");
            }
            DtlsOutput::ApplicationData(d) => {
                state.rx.push(d.to_vec());
            }
            DtlsOutput::PeerCert(c) => {
                eprintln!("dtls_dimpl: peer cert {} bytes", c.len());
            }
            DtlsOutput::KeyingMaterial(_, profile) => {
                eprintln!("dtls_dimpl: keying material ({profile:?})");
            }
            DtlsOutput::CloseNotify => {
                state.closed = true;
                println!("CLOSE_NOTIFY");
            }
            _ => {}
        }
    }
}

fn drive(instance: &mut dyn DtlsInstance, socket: &UdpSocket, role: Role) -> std::io::Result<()> {
    let mut buf = vec![0u8; BUF_SIZE];
    let mut rbuf = vec![0u8; BUF_SIZE];
    let mut connected = false;
    let mut ping_sent = false;
    let mut done = false;

    loop {
        let mut state = PumpState {
            just_connected: false,
            rx: Vec::new(),
            closed: false,
        };

        let timeout = pump(instance, socket, &mut buf, &mut state)?;

        // `pump` has now flushed any queued output (e.g. the server's pong);
        // if our exchange is complete, exit.
        if done {
            return Ok(());
        }

        if state.just_connected {
            connected = true;
        }

        // Application-data exchange: client sends `ping`, server replies `pong`,
        // both sides finish (mirrors the bssl reference binary).
        for data in &state.rx {
            match role {
                Role::Server => {
                    println!("RECV: {}", String::from_utf8_lossy(data));
                    println!("SENT: {}", String::from_utf8_lossy(PONG_MSG));
                    instance
                        .send_application_data(PONG_MSG)
                        .map_err(|e| std::io::Error::other(format!("send: {e:?}")))?;
                    // Exit once the pong has been flushed on the next pump.
                    done = true;
                }
                Role::Client => {
                    println!("RECV: {}", String::from_utf8_lossy(data));
                    return Ok(());
                }
            }
        }

        if state.closed {
            return Ok(());
        }

        // Once connected, the client sends a single ping, then waits for pong.
        if connected && role == Role::Client && !ping_sent {
            println!("SENT: {}", String::from_utf8_lossy(PING_MSG));
            instance
                .send_application_data(PING_MSG)
                .map_err(|e| std::io::Error::other(format!("send: {e:?}")))?;
            ping_sent = true;
            // Loop again to flush the ping out before blocking on recv.
            continue;
        }

        // Server has queued its pong; loop to flush it, then exit at the top.
        if done {
            continue;
        }

        // Block until the next datagram or the timer fires.
        let wait = timeout
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO)
            .max(Duration::from_millis(1));
        socket.set_read_timeout(Some(wait))?;

        match socket.recv(&mut rbuf) {
            Ok(n) => {
                instance
                    .handle_packet(&rbuf[..n])
                    .map_err(|e| std::io::Error::other(format!("handle_packet: {e:?}")))?;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                instance
                    .handle_timeout(Instant::now())
                    .map_err(|e| std::io::Error::other(format!("handle_timeout: {e:?}")))?;
            }
            Err(e) => return Err(e),
        }
    }
}
