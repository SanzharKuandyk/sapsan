#![cfg(feature = "dtls")]

use std::{
    io::Read,
    net::UdpSocket,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use sapsan::{Client, Fingerprint, Limits, ReliableOrdered, channels};

channels! {
    struct Layout {
        MESSAGES = 0 => ReliableOrdered {},
    }
}

struct OpenSsl(Child);

impl Drop for OpenSsl {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires OpenSSL 4.1+ with DTLS 1.3 enabled"]
fn openssl_reads_the_protected_admission_record() {
    const CREDENTIAL: &[u8] = b"sapsan-interop-test";
    let openssl = std::env::var_os("SAPSAN_OPENSSL").unwrap_or_else(|| "openssl".into());
    let addr = UdpSocket::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let cert = fixtures.join("loopback-cert.der");
    let key = fixtures.join("loopback-key.der");
    let mut process = OpenSsl(
        Command::new(openssl)
            .args(["s_server", "-dtls1_3", "-quiet", "-ign_eof", "-accept"])
            .arg(addr.to_string())
            .args(["-certform", "DER", "-cert"])
            .arg(&cert)
            .args(["-keyform", "DER", "-key"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = process.0.stdout.take().unwrap();
    let reader = thread::spawn(move || {
        let mut all = Vec::new();
        output.read_to_end(&mut all).unwrap();
        all
    });
    let pin = Fingerprint::of_der(include_bytes!("fixtures/loopback-cert.der"));
    let start = Instant::now();
    let mut client = Client::<Layout>::connect(
        ("127.0.0.1", 0),
        addr,
        pin,
        CREDENTIAL,
        Limits::default(),
        start,
    )
    .unwrap();
    assert_eq!(Layout::MESSAGES, 0);
    while start.elapsed() < Duration::from_secs(3) && process.0.try_wait().unwrap().is_none() {
        client.tick(Instant::now()).unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    let _ = process.0.kill();
    let _ = process.0.wait();
    let data = reader.join().unwrap();
    if !data
        .windows(CREDENTIAL.len())
        .any(|window| window == CREDENTIAL)
    {
        let mut errors = String::new();
        process
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut errors)
            .unwrap();
        panic!("OpenSSL did not receive the protected credential. stderr: {errors}");
    }
}
