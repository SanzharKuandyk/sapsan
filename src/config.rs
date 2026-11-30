//! Compile-time settings shared by the UDP driver and admission protocol.

use std::time::Duration;

/// Local polling and session settings. Use the same datagram size on both peers.
#[derive(Clone, Copy, Debug)]
pub struct EndpointSettings {
    /// Largest UDP payload, excluding the extra byte used to detect truncation.
    pub max_datagram_bytes: usize,
    /// Maximum packets per socket receive pass or server scheduling pass.
    pub packets_per_pass: usize,
    /// Time from session creation to application admission.
    pub admission_timeout: Duration,
    /// Time between client admission requests.
    pub join_interval: Duration,
    /// Time between keepalives on an admitted session.
    pub heartbeat_interval: Duration,
    /// Time allowed without an incoming protected application record.
    pub idle_timeout: Duration,
}

impl EndpointSettings {
    /// Default polling limits and session timers.
    pub const DEFAULT: Self = Self {
        max_datagram_bytes: 1150,
        packets_per_pass: 128,
        admission_timeout: Duration::from_secs(10),
        join_interval: Duration::from_millis(250),
        heartbeat_interval: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(15),
    };

    pub(crate) const fn validate(self) {
        assert!(
            self.max_datagram_bytes >= 1150
                && self.max_datagram_bytes < crate::socket::SCRATCH_BYTES,
            "UDP payload must be 1150..=1472 bytes"
        );
        assert!(self.packets_per_pass > 0, "packet budget must be positive");
        assert!(
            !self.admission_timeout.is_zero(),
            "admission timeout must be positive"
        );
        assert!(
            !self.join_interval.is_zero(),
            "join interval must be positive"
        );
        assert!(
            !self.heartbeat_interval.is_zero(),
            "heartbeat interval must be positive"
        );
        assert!(
            !self.idle_timeout.is_zero(),
            "idle timeout must be positive"
        );
    }
}

/// Supplies an endpoint's local policy at compile time.
///
/// Invalid settings fail when the endpoint constructor is compiled.
///
/// ```compile_fail,E0080
/// use sapsan::{channels, Client, EndpointProfile, EndpointSettings, Fingerprint, Limits, ReliableOrdered};
/// use std::time::Instant;
///
/// channels! { struct Channels { DATA = 0 => ReliableOrdered {} } }
/// struct Invalid;
/// impl EndpointProfile for Invalid {
///     const SETTINGS: EndpointSettings = EndpointSettings {
///         packets_per_pass: 0, ..EndpointSettings::DEFAULT
///     };
/// }
/// let _ = Client::<Channels, Invalid>::connect(
///     ("127.0.0.1", 0), "127.0.0.1:1234".parse().unwrap(),
///     Fingerprint::of_der(&[]), &[], Limits::default(), Instant::now(),
/// );
/// ```
pub trait EndpointProfile {
    /// Local policy used for every endpoint instantiated with this profile.
    const SETTINGS: EndpointSettings;
}

/// Default UDP and session policy for clients and servers.
#[derive(Debug)]
pub struct DefaultProfile;

impl EndpointProfile for DefaultProfile {
    const SETTINGS: EndpointSettings = EndpointSettings::DEFAULT;
}
