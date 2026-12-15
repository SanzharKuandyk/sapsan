//! Compile-time settings and strategy profiles shared by endpoints.

use std::{marker::PhantomData, time::Duration};

use sapsan_core::transport::{MAX_DATAGRAM_BYTES, MIN_DATAGRAM_BYTES};

use crate::{AdaptiveRetry, DeficitRoundRobin, RetryTiming, Scheduler};

/// Local polling and session settings. Use the same datagram size on both peers.
#[derive(Clone, Copy, Debug)]
pub struct EndpointSettings {
    /// Largest UDP payload, excluding the extra byte used to detect truncation.
    pub max_datagram_bytes: usize,
    /// Maximum packets per socket receive pass or outbound scheduling pass.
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
        max_datagram_bytes: MIN_DATAGRAM_BYTES,
        packets_per_pass: 128,
        admission_timeout: Duration::from_secs(10),
        join_interval: Duration::from_millis(250),
        heartbeat_interval: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(15),
    };

    pub(crate) const fn validate(self) {
        assert!(
            self.max_datagram_bytes >= MIN_DATAGRAM_BYTES
                && self.max_datagram_bytes <= MAX_DATAGRAM_BYTES,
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

/// Supplies an endpoint's compile-time policy, outbound scheduler, and retry timing.
///
/// Grouping these choices in one profile keeps [`Client`](crate::Client) and
/// [`Server`](crate::Server) type signatures compact while preserving static dispatch.
/// Invalid settings fail when the endpoint constructor is compiled.
#[cfg_attr(
    feature = "dtls",
    doc = r#"

```compile_fail,E0080
use sapsan::{
    AdaptiveRetry, Client, DeficitRoundRobin, EndpointProfile, EndpointSettings, Fingerprint,
    Limits, ReliableOrdered, channels,
};
use std::time::Instant;

channels! { struct Channels { DATA = 0 => ReliableOrdered {} } }
struct Invalid;
impl EndpointProfile for Invalid {
    const SETTINGS: EndpointSettings = EndpointSettings {
        packets_per_pass: 0,
        ..EndpointSettings::DEFAULT
    };
    type Scheduler = DeficitRoundRobin;
    type Retry = AdaptiveRetry;
}
let _ = Client::<Channels, Invalid>::connect(
    ("127.0.0.1", 0),
    "127.0.0.1:1234".parse().unwrap(),
    Fingerprint::of_der(&[]),
    &[],
    Limits::default(),
    Instant::now(),
);
```
"#
)]
pub trait EndpointProfile {
    /// Local polling limits and session timers.
    const SETTINGS: EndpointSettings;
    /// Outbound scheduler type implementing [`Scheduler`].
    /// Used for ordering ready channels and clients into outbound packets.
    type Scheduler: Scheduler;
    /// Retransmission timer strategy implementing [`RetryTiming`].
    /// Used for computing retry delays from round-trip acknowledgment samples.
    type Retry: RetryTiming;
}

/// Default policy using [`EndpointSettings::DEFAULT`], [`DeficitRoundRobin`], and [`AdaptiveRetry`].
#[derive(Debug)]
pub struct DefaultProfile;

impl EndpointProfile for DefaultProfile {
    const SETTINGS: EndpointSettings = EndpointSettings::DEFAULT;
    type Scheduler = DeficitRoundRobin;
    type Retry = AdaptiveRetry;
}

/// Convenience profile that swaps the [`Scheduler`] and/or [`RetryTiming`] strategy
/// while keeping [`EndpointSettings::DEFAULT`].
///
/// # Type Parameters
/// - `S`: Scheduler type implementing [`Scheduler`] (defaults to [`DeficitRoundRobin`]).
///   Used for ordering ready work across channels and clients.
/// - `R`: Retry strategy type implementing [`RetryTiming`] (defaults to [`AdaptiveRetry`]).
///   Used for computing retransmission delays from RTT feedback.
#[derive(Debug)]
pub struct StrategyProfile<S = DeficitRoundRobin, R = AdaptiveRetry>(PhantomData<fn() -> (S, R)>);

impl<S: Scheduler, R: RetryTiming> EndpointProfile for StrategyProfile<S, R> {
    const SETTINGS: EndpointSettings = EndpointSettings::DEFAULT;
    type Scheduler = S;
    type Retry = R;
}
