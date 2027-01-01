//! SIP OPTIONS trunk health monitor.
//!
//! Periodically sends SIP OPTIONS to configured trunks to track
//! availability and response time. Trunks with `options_ping_enabled`
//! are polled at the configured interval, each over its own transport
//! (see [`crate::ping`]). A trunk that cannot be pinged the way its calls
//! go is not reported as down: its reachability stays unknown.
//!
//! ## NIST 800-53 Rev5 Controls
//!
//! - **SC-7**: Boundary Protection (trunk availability monitoring)
//! - **SI-4**: System Monitoring

use crate::ping::{PingFailure, PingTransport};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// Health status of a monitored trunk.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrunkHealthStatus {
    /// Trunk ID.
    pub trunk_id: String,
    /// Whether the trunk is currently reachable. Unknown, not down, while
    /// `total_pings` is 0 ([`Self::known_down`]).
    pub reachable: bool,
    /// Last response time in milliseconds.
    pub last_response_ms: Option<u64>,
    /// Last successful ping timestamp (Unix epoch seconds).
    pub last_success: Option<i64>,
    /// Last failure timestamp (Unix epoch seconds).
    pub last_failure: Option<i64>,
    /// Consecutive successful pings.
    pub consecutive_success: u32,
    /// Consecutive failed pings.
    pub consecutive_failures: u32,
    /// Total pings sent.
    pub total_pings: u64,
    /// Total successful responses.
    pub total_success: u64,
    /// Uptime percentage (0.0 - 100.0).
    pub uptime_pct: f64,
    /// Timestamp when the trunk became reachable (Unix epoch seconds).
    /// Resets on every down→up transition.
    pub in_service_since: Option<i64>,
}

impl TrunkHealthStatus {
    fn new(trunk_id: &str) -> Self {
        Self {
            trunk_id: trunk_id.to_string(),
            reachable: false,
            last_response_ms: None,
            last_success: None,
            last_failure: None,
            consecutive_success: 0,
            consecutive_failures: 0,
            total_pings: 0,
            total_success: 0,
            uptime_pct: 0.0,
            in_service_since: None,
        }
    }

    // Ping counters stay far below 2^52, so the f64 percentage math is exact enough.
    #[allow(clippy::cast_precision_loss)]
    fn record_success(&mut self, response_ms: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs().cast_signed());

        // Track down→up transition for service duration timer
        if !self.reachable {
            self.in_service_since = Some(now);
        }
        self.reachable = true;
        self.last_response_ms = Some(response_ms);
        self.last_success = Some(now);
        self.consecutive_success += 1;
        self.consecutive_failures = 0;
        self.total_pings += 1;
        self.total_success += 1;
        self.uptime_pct = (self.total_success as f64 / self.total_pings as f64) * 100.0;
    }

    // Ping counters stay far below 2^52, so the f64 percentage math is exact enough.
    #[allow(clippy::cast_precision_loss)]
    fn record_failure(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs().cast_signed());

        self.reachable = false;
        self.last_response_ms = None;
        self.last_failure = Some(now);
        self.consecutive_failures += 1;
        self.consecutive_success = 0;
        self.in_service_since = None;
        self.total_pings += 1;
        self.uptime_pct = if self.total_pings > 0 {
            (self.total_success as f64 / self.total_pings as f64) * 100.0
        } else {
            0.0
        };
    }
}

impl TrunkHealthStatus {
    /// Whether a ping has shown the trunk to be down. A trunk without a ping
    /// result is not known to be down, so calls may use it.
    #[must_use]
    pub const fn known_down(&self) -> bool {
        self.total_pings > 0 && !self.reachable
    }

    /// Records one ping result. Returns the new reachability when it
    /// differs from what was last reported: on the first result (the
    /// initial `reachable = false` is "unknown", not "down") and on every
    /// up/down flip. Steady state returns `None`. A failure that may be this
    /// host's says nothing about the trunk and changes nothing.
    fn apply_ping(&mut self, result: &Result<u64, PingFailure>) -> Option<bool> {
        let first = self.total_pings == 0;
        let was = self.reachable;
        match result {
            Ok(response_ms) => self.record_success(*response_ms),
            Err(failure) if failure.is_unclear() => return None,
            Err(_) => self.record_failure(),
        }
        (first || was != self.reachable).then_some(self.reachable)
    }
}

/// A trunk's OPTIONS reachability changed (or was learned for the first
/// time). Consumers feed this into trunk selection so a down trunk is
/// skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkReachability {
    /// Trunk ID.
    pub trunk_id: String,
    /// Whether calls may use the trunk: it answers OPTIONS with 2xx, or it
    /// was down and is unknown again.
    pub reachable: bool,
}

/// Capacity of the reachability broadcast channel. Events are transitions
/// only, so this is ample; a lagging consumer resyncs from [`TrunkMonitor::health`].
const REACHABILITY_CHANNEL_CAPACITY: usize = 256;

/// Pings in a row that say nothing about the trunk after which one shown to
/// be down is unknown again, so that it is not skipped for as long as the
/// fault of this host lasts.
const MAX_UNCLEAR_WHILE_DOWN: u32 = 3;

/// Configuration for a trunk to monitor.
#[derive(Debug, Clone)]
pub struct MonitoredTrunk {
    /// Trunk ID.
    pub trunk_id: String,
    /// Target host: a name, an IPv4 address or an IPv6 address (with or
    /// without brackets).
    pub host: String,
    /// Target port.
    pub port: u16,
    /// How the trunk is pinged: over the transport of its calls.
    ///
    /// ## NIST 800-53 Rev5: SC-8
    pub transport: PingTransport,
    /// Ping interval in seconds.
    pub interval_secs: u32,
    /// Zone signaling IP a UDP ping leaves from (if zones configured), used
    /// when the trunk's address is of the same family. TCP and TLS pings
    /// leave the way calls do: from the address the system routes from.
    pub bind_ip: Option<std::net::IpAddr>,
}

/// Trunk health monitor that sends periodic SIP OPTIONS.
pub struct TrunkMonitor {
    /// Health status for each monitored trunk.
    health: Arc<RwLock<HashMap<String, TrunkHealthStatus>>>,
    /// Running monitor tasks by trunk ID. Tracked so re-configuring a trunk
    /// replaces its loop instead of spawning a duplicate, and so loops can
    /// be stopped on trunk deletion and daemon shutdown (previously the
    /// `JoinHandles` were dropped and the loops ran forever).
    tasks: std::sync::Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// SBC's local domain for From/Via headers.
    local_domain: String,
    /// Reachability transitions, for routing to skip down trunks.
    events: tokio::sync::broadcast::Sender<TrunkReachability>,
}

impl TrunkMonitor {
    /// Creates a new trunk monitor.
    #[must_use]
    pub fn new(local_domain: &str) -> Self {
        Self {
            health: Arc::new(RwLock::new(HashMap::new())),
            tasks: std::sync::Mutex::new(HashMap::new()),
            local_domain: local_domain.to_string(),
            events: tokio::sync::broadcast::channel(REACHABILITY_CHANNEL_CAPACITY).0,
        }
    }

    /// Subscribes to reachability transitions. On
    /// `RecvError::Lagged`, re-read [`Self::health`] to resync.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<TrunkReachability> {
        self.events.subscribe()
    }

    /// Stops monitoring a trunk and removes its health entry.
    pub async fn stop_trunk(&self, trunk_id: &str) {
        let task = self
            .tasks
            .lock()
            .ok()
            .and_then(|mut tasks| tasks.remove(trunk_id));
        if let Some(handle) = task {
            handle.abort();
            // Ended before the entry is removed, so it cannot put it back.
            let _ = handle.await;
            info!(trunk_id, "Stopped OPTIONS health monitor");
        }
        self.health.write().await.remove(trunk_id);
    }

    /// Aborts all monitor tasks (daemon shutdown).
    pub fn stop_all(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
        }
    }

    /// Returns the shared health status map.
    pub fn health(&self) -> Arc<RwLock<HashMap<String, TrunkHealthStatus>>> {
        Arc::clone(&self.health)
    }

    /// Starts (or replaces) monitoring for a trunk. Its status starts afresh
    /// as unknown: what was learned with another configuration does not
    /// count.
    pub fn monitor_trunk(&self, trunk: MonitoredTrunk) {
        let health = Arc::clone(&self.health);
        let domain = self.local_domain.clone();
        let events = self.events.clone();
        let Ok(mut tasks) = self.tasks.lock() else {
            return;
        };
        let previous = tasks.remove(&trunk.trunk_id);
        // Aborted here, not in the new task: that one may itself be aborted
        // before it first runs, and would leave the old loop running.
        if let Some(previous) = &previous {
            previous.abort();
        }
        let trunk_id = trunk.trunk_id.clone();
        let handle = tokio::spawn(async move {
            // The old loop has ended before the status is reset, so it
            // cannot write a result of the old configuration into it.
            if let Some(previous) = previous {
                let _ = previous.await;
                info!(trunk_id = %trunk.trunk_id, "Replaced existing OPTIONS monitor task");
            }
            let status = TrunkHealthStatus::new(&trunk.trunk_id);
            health.write().await.insert(trunk.trunk_id.clone(), status);
            Self::run(&trunk, &domain, &health, &events).await;
        });
        tasks.insert(trunk_id, handle);
    }

    /// The ping loop of one trunk. Runs until its task is aborted, or
    /// returns at once when the trunk cannot be pinged.
    ///
    /// ## NIST 800-53 Rev5: SI-4, SC-8
    async fn run(
        trunk: &MonitoredTrunk,
        domain: &str,
        health: &RwLock<HashMap<String, TrunkHealthStatus>>,
        events: &tokio::sync::broadcast::Sender<TrunkReachability>,
    ) {
        if let PingTransport::Unavailable { reason } = &trunk.transport {
            warn!(
                trunk_id = %trunk.trunk_id,
                host = %trunk.host,
                reason,
                "Trunk cannot be pinged over its own protocol; its OPTIONS health stays unknown and calls still use it"
            );
            return;
        }
        info!(
            trunk_id = %trunk.trunk_id,
            host = %trunk.host,
            port = trunk.port,
            transport = ?trunk.transport,
            interval_secs = trunk.interval_secs,
            "Starting OPTIONS health monitor"
        );
        let interval = Duration::from_secs(u64::from(trunk.interval_secs.max(5)));
        let mut ticker = tokio::time::interval(interval);
        // A ping can take longer than a short interval: no burst after it.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick
        ticker.tick().await;
        let mut unclear = 0u32;
        loop {
            ticker.tick().await;
            let result = crate::ping::ping(trunk, domain).await;
            Self::record(trunk, &result, health, events).await;
            unclear = match result {
                Err(failure) if failure.is_unclear() => unclear.saturating_add(1),
                _ => 0,
            };
            if unclear == MAX_UNCLEAR_WHILE_DOWN {
                Self::forget_down(&trunk.trunk_id, health, events).await;
            }
        }
    }

    /// Makes a trunk known to be down unknown again, and usable.
    ///
    /// ## NIST 800-53 Rev5: CP-8
    async fn forget_down(
        trunk_id: &str,
        health: &RwLock<HashMap<String, TrunkHealthStatus>>,
        events: &tokio::sync::broadcast::Sender<TrunkReachability>,
    ) {
        {
            let mut health = health.write().await;
            let Some(status) = health.get_mut(trunk_id).filter(|s| s.known_down()) else {
                return;
            };
            *status = TrunkHealthStatus::new(trunk_id);
            drop(health);
        }
        warn!(
            trunk_id,
            "Trunk was down and can no longer be pinged from this host; its health is unknown and calls use it again"
        );
        // No receivers is fine.
        let _ = events.send(TrunkReachability {
            trunk_id: trunk_id.to_string(),
            reachable: true,
        });
    }

    /// Records one ping result, and reports and logs it.
    async fn record(
        trunk: &MonitoredTrunk,
        result: &Result<u64, PingFailure>,
        health: &RwLock<HashMap<String, TrunkHealthStatus>>,
        events: &tokio::sync::broadcast::Sender<TrunkReachability>,
    ) {
        // Update under the lock, then release it before logging.
        let (uptime_pct, consecutive_failures, changed) = {
            let mut health = health.write().await;
            let status = health
                .entry(trunk.trunk_id.clone())
                .or_insert_with(|| TrunkHealthStatus::new(&trunk.trunk_id));
            let changed = status.apply_ping(result);
            let seen = (status.uptime_pct, status.consecutive_failures, changed);
            drop(health);
            seen
        };
        if let Some(reachable) = changed {
            // No receivers is fine (nothing routes on health yet).
            let _ = events.send(TrunkReachability {
                trunk_id: trunk.trunk_id.clone(),
                reachable,
            });
        }
        match result {
            Ok(response_ms) => debug!(
                trunk_id = %trunk.trunk_id,
                response_ms,
                uptime = format!("{uptime_pct:.1}%"),
                "OPTIONS ping OK"
            ),
            Err(reason @ PingFailure::Trunk(_)) => warn!(
                trunk_id = %trunk.trunk_id,
                %reason,
                consecutive_failures,
                "OPTIONS ping FAILED"
            ),
            Err(reason @ PingFailure::Local(_)) => warn!(
                trunk_id = %trunk.trunk_id,
                %reason,
                "OPTIONS ping could not be sent; trunk health left as it was"
            ),
            Err(reason @ PingFailure::TlsSettings(_)) => warn!(
                trunk_id = %trunk.trunk_id,
                %reason,
                "OPTIONS ping failed on TLS settings; trunk health left as it was"
            ),
        }
    }

    /// Returns health status for all monitored trunks.
    pub async fn get_all_status(&self) -> Vec<TrunkHealthStatus> {
        self.health.read().await.values().cloned().collect()
    }

    /// Returns health status for a specific trunk.
    pub async fn get_status(&self, trunk_id: &str) -> Option<TrunkHealthStatus> {
        self.health.read().await.get(trunk_id).cloned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_health_status_success() {
        let mut status = TrunkHealthStatus::new("test-trunk");
        assert!(!status.reachable);
        assert_eq!(status.total_pings, 0);

        status.record_success(15);
        assert!(status.reachable);
        assert_eq!(status.last_response_ms, Some(15));
        assert_eq!(status.consecutive_success, 1);
        assert_eq!(status.total_pings, 1);
        assert_eq!(status.total_success, 1);
        assert!((status.uptime_pct - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_health_status_failure() {
        let mut status = TrunkHealthStatus::new("test-trunk");
        status.record_success(10);
        status.record_failure();

        assert!(!status.reachable);
        assert_eq!(status.consecutive_failures, 1);
        assert_eq!(status.consecutive_success, 0);
        assert_eq!(status.total_pings, 2);
        assert_eq!(status.total_success, 1);
        assert!((status.uptime_pct - 50.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_apply_ping_reports_first_result_and_transitions_only() {
        let mut status = TrunkHealthStatus::new("t");
        // First result is always reported, even "down" (initial state is unknown).
        assert_eq!(
            status.apply_ping(&Err(PingFailure::Trunk("timeout".to_string()))),
            Some(false)
        );
        assert_eq!(
            status.apply_ping(&Err(PingFailure::Trunk("timeout".to_string()))),
            None
        );
        assert_eq!(status.apply_ping(&Ok(5)), Some(true));
        assert_eq!(status.apply_ping(&Ok(5)), None);
        assert_eq!(status.apply_ping(&Ok(7)), None);
        assert_eq!(
            status.apply_ping(&Err(PingFailure::Trunk("503".to_string()))),
            Some(false)
        );

        let mut up_first = TrunkHealthStatus::new("u");
        assert_eq!(up_first.apply_ping(&Ok(1)), Some(true));
        assert_eq!(up_first.apply_ping(&Ok(1)), None);
    }

    /// A failure that may be this host's does not take a trunk down.
    #[test]
    fn test_unclear_ping_failure_changes_nothing() {
        for failure in [PingFailure::Local, PingFailure::TlsSettings] {
            unclear_failure_changes_nothing(&Err(failure("reason".to_string())));
        }
    }

    fn unclear_failure_changes_nothing(unclear: &Result<u64, PingFailure>) {
        let mut status = TrunkHealthStatus::new("t");
        assert_eq!(status.apply_ping(unclear), None);
        assert!(!status.known_down());
        assert_eq!(status.apply_ping(&Ok(5)), Some(true));
        assert_eq!(status.apply_ping(unclear), None);
        assert!(status.reachable);
        assert_eq!(status.total_pings, 1);
        let down = Err(PingFailure::Trunk("timeout".to_string()));
        assert_eq!(status.apply_ping(&down), Some(false));
        assert!(status.known_down());
    }

    fn unavailable(trunk_id: &str) -> MonitoredTrunk {
        MonitoredTrunk {
            trunk_id: trunk_id.to_string(),
            host: "192.0.2.1".to_string(),
            port: 5061,
            transport: PingTransport::tls("192.0.2.1", None, None),
            interval_secs: 5,
            bind_ip: None,
        }
    }

    /// A trunk that cannot be pinged is listed as unknown, reports no
    /// change, and forgets what an earlier configuration had shown.
    #[tokio::test(start_paused = true)]
    async fn test_unavailable_trunk_stays_unknown() {
        let monitor = TrunkMonitor::new("sbc.example.com");
        let mut events = monitor.subscribe();
        let mut old = TrunkHealthStatus::new("t");
        old.record_failure();
        monitor.health.write().await.insert("t".to_string(), old);
        monitor.monitor_trunk(unavailable("t"));
        tokio::time::sleep(Duration::from_secs(60)).await;
        let status = monitor.get_status("t").await.unwrap();
        assert_eq!(status.total_pings, 0);
        assert!(!status.known_down());
        assert!(events.try_recv().is_err());
    }

    /// A down trunk that this host can no longer ping is not skipped for good.
    #[tokio::test(start_paused = true)]
    async fn test_down_trunk_that_cannot_be_pinged_becomes_unknown() {
        let monitor = TrunkMonitor::new("sbc.example.com");
        let mut events = monitor.subscribe();
        monitor.monitor_trunk(MonitoredTrunk {
            // Not an address of this host, so no ping can be sent.
            bind_ip: Some("192.0.2.1".parse().unwrap()),
            transport: PingTransport::Udp,
            ..unavailable("t")
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut down = TrunkHealthStatus::new("t");
        down.record_failure();
        monitor.health.write().await.insert("t".to_string(), down);
        // Two unsent pings leave it down, the third does not.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(monitor.get_status("t").await.unwrap().known_down());
        assert!(events.try_recv().is_err());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!monitor.get_status("t").await.unwrap().known_down());
        assert!(events.try_recv().unwrap().reachable);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(events.try_recv().is_err());
    }

    /// Replacing a loop twice before the new one runs leaves one loop, and
    /// stopping it leaves none: every task drops its handle on the status.
    #[tokio::test]
    async fn test_replaced_and_stopped_loops_end() {
        let monitor = TrunkMonitor::new("sbc.example.com");
        let running = |id| MonitoredTrunk {
            transport: PingTransport::Udp,
            ..unavailable(id)
        };
        monitor.monitor_trunk(running("t"));
        tokio::task::yield_now().await;
        monitor.monitor_trunk(running("t"));
        monitor.monitor_trunk(running("t"));
        monitor.stop_trunk("t").await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&monitor.health), 1);
        assert!(monitor.get_status("t").await.is_none());
    }

    /// The whole loop: a TCP trunk that answers is reported as up.
    #[tokio::test]
    async fn test_monitored_tcp_trunk_is_reported_up() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let (_, headers) = request.split_once("\r\n").unwrap();
            let reply = format!("SIP/2.0 200 OK\r\n{headers}");
            conn.write_all(reply.as_bytes()).await.unwrap();
            let _ = conn.read(&mut buf).await;
        });
        let monitor = TrunkMonitor::new("sbc.example.com");
        let mut events = monitor.subscribe();
        monitor.monitor_trunk(MonitoredTrunk {
            host: "::1".to_string(),
            port,
            transport: PingTransport::Tcp,
            ..unavailable("t")
        });
        let event = tokio::time::timeout(Duration::from_secs(20), events.recv());
        assert!(event.await.unwrap().unwrap().reachable);
        monitor.stop_all();
    }

    #[tokio::test]
    async fn test_subscribe_receives_sent_events() {
        let monitor = TrunkMonitor::new("sbc.example.com");
        let mut rx = monitor.subscribe();
        monitor
            .events
            .send(TrunkReachability {
                trunk_id: "t".to_string(),
                reachable: false,
            })
            .unwrap();
        let ev = rx.recv().await.unwrap();
        assert_eq!(ev.trunk_id, "t");
        assert!(!ev.reachable);
    }

    #[test]
    fn test_health_status_multiple() {
        let mut status = TrunkHealthStatus::new("test-trunk");
        for _ in 0..8 {
            status.record_success(10);
        }
        status.record_failure();
        status.record_failure();

        assert_eq!(status.total_pings, 10);
        assert_eq!(status.total_success, 8);
        assert_eq!(status.consecutive_failures, 2);
        assert!((status.uptime_pct - 80.0).abs() < f64::EPSILON);
    }
}
