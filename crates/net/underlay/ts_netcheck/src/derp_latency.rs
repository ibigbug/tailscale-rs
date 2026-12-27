//! Calculate latency to collections of derp servers.

use core::{fmt::Debug, net::SocketAddr, time::Duration};

use ts_control::DerpMap;
use ts_derp::RegionId;

/// How long a measurement may wait for regions which do not answer.
///
/// An unreachable address can use up the 5 second limit for a TCP connection. This leaves as long
/// again to measure over another address or server.
const MEASURE_TIMEOUT: Duration = Duration::from_secs(10);

/// The id, latency map key and measurement (if a server was reachable) of a probed region.
type Probe = Result<(RegionId, String, Option<(Duration, SocketAddr)>), crate::https::Error>;

/// Configuration for probing derp map latency.
#[derive(Debug, Copy, Clone)]
pub struct Config {
    /// The number of region probes that must succeed for the probe to end.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes
    /// complete), the derp map measurement ends.
    pub complete_threshold: usize,

    /// The shortest duration for a derp map probe.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes
    /// complete), the derp map measurement ends.
    pub min_timeout: Duration,

    /// Config for HTTP probes.
    pub https: crate::https::Config,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            complete_threshold: 3,
            min_timeout: Duration::from_millis(250),

            https: Default::default(),
        }
    }
}

/// Result of measuring latency for a particular derp region.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegionResult {
    // NOTE(npry): field order is load-bearing wrt. *Ord derives. `latency` must come first to
    // ensure results are primarily sorted by latency.
    /// The measured latency.
    pub latency: Duration,
    /// The id of the region.
    pub id: RegionId,
    /// The latency map key (in the format to be submitted to control).
    pub latency_map_key: String,
    /// The remote peer we successfully ran the measurement against.
    pub connected_remote: SocketAddr,
}

/// The key for a region's IPv4 latency in the latency map, submitted to control.
pub fn latency_map_key(id: RegionId) -> String {
    format!("{id}-v4")
}

/// Measure all regions in the supplied [`DerpMap`] and return a binary heap sorted by
/// mean per-region sample time.
///
/// If [`Config::complete_threshold`] cannot be met because regions do not answer, the measurement
/// ends after 10 seconds, or after [`Config::min_timeout`] if that is longer. It then returns the
/// regions measured so far, which may be none.
#[tracing::instrument(skip_all)]
pub async fn measure_derp_map(map: &DerpMap, config: &Config) -> Vec<RegionResult> {
    let mut joinset = tokio::task::JoinSet::new();

    for (&id, region) in map {
        if region.info.no_measure_no_home {
            tracing::trace!(region_id = %id, "skip! region is no_measure_no_home");
            continue;
        }

        let servers = region.servers.clone();
        let latency_map_key = latency_map_key(id);

        let config = config.https;

        joinset.spawn(async move {
            let sample_info = crate::measure_https_latency(&servers, config)
                .await
                .map(|(dur, _info, addr)| (dur, addr));

            Result::<_, crate::https::Error>::Ok((id, latency_map_key, sample_info))
        });
    }

    collect(joinset, config).await
}

/// Collect probe results until `config` is met, all probes complete, or time runs out.
///
/// Returning cancels the probes which are still running.
async fn collect(mut joinset: tokio::task::JoinSet<Probe>, config: &Config) -> Vec<RegionResult> {
    let mut out = Vec::with_capacity(joinset.len());

    let process_joinset_result = |out: &mut Vec<_>, ret| {
        match ret {
            Ok(Ok((id, latency_map_key, Some((dur, addr))))) => {
                out.push(RegionResult {
                    latency: dur,
                    connected_remote: addr,
                    id,
                    latency_map_key,
                });
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, "measuring region failed");
            }
            Ok(Ok((id, ..))) => {
                tracing::error!(%id, "region had no reachable servers");
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to join");
            }
        };
    };

    let mut min_timeout = core::pin::pin![tokio::time::sleep(config.min_timeout)];
    let max_timeout = MEASURE_TIMEOUT.max(config.min_timeout);
    let mut deadline = core::pin::pin![tokio::time::sleep(max_timeout)];
    // Set when `min_timeout` completes, which must not be polled again: it would always be ready.
    // `Sleep::is_elapsed` could change between the loop condition and the `select!`, and we would
    // then miss that the measurement is complete.
    let mut min_elapsed = false;

    while !(out.len() >= config.complete_threshold && min_elapsed) {
        tokio::select! {
            ret = joinset.join_next() => {
                let Some(ret) = ret else {
                    break;
                };

                process_joinset_result(&mut out, ret);
            },
            _ = &mut min_timeout, if !min_elapsed => min_elapsed = true,
            _ = &mut deadline => {
                tracing::warn!(
                    measured = out.len(),
                    unfinished = joinset.len(),
                    "derp latency measurement timed out",
                );
                break;
            },
        }
    }

    // If there are any more ready results available without waiting, add them.
    while let Some(x) = joinset.try_join_next() {
        process_joinset_result(&mut out, x);
    }

    out.sort();

    out
}

#[cfg(test)]
mod test {
    use core::{
        future::{pending, poll_fn},
        net::Ipv4Addr,
        num::NonZeroU32,
        pin::pin,
        task::Poll,
    };
    use std::net::TcpListener;

    use tokio::{
        task::JoinSet,
        time::{Instant, sleep, timeout},
    };
    use ts_control::DerpRegion;
    use ts_derp::{IpUsage, RegionInfo, ServerConnInfo};

    use super::*;

    /// More polls than any measurement here needs if it sleeps between events.
    const MAX_POLLS: usize = 16;

    fn server(port: u16) -> ServerConnInfo {
        ServerConnInfo {
            ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
            ipv6: IpUsage::Disable,
            https_port: port,
            ..ServerConnInfo::default_from_url(&"https://derp.test".parse().unwrap()).unwrap()
        }
    }

    /// A map with one region per server.
    fn derp_map(servers: impl IntoIterator<Item = ServerConnInfo>) -> DerpMap {
        (1..)
            .zip(servers)
            .map(|(id, server)| {
                let info = RegionInfo {
                    name: "test".into(),
                    code: "test".into(),
                    no_measure_no_home: false,
                };
                let servers = vec![server];
                (
                    RegionId(NonZeroU32::new(id).unwrap()),
                    DerpRegion { info, servers },
                )
            })
            .collect()
    }

    /// A map of `n` regions which accept connections, but never answer while the listeners live.
    fn silent(n: usize) -> (DerpMap, Vec<TcpListener>) {
        let peers: Vec<_> = (0..n)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let map = derp_map(
            peers
                .iter()
                .map(|peer| server(peer.local_addr().unwrap().port())),
        );
        (map, peers)
    }

    /// One probe per region, which succeeds after the given latency or never ends.
    fn probes(latencies: impl IntoIterator<Item = Option<Duration>>) -> JoinSet<Probe> {
        let mut probes = JoinSet::new();
        for (id, latency) in (1..).zip(latencies) {
            let id = RegionId(NonZeroU32::new(id).unwrap());
            probes.spawn(async move {
                let Some(latency) = latency else {
                    return pending::<Probe>().await;
                };
                sleep(latency).await;
                let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
                Ok((id, latency_map_key(id), Some((latency, remote))))
            });
        }
        probes
    }

    /// Run a measurement for up to `span` of paused time, or return its poll count.
    ///
    /// The paused clock only moves while the runtime is idle. A busy measurement stops it, so
    /// `MAX_POLLS` ends the run where `span` cannot.
    async fn measure(
        map: &DerpMap,
        config: &Config,
        span: Duration,
    ) -> Result<Vec<RegionResult>, usize> {
        let mut polls = 0;
        let mut measurement = pin!(measure_derp_map(map, config));
        let finished = timeout(
            span,
            poll_fn(|cx| {
                if polls == MAX_POLLS {
                    return Poll::Ready(None);
                }
                polls += 1;
                measurement.as_mut().poll(cx).map(Some)
            }),
        )
        .await;
        finished.ok().flatten().ok_or(polls)
    }

    #[tokio::test(start_paused = true)]
    async fn finishes_early_when_no_region_is_left_to_measure() {
        let (mut skipped, _peers) = silent(1);
        for region in skipped.values_mut() {
            region.info.no_measure_no_home = true;
        }
        let unreachable = derp_map([(); 3].map(|()| ServerConnInfo {
            stun_only: true,
            ..server(443)
        }));

        for map in [DerpMap::new(), skipped, unreachable] {
            let start = Instant::now();
            let result = measure(&map, &Config::default(), Duration::from_secs(1)).await;
            assert_eq!(result, Ok(vec![]));
            assert!(start.elapsed().is_zero());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn met_threshold_ends_the_measurement_at_the_minimum_duration() {
        let (map, _peers) = silent(3);
        let config = Config {
            complete_threshold: 0,
            ..Default::default()
        };

        let start = Instant::now();
        let result = measure(&map, &config, Duration::from_secs(1)).await;
        assert_eq!(result, Ok(vec![]));
        assert_eq!(start.elapsed(), config.min_timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_silent_regions_does_not_busy_loop() {
        for n in 1..=3 {
            let (map, _peers) = silent(n);
            let polls = measure(&map, &Config::default(), Duration::from_secs(1))
                .await
                .expect_err("silent regions cannot be measured");
            assert!(polls < MAX_POLLS, "busy loop with {n} silent regions");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_regions_do_not_hold_the_measurement_open() {
        let (map, _peers) = silent(3);
        for min_timeout in [Config::default().min_timeout, MEASURE_TIMEOUT * 2] {
            let config = Config {
                min_timeout,
                ..Default::default()
            };

            let start = Instant::now();
            let result = measure(&map, &config, Duration::from_secs(60)).await;
            assert_eq!(result, Ok(vec![]));
            assert_eq!(start.elapsed(), MEASURE_TIMEOUT.max(min_timeout));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_regions_do_not_delay_or_discard_other_results() {
        let config = Config::default();
        let fast = Some(Duration::from_millis(20));
        let slow = Some(Duration::from_secs(1));

        for (latencies, measured, duration) in [
            ([fast, fast, fast, None], vec![1, 2, 3], config.min_timeout),
            (
                [slow, fast, fast, None],
                vec![2, 3, 1],
                Duration::from_secs(1),
            ),
            ([slow, fast, None, None], vec![2, 1], MEASURE_TIMEOUT),
        ] {
            let start = Instant::now();
            let result = collect(probes(latencies), &config).await;
            let ids: Vec<_> = result.iter().map(|region| region.id.0.get()).collect();
            assert_eq!(ids, measured);
            assert_eq!(start.elapsed(), duration);
        }
    }

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn map() {
        if !ts_test_util::run_net_tests() {
            return;
        }

        let map = load_derp_map().await;
        let result = measure_derp_map(&map, &Default::default()).await;

        tracing::info!("measured latencies:\n{result:#?}");
    }

    async fn load_derp_map() -> DerpMap {
        const DERP_MAP_URL: &str = "https://login.tailscale.com/derpmap/default";

        let result = reqwest::get(DERP_MAP_URL).await.unwrap();
        let body = result.bytes().await.unwrap();

        let map = serde_json::from_slice::<ts_control_serde::DerpMap>(&body).unwrap();

        ts_control::convert_derp_map(&map).collect()
    }
}
