//! Active path-MTU discovery via DF-bit ICMP echo, searched in concurrent
//! rounds over packet size.
//!
//! `ext_if` in the pf rules is always a VPN tunnel, and a tunnel's interface
//! MTU is an unreliable proxy for what the path can actually carry: OpenVPN-UDP
//! reports `mtu 1500` but encapsulation overhead drops the true path to ~1440,
//! so a clamp of `1500 - 40` silently black-holes full-size DF packets. This
//! module measures the real path MTU by sending DF pings through the tunnel —
//! a batch of sizes per round, all in flight at once — and narrowing to the
//! largest that survives.
//!
//! Concurrency is what makes the search affordable: macOS `ping` has no fast
//! "frag needed" signal, so a miss costs ~1.9 s of waiting while a hit costs
//! ~0.15 s. Sequential probing spends the whole startup budget on a handful of
//! misses; probing a round's sizes at once makes the round cost about one
//! miss. Round count — not a wall clock — bounds the latency.
//!
//! On any inconclusive outcome (ICMP blocked, spawn error) [`probe_path_mtu`]
//! returns `None`; the caller then applies a conservative cap rather than ever
//! trusting the inflated interface MTU again. An unconverged search never
//! returns the floor.

use std::collections::BTreeSet;
use std::future::Future;
use std::time::Instant;

use futures::future::join_all;

use crate::system::run_cmd;

/// IPv4 + ICMP-echo header overhead. To test path MTU `M`, the ICMP payload is
/// `M - 28` (20-byte IP header + 8-byte ICMP header).
const ICMP_V4_OVERHEAD: u16 = 28;

/// Search granularity. Every size we test — and every value we return — is a
/// multiple, so the result is within 8 bytes of optimal.
const STEP: u16 = 8;

/// Lower bound we'll probe. Real internet paths never sink below this; a path
/// that can't carry 576 means ICMP is unusable, not that the path is tiny.
const FLOOR: u16 = 576;

/// Upper bound we ever probe — nothing on these paths exceeds standard
/// Ethernet, so probing above it just wastes a round.
const PMTU_CEILING: u16 = 1500;

/// Conservative MTU the *caller* falls back to when the probe is inconclusive.
/// Exposed so `session.rs` derives the same cap via `min(link_mtu, this)`.
pub const CONSERVATIVE_MTU: u16 = 1400;

/// Per-probe reply wait (ms). A VPN round-trip can be 100ms+; leave margin so
/// a slow-but-honest reply isn't misread as a drop. Note a miss actually costs
/// ~1.9 s on macOS `ping` (wait plus process overhead) — that is why rounds
/// run concurrently instead of sequentially.
const PROBE_WAIT_MS: u16 = 800;

/// Hard per-`ping`-process ceiling (s), so a wedged probe can't outlive its
/// slot even if `-W` is somehow ignored.
const PROBE_CEIL_S: u16 = 2;

/// Interior sizes probed per round. 576..=1496 on the STEP grid is 116
/// points (114 strictly interior); with 7 splits round 0 leaves gaps of at
/// most ~14 interior points, round 1 leaves ~1, and the search converges by
/// round 3 at the latest. At ~1.9 s per round that's ~5.7 s worst case per
/// destination, ~7.6 s with the 8.8.8.8 fallback — inside
/// TIMEOUT_RELOAD_UPSTREAM (10 s).
const SPLITS: u16 = 7;

/// Concurrent pings per probed size. The path is lossy/non-monotonic under
/// load, so a single miss can't be trusted; two in flight at once cost the
/// same wall time as one, and any reply proves the size fits.
const ATTEMPTS: usize = 2;

/// Anycast hosts to probe, in order. Both are maximally ICMP-responsive and
/// egress exactly like forwarded LAN→internet traffic. The first that answers
/// the floor probe wins; if none do, ICMP is blocked on this path.
const PROBE_DESTS: &[&str] = &["1.1.1.1", "8.8.8.8"];

/// Outcome of a single size probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    /// A reply came back at this size — it fits the path.
    Fits,
    /// No reply from any attempt — too big (or the path is dead).
    TooBig,
    /// The probe couldn't run (spawn/permission error). Abort the search.
    Error,
}

/// Round `x` down to the [`STEP`] grid so probes and results stay aligned.
fn snap_down(x: u16) -> u16 {
    x - (x % STEP)
}

/// Up to [`SPLITS`] distinct grid points strictly between `lo` and `hi`,
/// evenly spaced across the interval (all of them when fewer exist). The
/// k-th pick lands on interior grid index `(k+1)(p+1)/(q+1)` ∈ 1..=p, which
/// is strictly increasing because p ≥ q. Callers pass `hi >= lo`.
fn interior_sizes(lo: u16, hi: u16) -> Vec<u16> {
    debug_assert!(hi >= lo);
    let points = ((hi - lo) / STEP).saturating_sub(1);
    let picks = points.min(SPLITS);
    (0..picks)
        .map(|k| lo + STEP * ((k + 1) * (points + 1) / (picks + 1)))
        .collect()
}

/// Measure the path MTU of `vpn_if` by DF-ping search, capped by the link's
/// reported MTU. Returns the largest surviving MTU, or `None` when the probe
/// is inconclusive (ICMP blocked or a probe error) — the caller then applies
/// the conservative cap. Never returns an `Err`: a probe that can't run
/// degrades to `None`, it does not abort sharing.
pub async fn probe_path_mtu(vpn_if: &str, link_mtu: u16) -> Option<u16> {
    let hi = link_mtu.min(PMTU_CEILING);
    // Try each destination in turn. `search_path_mtu` returns `None` whenever
    // the path can't be measured for that host, so a `None` means "try the
    // next destination" rather than "give up".
    for &dest in PROBE_DESTS {
        let start = Instant::now();
        let result = search_path_mtu(hi, |size| probe_size(vpn_if, dest, size)).await;
        tracing::info!(
            dest,
            result = ?result,
            elapsed_ms = start.elapsed().as_millis(),
            "path MTU probe"
        );
        if result.is_some() {
            return result;
        }
    }
    None
}

/// Pure, testable search core. `probe` answers "does a packet of this total
/// IPv4 size survive the path?"; it's injected so unit tests can feed a
/// synthetic true-path-MTU with no network.
///
/// Round 0 probes [`FLOOR`], the snapped ceiling, and [`SPLITS`] interior
/// points concurrently; later rounds probe the interior of the narrowing
/// window. Returns `None` when the floor doesn't fit (ICMP unusable) or any
/// probe errors — an unconverged search never reports the floor as the MTU.
async fn search_path_mtu<F, Fut>(hi: u16, probe: F) -> Option<u16>
where
    F: Fn(u16) -> Fut,
    Fut: Future<Output = ProbeOutcome>,
{
    let hi = snap_down(hi).max(FLOOR);
    let mut lo = FLOOR;
    // Sizes seen to miss, kept so `bad` can be recomputed as the smallest
    // miss above `lo` — the path can be non-monotonic, so a larger fit wins
    // and stale misses below it stop mattering.
    let mut misses = BTreeSet::new();

    let mut sizes = interior_sizes(FLOOR, hi);
    sizes.push(FLOOR);
    if hi > FLOOR {
        sizes.push(hi);
    }
    loop {
        let outcomes = join_all(sizes.iter().map(|&size| probe(size))).await;
        for (&size, outcome) in sizes.iter().zip(outcomes) {
            match outcome {
                ProbeOutcome::Fits => lo = lo.max(size),
                ProbeOutcome::TooBig => {
                    misses.insert(size);
                }
                ProbeOutcome::Error => return None,
            }
        }
        tracing::debug!(sizes = ?sizes, lo, misses = ?misses, "pmtu round");
        // Floor gate: the smallest probe must survive, else ICMP is unusable.
        if misses.contains(&FLOOR) {
            return None;
        }
        match misses.range(lo + 1..).next() {
            Some(&bad) if bad - lo > STEP => sizes = interior_sizes(lo, bad),
            _ => return Some(lo),
        }
    }
}

/// One size determination: [`ATTEMPTS`] pings in flight at once. Any reply
/// means the size fits — a hit is trustworthy even beside a transient drop.
/// Only when all miss do we believe `TooBig`; any spawn/run error aborts.
async fn probe_size(vpn_if: &str, dest: &'static str, size: u16) -> ProbeOutcome {
    let outcomes = join_all((0..ATTEMPTS).map(|_| ping_once(vpn_if, dest, size))).await;
    if outcomes.contains(&ProbeOutcome::Fits) {
        return ProbeOutcome::Fits;
    }
    if outcomes.contains(&ProbeOutcome::Error) {
        return ProbeOutcome::Error;
    }
    ProbeOutcome::TooBig
}

/// Send one DF-bit ICMP echo of total IPv4 size `size` to `dest`, bound to
/// `vpn_if`. Classifies on exit status only — macOS prints no remote
/// "frag needed" string, so a too-big packet is indistinguishable from a
/// black-hole at this layer: `0` = reply = [`Fits`](ProbeOutcome::Fits),
/// `2` = no reply = [`TooBig`](ProbeOutcome::TooBig), anything else (or a spawn
/// failure) = [`Error`](ProbeOutcome::Error).
async fn ping_once(vpn_if: &str, dest: &str, size: u16) -> ProbeOutcome {
    let payload = size.saturating_sub(ICMP_V4_OVERHEAD).to_string();
    let wait = PROBE_WAIT_MS.to_string();
    let ceil = PROBE_CEIL_S.to_string();
    let args = [
        "-c", "1",  // one packet
        "-D", // set the Don't-Fragment bit
        "-n", "-q", // numeric, quiet — we only read the exit status
        "-b", vpn_if, // bind egress to the tunnel
        "-s", &payload, // ICMP payload = size - 28
        "-W", &wait, // per-reply wait (ms)
        "-t", &ceil, // hard process ceiling (s)
        dest,
    ];
    match run_cmd("ping", &args).await {
        Ok(output) => match output.status.code() {
            Some(0) => ProbeOutcome::Fits,
            Some(2) => ProbeOutcome::TooBig,
            _ => ProbeOutcome::Error,
        },
        Err(_) => ProbeOutcome::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    use futures::future::{FutureExt, LocalBoxFuture};

    /// Counts the concurrent batches a `join_all`-driven search issues. The
    /// probe under test yields once per call, so every call in a round is
    /// pending before any completes; a batch is closed when the last
    /// in-flight call finishes.
    struct Rounds {
        in_flight: usize,
        current: usize,
        batches: Vec<usize>,
    }

    /// A synthetic path with a hard MTU at `true_mtu`: anything ≤ it fits.
    /// Returns the probe plus a handle to the recorded batch sizes.
    fn synthetic(
        true_mtu: u16,
    ) -> (
        impl Fn(u16) -> LocalBoxFuture<'static, ProbeOutcome>,
        Rc<RefCell<Rounds>>,
    ) {
        let rounds = Rc::new(RefCell::new(Rounds {
            in_flight: 0,
            current: 0,
            batches: Vec::new(),
        }));
        let state = Rc::clone(&rounds);
        let probe = move |size: u16| {
            let state = Rc::clone(&state);
            async move {
                {
                    let mut rounds = state.borrow_mut();
                    rounds.in_flight += 1;
                    rounds.current += 1;
                }
                tokio::task::yield_now().await;
                let mut rounds = state.borrow_mut();
                rounds.in_flight -= 1;
                if rounds.in_flight == 0 {
                    let batch = rounds.current;
                    rounds.batches.push(batch);
                    rounds.current = 0;
                }
                if size <= true_mtu {
                    ProbeOutcome::Fits
                } else {
                    ProbeOutcome::TooBig
                }
            }
            .boxed_local()
        };
        (probe, rounds)
    }

    #[tokio::test]
    async fn converges_to_largest_grid_value_within_round_bound() {
        // Every true MTU on the grid: exact hit within 3 rounds.
        for true_mtu in (FLOOR..PMTU_CEILING).step_by(usize::from(STEP)) {
            let (probe, rounds) = synthetic(true_mtu);
            assert_eq!(search_path_mtu(1500, probe).await, Some(true_mtu));
            assert!(
                rounds.borrow().batches.len() <= 3,
                "true_mtu {true_mtu} took {} rounds: {:?}",
                rounds.borrow().batches.len(),
                rounds.borrow().batches
            );
        }

        // Off-grid true MTU → largest grid size at or below it.
        let (probe, rounds) = synthetic(1443);
        assert_eq!(search_path_mtu(1500, probe).await, Some(1440));
        assert!(rounds.borrow().batches.len() <= 3);

        // Link MTU caps the search even when the path could carry more.
        let (probe, rounds) = synthetic(2000);
        assert_eq!(search_path_mtu(1280, probe).await, Some(1280));
        assert!(rounds.borrow().batches.len() <= 3);
    }

    #[tokio::test]
    async fn floor_blocked_returns_none() {
        // Nothing survives, not even the floor → ICMP unusable.
        let result = search_path_mtu(1500, |_| std::future::ready(ProbeOutcome::TooBig)).await;
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn error_mid_search_returns_none_not_floor() {
        // The floor fits but an interior size errors: the search is
        // unconverged and must report None (→ conservative cap), never the
        // floor. 1032 is one of round 0's interior sizes.
        let result = search_path_mtu(1500, |size| {
            std::future::ready(match size {
                1032 => ProbeOutcome::Error,
                size if size <= 1440 => ProbeOutcome::Fits,
                _ => ProbeOutcome::TooBig,
            })
        })
        .await;
        assert_eq!(result, None);
    }
}
