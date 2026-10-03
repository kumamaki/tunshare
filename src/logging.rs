//! Always-on file logging via `tracing`, independent of the TUI.
//!
//! The status panel is a 500-entry ring buffer that dies with the process —
//! it can't answer "what happened while I was away" or "why did sharing
//! drop". A rolling file under `~/Library/Application Support/tunshare/`
//! survives both, so every panel line (and lower-granularity events like
//! path-MTU probes and pf rule loads) lands on disk.
//!
//! The filter is reloadable because a restart drops the house's internet:
//! verbose logging must be reachable mid-session via `v`, not just at
//! launch. `TUNSHARE_LOG` (an `EnvFilter` spec, e.g. `debug` or
//! `tunshare::system=trace`) sets the launch level.

use std::fs;
use std::path::{Path, PathBuf};

use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{reload, EnvFilter, Registry};

/// Owns the file-logging pipeline for the app's lifetime: the non-blocking
/// writer thread (`_guard`), the on-disk directory (`path`), and the live
/// verbosity switch (`verbose`/`handle`).
pub struct FileLog {
    /// Directory holding the rotating `tunshare.<date>.log` files.
    path: PathBuf,
    /// `true` while the reloadable filter sits at `debug`; `false` at `info`.
    verbose: bool,
    handle: reload::Handle<EnvFilter, Registry>,
    _guard: WorkerGuard,
}

/// Install the global tracing subscriber backed by a daily-rotating file
/// (7 files kept). Returns `None` on any setup failure — logging is
/// nice-to-have and must never block app startup.
pub fn init() -> Option<FileLog> {
    // `data_dir` resolves in the invoking user's home even under sudo,
    // same base directory `Config::path()` uses.
    let dir = dirs::data_dir()?.join("tunshare");
    fs::create_dir_all(&dir).ok()?;

    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("tunshare")
        .filename_suffix("log")
        .max_log_files(7)
        .build(&dir)
        .ok()?;
    let (writer, guard) = tracing_appender::non_blocking(appender);

    // The EnvFilter lives in its own reloadable layer (a global filter)
    // rather than wrapped around the fmt layer, so `toggle` can widen it
    // to `debug` without rebuilding the writer side. `modify` rebuilds the
    // callsite interest cache, which is what re-enables `debug!` sites.
    let filter = EnvFilter::try_from_env("TUNSHARE_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    // Seed `verbose` from the env-set level so the first `v` press isn't a
    // no-op when TUNSHARE_LOG already asked for debug or trace.
    let verbose = filter
        .max_level_hint()
        .is_some_and(|level| level >= tracing_subscriber::filter::LevelFilter::DEBUG);
    let (filter, handle) = reload::Layer::new(filter);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false);
    Registry::default()
        .with(filter)
        .with(fmt_layer)
        .try_init()
        .ok()?;

    Some(FileLog {
        path: dir,
        verbose,
        handle,
        _guard: guard,
    })
}

impl FileLog {
    /// Flip the file filter between `info` and `debug`; returns the new
    /// verbose flag. A failed `modify` just means the subscriber was
    /// dropped — nothing actionable.
    pub fn toggle(&mut self) -> bool {
        self.verbose = !self.verbose;
        let level = if self.verbose { "debug" } else { "info" };
        let _ = self.handle.modify(|filter| *filter = EnvFilter::new(level));
        self.verbose
    }

    /// Directory containing the rotating `tunshare.<date>.log` files.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
