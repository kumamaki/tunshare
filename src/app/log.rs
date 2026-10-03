//! In-app log buffer: entry type and append helpers.
//!
//! Constructors for `LogEntry` (info/success/warning/error) live in
//! `ui::status` next to the log level enum, since the same module also
//! renders them.

use crate::ui::status::LogEntryLevel;

use super::App;

/// Bounded ring-buffer capacity for log entries.
pub(super) const MAX_LOG_ENTRIES: usize = 500;

/// One row in the status panel.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: String,
    pub message: String,
    pub level: LogEntryLevel,
}

impl App {
    /// Append a log entry, evicting the oldest if at capacity.
    fn push_log(&mut self, entry: LogEntry) {
        // Every panel line also goes to the file log — this one hook
        // captures health transitions, reloads, and errors alike.
        match entry.level {
            LogEntryLevel::Info | LogEntryLevel::Success => {
                tracing::info!("{}", entry.message)
            }
            LogEntryLevel::Warning => tracing::warn!("{}", entry.message),
            LogEntryLevel::Error => tracing::error!("{}", entry.message),
        }
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    /// `v` flips the file log between info and debug in place — a restart
    /// drops the house's internet, so verbosity has to move at runtime.
    pub(crate) fn toggle_file_log_verbosity(&mut self) {
        match self.file_log.as_mut() {
            Some(file_log) => {
                let verbose = file_log.toggle();
                if verbose {
                    let path = file_log.path().display().to_string();
                    self.log_success(format!("Log level → debug ({path})"));
                } else {
                    self.log_success("Log level → info");
                }
            }
            None => self.log_warning("File logging unavailable"),
        }
    }

    pub(crate) fn log_info(&mut self, msg: impl Into<String>) {
        self.push_log(LogEntry::info(msg));
    }

    pub(crate) fn log_success(&mut self, msg: impl Into<String>) {
        self.push_log(LogEntry::success(msg));
    }

    pub(crate) fn log_warning(&mut self, msg: impl Into<String>) {
        self.push_log(LogEntry::warning(msg));
    }

    pub(crate) fn log_error(&mut self, msg: impl Into<String>) {
        self.push_log(LogEntry::error(msg));
    }
}
