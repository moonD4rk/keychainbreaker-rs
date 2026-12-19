//! The [`Logger`] through which the library reports diagnostics.

use std::fmt;
use std::sync::Arc;

/// Receives the library's diagnostics; install one with [`OpenOptions::logger`].
///
/// An event is a message plus key-value fields, as in Go's `log/slog`. `debug` carries routine
/// progress; `warn` reports records that were skipped or not decrypted. Errors are returned, never
/// logged.
///
/// [`OpenOptions::logger`]: crate::OpenOptions::logger
pub trait Logger: Send + Sync {
    /// Routine progress.
    fn debug(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]);

    /// Records that were skipped or not decrypted.
    fn warn(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]);
}

impl<L: Logger + ?Sized> Logger for Arc<L> {
    fn debug(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        (**self).debug(msg, fields);
    }

    fn warn(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
        (**self).warn(msg, fields);
    }
}

#[derive(Debug)]
pub(crate) struct NopLogger;

impl Logger for NopLogger {
    fn debug(&self, _msg: &str, _fields: &[(&str, &dyn fmt::Display)]) {}

    fn warn(&self, _msg: &str, _fields: &[(&str, &dyn fmt::Display)]) {}
}

#[cfg(test)]
pub(crate) mod testing {
    use std::fmt::{self, Write as _};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::Logger;

    /// Records every event as `LEVEL msg key=value ...`.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct Recorder(Arc<Mutex<Vec<String>>>);

    impl Recorder {
        fn record(&self, level: &str, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
            let mut line = format!("{level} {msg}");
            for (key, value) in fields {
                let _ = write!(line, " {key}={value}");
            }
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }

        pub(crate) fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl Logger for Recorder {
        fn debug(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
            self.record("DEBUG", msg, fields);
        }

        fn warn(&self, msg: &str, fields: &[(&str, &dyn fmt::Display)]) {
            self.record("WARN", msg, fields);
        }
    }
}
