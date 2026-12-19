//! Captures the log records of the calling thread, so a test can assert on them.

use std::cell::RefCell;
use std::fmt::Write as _;

use log::kv::{Error, Key, Value, VisitSource};
use log::{LevelFilter, Log, Metadata, Record};

thread_local! {
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct Capture;

impl Log for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        let mut line = format!("{} {}", record.level(), record.args());
        record
            .key_values()
            .visit(&mut Fields(&mut line))
            .unwrap_or_default();
        LINES.with_borrow_mut(|lines| lines.push(line));
    }

    fn flush(&self) {}
}

struct Fields<'a>(&'a mut String);

impl<'kvs> VisitSource<'kvs> for Fields<'_> {
    fn visit_pair(&mut self, key: Key<'kvs>, value: Value<'kvs>) -> Result<(), Error> {
        let _ = write!(self.0, " {key}={value}");
        Ok(())
    }
}

/// The records this thread has logged since the last call, each as `LEVEL msg key=value ...`.
/// The first call installs the capture, so call it once before the code under test runs.
pub(crate) fn take_logs() -> Vec<String> {
    if log::set_logger(&Capture).is_ok() {
        log::set_max_level(LevelFilter::Debug);
    }
    LINES.take()
}
