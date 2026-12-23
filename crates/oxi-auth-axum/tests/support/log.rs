//! Technical log of one test.

use std::fmt::{Debug, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Dispatch, Event, Metadata, Subscriber};

/// Keeps every event as one line: the fields of the open spans, then its own.
#[derive(Clone, Default)]
pub struct LogCapture(Arc<Mutex<Captured>>);

#[derive(Default)]
struct Captured {
    spans: Vec<String>,
    open: Vec<usize>,
    lines: Vec<String>,
}

impl LogCapture {
    pub fn lines(&self) -> Vec<String> {
        self.state().lines.clone()
    }

    fn state(&self) -> MutexGuard<'_, Captured> {
        self.0.lock().expect("log lock")
    }
}

struct Fields(String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        write!(self.0, "{field}={value:?} ").expect("string write");
    }
}

fn index(span: &Id) -> usize {
    usize::try_from(span.into_u64()).expect("span id") - 1
}

impl Subscriber for LogCapture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut fields = Fields(String::new());
        span.record(&mut fields);
        let mut state = self.state();
        state.spans.push(fields.0);
        Id::from_u64(state.spans.len() as u64)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields(format!("{} ", event.metadata().level()));
        event.record(&mut fields);
        let mut state = self.state();
        let spans: String = state
            .open
            .iter()
            .map(|i| state.spans[*i].as_str())
            .collect();
        state.lines.push(spans + &fields.0);
    }

    fn enter(&self, span: &Id) {
        self.state().open.push(index(span));
    }

    fn exit(&self, _: &Id) {
        self.state().open.pop();
    }
}

/// The current thread writes to `log` for as long as the returned value lives. Use this instead of
/// `set_default`, which loses events when tests run side by side.
///
/// While `tracing` knows a single subscriber, it asks the thread that comes first whether an event
/// is wanted and remembers the answer for the whole process. A test on another thread then switches
/// the event off. A second live subscriber makes it ask every time.
#[must_use]
pub fn listen<S>(log: &S) -> Listening
where
    S: Subscriber + Clone + Send + Sync + 'static,
{
    let second = Dispatch::new(log.clone());
    Listening {
        _guard: tracing::subscriber::set_default(log.clone()),
        _second: second,
    }
}

pub struct Listening {
    _guard: DefaultGuard,
    _second: Dispatch,
}
