//! The framework's two line formats, as its logging documentation describes
//! them.

use std::fmt::{self, Write as _};

use laravel::config::logging::LogFormat;
use laravel::context::{self, Context};
use scrubber::patterns::is_secret_field_name;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata};
use tracing_subscriber::field::{RecordFields, VisitOutput as _};
use tracing_subscriber::fmt::format::{DefaultVisitor, JsonVisitor, Writer};
use tracing_subscriber::fmt::time::{FormatTime as _, SystemTime};

/// A span that an event is in, with its fields.
pub(crate) struct Span {
    pub(crate) metadata: &'static Metadata<'static>,
    pub(crate) fields: Map<String, Value>,
}

/// Write `event` as one line. `metadata` is the event's own, also when it came
/// through the `log` crate.
pub(crate) fn format(
    format: LogFormat,
    event: &Event<'_>,
    metadata: &Metadata<'_>,
    spans: Vec<Span>,
) -> Result<String, fmt::Error> {
    let mut time = String::new();
    SystemTime.format_time(&mut Writer::new(&mut time))?;
    let context = Context::current()
        .map(|_| context::all())
        .unwrap_or_default();

    match format {
        LogFormat::Text => text(&time, event, metadata, &spans, &context),
        LogFormat::Json => Ok(json(time, event, metadata, spans, context)),
    }
}

/// `TIME LEVEL span{key=value}: target: message key=value`
fn text(
    time: &str,
    event: &Event<'_>,
    metadata: &Metadata<'_>,
    spans: &[Span],
    context: &Map<String, Value>,
) -> Result<String, fmt::Error> {
    let mut line = format!("{time} {:>5} ", metadata.level());
    for span in spans {
        line.push_str(span.metadata.name());
        if !span.fields.is_empty() {
            let fields: Vec<String> = span.fields.iter().map(pair).collect();
            write!(line, "{{{}}}", fields.join(" "))?;
        }
        line.push(':');
    }
    if !spans.is_empty() {
        line.push(' ');
    }
    write!(line, "{}: ", metadata.target())?;
    let mut visitor = TextFields(DefaultVisitor::new(Writer::new(&mut line), true));
    event.record(&mut visitor);
    visitor.0.finish()?;
    for value in context {
        write!(line, " {}", pair(value))?;
    }
    line.push('\n');
    Ok(line)
}

/// A display field can contain spaces, quotes, escapes or punctuation
/// that looks like code. Keep it one quoted value for the writer's scan.
/// Leave messages and ordinary words in the framework's text format.
struct TextFields<'a>(DefaultVisitor<'a>);

impl Visit for TextFields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.record_str(field, value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if is_secret_field_name(field.name()) {
            self.0.record_str(field, &value.to_string());
        } else {
            self.0.record_error(field, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0.record_debug(field, value);
            return;
        }
        let mut rendered = String::new();
        if write!(rendered, "{value:?}").is_err() {
            self.0.record_str(field, "[format error]");
            return;
        }
        if !is_secret_field_name(field.name()) {
            // The framework's own rule, so that every pair parses back.
            let structured = rendered.starts_with(['"', '[', '{']);
            let splits = |c: char| c.is_whitespace() || c == '=';
            if !structured && (rendered.is_empty() || rendered.contains(splits)) {
                self.0.record_str(field, &rendered);
            } else {
                self.0.record_debug(field, &format_args!("{rendered}"));
            }
            return;
        }
        // Debug strings already carry quotes. Re-escaping them would
        // hide a registered literal from the writer's escaped-form scan.
        if plain(&rendered)
            || (rendered.starts_with('"') && serde_json::from_str::<String>(&rendered).is_ok())
        {
            self.0.record_debug(field, &format_args!("{rendered}"));
        } else {
            self.0.record_str(field, &rendered);
        }
    }
}

fn plain(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `key=value`, with quotes around a string that could be read another way.
fn pair((key, value): (&String, &Value)) -> String {
    let unquoted = |text: &str| {
        !text.is_empty() && !text.contains(|c: char| c.is_whitespace() || "=\"{}".contains(c))
    };
    let quote_value = is_secret_field_name(key);
    let key = if unquoted(key) {
        key.clone()
    } else {
        Value::from(key.as_str()).to_string()
    };
    match value.as_str().filter(|text| {
        if quote_value {
            plain(text)
        } else {
            unquoted(text)
        }
    }) {
        Some(text) => format!("{key}={text}"),
        None => format!("{key}={value}"),
    }
}

/// `{"time":…,"level":…,"message":…,"target":…,"request":{…},"fields":{…},"context":{…}}`
fn json(
    time: String,
    event: &Event<'_>,
    metadata: &Metadata<'_>,
    spans: Vec<Span>,
    context: Map<String, Value>,
) -> String {
    let level = match *metadata.level() {
        Level::WARN => "warning".to_owned(),
        level => level.as_str().to_lowercase(),
    };
    let mut fields = event_fields(event);
    let message = fields.shift_remove("message").unwrap_or_else(|| "".into());

    let mut line = Map::new();
    line.insert("time".into(), time.into());
    line.insert("level".into(), level.into());
    line.insert("message".into(), message);
    line.insert("target".into(), metadata.target().into());
    if metadata.target() == "laravel::errors" {
        line.insert("error".into(), reported_error(&mut fields).into());
    }
    let mut others = Map::new();
    for span in spans {
        match work(span.metadata) {
            Some(work) => add_work(&mut line, work, span.fields),
            None => {
                others.insert(span.metadata.name().into(), span.fields.into());
            }
        }
    }
    line.insert("spans".into(), others.into());
    line.insert("fields".into(), fields.into());
    line.insert("context".into(), context.into());
    line.retain(|_, value| value.as_object().is_none_or(|object| !object.is_empty()));

    format!("{}\n", Value::Object(line))
}

/// The fields that an error report logs about the error itself. Its causes are
/// a list, written as JSON text.
fn reported_error(fields: &mut Map<String, Value>) -> Map<String, Value> {
    ["type", "location", "causes"]
        .into_iter()
        .filter_map(|key| {
            let value = fields.shift_remove(key)?;
            let list = value.as_str().filter(|_| key == "causes");
            let list = list.and_then(|text| serde_json::from_str(text).ok());
            Some((key.to_owned(), list.unwrap_or(value)))
        })
        .collect()
}

/// How a line shows one of the framework's units of work.
struct Work {
    object: &'static str,
    /// The field that becomes the object's `name`.
    name_field: &'static str,
}

/// What a workflow's fields start with in its spans, and not in its object.
const WORKFLOW_PREFIX: &str = "workflow.";

/// The framework's units of work, by their spans. A workflow's step is part of
/// the workflow's object.
fn work(metadata: &Metadata<'_>) -> Option<Work> {
    let (object, name_field) = match metadata.name() {
        name @ ("request" | "command" | "job" | "tick") => (name, name),
        "scheduled_task" => ("scheduled_task", "task"),
        "workflow" | "step" => ("workflow", "name"),
        _ => return None,
    };
    is_framework(metadata).then_some(Work { object, name_field })
}

fn add_work(line: &mut Map<String, Value>, work: Work, fields: Map<String, Value>) {
    let mut fields: Map<String, Value> = fields
        .into_iter()
        .map(|(key, value)| {
            let name = key.strip_prefix(WORKFLOW_PREFIX).unwrap_or(&key);
            (name.to_owned(), value)
        })
        .collect();

    let object = line.entry(work.object).or_insert_with(|| Map::new().into());
    if let Some(object) = object.as_object_mut() {
        if let Some(name) = fields.shift_remove(work.name_field) {
            object.insert("name".into(), name);
        }
        object.extend(fields);
    }
}

/// Whether a span is one of the framework's units of work, which a channel's
/// lines carry whatever the channel's level.
pub(crate) fn is_work(metadata: &Metadata<'_>) -> bool {
    work(metadata).is_some()
}

pub(crate) fn is_framework(metadata: &Metadata<'_>) -> bool {
    metadata.target().starts_with("laravel::")
}

/// A span's fields. The framework's own spans also hold OpenTelemetry
/// attributes, such as `otel.name` and `url.path`, which its lines leave out.
pub(crate) fn span_fields(
    metadata: &Metadata<'_>,
    record: impl RecordFields,
) -> Map<String, Value> {
    let mut json = String::new();
    let mut visitor = JsonVisitor::new(&mut json);
    record.record(&mut visitor);
    let mut fields: Map<String, Value> = visitor
        .finish()
        .ok()
        .and_then(|()| serde_json::from_str(&json).ok())
        .unwrap_or_default();
    fields.retain(|key, _| !is_source(key));
    if is_framework(metadata) {
        fields.retain(|key, _| !key.contains('.') || key.starts_with(WORKFLOW_PREFIX));
    }
    fields
}

/// An event's fields, in their order. Unlike a span's, its 128-bit integers are
/// numbers, as far as JSON has them.
fn event_fields(event: &Event<'_>) -> Map<String, Value> {
    let mut fields = EventFields(Map::new());
    event.record(&mut fields);
    fields.0
}

/// Whether a field holds the source of a line from the `log` crate, which
/// isn't part of what was logged.
fn is_source(key: &str) -> bool {
    key.starts_with("log.")
}

struct EventFields(Map<String, Value>);

impl EventFields {
    fn insert(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if !is_source(name) {
            let name = name.strip_prefix("r#").unwrap_or(name);
            self.0.insert(name.to_owned(), value);
        }
    }
}

impl Visit for EventFields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        let number = serde_json::to_value(value);
        self.insert(field, number.unwrap_or_else(|_| value.to_string().into()));
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        let number = serde_json::to_value(value);
        self.insert(field, number.unwrap_or_else(|_| value.to_string().into()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field, value.to_string().into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}").into());
    }
}
