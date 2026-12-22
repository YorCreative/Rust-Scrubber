//! The `tracing` layer that writes one channel.

use laravel::config::logging::{LogChannel, LogFormat, Logging};
use serde_json::{Map, Value};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_log::NormalizeEvent as _;
use tracing_subscriber::filter::{FilterExt as _, filter_fn};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::line::{self, Span, is_framework, is_work, span_fields};
use crate::writer::Writer;

/// The layer for `channel`, with the same level and spans as the framework's.
pub(crate) fn channel(
    channel: &LogChannel,
    logging: &Logging,
    writer: Writer,
) -> impl Layer<Registry> + Send + Sync + use<> {
    let level = channel.level.as_ref().unwrap_or(&logging.level);
    let filter = EnvFilter::new(level.as_str())
        .or(
            filter_fn(|metadata| metadata.is_span() && is_work(metadata))
                .with_max_level_hint(LevelFilter::INFO),
        )
        .and(
            filter_fn(|metadata| {
                !metadata.is_span() || !is_framework(metadata) || is_work(metadata)
            })
            .with_max_level_hint(LevelFilter::TRACE),
        );

    ChannelLayer {
        format: channel.format.unwrap_or(logging.format),
        writer,
    }
    .with_filter(filter)
}

struct ChannelLayer {
    format: LogFormat,
    writer: Writer,
}

/// A span's fields, kept with the span. The channels share them.
struct Fields(Map<String, Value>);

impl<S> Layer<S> for ChannelLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attributes: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let fields = span_fields(span.metadata(), attributes);
            span.extensions_mut().replace(Fields(fields));
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            let added = span_fields(span.metadata(), values);
            if let Some(fields) = span.extensions_mut().get_mut::<Fields>() {
                fields.0.extend(added);
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let spans = ctx
            .event_scope(event)
            .into_iter()
            .flat_map(|scope| scope.from_root())
            .map(|span| Span {
                metadata: span.metadata(),
                fields: span
                    .extensions()
                    .get::<Fields>()
                    .map(|fields| fields.0.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let normalized = event.normalized_metadata();
        let metadata = normalized.as_ref().unwrap_or_else(|| event.metadata());

        // There is nowhere to report a line that can't be written.
        if let Ok(line) = line::format(self.format, event, metadata, spans) {
            let _ = self.writer.write(metadata, &line);
        }
    }
}
