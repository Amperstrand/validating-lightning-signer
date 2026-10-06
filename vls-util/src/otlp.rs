use super::{deployment_environment, otlp_endpoint, otlp_timeout};
use crate::GIT_DESC;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{ExporterBuildError, Protocol, SpanExporter, WithExportConfig};
use opentelemetry_sdk::{trace::SdkTracerProvider, Resource};
use opentelemetry_semantic_conventions::{
    attribute::DEPLOYMENT_NAME,
    resource::{SERVICE_NAME, SERVICE_VERSION},
    SCHEMA_URL,
};
use std::time::Duration;

/**
 * Create a Resource that captures information about the entity for which telemetry is recorded.
 */
pub fn resource() -> Resource {
    Resource::builder_empty()
        .with_schema_url(
            [
                KeyValue::new(SERVICE_NAME, env!("CARGO_PKG_NAME")),
                KeyValue::new(SERVICE_VERSION, GIT_DESC),
                KeyValue::new(DEPLOYMENT_NAME, deployment_environment()),
            ],
            SCHEMA_URL,
        )
        .build()
}

/** Initialize a tracer provider for OTLP with a batch span exporter.*/
pub fn new_tracer_provider() -> Result<SdkTracerProvider, ExporterBuildError> {
    let mut builder = SpanExporter::builder()
        .with_tonic()
        .with_timeout(Duration::from_secs(otlp_timeout()))
        .with_protocol(Protocol::Grpc);
    if let Some(endpoint) = otlp_endpoint() {
        builder = builder.with_endpoint(endpoint);
    }
    let span_exporter = builder.build()?;

    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource())
        .build())
}

#[cfg(test)]
mod tests {
    use opentelemetry::{
        global::ObjectSafeSpan,
        trace::{SpanBuilder, Tracer, TracerProvider as _},
    };

    #[tokio::test(flavor = "multi_thread")]
    async fn test_new_tracer() {
        let tracer_provider = super::new_tracer_provider().unwrap();
        let mut _span = tracer_provider.tracer("test-tracer").build(SpanBuilder::default());
        tracing::info!("tracer test");
        _span.end();
    }
}
