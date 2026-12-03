use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::sse::{Event, EventStream};
use laravel::http::{Request, Response};
use tokio::sync::broadcast::error::RecvError;

use crate::http::handlers::{app_error_response, json_ok, parse_json_value, parse_query_map};
use crate::services::triage::TriageEngine;
use crate::services::triage::models::{LiveFeedQuery, QueueFilters};

pub async fn worker_control(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.control_worker(body).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn queue(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let filters = QueueFilters {
        verdict: qmap.get("verdict").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    json_ok(engine.get_queue_snapshot(filters).await)
}

pub async fn stats(engine: Inject<Arc<TriageEngine>>) -> Response {
    json_ok(engine.get_triage_stats().await)
}

pub async fn live(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let size = qmap
        .get("size")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(500);
    let query = LiveFeedQuery {
        range: qmap.get("range").cloned().unwrap_or_default(),
        scope: qmap
            .get("scope")
            .cloned()
            .unwrap_or_else(|| "watermark".into()),
        from: qmap.get("from").cloned().unwrap_or_default(),
        to: qmap.get("to").cloned().unwrap_or_default(),
        size,
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        status: qmap.get("status").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    match engine.get_live_feed(query).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn stream(engine: Inject<Arc<TriageEngine>>) -> EventStream {
    let eng = Arc::clone(&*engine);
    let mut rx = eng.subscribe_sse();
    EventStream::channel(async move |sse| {
        if let Ok(state_json) =
            serde_json::to_string(&eng.get_queue_snapshot(QueueFilters::default()).await)
        {
            sse.send(Event::new("state", state_json)).await?;
        }
        if let Ok(worker_json) = serde_json::to_string(&eng.get_worker_status().await) {
            sse.send(Event::new("worker", worker_json)).await?;
        }
        if let Ok(b24_json) =
            serde_json::to_string(&eng.get_batch24h_snapshot(QueueFilters::default()).await)
        {
            sse.send(Event::new("batch24h", b24_json)).await?;
        }

        loop {
            match rx.recv().await {
                Ok(msg) => {
                    sse.send(Event::new(msg.event, msg.data)).await?;
                }
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            }
        }
        Ok(())
    })
    .without_end_event()
}
