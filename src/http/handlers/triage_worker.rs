use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::sse::{Event, EventStream};
use laravel::http::{Request, Response};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;

use crate::http::handlers::{
    app_error_response, json_ok, parse_json_value, parse_query_map, wants_ssr,
};
use crate::services::triage::TriageEngine;
use crate::services::triage::models::{LiveFeedQuery, QueueFilters};
use crate::views::triage_stats;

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

pub async fn overview(engine: Inject<Arc<TriageEngine>>) -> Response {
    json_ok(engine.get_overview().await)
}

pub async fn queue(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let compact = matches!(qmap.get("compact").map(String::as_str), Some("1" | "true"));
    let filters = QueueFilters {
        verdict: qmap.get("verdict").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    if compact {
        json_ok(engine.get_queue_snapshot_compact(filters).await)
    } else {
        json_ok(engine.get_queue_snapshot(filters).await)
    }
}

pub async fn stats(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let data = engine.get_triage_stats().await;
    if !wants_ssr(&request) {
        return json_ok(data);
    }
    let ssr = json!({
        "tenantRowsHtml": triage_stats::render_tenant_rows(&data.per_tenant),
        "topExcludedRowsHtml": triage_stats::render_top_excluded_rows(&data.top_excluded_rules),
    });
    let mut val = serde_json::to_value(&data).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ssr".into(), ssr);
    }
    json_ok(val)
}

pub async fn live(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let size = qmap.get("size").and_then(|s| s.parse::<usize>().ok());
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

pub async fn stream(engine: Inject<Arc<TriageEngine>>, request: Request) -> EventStream {
    let qmap = parse_query_map(&request);
    let scope = qmap
        .get("scope")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let compact = matches!(qmap.get("compact").map(String::as_str), Some("1" | "true"));
    let send_initial = !matches!(qmap.get("initial").map(String::as_str), Some("0" | "false"));

    let eng = Arc::clone(&*engine);
    let mut rx = eng.subscribe_sse();
    EventStream::channel(async move |sse| {
        if send_initial {
            if (scope.is_empty() || scope == "triage")
                && let Ok(state_json) = serde_json::to_string(&if compact {
                    eng.get_queue_snapshot_compact(QueueFilters::default()).await
                } else {
                    eng.get_queue_snapshot(QueueFilters::default()).await
                })
            {
                sse.send(Event::new("state", state_json)).await?;
            }
            if let Ok(worker_json) = serde_json::to_string(&eng.get_worker_status().await) {
                sse.send(Event::new("worker", worker_json)).await?;
            }
            if (scope.is_empty() || scope == "batch24h")
                && let Ok(b24_json) = serde_json::to_string(&if compact {
                    eng.get_batch24h_snapshot_compact(QueueFilters::default())
                        .await
                } else {
                    eng.get_batch24h_snapshot(QueueFilters::default()).await
                })
            {
                sse.send(Event::new("batch24h", b24_json)).await?;
            }
        }

        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if scope == "triage" && msg.event == "batch24h" {
                        continue;
                    }
                    if scope == "batch24h" && msg.event == "state" {
                        continue;
                    }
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
