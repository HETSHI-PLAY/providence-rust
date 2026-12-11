use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::LazyLock;
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::services::exclusions::{
    VALID_EXCLUSION_MODES, VALID_EXCLUSION_TARGETS, derive_exclusion_rules_from_alerts,
    exclusion_dedup_key, extract_filename_candidates, extract_http_status, extract_path_candidates,
    extract_referer, extract_src_ip, extract_user_agent, is_overly_broad_path_pattern, json_str,
    normalize_path, normalize_tenant_scope, sanitize_exclusion_rule_value,
};
use crate::services::triage::models::{
    AiTriageItem, AlertWrapper, AppError, CandidateBucket, DEFAULT_SYSTEM_PROMPT, ExclusionRule,
    IpIntelSummary, OllamaConfig, VALID_VERDICTS, now_ms,
};
use crate::services::wazuh_client::request_json;

static RE_THINK_TAG: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"<think>[\s\S]*?</think>")
        .case_insensitive(true)
        .build()
        .unwrap()
});

static RE_FENCED_JSON: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"```(?:json)?\s*([\s\S]*?)```")
        .case_insensitive(true)
        .build()
        .unwrap()
});

pub fn triage_response_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "results": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "candidate_id": { "type": "string" },
                        "verdict": { "type": "string", "enum": VALID_VERDICTS },
                        "group_key": { "type": "string" },
                        "incident_title": { "type": "string" },
                        "ai_reasoning": { "type": "string" }
                    },
                    "required": ["candidate_id", "verdict", "group_key", "incident_title", "ai_reasoning"],
                    "additionalProperties": false
                }
            }
        },
        "required": ["results"],
        "additionalProperties": false
    })
}

pub fn exclusion_suggest_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "reasoning": { "type": "string" },
            "rules": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "tenant": { "type": "string" },
                        "target": { "type": "string", "enum": VALID_EXCLUSION_TARGETS },
                        "mode": { "type": "string", "enum": VALID_EXCLUSION_MODES },
                        "pattern": { "type": "string" },
                        "ruleIds": { "type": "array", "items": { "type": "string" } },
                        "httpStatuses": { "type": "array", "items": { "type": "string" } },
                        "srcIps": { "type": "array", "items": { "type": "string" } },
                        "userAgent": { "type": "string" },
                        "referer": { "type": "string" },
                        "note": { "type": "string" }
                    },
                    "required": ["target", "mode", "pattern", "note"],
                    "additionalProperties": false
                }
            }
        },
        "required": ["reasoning", "rules"],
        "additionalProperties": false
    })
}

pub fn severity_label(level: i64) -> &'static str {
    if level >= 15 {
        "Critical"
    } else if level >= 12 {
        "High"
    } else if level >= 7 {
        "Medium"
    } else {
        "Low"
    }
}

pub fn strip_think_tags(raw_text: &str) -> String {
    RE_THINK_TAG.replace_all(raw_text, "").trim().to_owned()
}

pub fn parse_json_from_ai_text(raw_text: &str) -> Option<Value> {
    let s = strip_think_tags(raw_text);
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(&s) {
        return Some(v);
    }
    if let Some(cap) = RE_FENCED_JSON.captures(&s)
        && let Some(m) = cap.get(1)
        && let Ok(v) = serde_json::from_str::<Value>(m.as_str().trim())
    {
        return Some(v);
    }
    if let (Some(start_obj), Some(end_obj)) = (s.find('{'), s.rfind('}'))
        && end_obj > start_obj
        && let Ok(v) = serde_json::from_str::<Value>(&s[start_obj..=end_obj])
    {
        return Some(v);
    }
    if let (Some(start_arr), Some(end_arr)) = (s.find('['), s.rfind(']'))
        && end_arr > start_arr
        && let Ok(v) = serde_json::from_str::<Value>(&s[start_arr..=end_arr])
    {
        return Some(v);
    }
    None
}

pub fn extract_triage_results_list(raw_text: &str) -> Option<Vec<AiTriageItem>> {
    let s = strip_think_tags(raw_text);
    if s.is_empty() {
        return None;
    }
    if let Some(parsed) = parse_json_from_ai_text(&s) {
        if let Value::Array(arr) = parsed {
            let items: Vec<AiTriageItem> = arr
                .into_iter()
                .filter_map(|v| serde_json::from_value(v).ok())
                .collect();
            if !items.is_empty() || s.trim() == "[]" {
                return Some(items);
            }
        } else if let Some(arr) = parsed.get("results").and_then(Value::as_array) {
            let items: Vec<AiTriageItem> = arr
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect();
            return Some(items);
        } else if let Some(arr) = parsed.get("groups").and_then(Value::as_array) {
            let items: Vec<AiTriageItem> = arr
                .iter()
                .filter_map(|v| serde_json::from_value(v.clone()).ok())
                .collect();
            return Some(items);
        } else if parsed.is_object()
            && parsed.get("candidate_id").is_some()
            && let Ok(item) = serde_json::from_value::<AiTriageItem>(parsed)
        {
            return Some(vec![item]);
        }
    }

    // Salvage complete result objects from truncated JSON output
    let mut salvaged = Vec::new();
    let mut brace_stack: Vec<usize> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
        } else if ch == '{' {
            brace_stack.push(i);
        } else if ch == '}'
            && let Some(start) = brace_stack.pop()
        {
            let slice = &s[start..=i];
            if slice.contains("\"candidate_id\"")
                && let Ok(val) = serde_json::from_str::<Value>(slice)
                && val.is_object()
                && val.get("candidate_id").is_some()
                && !val.get("results").is_some_and(Value::is_array)
                && let Ok(item) = serde_json::from_value::<AiTriageItem>(val)
            {
                salvaged.push(item);
            }
        }
    }
    if salvaged.is_empty() {
        None
    } else {
        Some(salvaged)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestOllamaResult {
    pub ok: bool,
    pub latency_ms: i64,
    pub models: Vec<String>,
    pub model_available: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiSuggestExclusionsResult {
    pub ok: bool,
    pub tenant: String,
    pub reasoning: String,
    pub rules: Vec<ExclusionRule>,
}

#[derive(Debug, Clone)]
pub struct OllamaBatchError {
    pub message: String,
    pub status: u16,
    pub is_ai_format_error: bool,
}

impl OllamaBatchError {
    fn new(message: impl Into<String>, status: u16, is_ai_format_error: bool) -> Self {
        Self {
            message: message.into(),
            status,
            is_ai_format_error,
        }
    }

    fn is_transient(&self) -> bool {
        if matches!(self.status, 429 | 500 | 502 | 503 | 504) {
            return true;
        }
        let msg = self.message.to_ascii_lowercase();
        msg.contains("timeout")
            || msg.contains("etimedout")
            || msg.contains("econnreset")
            || msg.contains("socket hang up")
            || msg.contains("econnrefused")
            || msg.contains("gagal menghubungi")
    }

    pub fn is_vm_crash_or_unreachable(&self) -> bool {
        if matches!(self.status, 503 | 504) {
            return true;
        }
        let msg = self.message.to_ascii_lowercase();
        msg.contains("gagal menghubungi")
            || msg.contains("gagal membaca respons http")
            || msg.contains("connection refused")
            || msg.contains("connection reset")
            || msg.contains("broken pipe")
            || msg.contains("unexpected eof")
            || msg.contains("timeout")
            || msg.contains("timed out")
            || msg.contains("out of memory")
            || msg.contains("cuda")
            || msg.contains("oom")
            || msg.contains("runner process has terminated")
            || msg.contains("model runner")
            || msg.contains("service unavailable")
    }
}

#[derive(Debug, Clone, Default)]
pub struct OllamaBatchOutcome {
    pub results: HashMap<String, AiTriageItem>,
    pub vm_tripped: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct MicroBatchOptions {
    pub depth: usize,
    pub max_prompt_ips: usize,
}

#[derive(Debug, Default)]
pub struct OllamaClient {
    lock: Mutex<()>,
}

impl OllamaClient {
    pub fn new() -> Self {
        Self {
            lock: Mutex::new(()),
        }
    }

    pub async fn test_connection(&self, o: &OllamaConfig) -> Result<TestOllamaResult, AppError> {
        let clean_base = o.base_url.trim().trim_end_matches('/');
        if clean_base.is_empty() {
            return Err(AppError::bad_request("Ollama Base URL wajib diisi."));
        }
        let started = now_ms();
        let (_, resp_json, _) = request_json(
            &format!("{clean_base}/api/tags"),
            reqwest::Method::GET,
            None,
            false,
            10_000,
            None,
        )
        .await?;

        let models: Vec<String> = resp_json
            .as_ref()
            .and_then(|j| j.get("models"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        m.get("name")
                            .and_then(Value::as_str)
                            .or_else(|| m.get("model").and_then(Value::as_str))
                            .map(ToOwned::to_owned)
                    })
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let target = o.model.trim();
        let model_available = !target.is_empty()
            && models
                .iter()
                .any(|m| m == target || m.starts_with(target));

        Ok(TestOllamaResult {
            ok: true,
            latency_ms: (now_ms() - started).max(0),
            models,
            model_available,
        })
    }

    pub async fn embed_texts(
        &self,
        base_url: &str,
        model: &str,
        inputs: &[String],
        timeout_sec: u64,
    ) -> Result<Vec<Vec<f32>>, String> {
        const EMBED_CHUNK_SIZE: usize = 32;
        let clean_base = base_url.trim().trim_end_matches('/');
        let clean_model = model.trim();
        if clean_base.is_empty() || clean_model.is_empty() || inputs.is_empty() {
            return Err("Ollama embed base URL atau model kosong".into());
        }

        let parse_vec = |v: &Value| -> Option<Vec<f32>> {
            v.as_array().map(|nums| {
                nums.iter()
                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                    .collect::<Vec<f32>>()
            })
        };

        let mut all_out = Vec::with_capacity(inputs.len());
        for chunk in inputs.chunks(EMBED_CHUNK_SIZE) {
            let body = json!({
                "model": clean_model,
                "input": chunk,
                // Immediately unload embedding model from A30 VRAM before chat model loads.
                "keep_alive": 0,
            });
            let (status, resp_json, raw_text) = {
                let _guard = self.lock.lock().await;
                request_json(
                    &format!("{clean_base}/api/embed"),
                    reqwest::Method::POST,
                    None,
                    false,
                    timeout_sec.clamp(5, 120) * 1000,
                    Some(&body),
                )
                .await
            }
            .map_err(|err| err.message)?;

            if status >= 400 {
                return Err(format!(
                    "Ollama /api/embed HTTP {status}: {}",
                    raw_text.chars().take(180).collect::<String>()
                ));
            }
            let doc = resp_json.ok_or_else(|| "Respons /api/embed bukan JSON valid".to_owned())?;
            let arr = doc
                .get("embeddings")
                .and_then(Value::as_array)
                .or_else(|| doc.get("embedding").and_then(Value::as_array))
                .ok_or_else(|| {
                    "Field embeddings tidak ditemukan di respons /api/embed".to_owned()
                })?;

            let mut out = Vec::with_capacity(chunk.len());
            if arr.first().is_some_and(Value::is_array) {
                for item in arr {
                    out.push(parse_vec(item).unwrap_or_default());
                }
            } else if chunk.len() == 1 {
                out.push(
                    arr.iter()
                        .filter_map(|x| x.as_f64().map(|f| f as f32))
                        .collect(),
                );
            }

            if out.len() != chunk.len() {
                return Err(format!(
                    "Jumlah embedding ({}) tidak sama dengan input ({})",
                    out.len(),
                    chunk.len()
                ));
            }
            all_out.extend(out);
        }

        Ok(all_out)
    }

    async fn call_single_batch(
        &self,
        o: &OllamaConfig,
        tenant: &str,
        candidates: &[CandidateBucket],
        existing_group_keys: &[String],
        use_json_mode: bool,
        max_prompt_ips: usize,
    ) -> Result<HashMap<String, AiTriageItem>, OllamaBatchError> {
        let base_url = o.base_url.trim().trim_end_matches('/');
        if base_url.is_empty() {
            return Err(OllamaBatchError::new("Ollama Base URL kosong", 400, false));
        }

        let ip_limit = max_prompt_ips.clamp(1, 15);
        let has_any_ip_intel = candidates.iter().any(|c| !c.ip_intel.is_empty());
        let has_any_pre_score = candidates
            .iter()
            .any(|c| c.pre_score.is_some() || !c.score_signals.is_empty());
        let has_any_lane = candidates.iter().any(|c| c.lane.is_some());
        let sample_limit = if candidates.len() > 4 { 3 } else { 5 };
        let mut short_to_real = HashMap::new();
        let summary_candidates: Vec<Value> = candidates
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let short_id = format!("c{}", idx + 1);
                short_to_real.insert(short_id.to_ascii_lowercase(), c.candidate_id.clone());
                short_to_real.insert((idx + 1).to_string(), c.candidate_id.clone());
                short_to_real.insert(c.candidate_id.to_ascii_lowercase(), c.candidate_id.clone());
                let capped_samples: Vec<Value> = c
                    .samples
                    .iter()
                    .take(sample_limit)
                    .map(|s| {
                        let mut cloned = s.clone();
                        if cloned.full_log.chars().count() > 240 {
                            cloned.full_log = cloned.full_log.chars().take(240).collect();
                        }
                        serde_json::to_value(cloned).unwrap_or(Value::Null)
                    })
                    .collect();
                let mut item = json!({
                    "candidate_id": short_id,
                    "tenant": tenant,
                    "rule_id": c.rule_id,
                    "rule_level": c.max_rule_level,
                    "severity_label": severity_label(c.max_rule_level),
                    "rule_description": c.rule_desc,
                    "mitre": c.mitre,
                    "agent_names": c.agents.iter().map(|a| a.name.clone()).take(8).collect::<Vec<_>>(),
                    "source_ip_count": c.source_ips.len(),
                    "source_ips": c.source_ips.iter().take(5).cloned().collect::<Vec<_>>(),
                    "http_statuses": c.http_statuses,
                    "normalized_path": c.normalized_path,
                    "alert_count": c.alerts.len(),
                    "samples": capped_samples,
                });
                if let Some(obj) = item.as_object_mut() {
                    if !c.rule_groups.is_empty() {
                        obj.insert("rule_groups".into(), json!(c.rule_groups));
                    }
                    if !c.decoders.is_empty() {
                        obj.insert("decoder".into(), json!(c.decoders));
                    }
                    if !c.locations.is_empty() {
                        obj.insert("location".into(), json!(c.locations));
                    }
                    if let Some(ref fs) = c.first_seen {
                        obj.insert("first_seen".into(), Value::String(fs.clone()));
                    }
                    if let Some(ref ls) = c.last_seen {
                        obj.insert("last_seen".into(), Value::String(ls.clone()));
                    }
                    if !c.response_bytes.is_empty() {
                        obj.insert("response_bytes".into(), json!(c.response_bytes));
                    }
                }
                if !c.ip_intel.is_empty()
                    && let Some(obj) = item.as_object_mut()
                {
                    let intel_arr: Vec<Value> = c
                        .ip_intel
                        .iter()
                        .take(ip_limit)
                        .map(IpIntelSummary::to_prompt_json)
                        .collect();
                    obj.insert("ip_intel".into(), Value::Array(intel_arr));
                }
                if (c.pre_score.is_some() || !c.score_signals.is_empty())
                    && let Some(obj) = item.as_object_mut()
                {
                    if let Some(ps) = c.pre_score {
                        obj.insert("pre_score".into(), json!(ps));
                    }
                    if !c.score_signals.is_empty() {
                        obj.insert("score_signals".into(), json!(c.score_signals));
                    }
                }
                if let Some(ref lane) = c.lane
                    && let Some(obj) = item.as_object_mut()
                {
                    let jalur_num: Value = match lane.as_str() {
                        "lane_1" => json!(1),
                        "lane_2" => json!(2),
                        "lane_3" => json!(3),
                        "lane_4" => json!(4),
                        _ => json!(lane),
                    };
                    obj.insert("jalur".into(), jalur_num);
                    if let Some(ref lgk) = c.lane_group_key {
                        obj.insert("grup_id".into(), Value::String(lgk.clone()));
                    }
                    if !c.rule_counts.is_empty() {
                        obj.insert("rule_counts".into(), json!(c.rule_counts));
                    }
                    if !c.unique_values.is_empty() {
                        obj.insert("unique_values".into(), json!(c.unique_values));
                    }
                    if !c.dpkg_same_hour.is_empty() {
                        let dpkg_cap: Vec<String> =
                            c.dpkg_same_hour.iter().take(15).cloned().collect();
                        obj.insert("dpkg_jam_yang_sama".into(), json!(dpkg_cap));
                    }
                    if c.ip_also_in_lane4 {
                        obj.insert("ip_juga_di_jalur_4".into(), Value::Bool(true));
                    }
                    if c.misp_match {
                        obj.insert("misp_match".into(), Value::Bool(true));
                        if !c.misp_details.is_empty() {
                            obj.insert("misp_details".into(), json!(c.misp_details));
                        }
                    }
                }
                item
            })
            .collect();

        let mut prompt_lines = vec![
            format!(
                "Tenant target: \"{tenant}\". Semua kandidat di bawah HANYA milik tenant \"{tenant}\"."
            ),
            "Skala Severity Wazuh (WAJIB): Level 0-6 = Low, Level 7-11 = Medium (contoh: rule level 10 adalah Medium, BUKAN Critical/High), Level 12-14 = High, Level 15+ = Critical.".to_owned(),
            "Tugas Utama (Triage + Korelasi Insiden): Klasifikasikan tiap candidate_id (TRUE_POSITIVE | NEEDS_REVIEW | FALSE_POSITIVE) dan KORELASIKAN beberapa kandidat yang berasal dari SATU kejadian yang sama ke `group_key` yang IDENTIK — bukan sekadar menyamakan `rule_id`.".to_owned(),
            "Contoh Korelasi: (1) Alert `agent_flooding` seperti Rule 202 (queue 90%) dan Rule 203 (queue overflow) pada host/agent yang sama dalam rentang waktu berdekatan HARUS memakai `group_key` yang sama dengan verdict `NEEDS_REVIEW`; (2) Tahapan probing/scan -> exploit -> brute-force dari IP/kampanye yang sama lintas agent juga memakai 1 `group_key`; (3) Pisahkan `group_key` trafik legit vs serangan meski `rule_id` sama; (4) Cek `response_bytes` untuk HTTP 500/503.".to_owned(),
            "Pertahankan nilai candidate_id persis seperti di input (c1, c2, dst). Buat ai_reasoning ringkas (1-2 kalimat dengan bukti log nyata: IP/host/path/status/bytes/rule_groups) dan pastikan JSON tertutup lengkap.".to_owned(),
            "Format JSON WAJIB:".to_owned(),
            "{\"results\":[{\"candidate_id\":\"c1\",\"verdict\":\"TRUE_POSITIVE|NEEDS_REVIEW|FALSE_POSITIVE\",\"group_key\":\"slug-singkat\",\"incident_title\":\"Judul insiden ringkas\",\"ai_reasoning\":\"Alasan teknis singkat\"}]}".to_owned(),
        ];
        if has_any_ip_intel {
            prompt_lines.push(
                "Konteks `ip_intel` lokal tersedia: pertimbangkan `verdict`, `score`, `abuse_score`, `vt_malicious`, `isp`/`asn`, `critical_outcome` (success/allowed), `subnet24`, `related_ips_count`, dan `target_hosts_count`. Satukan kampanye dari `subnet24`/ASN yang sama dalam satu `group_key` dan sebutkan bukti intel IP secara singkat di `ai_reasoning`.".to_owned(),
            );
        }
        if has_any_pre_score {
            prompt_lines.push(
                "Konteks `pre_score` dan `score_signals` tersedia: jika ada sinyal `ioc_match` (kecocokan MISP atau IP Intel Malicious), anggap sebagai indikator ancaman kuat kecuali jelas terbukti trafik sistem sah, dan cantumkan IOC pemicu di `ai_reasoning`.".to_owned(),
            );
        }
        if has_any_lane {
            prompt_lines.push(
                "Konteks routing jalur tersedia: (1) Jalur 1 (`jalur: 1`, Level >= 12) adalah prioritas tinggi — selalu kandidat laporan, berikan konteks ancaman & dampak yang jelas di `incident_title` dan `ai_reasoning`; (2) Jalur 2 dengan `ip_juga_di_jalur_4: true` menandakan IP tersebut juga memicu sinyal serangan Jalur 4 dalam 24 jam — gunakan sebagai konteks korelasi; (3) Jalur 3 menyertakan `dpkg_jam_yang_sama` — bandingkan file yang berubah (`unique_values`) terhadap paket `dpkg` yang diinstal/di-upgrade di jam yang sama pada host tersebut untuk menilai apakah perubahan file berasal dari pembaruan paket yang sah atau perubahan mencurigakan.".to_owned(),
            );
        }
        if !existing_group_keys.is_empty() {
            let keys_json = serde_json::to_string(
                &existing_group_keys.iter().take(20).cloned().collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".into());
            prompt_lines.push(format!(
                "Grup aktif yang sudah ada pada tenant ini (gunakan group_key yang sama jika insiden berlanjut): {keys_json}"
            ));
        }
        prompt_lines.push(String::new());
        prompt_lines.push("Kandidat batch:".to_owned());
        prompt_lines.push(serde_json::to_string(&summary_candidates).unwrap_or_else(|_| "[]".into()));
        let user_prompt = prompt_lines.join("\n");

        let format_val = if use_json_mode || !o.use_json_schema {
            Value::String("json".into())
        } else {
            triage_response_schema()
        };
        let keep_alive = if o.keep_alive.trim().is_empty() {
            "2m"
        } else {
            o.keep_alive.trim()
        };
        let sys_prompt = if o.system_prompt.trim().is_empty() {
            DEFAULT_SYSTEM_PROMPT
        } else {
            o.system_prompt.as_str()
        };

        let body = json!({
            "model": o.model,
            "stream": false,
            "think": o.think,
            "keep_alive": keep_alive,
            "format": format_val,
            "options": {
                "temperature": o.temperature,
                "num_ctx": o.num_ctx,
                "num_predict": o.num_predict,
                "top_p": o.top_p,
                "top_k": o.top_k,
                "repeat_penalty": o.repeat_penalty,
            },
            "messages": [
                { "role": "system", "content": sys_prompt },
                { "role": "user", "content": user_prompt },
            ]
        });

        let timeout_ms = o.timeout_sec.max(15) * 1000;
        let res = {
            let _guard = self.lock.lock().await;
            request_json(
                &format!("{base_url}/api/chat"),
                reqwest::Method::POST,
                None,
                false,
                timeout_ms,
                Some(&body),
            )
            .await
        };

        let (_, resp_json, _) = res.map_err(|e| OllamaBatchError::new(e.message, e.status, false))?;

        let content = resp_json
            .as_ref()
            .and_then(|j| {
                j.get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_str)
                    .or_else(|| j.get("response").and_then(Value::as_str))
            })
            .unwrap_or("")
            .trim()
            .to_owned();
        let thinking = resp_json
            .as_ref()
            .and_then(|j| j.get("message"))
            .and_then(|m| m.get("thinking"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();

        let mut list = extract_triage_results_list(&content);
        if list.is_none() && !thinking.is_empty() {
            list = extract_triage_results_list(&thinking);
        }

        let Some(items) = list else {
            let reason = resp_json
                .as_ref()
                .and_then(|j| j.get("done_reason").and_then(Value::as_str))
                .unwrap_or(if content.is_empty() { "empty" } else { "malformed" });
            return Err(OllamaBatchError::new(
                format!(
                    "Respons Ollama bukan JSON array/results valid ({reason}, len={})",
                    content.len()
                ),
                200,
                true,
            ));
        };

        let mut by_cid = HashMap::new();
        for mut item in items {
            let raw_cid = item
                .candidate_id
                .as_deref()
                .or(item.id.as_deref())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if let Some(real_cid) = short_to_real.get(&raw_cid) {
                item.candidate_id = Some(real_cid.clone());
                by_cid.insert(real_cid.clone(), item);
            }
        }

        if by_cid.is_empty() && candidates.len() == 1 {
            // Re-try positional match only if lengths matched when parsing full array
        }

        if by_cid.is_empty() {
            // Check positional fallback if extract_triage_results_list matched candidate count
            if let Some(items_pos) = extract_triage_results_list(&content)
                && items_pos.len() == candidates.len()
            {
                for (cand, mut item) in candidates.iter().zip(items_pos) {
                    item.candidate_id = Some(cand.candidate_id.clone());
                    by_cid.insert(cand.candidate_id.clone(), item);
                }
            }
        }

        if by_cid.is_empty() {
            return Err(OllamaBatchError::new(
                "Respons Ollama tidak memuat candidate_id valid",
                200,
                true,
            ));
        }

        Ok(by_cid)
    }

    pub fn run_micro_batch<'a>(
        &'a self,
        o: &'a OllamaConfig,
        tenant: &'a str,
        candidates: &'a [CandidateBucket],
        existing_group_keys: &'a [String],
        chunk_errors: &'a mut HashMap<String, String>,
        opts: MicroBatchOptions,
    ) -> Pin<Box<dyn Future<Output = OllamaBatchOutcome> + Send + 'a>> {
        Box::pin(async move {
            let depth = opts.depth;
            let next_opts = MicroBatchOptions {
                depth: depth + 1,
                max_prompt_ips: opts.max_prompt_ips,
            };
            let record_err = |list: &[CandidateBucket], err_msg: &str, errs: &mut HashMap<String, String>| {
                for c in list {
                    errs.insert(c.candidate_id.clone(), err_msg.to_owned());
                }
            };

            let res = self
                .call_single_batch(
                    o,
                    tenant,
                    candidates,
                    existing_group_keys,
                    depth > 0,
                    opts.max_prompt_ips,
                )
                .await;

            match res {
                Ok(mut by_cid) => {
                    let mut tripped = None;
                    let missing: Vec<CandidateBucket> = candidates
                        .iter()
                        .filter(|c| !by_cid.contains_key(&c.candidate_id))
                        .cloned()
                        .collect();
                    if !missing.is_empty() && missing.len() < candidates.len() {
                        let recovered = self
                            .run_micro_batch(
                                o,
                                tenant,
                                &missing,
                                existing_group_keys,
                                chunk_errors,
                                next_opts,
                            )
                            .await;
                        for (k, v) in recovered.results {
                            by_cid.insert(k, v);
                        }
                        tripped = recovered.vm_tripped;
                    }
                    OllamaBatchOutcome {
                        results: by_cid,
                        vm_tripped: tripped,
                    }
                }
                Err(mut err) => {
                    if depth == 0 && (err.is_transient() || (err.is_ai_format_error && o.use_json_schema)) {
                        if err.is_transient() {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        match self
                            .call_single_batch(
                                o,
                                tenant,
                                candidates,
                                existing_group_keys,
                                err.is_ai_format_error || candidates.len() == 1,
                                opts.max_prompt_ips,
                            )
                            .await
                        {
                            Ok(mut retry_map) => {
                                let mut tripped = None;
                                let missing: Vec<CandidateBucket> = candidates
                                    .iter()
                                    .filter(|c| !retry_map.contains_key(&c.candidate_id))
                                    .cloned()
                                    .collect();
                                if !missing.is_empty() && missing.len() < candidates.len() {
                                    let recovered = self
                                        .run_micro_batch(
                                            o,
                                            tenant,
                                            &missing,
                                            existing_group_keys,
                                            chunk_errors,
                                            next_opts,
                                        )
                                        .await;
                                    for (k, v) in recovered.results {
                                        retry_map.insert(k, v);
                                    }
                                    tripped = recovered.vm_tripped;
                                }
                                return OllamaBatchOutcome {
                                    results: retry_map,
                                    vm_tripped: tripped,
                                };
                            }
                            Err(retry_err) => {
                                err = retry_err;
                            }
                        }
                    }

                    if err.is_vm_crash_or_unreachable() {
                        record_err(candidates, &err.message, chunk_errors);
                        return OllamaBatchOutcome {
                            results: HashMap::new(),
                            vm_tripped: Some(err.message),
                        };
                    }

                    if candidates.len() > 1
                        && depth < 2
                        && (err.is_ai_format_error || err.is_transient())
                    {
                        let mid = candidates.len().div_ceil(2);
                        let (left_cands, right_cands) = candidates.split_at(mid);
                        let mut left = self
                            .run_micro_batch(
                                o,
                                tenant,
                                left_cands,
                                existing_group_keys,
                                chunk_errors,
                                next_opts,
                            )
                            .await;
                        if let Some(ref vm_err) = left.vm_tripped {
                            record_err(right_cands, vm_err, chunk_errors);
                            return left;
                        }
                        let right = self
                            .run_micro_batch(
                                o,
                                tenant,
                                right_cands,
                                existing_group_keys,
                                chunk_errors,
                                next_opts,
                            )
                            .await;
                        for (k, v) in right.results {
                            left.results.insert(k, v);
                        }
                        if left.vm_tripped.is_none() {
                            left.vm_tripped = right.vm_tripped;
                        }
                        return left;
                    }

                    record_err(candidates, &err.message, chunk_errors);
                    OllamaBatchOutcome {
                        results: HashMap::new(),
                        vm_tripped: None,
                    }
                }
            }
        })
    }

    pub async fn ai_suggest_exclusions<F>(
        &self,
        o: &OllamaConfig,
        alerts: &[AlertWrapper],
        tenant: &str,
        fallback_title: &str,
        ip_intel: &HashMap<String, IpIntelSummary>,
        resolve_alert_tenant: F,
    ) -> Result<AiSuggestExclusionsResult, AppError>
    where
        F: Fn(&Value) -> String,
    {
        let base_url = o.base_url.trim().trim_end_matches('/');
        if base_url.is_empty() {
            return Err(AppError::bad_request("Ollama Base URL belum dikonfigurasi."));
        }

        let mut seen_sample = HashSet::new();
        let mut compact_samples = Vec::new();
        let mut sample_intel_list = Vec::new();
        let mut seen_intel_ips = HashSet::new();
        for al in alerts {
            let raw = &al.raw_wazuh_alert;
            let sample_tenant = if !tenant.is_empty() {
                tenant.to_owned()
            } else {
                normalize_tenant_scope(&resolve_alert_tenant(raw))
            };
            let path = extract_path_candidates(raw).into_iter().next().unwrap_or_default();
            let filename = extract_filename_candidates(raw).into_iter().next().unwrap_or_default();
            let rule_id = json_str(raw, &["rule", "id"]).unwrap_or("").to_owned();
            let rule_desc = json_str(raw, &["rule", "description"]).unwrap_or("").to_owned();
            let http_status = extract_http_status(raw);
            let agent_name = json_str(raw, &["agent", "name"]).unwrap_or("").to_owned();
            let src_ip = extract_src_ip(raw);
            if !src_ip.is_empty()
                && seen_intel_ips.insert(src_ip.clone())
                && let Some(intel) = ip_intel.get(&src_ip)
            {
                sample_intel_list.push(intel.to_prompt_json());
            }
            let ua: String = extract_user_agent(raw).chars().take(100).collect();
            let referer: String = extract_referer(raw).chars().take(120).collect();
            let full_log: String = json_str(raw, &["full_log"])
                .unwrap_or("")
                .chars()
                .take(220)
                .collect();
            let log_head: String = full_log.chars().take(60).collect();

            let fp = format!(
                "{sample_tenant}|{rule_id}|{http_status}|{}|{filename}|{log_head}",
                normalize_path(&path)
            );
            if !seen_sample.insert(fp) {
                continue;
            }
            compact_samples.push(json!({
                "tenant": sample_tenant,
                "path": path,
                "filename": filename,
                "rule_id": rule_id,
                "rule_description": rule_desc,
                "http_status": http_status,
                "agent_name": agent_name,
                "src_ip": src_ip,
                "user_agent": ua,
                "referer": referer,
                "full_log": full_log,
            }));
            if compact_samples.len() >= 12 {
                break;
            }
        }

        let mut sys_prompt_lines = vec![
            "Anda adalah Analis SOC Senior yang bertugas merancang aturan Exclusion Whitelist Wazuh yang presisi dengan Multi-Condition Locking (AND logic) agar trafik jinak (False Positive) tersaring sebelum ke AI, TANPA membuka blind spot terhadap eksploitasi.",
            "Target utama yang tersedia:",
            "- path: URL / Request path (sertakan query parameter aman jika relevan, mis. *wsfunction=core_course_view_course*)",
            "- filename: nama file atau path file (mis. syscheck / laravel.log / *.tmp)",
            "- rule_description: teks deskripsi rule Wazuh",
            "- rule_id: ID rule Wazuh (mis. 31151)",
            "- http_status: kode status HTTP (mis. 200, 303, 419)",
            "- src_ip: IP sumber internal/gateway tepercaya",
            "- agent_name: nama host/agent tertentu",
            "- user_agent: string HTTP User-Agent",
            "- referer: URL Referer HTTP",
            "- full_log: substring / pola pada full_log",
            "Aturan KEAMANAN PENGUNCIAN WAJIB:",
            "1. Kunci `tenant` ke tenant asal insiden (jangan kosong/global kecuali aturan memang lintas tenant).",
            "2. Kunci `ruleIds` HANYA ke rule berbasis frekuensi (mis. 31151, 31153, 31154). DILARANG KERAS mengecualikan rule signature serangan (31103 SQLi, 31104 Path Traversal, 31105 XSS, 31106 Command Injection, 31109, 31110).",
            "3. Untuk path sensitif seperti endpoint autentikasi (/login), REST/RPC API (/api/*, /webservice/*), atau endpoint form dinamis, WAJIB isi syarat pengunci AND (`httpStatuses`, `srcIps` gateway internal, `userAgent` klien resmi, atau `referer` domain internal) dan gunakan * untuk ID/parameter dinamis.",
            "4. LARANGAN KERAS: JANGAN buat pola terlalu umum seperti \"/\", \"/*\", \"/service/\", \"/service/*\", atau \"/api/\" tanpa syarat pengunci.",
        ];
        if !sample_intel_list.is_empty() {
            sys_prompt_lines.push(
                "5. LARANGAN KEAMANAN IP INTEL: JANGAN PERNAH membuat rule `target: \"src_ip\"` atau memasukkan IP ke `srcIps` jika IP tersebut berstatus `Malicious`, `Suspicious`, atau memiliki `critical_outcome: true` di Reputasi IP sumber.",
            );
        }
        sys_prompt_lines.push(
            "Mode pencocokan: wildcard (pakai *), contains, starts_with, regex. Keluarkan JSON valid sesuai schema dengan reasoning singkat dalam Bahasa Indonesia.",
        );
        let sys_prompt = sys_prompt_lines.join("\n");

        let mut user_prompt_lines = vec![
            format!(
                "Tenant target: {}",
                if tenant.is_empty() { "global" } else { tenant }
            ),
            format!(
                "Judul insiden: {}",
                if fallback_title.is_empty() {
                    "—"
                } else {
                    fallback_title
                }
            ),
            format!("Total alert: {}", alerts.len()),
        ];
        if !sample_intel_list.is_empty() {
            user_prompt_lines.push("Reputasi IP sumber (IP Intel lokal):".to_owned());
            user_prompt_lines.push(
                serde_json::to_string(&sample_intel_list).unwrap_or_else(|_| "[]".into()),
            );
        }
        user_prompt_lines.push("Sampel alert unik:".to_owned());
        user_prompt_lines.push(
            serde_json::to_string(&compact_samples).unwrap_or_else(|_| "[]".into()),
        );
        let user_prompt = user_prompt_lines.join("\n");

        let keep_alive = if o.keep_alive.trim().is_empty() {
            "2m"
        } else {
            o.keep_alive.trim()
        };
        let format_val = if o.use_json_schema {
            exclusion_suggest_schema()
        } else {
            Value::String("json".into())
        };
        let timeout_ms = if o.timeout_sec > 0 { o.timeout_sec } else { 90 } * 1000;

        let body = json!({
            "model": o.model,
            "stream": false,
            "think": o.think,
            "keep_alive": keep_alive,
            "format": format_val,
            "options": {
                "temperature": o.temperature,
                "num_ctx": o.num_ctx.min(16384),
                "num_predict": o.num_predict.min(4096),
                "top_p": o.top_p,
                "top_k": o.top_k,
                "repeat_penalty": o.repeat_penalty,
            },
            "messages": [
                { "role": "system", "content": sys_prompt },
                { "role": "user", "content": user_prompt },
            ]
        });

        let (_, resp_json, _) = {
            let _guard = self.lock.lock().await;
            request_json(
                &format!("{base_url}/api/chat"),
                reqwest::Method::POST,
                None,
                false,
                timeout_ms,
                Some(&body),
            )
            .await?
        };

        let content = resp_json
            .as_ref()
            .and_then(|j| {
                j.get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_str)
                    .or_else(|| j.get("response").and_then(Value::as_str))
            })
            .unwrap_or("");
        let parsed = parse_json_from_ai_text(content);
        let raw_rules = parsed
            .as_ref()
            .and_then(|p| p.get("rules"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let risky_ips: HashSet<String> = ip_intel
            .iter()
            .filter(|(_, info)| info.is_risky())
            .map(|(ip, _)| ip.clone())
            .collect();
        let mut guarded_ips: HashSet<String> = HashSet::new();

        let mut cleaned = Vec::new();
        let mut seen_keys = HashSet::new();
        for (i, mut rule_val) in raw_rules.into_iter().enumerate() {
            if let Some(obj) = rule_val.as_object_mut() {
                let has_tenant = obj
                    .get("tenant")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !has_tenant && !tenant.is_empty() {
                    obj.insert("tenant".into(), Value::String(tenant.to_owned()));
                }
                obj.insert("enabled".into(), Value::Bool(true));
                obj.insert("source".into(), Value::String("ai_suggest".into()));
            }
            let Some(mut san) = sanitize_exclusion_rule_value(&rule_val, i) else {
                continue;
            };
            if san.target == "src_ip" && risky_ips.contains(san.pattern.trim()) {
                guarded_ips.insert(san.pattern.trim().to_owned());
                continue;
            }
            if !san.src_ips.is_empty() && !risky_ips.is_empty() {
                let before_len = san.src_ips.len();
                san.src_ips.retain(|ip| {
                    let t = ip.trim();
                    if risky_ips.contains(t) {
                        guarded_ips.insert(t.to_owned());
                        false
                    } else {
                        true
                    }
                });
                if san.src_ips.len() != before_len && !san.note.is_empty() {
                    san.note.push_str(" (IP berisiko dihapus otomatis oleh IP Intel guard)");
                }
            }
            if san.target == "path" && is_overly_broad_path_pattern(&san.pattern) {
                continue;
            }
            let key = exclusion_dedup_key(&san);
            if seen_keys.insert(key) {
                cleaned.push(san);
            }
        }

        let mut final_rules = if cleaned.is_empty() {
            let raw_values: Vec<Value> = alerts
                .iter()
                .map(|a| a.raw_wazuh_alert.clone())
                .collect();
            derive_exclusion_rules_from_alerts(&raw_values, fallback_title, tenant)
        } else {
            cleaned
        };
        if !risky_ips.is_empty() {
            final_rules.retain(|r| {
                if r.target == "src_ip" && risky_ips.contains(r.pattern.trim()) {
                    guarded_ips.insert(r.pattern.trim().to_owned());
                    false
                } else {
                    true
                }
            });
            for r in &mut final_rules {
                r.src_ips.retain(|ip| {
                    let t = ip.trim();
                    if risky_ips.contains(t) {
                        guarded_ips.insert(t.to_owned());
                        false
                    } else {
                        true
                    }
                });
            }
        }

        let mut reasoning = parsed
            .as_ref()
            .and_then(|p| p.get("reasoning"))
            .and_then(Value::as_str)
            .unwrap_or("Saran exclusion dihasilkan oleh AI berdasarkan pola sampel alert.")
            .trim()
            .to_owned();
        if !guarded_ips.is_empty() {
            let mut blocked_list: Vec<String> = guarded_ips.into_iter().collect();
            blocked_list.sort();
            reasoning.push_str(&format!(
                " [IP Intel Guard: {} dihapus dari syarat pengecualian IP karena berstatus berisiko/critical outcome.]",
                blocked_list.join(", ")
            ));
        }

        Ok(AiSuggestExclusionsResult {
            ok: true,
            tenant: tenant.to_owned(),
            reasoning,
            rules: final_rules,
        })
    }
}
