//! rth — fast multi-request HTTP workbench used by LLM-written probe scripts.
//!
//! Reads a JSON plan (stdin or --plan), executes request phases concurrently, enforces
//! host scope, extracts variables for later phases, and returns compact results with
//! evidence artifact paths. No vulnerability logic lives here.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use regex::Regex;
use reqwest::cookie::Jar;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
struct Scope {
    host: String,
    wildcard: bool,
}

impl Scope {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("scope is required".into());
        }
        let host = if s.contains("://") {
            Url::parse(s)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .ok_or_else(|| format!("invalid scope URL: {s}"))?
        } else {
            s.split('/').next().unwrap_or(s).to_string()
        };
        let host = host.trim().trim_end_matches('.').to_lowercase();
        if host.is_empty() {
            return Err("scope host is empty".into());
        }
        if let Some(rest) = host.strip_prefix("*.") {
            Ok(Self { host: rest.to_string(), wildcard: true })
        } else {
            Ok(Self { host, wildcard: false })
        }
    }

    fn allows(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_lowercase();
        if self.wildcard {
            h == self.host || h.ends_with(&format!(".{}", self.host))
        } else {
            h == self.host
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
struct RequestSpec {
    name: Option<String>,
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    body: Option<Value>,
    session: Option<String>,
    timeout_ms: Option<u64>,
}

#[derive(Deserialize, Debug, Clone)]
struct ExtractSpec {
    from: String,
    json: Option<String>,
    header: Option<String>,
    regex: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
struct Phase {
    #[serde(default)]
    requests: Vec<RequestSpec>,
    extract: Option<HashMap<String, ExtractSpec>>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct Plan {
    scope: Option<String>,
    base_url: Option<String>,
    concurrency: Option<usize>,
    timeout_ms: Option<u64>,
    artifacts_dir: Option<String>,
    body_preview_chars: Option<usize>,
    phases: Option<Vec<Phase>>,
    requests: Option<Vec<RequestSpec>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestEcho {
    method: String,
    url: String,
    session: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultItem {
    index: usize,
    phase: usize,
    name: String,
    request: RequestEcho,
    status: Option<u16>,
    headers: HashMap<String, String>,
    body_len: Option<usize>,
    body_sha256: Option<String>,
    title: Option<String>,
    location: Option<String>,
    body_preview: String,
    elapsed_ms: u64,
    error: Option<String>,
    artifact: Option<String>,
    #[serde(skip)]
    raw_body: String,
}

fn title_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex"))
}

fn template_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}").expect("template regex"))
}

fn substitute(input: &str, vars: &HashMap<String, String>) -> Result<String, String> {
    let re = template_regex();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    for caps in re.captures_iter(input) {
        let whole = caps.get(0).unwrap();
        let key = caps.get(1).unwrap().as_str();
        let Some(value) = vars.get(key) else {
            return Err(format!("missing variable: {key}"));
        };
        out.push_str(&input[last..whole.start()]);
        out.push_str(value);
        last = whole.end();
    }
    out.push_str(&input[last..]);
    Ok(out)
}

fn json_path_get(value: &Value, path: &str) -> Option<Value> {
    let p = path.trim();
    let p = p.strip_prefix("$.").or_else(|| p.strip_prefix('$')).unwrap_or(p);
    if p.is_empty() {
        return Some(value.clone());
    }
    let mut cur = value;
    for part in p.split('.') {
        if part.is_empty() {
            continue;
        }
        cur = match cur {
            Value::Array(items) => {
                let idx: usize = part.parse().ok()?;
                items.get(idx)?
            }
            Value::Object(map) => map.get(part)?,
            _ => return None,
        };
    }
    Some(cur.clone())
}

fn value_to_var(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn header_lookup(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    let key = name.to_lowercase();
    headers.get(&key).cloned()
}

fn apply_extract(
    spec: &ExtractSpec,
    named: &HashMap<String, usize>,
    results: &[ResultItem],
    vars: &mut HashMap<String, String>,
) -> Result<(), String> {
    let idx = *named
        .get(&spec.from)
        .ok_or_else(|| format!("extract.from '{}' not found in phase results", spec.from))?;
    let item = &results[idx];
    let val = if let Some(h) = &spec.header {
        header_lookup(&item.headers, h)
    } else if let Some(rx) = &spec.regex {
        let re = Regex::new(rx).map_err(|e| format!("invalid extract regex: {e}"))?;
        re.captures(&item.raw_body)
            .and_then(|c| c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string()))
    } else if let Some(path) = &spec.json {
        let parsed: Value = serde_json::from_str(&item.raw_body)
            .map_err(|e| format!("extract.from '{}' is not JSON: {e}", spec.from))?;
        json_path_get(&parsed, path).map(|v| value_to_var(&v))
    } else {
        return Err("extract needs one of json/header/regex".into());
    };
    if let Some(v) = val {
        // Allow extraction key to be referenced as {{name}} in later phases.
        vars.insert(spec.from.clone() + ".__unused".into(), String::new()); // harmless placeholder
        vars.remove(&(spec.from.clone() + ".__unused"));
        vars.insert(format!("{}.{}", spec.from, spec.header.as_deref().unwrap_or("value")), v);
    }
    Ok(())
}

fn parse_scope_arg(raw: &str) -> Result<Scope, String> {
    Scope::parse(raw)
}

#[allow(clippy::too_many_arguments)]
fn failed_item(
    index: usize,
    phase: usize,
    name: &str,
    method: &str,
    url: &str,
    session: &str,
    msg: String,
    headers: HashMap<String, String>,
    started: Instant,
) -> ResultItem {
    ResultItem {
        index,
        phase,
        name: name.to_string(),
        request: RequestEcho { method: method.to_string(), url: url.to_string(), session: session.to_string() },
        status: None,
        headers,
        body_len: None,
        body_sha256: None,
        title: None,
        location: None,
        body_preview: String::new(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: Some(msg),
        artifact: None,
        raw_body: String::new(),
    }
}

async fn execute_request(
    client: Client,
    spec: RequestSpec,
    vars: &HashMap<String, String>,
    scope: &Scope,
    base_url: Option<&Url>,
    phase: usize,
    index: usize,
    timeout_ms: u64,
    preview_chars: usize,
    artifacts_dir: Option<String>,
) -> ResultItem {
    let started = Instant::now();
    let name = spec.name.clone().unwrap_or_else(|| format!("r{index}"));
    let method_str = spec.method.clone().unwrap_or_else(|| "GET".into()).to_uppercase();
    let session = spec.session.clone().unwrap_or_else(|| "default".into());
    let mut echo_url = spec.url.clone();
    let mut echo_method = method_str.clone();


    let url_str = match substitute(&spec.url, vars) {
        Ok(v) => v,
        Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, e, HashMap::new(), started),
    };
    let absolute = if url_str.starts_with("http://") || url_str.starts_with("https://") {
        url_str.clone()
    } else if let Some(base) = base_url {
        match base.join(&url_str) {
            Ok(u) => u.to_string(),
            Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("invalid relative URL: {e}"), HashMap::new(), started),
        }
    } else {
        return failed_item(index, phase, &name, &method_str, &echo_url, &session, "URL must be absolute or plan.baseUrl must be set".into(), HashMap::new(), started);
    };
    echo_url = absolute.clone();
    let url = match Url::parse(&absolute) {
        Ok(u) => u,
        Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("invalid URL: {e}"), HashMap::new(), started),
    };
    let Some(host) = url.host_str() else {
        return failed_item(index, phase, &name, &method_str, &echo_url, &session, "URL has no host".into(), HashMap::new(), started);
    };
    if !scope.allows(host) {
        return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("scope violation: host '{host}' is outside scope"), HashMap::new(), started);
    }
    let method = match Method::from_bytes(method_str.as_bytes()) {
        Ok(m) => m,
        Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("invalid method: {e}"), HashMap::new(), started),
    };
    echo_method = method.to_string();

    let mut req_headers = HeaderMap::new();
    for (k, v) in &spec.headers {
        let ks = match substitute(k, vars) { Ok(s) => s, Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, e, HashMap::new(), started) };
        let vs = match substitute(v, vars) { Ok(s) => s, Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, e, HashMap::new(), started) };
        let hn = match HeaderName::from_bytes(ks.as_bytes()) {
            Ok(h) => h,
            Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("invalid header name '{ks}': {e}"), HashMap::new(), started),
        };
        let hv = match HeaderValue::from_str(&vs) {
            Ok(h) => h,
            Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("invalid header value for '{ks}': {e}"), HashMap::new(), started),
        };
        req_headers.insert(hn, hv);
    }
    let mut builder = client.request(method.clone(), url.clone()).headers(req_headers.clone());
    let request_timeout = Duration::from_millis(spec.timeout_ms.unwrap_or(timeout_ms));
    builder = builder.timeout(request_timeout);
    let mut body_for_echo: Option<String> = None;
    if let Some(body) = &spec.body {
        let raw = match body {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let substituted = match substitute(&raw, vars) {
            Ok(v) => v,
            Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, e, HashMap::new(), started),
        };
        if !req_headers.contains_key(CONTENT_TYPE) && !body.is_string() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        body_for_echo = Some(substituted.clone());
        builder = builder.body(substituted);
    }

    let resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("request failed: {e}"), HashMap::new(), started),
    };
    let status = resp.status().as_u16();
    let mut headers: HashMap<String, String> = HashMap::new();
    for (k, v) in resp.headers().iter() {
        let val = v.to_str().unwrap_or("").to_string();
        headers
            .entry(k.as_str().to_lowercase())
            .and_modify(|old| {
                if !old.is_empty() {
                    old.push_str(", ");
                }
                old.push_str(&val);
            })
            .or_insert(val);
    }
    let final_url = resp.url().to_string();
    echo_url = final_url.clone();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("reading body failed: {e}"), headers, started),
    };
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hex::encode(hasher.finalize());
    let raw_body = String::from_utf8_lossy(&bytes).to_string();
    let title = title_regex()
        .captures(&raw_body)
        .and_then(|c| c.get(1).map(|m| m.as_str().trim().chars().take(160).collect::<String>()))
        .filter(|s| !s.is_empty());
    let location = header_lookup(&headers, "location");
    let artifact = if let Some(dir) = artifacts_dir {
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let path = format!("{dir}/p{phase}_{index}_{safe}.json");
        let artifact_doc = json!({
            "name": name,
            "phase": phase,
            "index": index,
            "request": {
                "method": echo_method,
                "url": echo_url,
                "headers": req_headers.iter().filter_map(|(k,v)| v.to_str().ok().map(|s|(k.as_str().to_string(), s.to_string()))).collect::<HashMap<_,_>>(),
                "body": body_for_echo,
                "session": session,
            },
            "response": {
                "status": status,
                "headers": headers,
                "body": raw_body,
                "bodyLen": bytes.len(),
                "bodySha256": digest,
            }
        });
        if let Err(e) = std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, artifact_doc.to_string())) {
            return failed_item(index, phase, &name, &method_str, &echo_url, &session, format!("artifact write failed: {e}"), headers, started);
        }
        Some(path)
    } else {
        None
    };

    ResultItem {
        index,
        phase,
        name,
        request: RequestEcho { method: echo_method, url: echo_url, session },
        status: Some(status),
        headers,
        body_len: Some(bytes.len()),
        body_sha256: Some(digest),
        title,
        location,
        body_preview: raw_body.chars().take(preview_chars).collect(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: None,
        artifact,
        raw_body,
    }
}

fn usage() {
    eprintln!("rth 0.1.0 — fast multi-request HTTP workbench");
    eprintln!("usage: rth run [--plan file.json] [--scope HOST|*.DOMAIN] [--artifacts-dir DIR] [--concurrency N]");
    eprintln!("       plan JSON may also come from stdin. Env: RTH_SCOPE, RTH_ARTIFACTS_DIR.");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || (args.len() > 1 && args[1] == "--version") {
        usage();
        return;
    }
    let mut plan_path: Option<String> = None;
    let mut scope_arg: Option<String> = std::env::var("RTH_SCOPE").ok();
    let mut artifacts_arg: Option<String> = std::env::var("RTH_ARTIFACTS_DIR").ok();
    let mut concurrency_arg: Option<usize> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "run" => {}
            "--plan" => {
                i += 1;
                plan_path = args.get(i).cloned();
            }
            "--scope" => {
                i += 1;
                scope_arg = args.get(i).cloned();
            }
            "--artifacts-dir" => {
                i += 1;
                artifacts_arg = args.get(i).cloned();
            }
            "--concurrency" => {
                i += 1;
                concurrency_arg = args.get(i).and_then(|s| s.parse().ok());
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let raw_plan = if let Some(path) = plan_path {
        match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cannot read plan {path}: {e}");
                std::process::exit(2);
            }
        }
    } else {
        let mut s = String::new();
        if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut s) {
            eprintln!("cannot read plan from stdin: {e}");
            std::process::exit(2);
        }
        s
    };
    let plan: Plan = match serde_json::from_str(&raw_plan) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("invalid plan JSON: {e}");
            std::process::exit(2);
        }
    };
    let scope_raw = scope_arg.or(plan.scope.clone()).unwrap_or_default();
    let scope = match parse_scope_arg(&scope_raw) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let artifacts_dir = artifacts_arg.or(plan.artifacts_dir.clone());
    let concurrency = (concurrency_arg.or(plan.concurrency).unwrap_or(12)).clamp(1, 256);
    let timeout_ms = plan.timeout_ms.unwrap_or(15_000).clamp(100, 600_000);
    let preview_chars = plan.body_preview_chars.unwrap_or(1200).clamp(80, 8000);
    let base_url = match plan.base_url.as_deref() {
        Some(b) => match Url::parse(b) {
            Ok(u) => Some(u),
            Err(e) => {
                eprintln!("invalid baseUrl: {e}");
                std::process::exit(2);
            }
        },
        None => None,
    };
    if let Some(b) = &base_url {
        if let Some(h) = b.host_str() {
            if !scope.allows(h) {
                eprintln!("baseUrl host '{h}' is outside scope");
                std::process::exit(2);
            }
        }
    }
    let phases = plan.phases.unwrap_or_else(|| {
        vec![Phase { requests: plan.requests.unwrap_or_default(), extract: None }]
    });
    if phases.is_empty() {
        eprintln!("plan contains no requests");
        std::process::exit(2);
    }

    let mut clients: HashMap<String, Client> = HashMap::new();
    let mut jars: HashMap<String, Arc<Jar>> = HashMap::new();
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut all_results: Vec<ResultItem> = Vec::new();
    let mut phase_outputs: Vec<Value> = Vec::new();
    let mut total_elapsed = Instant::now();

    for (phase_idx, phase) in phases.iter().enumerate() {
        // Ensure a client exists for every session named in this phase.
        for spec in &phase.requests {
            let sess = spec.session.clone().unwrap_or_else(|| "default".into());
            if !clients.contains_key(&sess) {
                let jar = Arc::new(Jar::default());
                let client = match Client::builder()
                    .cookie_provider(jar.clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent("rth/0.1 (+redteam-harness)")
                    .build()
                {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("failed to build HTTP client: {e}");
                        std::process::exit(2);
                    }
                };
                jars.insert(sess.clone(), jar);
                clients.insert(sess, client);
            }
        }
        let specs: Vec<(usize, RequestSpec)> = phase.requests.iter().cloned().enumerate().collect();
        let scope_ref = scope.clone();
        let vars_ref = &vars;
        let base_ref = base_url.clone();
        let artifacts_ref = artifacts_dir.clone();
        let clients_ref = &clients;
        let stream = stream::iter(specs).map(|(idx, spec)| {
            let sess = spec.session.clone().unwrap_or_else(|| "default".into());
            let client = clients_ref.get(&sess).cloned().unwrap_or_else(|| {
                Client::builder()
                    .cookie_provider(Arc::new(Jar::default()))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("fallback client")
            });
            let scope_item = scope_ref.clone();
            let artifacts_item = artifacts_ref.clone();
            let base_item = base_ref.clone();
            async move {
                execute_request(
                    client,
                    spec,
                    vars_ref,
                    &scope_item,
                    base_item.as_ref(),
                    phase_idx,
                    idx,
                    timeout_ms,
                    preview_chars,
                    artifacts_item,
                )
                .await
            }
        });
        let mut phase_results: Vec<ResultItem> = stream.buffer_unordered(concurrency).collect().await;
        phase_results.sort_by_key(|r| r.index);
        let mut named: HashMap<String, usize> = HashMap::new();
        for (local_idx, item) in phase_results.iter().enumerate() {
            named.insert(item.name.clone(), local_idx);
        }
        if let Some(extracts) = &phase.extract {
            for (var_name, ext) in extracts {
                match apply_extract(ext, &named, &phase_results, &mut vars) {
                    Ok(()) => {
                        // Re-key the value under the user's variable name.
                        let internal_key = format!("{}.{}", ext.from, ext.header.as_deref().unwrap_or("value"));
                        if let Some(val) = vars.get(&internal_key).cloned() {
                            vars.insert(var_name.clone(), val);
                        }
                    }
                    Err(e) => {
                        phase_outputs.push(json!({"phase": phase_idx, "extractError": e, "variable": var_name}));
                    }
                }
            }
        }
        phase_outputs.push(json!({
            "phase": phase_idx,
            "results": phase_results.iter().map(|r| json!({
                "index": r.index, "name": r.name, "status": r.status, "error": r.error,
                "bodyLen": r.body_len, "title": r.title, "location": r.location,
                "artifact": r.artifact, "elapsedMs": r.elapsed_ms,
            })).collect::<Vec<_>>(),
        }));
        all_results.extend(phase_results);
    }

    let mut by_status: HashMap<String, usize> = HashMap::new();
    let mut errors = 0usize;
    for r in &all_results {
        if let Some(s) = r.status {
            *by_status.entry(s.to_string()).or_default() += 1;
        }
        if r.error.is_some() {
            errors += 1;
        }
    }
    let output = json!({
        "ok": true,
        "scope": {"host": scope.host, "wildcard": scope.wildcard},
        "concurrency": concurrency,
        "elapsedMs": total_elapsed.elapsed().as_millis() as u64,
        "summary": {"requests": all_results.len(), "errors": errors, "byStatus": by_status},
        "vars": vars,
        "phases": phase_outputs,
        "results": all_results.iter().map(|r| {
            let mut v = serde_json::to_value(r.clone()).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.remove("raw_body");
            }
            v
        }).collect::<Vec<_>>(),
    });
    println!("{}", output);
}
