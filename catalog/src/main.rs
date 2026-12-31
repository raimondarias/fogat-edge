//! catalog.xero.lol: CurseForge for Fogat, with the API key kept on this
//! server. Everything it answers is read from CurseForge for that one request
//! and is never kept. Every request is signed by a computer's key.
mod limits;

use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use fogat_protocol::keys;
use futures_util::StreamExt;
use limits::Meter;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Ten minutes.
const WINDOW: u64 = 600;
const PER_IP: u32 = 600;
const PER_DEVICE: u32 = 240;
const DOWNLOADS_PER_DEVICE: u32 = 60;
/// CurseForge does not go further in a search.
const MOST_RESULTS: u32 = 10_000;
/// The two games of CurseForge that are Minecraft.
const JAVA: u32 = 432;
const BEDROCK: u32 = 78022;
/// Downloads being sent from CurseForge at once.
const DOWNLOADS: usize = 8;

fn default_api() -> String {
    "https://api.curseforge.com".into()
}

#[derive(Deserialize)]
struct Config {
    listen: std::net::SocketAddr,
    key_file: String,
    /// Another address is only for tests.
    #[serde(default = "default_api")]
    api: String,
}

struct App {
    /// For the CurseForge API: thirty seconds at most for the whole answer.
    client: reqwest::Client,
    /// For the files themselves: streamed for as long as they take.
    cdn: reqwest::Client,
    api: String,
    key: String,
    meter: Mutex<Meter>,
    downloads: Arc<Semaphore>,
    #[cfg(test)]
    loopback: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn no(status: StatusCode, error: &str) -> Response {
    (
        status,
        [("content-type", "application/json"), ("cache-control", "no-store")],
        json!({ "error": error }).to_string(),
    )
        .into_response()
}

fn yes(v: Value) -> Response {
    ([("content-type", "application/json"), ("cache-control", "no-store")], v.to_string()).into_response()
}

fn invalid() -> Response {
    no(StatusCode::BAD_REQUEST, "invalid")
}

fn slow() -> Response {
    no(StatusCode::TOO_MANY_REQUESTS, "slow")
}

fn broken() -> Response {
    no(StatusCode::INTERNAL_SERVER_ERROR, "server")
}

fn upstream() -> Response {
    no(StatusCode::BAD_GATEWAY, "upstream")
}

fn upstream_status(status: u16) -> Response {
    match status {
        404 => no(StatusCode::NOT_FOUND, "notfound"),
        429 => slow(),
        _ => upstream(),
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|_| invalid())
}

/// The PC a request comes from, once its signature is checked. Same as auth.
fn device(method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Result<String, Response> {
    let get = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let (device, signature) = (get("x-fogat-device"), get("x-fogat-signature"));
    let time: u64 = get("x-fogat-time").parse().unwrap_or(0);
    let text = keys::request_text(method.as_str(), uri.path(), time, body);
    if !keys::is_public_key(device) || !keys::verify(device, &text, signature) {
        return Err(no(StatusCode::UNAUTHORIZED, "signature"));
    }
    if keys::now().abs_diff(time) > keys::CLOCK_MARGIN {
        return Err(no(StatusCode::UNAUTHORIZED, "clock"));
    }
    Ok(device.to_string())
}

/// nginx puts the real address here; this service only listens on the machine itself.
fn address(headers: &HeaderMap) -> String {
    limits::neighbour(headers.get("x-real-ip").and_then(|v| v.to_str().ok()).unwrap_or(""))
}

/// Checks the signature and the limits for every request, and says which computer sent it.
fn guard(app: &App, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Result<String, Response> {
    let who = device(method, uri, headers, body)?;
    let ip = address(headers);
    if !app.allow("all", &ip, PER_IP, WINDOW) || !app.allow("all", &who, PER_DEVICE, WINDOW) {
        return Err(slow());
    }
    Ok(who)
}

/// A CurseForge file host: https and a forgecdn.net name only.
fn forgecdn_host(host: &str) -> bool {
    host == "forgecdn.net" || host.ends_with(".forgecdn.net")
}

fn forgecdn_url(text: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    forgecdn_host(url.host_str()?).then_some(url)
}

fn icon_url(logo: Option<CfLogo>) -> Option<String> {
    let logo = logo?;
    [logo.thumbnail_url, logo.url]
        .into_iter()
        .flatten()
        .find(|u| forgecdn_url(u).is_some())
}

/// `^[0-9][0-9A-Za-z._-]{0,20}$`
fn valid_game_version(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_digit())
        && text.len() <= 21
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Maps a loader's name to CurseForge's modLoaderType. Bukkit plugins and
/// unknown loaders are left out of the filter.
fn loader_type(loaders: &[String]) -> Option<u32> {
    match loaders.first()?.to_ascii_lowercase().as_str() {
        "forge" => Some(1),
        "fabric" => Some(4),
        "quilt" => Some(5),
        "neoforge" => Some(6),
        _ => None,
    }
}

fn loader_name(number: u32) -> Option<&'static str> {
    match number {
        1 => Some("forge"),
        4 => Some("fabric"),
        5 => Some("quilt"),
        6 => Some("neoforge"),
        _ => None,
    }
}

fn loader_from_text(text: &str) -> Option<&'static str> {
    match text.to_ascii_lowercase().as_str() {
        "forge" => Some("forge"),
        "fabric" => Some("fabric"),
        "quilt" => Some("quilt"),
        "neoforge" => Some("neoforge"),
        _ => None,
    }
}

fn parse_id(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = text.parse().ok()?;
    (id != 0).then_some(id)
}

impl App {
    fn new(api: String, key: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let cdn = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            cdn,
            api: api.trim_end_matches('/').to_string(),
            key,
            meter: Mutex::new(Meter::default()),
            downloads: Arc::new(Semaphore::new(DOWNLOADS)),
            #[cfg(test)]
            loopback: false,
        })
    }

    fn allow(&self, what: &str, who: &str, most: u32, seconds: u64) -> bool {
        lock(&self.meter).allow(what, who, most, seconds, keys::now())
    }

    /// The file's host: https on forgecdn.net; in tests, loopback is allowed.
    fn cdn_url(&self, text: &str) -> Option<reqwest::Url> {
        let url = reqwest::Url::parse(text).ok()?;
        if url.scheme() == "https" && url.host_str().is_some_and(forgecdn_host) {
            return Some(url);
        }
        #[cfg(test)]
        if self.loopback && url.scheme() == "http" && url.host_str() == Some("127.0.0.1") {
            return Some(url);
        }
        None
    }

    /// Asks the CurseForge API. The key only travels in the header and is
    /// never written down or put in an address.
    async fn get_json<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T, Response> {
        let url = format!("{}{}", self.api, path);
        let mut request = self.client.get(url);
        if !query.is_empty() {
            request = request.query(query);
        }
        self.answer(request).await
    }

    async fn post_json<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, Response> {
        let request = self
            .client
            .post(format!("{}{}", self.api, path))
            .header("content-type", "application/json")
            .body(body.to_string());
        self.answer(request).await
    }

    async fn answer<T: DeserializeOwned>(&self, request: reqwest::RequestBuilder) -> Result<T, Response> {
        let request = request.header("x-api-key", &self.key).header("accept", "application/json");
        let response = request.send().await.map_err(|_| upstream())?;
        let status = response.status();
        if !status.is_success() {
            return Err(upstream_status(status.as_u16()));
        }
        let body = response.bytes().await.map_err(|_| upstream())?;
        let value: Value = serde_json::from_slice(&body).map_err(|_| upstream())?;
        serde_json::from_value(value).map_err(|_| upstream())
    }

    async fn mod_info(&self, id: u32) -> Result<CfMod, Response> {
        let answer: Envelope<CfMod> = self.get_json(&format!("/v1/mods/{id}"), &[]).await?;
        answer.data.ok_or_else(upstream)
    }

    async fn file_info(&self, mod_id: u32, file_id: u32) -> Result<CfFile, Response> {
        let answer: Envelope<CfFile> =
            self.get_json(&format!("/v1/mods/{mod_id}/files/{file_id}"), &[]).await?;
        answer.data.ok_or_else(upstream)
    }
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: Option<T>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Pagination {
    #[serde(default)]
    total_count: u64,
}

#[derive(Deserialize)]
struct SearchAnswer {
    #[serde(default)]
    data: Vec<CfMod>,
    #[serde(default)]
    pagination: Pagination,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CfMod {
    #[serde(default)]
    id: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    slug: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    download_count: i64,
    #[serde(default)]
    date_modified: Option<String>,
    #[serde(default)]
    allow_mod_distribution: Option<bool>,
    #[serde(default)]
    logo: Option<CfLogo>,
    #[serde(default)]
    authors: Vec<CfAuthor>,
    #[serde(default)]
    latest_files_indexes: Vec<CfFileIndex>,
    #[serde(default)]
    latest_files: Vec<CfFile>,
    #[serde(default)]
    categories: Vec<CfCategory>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CfLogo {
    #[serde(default)]
    thumbnail_url: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize, Default)]
struct CfAuthor {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CfFileIndex {
    #[serde(default)]
    mod_loader: Option<u32>,
}

#[derive(Deserialize, Default)]
struct CfCategory {
    #[serde(default)]
    slug: String,
}

fn yes_file() -> bool {
    true
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CfFile {
    #[serde(default)]
    id: u32,
    #[serde(default)]
    mod_id: u32,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    release_type: u32,
    #[serde(default = "yes_file")]
    is_available: bool,
    #[serde(default)]
    game_versions: Vec<String>,
    #[serde(default)]
    file_date: Option<String>,
    #[serde(default)]
    download_count: i64,
    #[serde(default)]
    file_length: u64,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    hashes: Vec<CfHash>,
    #[serde(default)]
    dependencies: Vec<CfFileDependency>,
    /// The same version prepared by its author for a server.
    #[serde(default)]
    server_pack_file_id: Option<u32>,
}

impl CfFile {
    fn server_pack(&self) -> Option<u32> {
        self.server_pack_file_id.filter(|id| *id != 0)
    }
}

impl CfMod {
    fn has_server_pack(&self) -> bool {
        self.latest_files
            .iter()
            .any(|file| file.server_pack().is_some() && file.download_url.is_some())
    }
}

#[derive(Deserialize, Default)]
struct CfHash {
    #[serde(default)]
    value: String,
    #[serde(default)]
    algo: u32,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CfFileDependency {
    #[serde(default)]
    mod_id: u32,
    #[serde(default)]
    relation_type: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectSummary {
    project_id: String,
    slug: String,
    title: String,
    description: String,
    icon_url: Option<String>,
    downloads: i64,
    follows: i64,
    author: String,
    updated: Option<String>,
    categories: Vec<String>,
}

impl From<CfMod> for ProjectSummary {
    fn from(m: CfMod) -> Self {
        let mut categories = Vec::new();
        for index in &m.latest_files_indexes {
            if let Some(name) = index.mod_loader.and_then(loader_name) {
                if !categories.iter().any(|c| c == name) {
                    categories.push(name.to_string());
                }
            }
        }
        for category in &m.categories {
            if !category.slug.is_empty() && !categories.iter().any(|c| c == &category.slug) {
                categories.push(category.slug.clone());
            }
        }
        let author = m
            .authors
            .first()
            .and_then(|a| a.name.clone())
            .unwrap_or_default();
        Self {
            project_id: format!("cf:{}", m.id),
            slug: m.slug,
            title: m.name,
            description: m.summary,
            icon_url: icon_url(m.logo),
            downloads: m.download_count,
            follows: 0,
            author,
            updated: m.date_modified,
            categories,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionInfo {
    id: String,
    project_id: String,
    version_number: String,
    version_type: String,
    game_versions: Vec<String>,
    loaders: Vec<String>,
    date_published: Option<String>,
    downloads: i64,
    files: Vec<FileEntry>,
    dependencies: Vec<Dependency>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileEntry {
    url: String,
    filename: String,
    primary: bool,
    size: u64,
    hashes: Hashes,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Hashes {
    sha1: Option<String>,
    sha256: Option<String>,
    sha512: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Dependency {
    version_id: Option<String>,
    project_id: Option<String>,
    dependency_type: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ModInfo {
    id: u32,
    name: String,
    icon_url: Option<String>,
    allow_mod_distribution: bool,
}

fn release_name(release_type: u32) -> &'static str {
    match release_type {
        2 => "beta",
        3 => "alpha",
        _ => "release",
    }
}

fn map_file(file: &CfFile, project_id: u32) -> Option<VersionInfo> {
    if !file.is_available {
        return None;
    }
    let mod_id = if file.mod_id != 0 { file.mod_id } else { project_id };
    let file_id = file.id;
    let display = file.display_name.trim();
    let version_number = if display.is_empty() {
        file.file_name.clone()
    } else {
        file.display_name.clone()
    };
    let game_versions: Vec<String> = file
        .game_versions
        .iter()
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .cloned()
        .collect();
    let mut loaders = Vec::new();
    for value in &file.game_versions {
        if let Some(name) = loader_from_text(value) {
            if !loaders.iter().any(|l| l == name) {
                loaders.push(name.to_string());
            }
        }
    }
    let sha1 = file
        .hashes
        .iter()
        .find(|h| h.algo == 1 && !h.value.is_empty())
        .map(|h| h.value.to_ascii_lowercase());
    let dependencies = file
        .dependencies
        .iter()
        .filter(|d| d.relation_type == 3 && d.mod_id != 0)
        .map(|d| Dependency {
            version_id: None,
            project_id: Some(format!("cf:{}", d.mod_id)),
            dependency_type: "required".into(),
        })
        .collect();
    let id = format!("cf:{mod_id}:{file_id}");
    Some(VersionInfo {
        id: id.clone(),
        project_id: format!("cf:{mod_id}"),
        version_number,
        version_type: release_name(file.release_type).into(),
        game_versions,
        loaders,
        date_published: file.file_date.clone(),
        downloads: file.download_count,
        files: vec![FileEntry {
            url: id,
            filename: file.file_name.clone(),
            primary: true,
            size: file.file_length,
            hashes: Hashes { sha1, sha256: None, sha512: None },
        }],
        dependencies,
    })
}

/// A version of a modpack whose file is the one for servers.
fn map_server_pack(file: &CfFile, packs: &[CfFile], project_id: u32) -> Option<VersionInfo> {
    let wanted = file.server_pack()?;
    let pack = packs.iter().find(|pack| pack.id == wanted)?;
    // Without an address its author does not let other apps download it.
    pack.download_url.as_ref()?;
    let mut version = map_file(file, project_id)?;
    let server = map_file(pack, project_id)?;
    version.files = server.files;
    version.dependencies = Vec::new();
    if version.loaders.is_empty() {
        version.loaders = server.loaders;
    }
    Some(version)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchRequest {
    kind: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    game_version: Option<String>,
    #[serde(default)]
    loaders: Vec<String>,
    #[serde(default)]
    sort: Option<String>,
    limit: u32,
    offset: u32,
}

async fn do_search(app: &App, request: SearchRequest) -> Result<Value, Response> {
    let (game_id, class_id) = match request.kind.as_str() {
        "mod" => (JAVA, 6),
        "modpack" => (JAVA, 4471),
        "plugin" => (JAVA, 5),
        "world" => (JAVA, 17),
        "datapack" => (JAVA, 6945),
        "bedrock-addon" => (BEDROCK, 4984),
        "bedrock-texture" => (BEDROCK, 6929),
        "bedrock-world" => (BEDROCK, 6913),
        _ => return Err(invalid()),
    };
    let sort_field = match request.sort.as_deref().unwrap_or("relevance") {
        "relevance" | "popularity" => 2,
        "downloads" => 6,
        "newest" => 11,
        "updated" => 3,
        _ => return Err(invalid()),
    };
    if request.limit == 0 || request.limit > 50 {
        return Err(invalid());
    }
    let end = request.offset.checked_add(request.limit).ok_or_else(invalid)?;
    if end > MOST_RESULTS {
        return Err(invalid());
    }
    if let Some(version) = &request.game_version {
        if !valid_game_version(version) {
            return Err(invalid());
        }
    }
    let mut query: Vec<(&str, String)> = vec![
        ("gameId", game_id.to_string()),
        ("classId", class_id.to_string()),
        ("sortField", sort_field.to_string()),
        ("sortOrder", "desc".into()),
        ("searchFilter", request.query),
    ];
    if let Some(version) = request.game_version {
        query.push(("gameVersion", version));
    }
    if let Some(kind) = loader_type(&request.loaders) {
        query.push(("modLoaderType", kind.to_string()));
    }
    if request.kind == "modpack" {
        return server_modpacks(app, query, request.limit, request.offset).await;
    }
    let answer = search_page(app, &query, request.offset, request.limit).await?;
    let hits: Vec<ProjectSummary> = answer
        .data
        .into_iter()
        .filter(|m| m.allow_mod_distribution != Some(false))
        .map(ProjectSummary::from)
        .collect();
    Ok(json!({ "hits": hits, "total": answer.pagination.total_count }))
}

async fn search_page(app: &App, query: &[(&str, String)], index: u32, size: u32) -> Result<SearchAnswer, Response> {
    let mut query = query.to_vec();
    query.push(("index", index.to_string()));
    query.push(("pageSize", size.to_string()));
    app.get_json("/v1/mods/search", &query).await
}

/// CurseForge cannot search only modpacks with a server pack, about half of
/// them: each page is taken from twice as many projects, so its number of
/// results varies and the total is an estimate unless everything fits in one.
async fn server_modpacks(app: &App, query: Vec<(&str, String)>, limit: u32, offset: u32) -> Result<Value, Response> {
    let (start, end) = (offset * 2, (offset + limit) * 2);
    let end = end.min(MOST_RESULTS);
    if start >= end {
        return Ok(json!({ "hits": [], "total": MOST_RESULTS / 2 }));
    }
    let middle = end.min(start + 50);
    let (first, second) = tokio::join!(search_page(app, &query, start, middle - start), async {
        if middle == end {
            return Ok(None);
        }
        search_page(app, &query, middle, end - middle).await.map(Some)
    });
    let first = first?;
    let all = first.pagination.total_count;
    let hits: Vec<ProjectSummary> = first
        .data
        .into_iter()
        .chain(second?.map(|page| page.data).unwrap_or_default())
        .filter(|m| m.allow_mod_distribution != Some(false) && m.has_server_pack())
        .map(ProjectSummary::from)
        .collect();
    let total = if start == 0 && all <= u64::from(end) {
        hits.len() as u64
    } else {
        all.min(u64::from(MOST_RESULTS)).div_ceil(2)
    };
    Ok(json!({ "hits": hits, "total": total }))
}

async fn search(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = guard(&app, &method, &uri, &headers, &body) {
        return r;
    }
    let request: SearchRequest = match parse(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match do_search(&app, request).await {
        Ok(v) => yes(v),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionsRequest {
    project_id: u32,
    #[serde(default)]
    game_version: Option<String>,
    #[serde(default)]
    loaders: Vec<String>,
    #[serde(default)]
    file_id: Option<u32>,
    /// Only the versions of a modpack with a server pack, and that file.
    #[serde(default)]
    server_pack: bool,
}

async fn do_versions(app: &App, request: VersionsRequest) -> Result<Value, Response> {
    if request.project_id == 0 || request.file_id == Some(0) {
        return Err(invalid());
    }
    if let Some(version) = &request.game_version {
        if !valid_game_version(version) {
            return Err(invalid());
        }
    }
    let info = app.mod_info(request.project_id).await?;
    if info.allow_mod_distribution == Some(false) {
        return Err(no(StatusCode::FORBIDDEN, "nodist"));
    }
    let files = if let Some(file_id) = request.file_id {
        vec![app.file_info(request.project_id, file_id).await?]
    } else {
        let mut query: Vec<(&str, String)> = vec![("index", "0".into()), ("pageSize", "50".into())];
        if let Some(version) = request.game_version {
            query.push(("gameVersion", version));
        }
        if let Some(kind) = loader_type(&request.loaders) {
            query.push(("modLoaderType", kind.to_string()));
        }
        let answer: Envelope<Vec<CfFile>> =
            app.get_json(&format!("/v1/mods/{}/files", request.project_id), &query).await?;
        answer.data.ok_or_else(upstream)?
    };
    if request.server_pack {
        let ids: Vec<u32> = files.iter().filter_map(CfFile::server_pack).collect();
        if ids.is_empty() {
            return Ok(json!({ "versions": [] }));
        }
        let packs: Envelope<Vec<CfFile>> = app.post_json("/v1/mods/files", &json!({ "fileIds": ids })).await?;
        let packs = packs.data.ok_or_else(upstream)?;
        let versions: Vec<VersionInfo> = files
            .iter()
            .filter_map(|file| map_server_pack(file, &packs, request.project_id))
            .collect();
        return Ok(json!({ "versions": versions }));
    }
    let versions: Vec<VersionInfo> = files
        .iter()
        .filter_map(|file| map_file(file, request.project_id))
        .collect();
    Ok(json!({ "versions": versions }))
}

async fn versions(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = guard(&app, &method, &uri, &headers, &body) {
        return r;
    }
    let request: VersionsRequest = match parse(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match do_versions(&app, request).await {
        Ok(v) => yes(v),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ModsRequest {
    ids: Vec<u32>,
}

async fn do_mods(app: &App, request: ModsRequest) -> Result<Value, Response> {
    if request.ids.is_empty() || request.ids.len() > 50 || request.ids.contains(&0) {
        return Err(invalid());
    }
    let query: Vec<(&str, String)> = request.ids.iter().map(|id| ("modIds", id.to_string())).collect();
    let answer: Envelope<Vec<CfMod>> = app.get_json("/v1/mods", &query).await?;
    let mods: Vec<ModInfo> = answer
        .data
        .ok_or_else(upstream)?
        .into_iter()
        .map(|m| ModInfo {
            id: m.id,
            name: m.name,
            icon_url: icon_url(m.logo),
            allow_mod_distribution: m.allow_mod_distribution != Some(false),
        })
        .collect();
    Ok(json!({ "mods": mods }))
}

async fn mods(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = guard(&app, &method, &uri, &headers, &body) {
        return r;
    }
    let request: ModsRequest = match parse(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match do_mods(&app, request).await {
        Ok(v) => yes(v),
        Err(r) => r,
    }
}

async fn download(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path((mod_text, file_text)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let who = match guard(&app, &method, &uri, &headers, &body) {
        Ok(who) => who,
        Err(r) => return r,
    };
    if !app.allow("download", &who, DOWNLOADS_PER_DEVICE, WINDOW) {
        return slow();
    }
    let (Some(mod_id), Some(file_id)) = (parse_id(&mod_text), parse_id(&file_text)) else {
        return invalid();
    };
    let Ok(permit) = app.downloads.clone().try_acquire_owned() else {
        return slow();
    };
    let info = match app.mod_info(mod_id).await {
        Ok(info) => info,
        Err(r) => return r,
    };
    if info.allow_mod_distribution == Some(false) {
        return no(StatusCode::FORBIDDEN, "nodist");
    }
    let file = match app.file_info(mod_id, file_id).await {
        Ok(file) => file,
        Err(r) => return r,
    };
    let mut url = file.download_url.as_deref().and_then(|u| app.cdn_url(u));
    if url.is_none() {
        let answer = match app
            .get_json::<Envelope<String>>(&format!("/v1/mods/{mod_id}/files/{file_id}/download-url"), &[])
            .await
        {
            Ok(answer) => answer,
            Err(r) => return r,
        };
        url = answer.data.as_deref().and_then(|u| app.cdn_url(u));
    }
    // The CDN answers with a redirect to the file's real host. Follow a few,
    // but only to another address the same check accepts.
    let Some(mut url) = url else { return upstream() };
    let mut hops = 0;
    let response = loop {
        let sent = match app
            .cdn
            .get(url.clone())
            .header("x-api-key", &app.key)
            .header("accept-encoding", "identity")
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return upstream(),
        };
        if !sent.status().is_redirection() {
            break sent;
        }
        hops += 1;
        if hops > 5 {
            return upstream();
        }
        let next = sent
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| url.join(loc).ok())
            .and_then(|u| app.cdn_url(u.as_str()));
        match next {
            Some(next) => url = next,
            None => return upstream(),
        }
    };
    let status = response.status();
    if !status.is_success() {
        return upstream_status(status.as_u16());
    }
    let length = response.content_length();
    let stream = response.bytes_stream().boxed();
    let stream = futures_util::stream::unfold(
        (stream, permit),
        |(mut stream, permit): (_, OwnedSemaphorePermit)| async move {
            stream
                .next()
                .await
                .map(|chunk| (chunk, (stream, permit)))
        },
    );
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store");
    if let Some(length) = length {
        builder = builder.header("content-length", length.to_string());
    }
    match builder.body(Body::from_stream(stream)) {
        Ok(response) => response,
        Err(_) => broken(),
    }
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(|| async { "Fogat" }))
        .route("/health", get(|| async { "ok" }))
        .route("/v1/curseforge/search", post(search))
        .route("/v1/curseforge/versions", post(versions))
        .route("/v1/curseforge/mods", post(mods))
        .route("/v1/curseforge/download/{mod_id}/{file_id}", get(download))
        .layer(DefaultBodyLimit::max(65536))
        .with_state(app)
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args().nth(1).context("usage: fogat-catalog <config.json>")?;
    let config: Config = serde_json::from_slice(&std::fs::read(&path)?)?;
    let key = std::fs::read_to_string(&config.key_file)
        .with_context(|| format!("cannot read {}", config.key_file))?;
    let key = key.trim().to_string();
    anyhow::ensure!(!key.is_empty(), "the CurseForge key is empty");
    let app = Arc::new(App::new(config.api, key)?);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    println!("ready on {}", config.listen);
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async {
            if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                s.recv().await;
            }
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const KEY: &str = "test-secret-key";

    fn key() -> keys::Key {
        keys::Key::from_text(&keys::Key::generate().unwrap()).unwrap()
    }

    #[derive(Clone, Debug)]
    struct Seen {
        path: String,
        query: String,
        key: String,
        encoding: String,
    }

    #[derive(Default)]
    struct Fake {
        seen: Mutex<Vec<Seen>>,
        base: Mutex<String>,
    }

    fn record(fake: &Fake, uri: &Uri, headers: &HeaderMap) {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        lock(&fake.seen).push(Seen {
            path: uri.path().to_string(),
            query: uri.query().unwrap_or("").to_string(),
            key: get("x-api-key"),
            encoding: get("accept-encoding"),
        });
    }

    fn mod_json(id: u32, allow: bool) -> Value {
        json!({
            "id": id,
            "name": format!("Mod {id}"),
            "slug": format!("mod-{id}"),
            "summary": "Summary",
            "downloadCount": 1234,
            "dateModified": "2026-01-01T00:00:00Z",
            "allowModDistribution": allow,
            "logo": {
                "thumbnailUrl": "https://mediafilez.forgecdn.net/avatars/10.png",
                "url": "https://mediafilez.forgecdn.net/avatars/10-big.png"
            },
            "authors": [{ "name": "jelly" }],
            "latestFilesIndexes": [{ "modLoader": 4 }, { "modLoader": 6 }],
            "categories": [{ "slug": "optimization" }]
        })
    }

    fn file_json(base: &str, mod_id: u32, file_id: u32) -> Value {
        let (url, display, available) = match file_id {
            100 => (Some(format!("{base}/cdn/ok")), "Sodium 0.6", true),
            101 => (Some("https://evil.example/x.jar".to_string()), "Evil", true),
            102 => (None, "Fallback", true),
            103 => (Some(format!("{base}/cdn/ok")), "Gone", false),
            104 => (Some(format!("{base}/cdn/redirect")), "Redirected", true),
            200 | 201 => (Some(format!("{base}/cdn/ok")), "Pack 8.8", true),
            300 => (Some(format!("{base}/cdn/ok")), "Server 8.8", true),
            _ => (None, "Other", true),
        };
        json!({
            "id": file_id,
            "modId": mod_id,
            "displayName": display,
            "fileName": format!("file-{file_id}.jar"),
            "releaseType": 1,
            "isAvailable": available,
            "gameVersions": ["1.21.1", "Fabric", "Client"],
            "fileDate": "2026-01-02T03:04:05Z",
            "downloadCount": 42,
            "fileLength": if file_id == 300 { 9 } else { 1024 },
            "serverPackFileId": match file_id { 200 => json!(300), 201 => json!(301), _ => Value::Null },
            "downloadUrl": url,
            "hashes": [{ "value": "ABCDEF", "algo": 1 }, { "value": "md5", "algo": 2 }],
            "dependencies": [{ "modId": 55, "relationType": 3 }, { "modId": 66, "relationType": 2 }]
        })
    }

    async fn fake_search(State(fake): State<Arc<Fake>>, uri: Uri, headers: HeaderMap) -> String {
        record(&fake, &uri, &headers);
        if uri.query().unwrap_or("").contains("classId=4471") {
            let mut pack = mod_json(20, true);
            pack["latestFiles"] = json!([file_json("https://x", 20, 100), file_json("https://x", 20, 200)]);
            let mut client = mod_json(21, true);
            client["latestFiles"] = json!([file_json("https://x", 21, 100)]);
            let many = uri.query().unwrap_or("").contains("searchFilter=many");
            return json!({
                "data": [pack, client],
                "pagination": { "totalCount": if many { 9000 } else { 2 } }
            })
            .to_string();
        }
        let mut bad_icon = mod_json(12, true);
        bad_icon["logo"] = json!({
            "thumbnailUrl": "http://mediafilez.forgecdn.net/x.png",
            "url": "https://evil.example/x.png"
        });
        bad_icon["authors"] = json!([]);
        bad_icon["categories"] = json!([]);
        bad_icon["latestFilesIndexes"] = json!([]);
        json!({
            "data": [mod_json(10, true), mod_json(11, false), bad_icon],
            "pagination": { "totalCount": 3 }
        })
        .to_string()
    }

    async fn fake_mods(State(fake): State<Arc<Fake>>, uri: Uri, headers: HeaderMap) -> String {
        record(&fake, &uri, &headers);
        json!({ "data": [mod_json(10, true)] }).to_string()
    }

    async fn fake_mod(
        State(fake): State<Arc<Fake>>,
        uri: Uri,
        headers: HeaderMap,
        Path(mod_id): Path<String>,
    ) -> String {
        record(&fake, &uri, &headers);
        let id: u32 = mod_id.parse().unwrap();
        json!({ "data": mod_json(id, id != 2) }).to_string()
    }

    async fn fake_files(
        State(fake): State<Arc<Fake>>,
        uri: Uri,
        headers: HeaderMap,
        Path(mod_id): Path<String>,
    ) -> String {
        record(&fake, &uri, &headers);
        let base = lock(&fake.base).clone();
        let id: u32 = mod_id.parse().unwrap();
        if id == 20 {
            let list = [100, 200, 201].map(|file| file_json(&base, id, file));
            return json!({ "data": list }).to_string();
        }
        json!({ "data": [file_json(&base, id, 100), file_json(&base, id, 103)] }).to_string()
    }

    async fn fake_some_files(State(fake): State<Arc<Fake>>, uri: Uri, headers: HeaderMap, body: Bytes) -> String {
        record(&fake, &uri, &headers);
        let base = lock(&fake.base).clone();
        let asked: Value = serde_json::from_slice(&body).unwrap();
        let ids = asked["fileIds"].as_array().unwrap();
        let list: Vec<Value> = ids.iter().map(|id| file_json(&base, 20, id.as_u64().unwrap() as u32)).collect();
        json!({ "data": list }).to_string()
    }

    async fn fake_file(
        State(fake): State<Arc<Fake>>,
        uri: Uri,
        headers: HeaderMap,
        Path((mod_id, file_id)): Path<(String, String)>,
    ) -> String {
        record(&fake, &uri, &headers);
        let base = lock(&fake.base).clone();
        let (m, f): (u32, u32) = (mod_id.parse().unwrap(), file_id.parse().unwrap());
        json!({ "data": file_json(&base, m, f) }).to_string()
    }

    async fn fake_download_url(
        State(fake): State<Arc<Fake>>,
        uri: Uri,
        headers: HeaderMap,
        Path((mod_id, file_id)): Path<(String, String)>,
    ) -> String {
        record(&fake, &uri, &headers);
        let base = lock(&fake.base).clone();
        let (m, f): (u32, u32) = (mod_id.parse().unwrap(), file_id.parse().unwrap());
        let url = if f == 102 {
            Value::String(format!("{base}/cdn/ok"))
        } else {
            file_json(&base, m, f)["downloadUrl"].clone()
        };
        json!({ "data": url }).to_string()
    }

    async fn fake_cdn_redirect(
        State(fake): State<Arc<Fake>>,
        uri: Uri,
        headers: HeaderMap,
    ) -> Response {
        record(&fake, &uri, &headers);
        Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "/cdn/ok")
            .body(Body::empty())
            .unwrap()
    }

    async fn fake_cdn(State(fake): State<Arc<Fake>>, uri: Uri, headers: HeaderMap) -> Response {
        record(&fake, &uri, &headers);
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .header("content-length", "9")
            .body(Body::from("mod-bytes"))
            .unwrap()
    }

    async fn fake_upstream() -> (String, Arc<Fake>) {
        let fake = Arc::new(Fake::default());
        let site = Router::new()
            .route("/v1/mods/search", get(fake_search))
            .route("/v1/mods", get(fake_mods))
            .route("/v1/mods/files", post(fake_some_files))
            .route("/v1/mods/{mod_id}", get(fake_mod))
            .route("/v1/mods/{mod_id}/files", get(fake_files))
            .route("/v1/mods/{mod_id}/files/{file_id}", get(fake_file))
            .route("/v1/mods/{mod_id}/files/{file_id}/download-url", get(fake_download_url))
            .route("/cdn/ok", get(fake_cdn))
            .route("/cdn/redirect", get(fake_cdn_redirect))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        *lock(&fake.base) = base.clone();
        tokio::spawn(async move { axum::serve(listener, site).await });
        (base, fake)
    }

    fn app_at(api: &str, loopback: bool) -> Arc<App> {
        let mut app = App::new(api.to_string(), KEY.to_string()).unwrap();
        app.loopback = loopback;
        Arc::new(app)
    }

    fn signed_request(k: &keys::Key, method: &str, path: &str, body: &str, time: u64) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header("x-fogat-device", k.public())
            .header("x-fogat-time", time)
            .header("x-fogat-signature", k.sign(&keys::request_text(method, path, time, body.as_bytes())))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn call(app: &Arc<App>, k: &keys::Key, method: &str, path: &str, body: &str, time: u64) -> (u16, Value) {
        let request = signed_request(k, method, path, body, time);
        let response = router(app.clone()).oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn requests_must_be_signed_and_recent() {
        let (base, _) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let body = r#"{"ids":[10]}"#;
        let unsigned = Request::post("/v1/curseforge/mods")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = router(app.clone()).oneshot(unsigned).await.unwrap();
        assert_eq!(response.status(), 401);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap()["error"], "signature");

        let now = keys::now();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/mods", body, now - 600).await;
        assert_eq!((status, value["error"].as_str()), (401, Some("clock")));

        let bad = Request::post("/v1/curseforge/mods")
            .header("x-fogat-device", k.public())
            .header("x-fogat-time", now)
            .header("x-fogat-signature", "no")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(router(app.clone()).oneshot(bad).await.unwrap().status(), 401);

        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/mods", body, now).await;
        assert_eq!(status, 200, "{value}");
    }

    #[tokio::test]
    async fn search_sends_the_key_and_maps_projects() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let body = json!({
            "kind": "mod",
            "query": "sodium",
            "gameVersion": "1.21.1",
            "loaders": ["fabric"],
            "sort": "downloads",
            "limit": 10,
            "offset": 5
        })
        .to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/search", &body, keys::now()).await;
        assert_eq!(status, 200, "{value}");
        assert_eq!(value["total"], 3);
        let hits = value["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2, "the mod without distribution is left out");
        let first = &hits[0];
        assert_eq!(first["projectId"], "cf:10");
        assert_eq!(first["slug"], "mod-10");
        assert_eq!(first["title"], "Mod 10");
        assert_eq!(first["description"], "Summary");
        assert_eq!(first["iconUrl"], "https://mediafilez.forgecdn.net/avatars/10.png");
        assert_eq!(first["downloads"], 1234);
        assert_eq!(first["follows"], 0);
        assert_eq!(first["author"], "jelly");
        assert_eq!(first["updated"], "2026-01-01T00:00:00Z");
        assert_eq!(first["categories"], json!(["fabric", "neoforge", "optimization"]));
        assert_eq!(hits[1]["projectId"], "cf:12");
        assert!(hits[1]["iconUrl"].is_null());
        assert_eq!(hits[1]["author"], "");

        let seen = lock(&fake.seen);
        let request = seen.iter().find(|s| s.path == "/v1/mods/search").unwrap();
        assert_eq!(request.key, KEY);
        for part in [
            "gameId=432",
            "classId=6",
            "index=5",
            "pageSize=10",
            "sortField=6",
            "sortOrder=desc",
            "searchFilter=sodium",
            "gameVersion=1.21.1",
            "modLoaderType=4",
        ] {
            assert!(request.query.contains(part), "{} missing {part}", request.query);
        }
    }

    #[tokio::test]
    async fn each_kind_is_looked_for_in_its_game() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        for (kind, game, class) in [
            ("world", 432, 17),
            ("datapack", 432, 6945),
            ("bedrock-addon", 78022, 4984),
            ("bedrock-texture", 78022, 6929),
            ("bedrock-world", 78022, 6913),
        ] {
            let body = json!({ "kind": kind, "limit": 10, "offset": 0 }).to_string();
            let (status, _) = call(&app, &k, "POST", "/v1/curseforge/search", &body, keys::now()).await;
            assert_eq!(status, 200, "{kind}");
            let query = lock(&fake.seen).last().unwrap().query.clone();
            assert!(query.contains(&format!("gameId={game}&classId={class}&")), "{query}");
        }
    }

    #[tokio::test]
    async fn search_refuses_bad_requests() {
        let (base, _) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let now = keys::now();
        for body in [
            json!({ "kind": "skin", "query": "x", "limit": 10, "offset": 0 }),
            json!({ "kind": "mod", "query": "x", "limit": 51, "offset": 0 }),
            json!({ "kind": "mod", "query": "x", "limit": 10, "offset": 9995 }),
            json!({ "kind": "mod", "query": "x", "sort": "random", "limit": 10, "offset": 0 }),
            json!({ "kind": "mod", "query": "x", "gameVersion": "../x", "limit": 10, "offset": 0 }),
        ] {
            let (status, value) =
                call(&app, &k, "POST", "/v1/curseforge/search", &body.to_string(), now).await;
            assert_eq!((status, value["error"].as_str()), (400, Some("invalid")), "{body}");
        }
    }

    #[tokio::test]
    async fn versions_map_files_hashes_and_dependencies() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let now = keys::now();
        let body = json!({
            "projectId": 1,
            "gameVersion": "1.21.1",
            "loaders": ["fabric"]
        })
        .to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/versions", &body, now).await;
        assert_eq!(status, 200, "{value}");
        let versions = value["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 1, "the unavailable file is left out");
        let version = &versions[0];
        assert_eq!(version["id"], "cf:1:100");
        assert_eq!(version["projectId"], "cf:1");
        assert_eq!(version["versionNumber"], "Sodium 0.6");
        assert_eq!(version["versionType"], "release");
        assert_eq!(version["gameVersions"], json!(["1.21.1"]));
        assert_eq!(version["loaders"], json!(["fabric"]));
        assert_eq!(version["datePublished"], "2026-01-02T03:04:05Z");
        assert_eq!(version["downloads"], 42);
        let file = &version["files"][0];
        assert_eq!(file["url"], "cf:1:100");
        assert_eq!(file["filename"], "file-100.jar");
        assert_eq!(file["primary"], true);
        assert_eq!(file["size"], 1024);
        assert_eq!(file["hashes"]["sha1"], "abcdef");
        assert!(file["hashes"]["sha256"].is_null());
        assert!(file["hashes"]["sha512"].is_null());
        let dependencies = version["dependencies"].as_array().unwrap();
        assert_eq!(dependencies.len(), 1);
        assert!(dependencies[0]["versionId"].is_null());
        assert_eq!(dependencies[0]["projectId"], "cf:55");
        assert_eq!(dependencies[0]["dependencyType"], "required");

        {
            let seen = lock(&fake.seen);
            let list = seen.iter().find(|s| s.path == "/v1/mods/1/files").unwrap();
            assert_eq!(list.key, KEY);
            assert!(list.query.contains("gameVersion=1.21.1"));
            assert!(list.query.contains("modLoaderType=4"));
            assert!(list.query.contains("pageSize=50"));
        }

        let single = json!({ "projectId": 1, "fileId": 100 }).to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/versions", &single, now).await;
        assert_eq!(status, 200, "{value}");
        assert_eq!(value["versions"][0]["id"], "cf:1:100");

        let blocked = json!({ "projectId": 2 }).to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/versions", &blocked, now).await;
        assert_eq!((status, value["error"].as_str()), (403, Some("nodist")));
    }

    #[tokio::test]
    async fn only_modpacks_with_a_server_pack_are_found() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let ask = |query: &str, limit: u32, offset: u32| {
            json!({ "kind": "modpack", "query": query, "limit": limit, "offset": offset }).to_string()
        };
        let path = "/v1/curseforge/search";
        let (status, value) = call(&app, &k, "POST", path, &ask("x", 20, 0), keys::now()).await;
        assert_eq!(status, 200, "{value}");
        assert_eq!(value["hits"].as_array().unwrap().len(), 1);
        assert_eq!(value["hits"][0]["projectId"], "cf:20");
        assert_eq!(value["total"], 1, "everything was seen, so the total is exact");

        lock(&fake.seen).clear();
        let (status, value) = call(&app, &k, "POST", path, &ask("many", 50, 100), keys::now()).await;
        assert_eq!((status, value["total"].as_u64()), (200, Some(4500)));
        let mut pages: Vec<String> = lock(&fake.seen).iter().map(|s| s.query.clone()).collect();
        pages.sort();
        assert_eq!(pages.len(), 2);
        assert!(pages[0].contains("index=200&pageSize=50") && pages[1].contains("index=250&pageSize=50"));

        let (status, value) = call(&app, &k, "POST", path, &ask("many", 50, 6000), keys::now()).await;
        assert_eq!((status, value["hits"].as_array().unwrap().len()), (200, 0));
    }

    #[tokio::test]
    async fn versions_of_a_modpack_carry_its_server_pack() {
        let (base, _) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let body = json!({ "projectId": 20, "serverPack": true }).to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/versions", &body, keys::now()).await;
        assert_eq!(status, 200, "{value}");
        let versions = value["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 1, "without a pack, or without its address, it is left out");
        assert_eq!(versions[0]["id"], "cf:20:200");
        assert_eq!(versions[0]["versionNumber"], "Pack 8.8");
        assert_eq!(versions[0]["files"][0]["url"], "cf:20:300");
        assert_eq!(versions[0]["files"][0]["size"], 9);
        assert_eq!(versions[0]["dependencies"], json!([]));

        let body = json!({ "projectId": 1, "serverPack": true }).to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/versions", &body, keys::now()).await;
        assert_eq!((status, value["versions"].as_array().unwrap().len()), (200, 0));
    }

    #[tokio::test]
    async fn mods_are_listed_with_their_distribution() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, false);
        let k = key();
        let now = keys::now();
        let body = json!({ "ids": [10] }).to_string();
        let (status, value) = call(&app, &k, "POST", "/v1/curseforge/mods", &body, now).await;
        assert_eq!(status, 200, "{value}");
        let mods = value["mods"].as_array().unwrap();
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0]["id"], 10);
        assert_eq!(mods[0]["name"], "Mod 10");
        assert_eq!(mods[0]["iconUrl"], "https://mediafilez.forgecdn.net/avatars/10.png");
        assert_eq!(mods[0]["allowModDistribution"], true);
        {
            let seen = lock(&fake.seen);
            let request = seen.iter().find(|s| s.path == "/v1/mods").unwrap();
            assert_eq!(request.key, KEY);
            assert!(request.query.contains("modIds=10"));
        }

        for bad in [json!({ "ids": [] }), json!({ "ids": [0] }), json!({ "ids": (1..=51).collect::<Vec<_>>() })] {
            let (status, value) = call(&app, &k, "POST", "/v1/curseforge/mods", &bad.to_string(), now).await;
            assert_eq!((status, value["error"].as_str()), (400, Some("invalid")), "{bad}");
        }
    }

    #[tokio::test]
    async fn download_streams_bytes_with_the_key_only_to_upstream() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, true);
        let k = key();
        let path = "/v1/curseforge/download/1/100";
        let request = signed_request(&k, "GET", path, "", keys::now());
        let response = router(app.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "application/octet-stream");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["content-length"], "9");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"mod-bytes");

        {
            let seen = lock(&fake.seen);
            for wanted in ["/v1/mods/1", "/v1/mods/1/files/100", "/cdn/ok"] {
                let request = seen.iter().find(|s| s.path == wanted).unwrap_or_else(|| panic!("no {wanted}"));
                assert_eq!(request.key, KEY, "{wanted}");
            }
            let cdn = seen.iter().find(|s| s.path == "/cdn/ok").unwrap();
            assert_eq!(cdn.encoding, "identity");
        }

        // No direct downloadUrl: the download-url endpoint is asked instead.
        let path = "/v1/curseforge/download/1/102";
        let request = signed_request(&k, "GET", path, "", keys::now());
        let response = router(app.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"mod-bytes");
        let seen = lock(&fake.seen);
        assert!(seen.iter().any(|s| s.path == "/v1/mods/1/files/102/download-url"));
    }

    #[tokio::test]
    async fn download_follows_a_redirect_on_the_cdn() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, true);
        let k = key();
        let path = "/v1/curseforge/download/1/104";
        let request = signed_request(&k, "GET", path, "", keys::now());
        let response = router(app.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"mod-bytes");
        let seen = lock(&fake.seen);
        assert!(seen.iter().any(|s| s.path == "/cdn/redirect"));
        assert!(seen.iter().any(|s| s.path == "/cdn/ok"));
    }

    #[tokio::test]
    async fn download_refuses_other_hosts_and_nodist() {
        let (base, fake) = fake_upstream().await;
        let app = app_at(&base, true);
        let k = key();
        let now = keys::now();

        let path = "/v1/curseforge/download/1/101";
        let (status, value) = call(&app, &k, "GET", path, "", now).await;
        assert_eq!((status, value["error"].as_str()), (502, Some("upstream")));
        {
            let seen = lock(&fake.seen);
            assert!(!seen.iter().any(|s| s.path == "/cdn/ok"));
        }

        let path = "/v1/curseforge/download/2/100";
        let (status, value) = call(&app, &k, "GET", path, "", now).await;
        assert_eq!((status, value["error"].as_str()), (403, Some("nodist")));
        {
            let seen = lock(&fake.seen);
            assert!(!seen.iter().any(|s| s.path.starts_with("/v1/mods/2/files")));
            assert!(!seen.iter().any(|s| s.path == "/cdn/ok"));
        }

        let path = "/v1/curseforge/download/abc/100";
        let (status, value) = call(&app, &k, "GET", path, "", now).await;
        assert_eq!((status, value["error"].as_str()), (400, Some("invalid")));
        let path = "/v1/curseforge/download/1/xyz";
        let (status, value) = call(&app, &k, "GET", path, "", now).await;
        assert_eq!((status, value["error"].as_str()), (400, Some("invalid")));
        let path = "/v1/curseforge/download/1/0";
        let (status, value) = call(&app, &k, "GET", path, "", now).await;
        assert_eq!((status, value["error"].as_str()), (400, Some("invalid")));
    }

    #[test]
    fn game_versions_are_checked_and_files_are_mapped() {
        for good in ["1.21.1", "1.7.10", "0", "1-rc_1"] {
            assert!(valid_game_version(good), "{good}");
        }
        for bad in ["", "latest", "v1.21", "../1.21", "1.21/", "1.21 1", "1234567890123456789012"] {
            assert!(!valid_game_version(bad), "{bad}");
        }
        assert!(forgecdn_url("https://edge.forgecdn.net/files/1/2/x.jar").is_some());
        assert!(forgecdn_url("https://mediafilez.forgecdn.net/avatars/x.png").is_some());
        assert!(forgecdn_url("http://edge.forgecdn.net/x.jar").is_none());
        assert!(forgecdn_url("https://edge.forgecdn.net.evil.example/x.jar").is_none());
        assert!(forgecdn_url("https://evilforgecdn.net/x.jar").is_none());
    }
}
