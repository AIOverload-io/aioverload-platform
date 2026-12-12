//! xtask — monorepo task runner (ADR-0024 §5).
//!
//! `cargo metadata` is the single authoritative dependency DAG; this tool
//! reads it and never keeps a second graph. Std-only by design (no external
//! crates), cross-platform (Windows dev host, Linux CI).
//!
//! Commands:
//!   affected --base `<ref>` [--format json|matrix|sqlx-matrix]
//!     Prints the affected-crate set for `git diff <base>...HEAD` as JSON.
//!     `json`   -> {"all":bool,"reason":"...","affected":["aioverload-..."]}
//!     `matrix` -> GitHub Actions matrix {"include":[{crate,features,...}]}
//!     A crate whose changed files are ALL isolated test files (its tests/
//!     or tests-js/ tree) expands through dev and non-Cargo edges only —
//!     its production dependents' builds are untouched; every other change
//!     expands through the full reverse closure.
//!     Failure of any mapping step (cargo metadata error, git error,
//!     unknown path) fails toward running EVERYTHING, never toward skipping.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

// ---------------------------------------------------------------------------
// Minimal JSON (std-only). Machine-generated input (cargo metadata) and the
// small committed config files are the only consumers.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num,
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Result<Json, String> {
        let mut p = Parser {
            b: text.as_bytes(),
            i: 0,
        };
        let v = p.value()?;
        p.ws();
        if p.i != p.b.len() {
            return Err(format!("trailing bytes at {}", p.i));
        }
        Ok(v)
    }

    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.lit(b"true", Json::Bool(true)),
            Some(b'f') => self.lit(b"false", Json::Bool(false)),
            Some(b'n') => self.lit(b"null", Json::Null),
            Some(_) => self.num(),
            None => Err("unexpected end of input".into()),
        }
    }

    fn lit(&mut self, word: &[u8], v: Json) -> Result<Json, String> {
        if self.b.len() >= self.i + word.len() && &self.b[self.i..self.i + word.len()] == word {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("bad literal at {}", self.i))
        }
    }

    fn num(&mut self) -> Result<Json, String> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.i += 1;
        }
        if self.i == start {
            return Err(format!("bad value at {}", self.i));
        }
        Ok(Json::Num)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err(format!("expected string at {}", self.i));
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.b.get(self.i) {
                None => return Err("unterminated string".into()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = *self.b.get(self.i).ok_or("unterminated escape")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.b.get(self.i..self.i + 4).ok_or("short \\u escape")?;
                            let code = u32::from_str_radix(
                                std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?,
                                16,
                            )
                            .map_err(|_| "bad \\u escape")?;
                            self.i += 4;
                            // Surrogate pairs: cargo metadata emits non-BMP as
                            // pairs; combine when both halves are present.
                            if (0xD800..0xDC00).contains(&code)
                                && self.b.get(self.i) == Some(&b'\\')
                                && self.b.get(self.i + 1) == Some(&b'u')
                            {
                                let hex2 = self
                                    .b
                                    .get(self.i + 2..self.i + 6)
                                    .ok_or("short \\u escape")?;
                                let low = u32::from_str_radix(
                                    std::str::from_utf8(hex2).map_err(|_| "bad \\u escape")?,
                                    16,
                                )
                                .map_err(|_| "bad \\u escape")?;
                                if (0xDC00..0xE000).contains(&low) {
                                    self.i += 6;
                                    let c = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(char::from_u32(c).ok_or("bad surrogate pair")?);
                                    continue;
                                }
                            }
                            out.push(char::from_u32(code).ok_or("bad \\u escape")?);
                        }
                        _ => return Err(format!("bad escape \\{}", e as char)),
                    }
                }
                Some(&c) => {
                    // UTF-8 passthrough: copy the full code point.
                    let len = utf8_len(c);
                    let s = self.b.get(self.i..self.i + len).ok_or("bad utf-8")?;
                    out.push_str(std::str::from_utf8(s).map_err(|_| "bad utf-8")?);
                    self.i += len;
                }
            }
        }
    }

    fn obj(&mut self) -> Result<Json, String> {
        self.i += 1; // {
        let mut kv = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Json::Obj(kv));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err(format!("expected ':' at {}", self.i));
            }
            self.i += 1;
            let v = self.value()?;
            kv.push((k, v));
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(kv));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.i)),
            }
        }
    }

    fn arr(&mut self) -> Result<Json, String> {
        self.i += 1; // [
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.i)),
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Workspace model from cargo metadata
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Member {
    name: String,
    dir: String, // relative to workspace root, '/'-separated
}

/// The kind of one resolved dependency edge, as cargo reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeKind {
    Normal,
    Build,
    Dev,
}

#[derive(Debug)]
struct Workspace {
    members: Vec<Member>,
    /// (dependent, dependency, kind) — one entry per declared kind, so a
    /// dependency declared both normal and dev appears twice; exactly as
    /// cargo's resolve graph reports them.
    edges: Vec<(String, String, EdgeKind)>,
}

fn norm_path(p: &str) -> String {
    p.replace('\\', "/")
}

fn parse_metadata(text: &str) -> Result<Workspace, String> {
    let v = Json::parse(text)?;
    let root = norm_path(
        v.get("workspace_root")
            .and_then(Json::as_str)
            .ok_or("metadata: no workspace_root")?,
    );
    let member_ids: BTreeSet<&str> = v
        .get("workspace_members")
        .and_then(Json::as_arr)
        .ok_or("metadata: no workspace_members")?
        .iter()
        .filter_map(Json::as_str)
        .collect();

    let mut members = Vec::new();
    let mut id_to_name = std::collections::HashMap::new();
    for pkg in v
        .get("packages")
        .and_then(Json::as_arr)
        .ok_or("metadata: no packages")?
    {
        let id = pkg.get("id").and_then(Json::as_str).unwrap_or("");
        if !member_ids.contains(id) {
            continue;
        }
        let name = pkg
            .get("name")
            .and_then(Json::as_str)
            .ok_or("metadata: package without name")?
            .to_string();
        let manifest = norm_path(
            pkg.get("manifest_path")
                .and_then(Json::as_str)
                .ok_or("metadata: package without manifest_path")?,
        );
        let dir = manifest
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .ok_or("metadata: bad manifest_path")?;
        let dir = dir
            .strip_prefix(&format!("{root}/"))
            .ok_or_else(|| format!("metadata: member {name} outside workspace root"))?
            .to_string();
        id_to_name.insert(id.to_string(), name.clone());
        members.push(Member { name, dir });
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));

    let mut edges = Vec::new();
    if let Some(nodes) = v
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Json::as_arr)
    {
        for node in nodes {
            let id = node.get("id").and_then(Json::as_str).unwrap_or("");
            let Some(from) = id_to_name.get(id) else {
                continue;
            };
            for dep in node.get("deps").and_then(Json::as_arr).unwrap_or(&[]) {
                let dep_id = dep.get("pkg").and_then(Json::as_str).unwrap_or("");
                if let Some(to) = id_to_name.get(dep_id) {
                    match dep.get("dep_kinds").and_then(Json::as_arr) {
                        Some(kinds) if !kinds.is_empty() => {
                            for kind in kinds {
                                edges.push((from.clone(), to.clone(), edge_kind(kind)));
                            }
                        }
                        // no dep_kinds reported: assume a normal edge (the
                        // wider expansion — the safe direction)
                        _ => edges.push((from.clone(), to.clone(), EdgeKind::Normal)),
                    }
                }
            }
        }
    }
    Ok(Workspace { members, edges })
}

/// One dep_kinds entry: a null kind is a normal edge, "build"/"dev" the
/// build/dev edges; anything unexpected degrades to normal (the wider,
/// safe expansion).
fn edge_kind(kind: &Json) -> EdgeKind {
    match kind.get("kind") {
        Some(Json::Str(s)) if s == "dev" => EdgeKind::Dev,
        Some(Json::Str(s)) if s == "build" => EdgeKind::Build,
        _ => EdgeKind::Normal,
    }
}

/// Committed non-Cargo edges (tools/xtask/non-cargo-edges.txt):
/// `dependent -> dependency` per line, `#` comments.
fn parse_non_cargo_edges(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let (a, b) = l.split_once("->")?;
            Some((a.trim().to_string(), b.trim().to_string()))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Affected computation
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
struct Affected {
    all: bool,
    reason: String,
    crates: Vec<String>,
}

fn crate_members(ws: &Workspace) -> Vec<&Member> {
    ws.members
        .iter()
        .filter(|m| m.dir.starts_with("crates/"))
        .collect()
}

fn all_crates(ws: &Workspace, reason: &str) -> Affected {
    Affected {
        all: true,
        reason: reason.to_string(),
        crates: crate_members(ws).iter().map(|m| m.name.clone()).collect(),
    }
}

fn compute_affected(
    ws: &Workspace,
    changed: &[String],
    non_cargo_edges: &[(String, String)],
) -> Affected {
    let crates = crate_members(ws);
    let crate_names: BTreeSet<&str> = crates.iter().map(|m| m.name.as_str()).collect();
    let member_names: BTreeSet<&str> = ws.members.iter().map(|m| m.name.as_str()).collect();

    // Seed classification: a crate whose changed files are ALL isolated
    // test files (its tests/ or tests-js/ tree) is a test-only seed; any
    // other file (src, contracts, migrations, manifests) is a full seed.
    let mut full_seeds: BTreeSet<String> = BTreeSet::new();
    let mut test_seeds: BTreeSet<String> = BTreeSet::new();
    for file in changed {
        let f = norm_path(file);
        match f.strip_prefix("crates/") {
            Some(rest) => {
                let seg = rest.split('/').next().unwrap_or("");
                let dir = format!("crates/{seg}");
                match crates.iter().find(|m| m.dir == dir) {
                    Some(m) => {
                        let inner = rest[seg.len()..].strip_prefix('/').unwrap_or("");
                        if inner.starts_with("tests/") || inner.starts_with("tests-js/") {
                            test_seeds.insert(m.name.clone());
                        } else {
                            full_seeds.insert(m.name.clone());
                        }
                    }
                    None => return all_crates(ws, &format!("unknown crate path: {f}")),
                }
            }
            None => return all_crates(ws, &format!("root/non-crate path: {f}")),
        }
    }
    // A crate with both test and non-test changes is a full seed.
    for name in &full_seeds {
        test_seeds.remove(name);
    }

    // Transitive dependents over the cargo edges plus the committed
    // non-Cargo edges. Full seeds expand over every edge kind; test-only
    // seeds expand over dev and non-Cargo edges only — a tests/ change
    // never reaches a production dependent's build. The two closures run
    // from their own seeds: a crate pulled in through a dev edge must not
    // go on to pull its own production dependents.
    let non_cargo: Vec<(String, String)> = non_cargo_edges
        .iter()
        .filter(|(a, b)| member_names.contains(a.as_str()) && member_names.contains(b.as_str()))
        .cloned()
        .collect();
    let all_edges: Vec<(String, String)> = ws
        .edges
        .iter()
        .map(|(a, b, _)| (a.clone(), b.clone()))
        .chain(non_cargo.iter().cloned())
        .collect();
    let dev_edges: Vec<(String, String)> = ws
        .edges
        .iter()
        .filter(|(_, _, kind)| *kind == EdgeKind::Dev)
        .map(|(a, b, _)| (a.clone(), b.clone()))
        .chain(non_cargo.iter().cloned())
        .collect();

    let mut affected = expand(full_seeds, &all_edges);
    affected.extend(expand(test_seeds, &dev_edges));

    Affected {
        all: false,
        reason: "affected closure over cargo metadata + non-cargo edges".to_string(),
        crates: affected
            .into_iter()
            .filter(|n| crate_names.contains(n.as_str()))
            .collect(),
    }
}

/// The reverse-closure fixpoint: a dependent joins when its dependency is
/// affected.
fn expand(mut affected: BTreeSet<String>, edges: &[(String, String)]) -> BTreeSet<String> {
    loop {
        let mut grew = false;
        for (dependent, dependency) in edges {
            if affected.contains(dependency) && !affected.contains(dependent) {
                affected.insert(dependent.clone());
                grew = true;
            }
        }
        if !grew {
            return affected;
        }
    }
}

// ---------------------------------------------------------------------------
// Per-crate CI extras (tools/ci-extras.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Extras {
    feature_configs: Vec<String>,
    test_args: String,
    doc_pre_clean: bool,
    sqlx_offline: bool,
    sqlx: bool,
    bridge_image: bool,
}

impl Default for Extras {
    fn default() -> Self {
        Extras {
            feature_configs: vec![String::new()],
            test_args: String::new(),
            doc_pre_clean: false,
            sqlx_offline: false,
            sqlx: false,
            bridge_image: false,
        }
    }
}

fn parse_extras(text: &str) -> Result<BTreeMap<String, Extras>, String> {
    let v = Json::parse(text)?;
    let Json::Obj(top) = v else {
        return Err("extras: top level must be an object".into());
    };
    let mut out = BTreeMap::new();
    for (name, body) in top {
        let mut e = Extras::default();
        if let Some(arr) = body.get("feature_configs").and_then(Json::as_arr) {
            e.feature_configs = arr
                .iter()
                .filter_map(Json::as_str)
                .map(str::to_string)
                .collect();
            if e.feature_configs.is_empty() {
                e.feature_configs.push(String::new());
            }
        }
        if let Some(s) = body.get("test_args").and_then(Json::as_str) {
            e.test_args = s.to_string();
        }
        if let Some(b) = body.get("doc_pre_clean").and_then(Json::as_bool) {
            e.doc_pre_clean = b;
        }
        if let Some(b) = body.get("sqlx_offline").and_then(Json::as_bool) {
            e.sqlx_offline = b;
        }
        if let Some(b) = body.get("sqlx").and_then(Json::as_bool) {
            e.sqlx = b;
        }
        if let Some(b) = body.get("bridge_image").and_then(Json::as_bool) {
            e.bridge_image = b;
        }
        out.insert(name, e);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn render_json(a: &Affected) -> String {
    let crates = a
        .crates
        .iter()
        .map(|c| format!("\"{}\"", esc(c)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"all\":{},\"reason\":\"{}\",\"affected\":[{}]}}",
        a.all,
        esc(&a.reason),
        crates
    )
}

fn render_matrix(a: &Affected, extras: &BTreeMap<String, Extras>) -> String {
    let mut include = Vec::new();
    for name in &a.crates {
        let e = extras.get(name).cloned().unwrap_or_default();
        for cfg in &e.feature_configs {
            include.push(format!(
                "{{\"crate\":\"{}\",\"features\":\"{}\",\"test_args\":\"{}\",\"doc_pre_clean\":\"{}\",\"sqlx_offline\":\"{}\",\"bridge_image\":\"{}\"}}",
                esc(name),
                esc(cfg),
                esc(&e.test_args),
                e.doc_pre_clean,
                e.sqlx_offline,
                e.bridge_image
            ));
        }
    }
    if include.is_empty() {
        // GitHub rejects an empty matrix vector; the sentinel instance is
        // skipped by the job-level `if: matrix.crate != 'none'`.
        include.push(
            "{\"crate\":\"none\",\"features\":\"\",\"test_args\":\"\",\"doc_pre_clean\":\"false\",\"sqlx_offline\":\"false\",\"bridge_image\":\"false\"}"
                .to_string(),
        );
    }
    format!("{{\"include\":[{}]}}", include.join(","))
}

/// The online sqlx gate matrix: only the affected crates that own a
/// committed .sqlx cache (extras `sqlx: true`).
fn render_sqlx_matrix(a: &Affected, extras: &BTreeMap<String, Extras>) -> String {
    let include: Vec<String> = a
        .crates
        .iter()
        .filter(|n| extras.get(*n).map(|e| e.sqlx).unwrap_or(false))
        .map(|n| format!("{{\"crate\":\"{}\"}}", esc(n)))
        .collect();
    if include.is_empty() {
        return "{\"include\":[{\"crate\":\"none\"}]}".to_string();
    }
    format!("{{\"include\":[{}]}}", include.join(","))
}

// ---------------------------------------------------------------------------
// IO shell
// ---------------------------------------------------------------------------

fn find_workspace_root(start: &Path) -> Result<PathBuf, String> {
    let mut dir = start.to_path_buf();
    loop {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file() {
            let text = fs::read_to_string(&manifest)
                .map_err(|e| format!("read {}: {e}", manifest.display()))?;
            if text.contains("[workspace]") {
                return Ok(dir);
            }
        }
        if !dir.pop() {
            return Err("no workspace root (Cargo.toml with [workspace]) above cwd".into());
        }
    }
}

fn crate_dirs_from_fs(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(root.join("crates")) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.join("Cargo.toml").is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                out.push(name.to_string());
            }
        }
    }
    out.sort();
    out
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("affected") {
        return Err("usage: cargo xtask affected --base <ref> [--format json|matrix]".into());
    }
    let mut base: Option<String> = None;
    let mut format = "json";
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base = Some(args.get(i).ok_or("--base needs a value")?.clone());
            }
            "--format" => {
                i += 1;
                format = args.get(i).ok_or("--format needs a value")?;
                if format != "json" && format != "matrix" && format != "sqlx-matrix" {
                    return Err(format!("unknown --format {format}"));
                }
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }

    let root = find_workspace_root(&env::current_dir().map_err(|e| e.to_string())?)?;

    // cargo metadata is the authoritative DAG. Any failure fails toward ALL.
    let ws = match cargo_metadata(&root) {
        Ok(ws) => ws,
        Err(e) => {
            let names = crate_dirs_from_fs(&root);
            let a = Affected {
                all: true,
                reason: format!("cargo metadata failed ({e}); failing toward all"),
                crates: names,
            };
            return print(&a, format, &root);
        }
    };

    let base = base.unwrap_or_default();
    if base.is_empty() {
        return print(&all_crates(&ws, "no base ref (full run)"), format, &root);
    }
    let diff = Command::new("git")
        .args(["diff", "--name-only", &format!("{base}...HEAD")])
        .current_dir(&root)
        .output();
    let changed: Vec<String> = match diff {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(str::to_string)
            .filter(|l| !l.is_empty())
            .collect(),
        Ok(o) => {
            return print(
                &all_crates(
                    &ws,
                    &format!(
                        "git diff failed: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    ),
                ),
                format,
                &root,
            );
        }
        Err(e) => {
            return print(
                &all_crates(&ws, &format!("git spawn failed: {e}")),
                format,
                &root,
            );
        }
    };

    let edges_text =
        fs::read_to_string(root.join("tools/xtask/non-cargo-edges.txt")).unwrap_or_default();
    let non_cargo_edges = parse_non_cargo_edges(&edges_text);

    let affected = compute_affected(&ws, &changed, &non_cargo_edges);
    print(&affected, format, &root)
}

fn cargo_metadata(root: &Path) -> Result<Workspace, String> {
    let out = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("spawn cargo: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    parse_metadata(&String::from_utf8_lossy(&out.stdout))
}

fn print(a: &Affected, format: &str, root: &Path) -> Result<(), String> {
    match format {
        "json" => println!("{}", render_json(a)),
        "matrix" | "sqlx-matrix" => {
            let extras_text = fs::read_to_string(root.join("tools/ci-extras.json"))
                .map_err(|e| format!("read tools/ci-extras.json: {e}"))?;
            let extras = parse_extras(&extras_text)?;
            if format == "matrix" {
                println!("{}", render_matrix(a, &extras));
            } else {
                println!("{}", render_sqlx_matrix(a, &extras));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: the synthetic proofs (leaf->leaf, shared->all, root->all,
// metadata failure->all, non-Cargo edges, the test-only expansion) run
// against fixture graphs, so they hold no matter which crates have migrated
// so far.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "workspace_root": "/ws",
      "workspace_members": ["id-shared", "id-events", "id-iam", "id-xtask"],
      "packages": [
        {"id": "id-shared", "name": "aioverload-shared", "manifest_path": "/ws/crates/aioverload-shared/Cargo.toml"},
        {"id": "id-events", "name": "aioverload-events", "manifest_path": "/ws/crates/aioverload-events/Cargo.toml"},
        {"id": "id-iam", "name": "aioverload-iam", "manifest_path": "/ws/crates/aioverload-iam/Cargo.toml"},
        {"id": "id-xtask", "name": "xtask", "manifest_path": "/ws/tools/xtask/Cargo.toml"},
        {"id": "id-serde", "name": "serde", "manifest_path": "/registry/serde/Cargo.toml"}
      ],
      "resolve": {"nodes": [
        {"id": "id-shared", "deps": [{"pkg": "id-serde"}]},
        {"id": "id-events", "deps": [{"pkg": "id-shared"}]},
        {"id": "id-iam", "deps": [{"pkg": "id-shared"}]},
        {"id": "id-xtask", "deps": []}
      ]}
    }"#;

    const BRIDGE_FIXTURE: &str = r#"{
      "workspace_root": "/ws",
      "workspace_members": ["id-launcher", "id-bridge"],
      "packages": [
        {"id": "id-launcher", "name": "aioverload-launcher", "manifest_path": "/ws/crates/aioverload-launcher/Cargo.toml"},
        {"id": "id-bridge", "name": "aioverload-bridge", "manifest_path": "/ws/crates/aioverload-bridge/Cargo.toml"}
      ],
      "resolve": {"nodes": [
        {"id": "id-launcher", "deps": []},
        {"id": "id-bridge", "deps": []}
      ]}
    }"#;

    const IAM_FIXTURE: &str = r#"{
      "workspace_root": "/ws",
      "workspace_members": ["id-iam", "id-sandbox", "id-workflows"],
      "packages": [
        {"id": "id-iam", "name": "aioverload-iam", "manifest_path": "/ws/crates/aioverload-iam/Cargo.toml"},
        {"id": "id-sandbox", "name": "aioverload-sandbox", "manifest_path": "/ws/crates/aioverload-sandbox/Cargo.toml"},
        {"id": "id-workflows", "name": "aioverload-workflows", "manifest_path": "/ws/crates/aioverload-workflows/Cargo.toml"}
      ],
      "resolve": {"nodes": [
        {"id": "id-iam", "deps": []},
        {"id": "id-sandbox", "deps": []},
        {"id": "id-workflows", "deps": []}
      ]}
    }"#;

    /// One crate consumed through a NORMAL edge (app) and a DEV edge
    /// (consumer) — the two expansions of the test-only rule.
    const DEV_FIXTURE: &str = r#"{
      "workspace_root": "/ws",
      "workspace_members": ["id-core", "id-app", "id-consumer"],
      "packages": [
        {"id": "id-core", "name": "aioverload-core", "manifest_path": "/ws/crates/aioverload-core/Cargo.toml"},
        {"id": "id-app", "name": "aioverload-app", "manifest_path": "/ws/crates/aioverload-app/Cargo.toml"},
        {"id": "id-consumer", "name": "aioverload-consumer", "manifest_path": "/ws/crates/aioverload-consumer/Cargo.toml"}
      ],
      "resolve": {"nodes": [
        {"id": "id-core", "deps": []},
        {"id": "id-app", "deps": [{"pkg": "id-core", "dep_kinds": [{"kind": null, "target": null}]}]},
        {"id": "id-consumer", "deps": [{"pkg": "id-core", "dep_kinds": [{"kind": "dev", "target": null}]}]}
      ]}
    }"#;

    /// Two crates with NO cargo edge between them — the #[path] test-support
    /// coupling the non-Cargo edge list carries.
    const PATH_FIXTURE: &str = r#"{
      "workspace_root": "/ws",
      "workspace_members": ["id-connectors", "id-workitems"],
      "packages": [
        {"id": "id-connectors", "name": "aioverload-connectors", "manifest_path": "/ws/crates/aioverload-connectors/Cargo.toml"},
        {"id": "id-workitems", "name": "aioverload-workitems", "manifest_path": "/ws/crates/aioverload-workitems/Cargo.toml"}
      ],
      "resolve": {"nodes": [
        {"id": "id-connectors", "deps": []},
        {"id": "id-workitems", "deps": []}
      ]}
    }"#;

    /// The reviewed couplings, in the file's `<dependent> -> <dependency>`
    /// direction: launcher's acceptance tests build the bridge image from
    /// local bridge source; sandbox's and workflows' OpenAPI tests read
    /// iam's committed contract; workitems' test support includes the
    /// connectors' simulated GitHub by path.
    const REVIEWED_EDGES: &str = "aioverload-launcher -> aioverload-bridge\n\
                                  aioverload-sandbox -> aioverload-iam\n\
                                  aioverload-workflows -> aioverload-iam\n\
                                  aioverload-workitems -> aioverload-connectors\n";

    fn changed(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn json_parser_roundtrip() {
        let v = Json::parse(r#"{"a":[1,"x\n",true,null,{"b":"é"}],"c":{}}"#).unwrap();
        let a = v.get("a").and_then(Json::as_arr).unwrap();
        assert_eq!(a[1].as_str(), Some("x\n"));
        assert_eq!(a[4].get("b").and_then(Json::as_str), Some("é"));
        assert!(matches!(v.get("c"), Some(Json::Obj(_))));
        assert!(Json::parse("{bad").is_err());
    }

    #[test]
    fn metadata_members_and_edges() {
        let ws = parse_metadata(FIXTURE).unwrap();
        let names: Vec<&str> = ws.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "aioverload-events",
                "aioverload-iam",
                "aioverload-shared",
                "xtask"
            ]
        );
        assert!(ws.edges.contains(&(
            "aioverload-events".into(),
            "aioverload-shared".into(),
            EdgeKind::Normal
        )));
        assert!(ws.edges.contains(&(
            "aioverload-iam".into(),
            "aioverload-shared".into(),
            EdgeKind::Normal
        )));
        // external deps (serde) are not member edges
        assert!(!ws.edges.iter().any(|(_, b, _)| b == "serde"));
    }

    #[test]
    fn leaf_change_affects_leaf_only() {
        let ws = parse_metadata(FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-iam/src/lib.rs"]), &[]);
        assert_eq!(a.crates, ["aioverload-iam"]);
        assert!(!a.all);
    }

    #[test]
    fn shared_change_affects_all_dependents() {
        let ws = parse_metadata(FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-shared/src/lib.rs"]), &[]);
        assert_eq!(
            a.crates,
            ["aioverload-events", "aioverload-iam", "aioverload-shared"]
        );
    }

    #[test]
    fn root_file_affects_all() {
        let ws = parse_metadata(FIXTURE).unwrap();
        for f in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "tools/xtask/src/main.rs",
            ".github/workflows/ci.yml",
        ] {
            let a = compute_affected(&ws, &changed(&[f]), &[]);
            assert!(a.all, "{f} must mark all");
            assert_eq!(
                a.crates,
                ["aioverload-events", "aioverload-iam", "aioverload-shared"]
            );
        }
    }

    #[test]
    fn unknown_crate_path_affects_all() {
        let ws = parse_metadata(FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-ghost/src/lib.rs"]), &[]);
        assert!(a.all);
    }

    #[test]
    fn metadata_failure_fails_toward_all() {
        assert!(parse_metadata("{not json").is_err());
        assert!(parse_metadata("{\"workspace_root\":1}").is_err());
        // the shell falls back to a filesystem scan + all=true; here the
        // directory convention is what matters:
        let tmp = env::temp_dir().join(format!("xtask-test-{}", std::process::id()));
        let crate_dir = tmp.join("crates/aioverload-demo");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::write(crate_dir.join("Cargo.toml"), "[package]").unwrap();
        assert_eq!(crate_dirs_from_fs(&tmp), ["aioverload-demo"]);
        fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn non_cargo_edge_bridge_launcher() {
        let ws = parse_metadata(BRIDGE_FIXTURE).unwrap();
        let edges = parse_non_cargo_edges(REVIEWED_EDGES);
        // launcher's acceptance tests build the bridge image from local
        // bridge source: a bridge change affects launcher too.
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-bridge/src/main.rs"]),
            &edges,
        );
        assert_eq!(a.crates, ["aioverload-bridge", "aioverload-launcher"]);
        // control: a launcher change does NOT affect bridge
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-launcher/src/main.rs"]),
            &edges,
        );
        assert_eq!(a.crates, ["aioverload-launcher"]);
    }

    #[test]
    fn non_cargo_edge_iam_fixture_couplings() {
        let ws = parse_metadata(IAM_FIXTURE).unwrap();
        let edges = parse_non_cargo_edges(REVIEWED_EDGES);
        // sandbox's and workflows' OpenAPI tests read iam's committed
        // contract: an iam change affects both readers.
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-iam/contracts/openapi.json"]),
            &edges,
        );
        assert_eq!(
            a.crates,
            [
                "aioverload-iam",
                "aioverload-sandbox",
                "aioverload-workflows"
            ]
        );
        // control: a sandbox change does NOT affect iam or workflows
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-sandbox/src/lib.rs"]),
            &edges,
        );
        assert_eq!(a.crates, ["aioverload-sandbox"]);
    }

    #[test]
    fn test_only_change_excludes_production_dependents() {
        let ws = parse_metadata(DEV_FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-core/tests/it.rs"]), &[]);
        assert_eq!(a.crates, ["aioverload-consumer", "aioverload-core"]);
        assert!(!a.all);
    }

    #[test]
    fn test_only_change_includes_dev_dependents() {
        let ws = parse_metadata(DEV_FIXTURE).unwrap();
        // tests-js/ is the portal's client-test tree — the same rule.
        for path in [
            "crates/aioverload-core/tests/it.rs",
            "crates/aioverload-core/tests/support/helper.rs",
            "crates/aioverload-core/tests-js/api.test.mjs",
        ] {
            let a = compute_affected(&ws, &changed(&[path]), &[]);
            assert!(
                a.crates.contains(&"aioverload-consumer".to_string()),
                "{path} must reach the dev-dependent"
            );
        }
    }

    #[test]
    fn test_only_change_reaches_non_cargo_test_consumer() {
        // The connectors' simulated GitHub is compiled into the workitems
        // suite by #[path]; with no cargo edge at all, the committed
        // non-Cargo edge still selects workitems on a test-only change.
        let ws = parse_metadata(PATH_FIXTURE).unwrap();
        let edges = parse_non_cargo_edges(REVIEWED_EDGES);
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-connectors/tests/support/github_sim.rs"]),
            &edges,
        );
        assert_eq!(a.crates, ["aioverload-connectors", "aioverload-workitems"]);
    }

    #[test]
    fn src_change_keeps_the_full_reverse_closure() {
        let ws = parse_metadata(DEV_FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-core/src/lib.rs"]), &[]);
        assert_eq!(
            a.crates,
            ["aioverload-app", "aioverload-consumer", "aioverload-core"]
        );
    }

    #[test]
    fn mixed_test_and_src_changes_keep_the_full_closure() {
        let ws = parse_metadata(DEV_FIXTURE).unwrap();
        let a = compute_affected(
            &ws,
            &changed(&[
                "crates/aioverload-core/tests/it.rs",
                "crates/aioverload-core/src/lib.rs",
            ]),
            &[],
        );
        assert_eq!(
            a.crates,
            ["aioverload-app", "aioverload-consumer", "aioverload-core"]
        );
    }

    #[test]
    fn test_only_file_of_an_unknown_crate_still_fails_toward_all() {
        let ws = parse_metadata(DEV_FIXTURE).unwrap();
        let a = compute_affected(&ws, &changed(&["crates/aioverload-ghost/tests/it.rs"]), &[]);
        assert!(a.all);
    }

    #[test]
    fn committed_edge_list_is_the_reviewed_set() {
        // Pin the real committed file, not only inline fixtures: the Round A
        // review blocker was a wrong direction in this file.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("non-cargo-edges.txt");
        let text = fs::read_to_string(&path).unwrap();
        let edges = parse_non_cargo_edges(&text);
        assert_eq!(
            edges,
            [
                (
                    "aioverload-launcher".to_string(),
                    "aioverload-bridge".to_string()
                ),
                (
                    "aioverload-sandbox".to_string(),
                    "aioverload-iam".to_string()
                ),
                (
                    "aioverload-workflows".to_string(),
                    "aioverload-iam".to_string()
                ),
                (
                    "aioverload-workitems".to_string(),
                    "aioverload-connectors".to_string()
                ),
                (
                    "aioverload-app".to_string(),
                    "aioverload-connectors".to_string()
                ),
            ]
        );
    }

    #[test]
    fn non_cargo_edge_inert_until_members_exist() {
        let ws = parse_metadata(FIXTURE).unwrap();
        let edges = parse_non_cargo_edges("aioverload-bridge -> aioverload-launcher");
        let a = compute_affected(
            &ws,
            &changed(&["crates/aioverload-shared/src/lib.rs"]),
            &edges,
        );
        assert_eq!(
            a.crates,
            ["aioverload-events", "aioverload-iam", "aioverload-shared"]
        );
    }

    #[test]
    fn extras_parse_and_matrix_render() {
        let extras = parse_extras(
            r#"{"aioverload-shared":{"feature_configs":["","--features http,objects"],"test_args":"","doc_pre_clean":false},"aioverload-harness":{"feature_configs":[""],"doc_pre_clean":true,"test_args":""},"aioverload-iam-server":{"feature_configs":[""],"sqlx":true,"sqlx_offline":true}}"#,
        )
        .unwrap();
        let a = Affected {
            all: false,
            reason: String::new(),
            crates: vec!["aioverload-shared".into()],
        };
        let m = render_matrix(&a, &extras);
        assert_eq!(
            m,
            "{\"include\":[{\"crate\":\"aioverload-shared\",\"features\":\"\",\"test_args\":\"\",\"doc_pre_clean\":\"false\",\"sqlx_offline\":\"false\",\"bridge_image\":\"false\"},{\"crate\":\"aioverload-shared\",\"features\":\"--features http,objects\",\"test_args\":\"\",\"doc_pre_clean\":\"false\",\"sqlx_offline\":\"false\",\"bridge_image\":\"false\"}]}"
        );
        let empty = Affected {
            all: false,
            reason: String::new(),
            crates: vec![],
        };
        assert!(render_matrix(&empty, &extras).contains("\"crate\":\"none\""));
    }

    #[test]
    fn sqlx_matrix_lists_only_sqlx_crates() {
        let extras = parse_extras(
            r#"{"aioverload-shared":{"feature_configs":[""]},"aioverload-iam-server":{"feature_configs":[""],"sqlx":true,"sqlx_offline":true},"aioverload-sandbox":{"feature_configs":[""],"sqlx":true,"sqlx_offline":true}}"#,
        )
        .unwrap();
        let a = Affected {
            all: false,
            reason: String::new(),
            crates: vec![
                "aioverload-iam-server".into(),
                "aioverload-sandbox".into(),
                "aioverload-shared".into(),
            ],
        };
        assert_eq!(
            render_sqlx_matrix(&a, &extras),
            "{\"include\":[{\"crate\":\"aioverload-iam-server\"},{\"crate\":\"aioverload-sandbox\"}]}"
        );
        let none = Affected {
            all: false,
            reason: String::new(),
            crates: vec!["aioverload-shared".into()],
        };
        assert_eq!(
            render_sqlx_matrix(&none, &extras),
            "{\"include\":[{\"crate\":\"none\"}]}"
        );
    }

    #[test]
    fn windows_paths_normalize() {
        let ws = parse_metadata(&FIXTURE.replace("/ws", "C:\\\\ws")).unwrap();
        let a = compute_affected(&ws, &changed(&["crates\\aioverload-iam\\src\\lib.rs"]), &[]);
        assert_eq!(a.crates, ["aioverload-iam"]);
    }
}
