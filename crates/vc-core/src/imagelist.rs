//! Lists of downloadable images: which there are, where they come from and
//! what is known about them right now.
//!
//! * A list is a TOML file (format: `docs/technical.md`, "Image lists") at an
//!   HTTPS address or, for the user's own lists, also in a local file.
//! * VirtualCraft's own list ([`OFFICIAL_URL`]) lives in a repository of its
//!   own, so that new releases of a distribution need no new VirtualCraft.
//!   A copy is built in and serves until a newer one was fetched.
//! * Fetched lists are kept in `<library>/ImageLists`. A list that cannot be
//!   fetched or read never replaces the last good one.
//!
//! A list decides what gets downloaded and which checksum counts, so whoever
//! writes it is trusted with that. What it cannot do is reach out of the
//! download folders ([`catalog::check_file_name`]), pass for another list's
//! files (each has its own folder) or take the ID of an earlier list's image.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{self, Checksum, Entry, Kind};
use crate::library::AppConfig;

/// VirtualCraft's own list.
pub const OFFICIAL_URL: &str = "https://raw.githubusercontent.com/yJulian/virtualcraft-images/main/images.toml";
const BUILT_IN: &str = include_str!("../images.toml");
/// The newest format this version reads.
const FORMAT: i64 = 1;
/// Lists are looked up again after this time …
const FRESH: Duration = Duration::from_secs(24 * 3600);
/// … and after a failure not before this one.
const RETRY: Duration = Duration::from_secs(3600);
const MAX_BYTES: u64 = 1 << 20;
const MAX_ENTRIES: usize = 500;

/// A list the user added (in `library.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSetting {
    /// HTTPS address or absolute path.
    pub location: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// Where a list comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub location: String,
    /// VirtualCraft's own list.
    pub official: bool,
    pub enabled: bool,
}

impl Source {
    fn is_file(&self) -> bool {
        !self.location.starts_with("https://")
    }

    fn hash(&self) -> String {
        Sha256::digest(self.location.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    fn cache(&self, base: &Path) -> PathBuf {
        base.join("ImageLists").join(format!("{}.toml", self.hash()))
    }

    /// Its age is that of the last failed attempt to fetch the list.
    fn stamp(&self, base: &Path) -> PathBuf {
        self.cache(base).with_extension("tried")
    }
}

/// All lists in their order: VirtualCraft's own, then the user's.
pub fn sources(cfg: &AppConfig) -> Vec<Source> {
    let own = Source { location: OFFICIAL_URL.into(), official: true, enabled: !cfg.official_images_off };
    let more = cfg.image_lists.iter().map(|l| Source { location: l.location.clone(), official: false, enabled: l.enabled });
    std::iter::once(own).chain(more).collect()
}

/// Checks the location of a list to add and gives it back tidied up.
pub fn check_location(cfg: &AppConfig, location: &str) -> Result<String> {
    let l = location.trim().trim_matches('"');
    if l.starts_with("https://") {
        if !https(l) {
            bail!("“{}” is not a valid address", l.escape_debug());
        }
    } else if l.contains("://") {
        bail!("Image lists are only loaded over https://, because they say which checksums count");
    } else if !Path::new(l).is_absolute() {
        bail!("Give an https:// address or the full path of a file");
    }
    if sources(cfg).iter().any(|s| s.location == l) {
        bail!("This list is already there");
    }
    Ok(l.to_string())
}

/// Where the shown content of a list is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The copy in the program.
    BuiltIn,
    /// Fetched, now or earlier.
    Fetched,
    File,
    /// Nothing is known yet (or the list is turned off).
    Nothing,
}

#[derive(Debug, Clone)]
pub struct List {
    pub source: Source,
    /// The list's own name, or its location.
    pub name: String,
    /// Date it gives itself (`YYYY-MM-DD`), may be empty.
    pub updated: String,
    pub origin: Origin,
    pub iso: Vec<Arc<Entry>>,
    pub cloud: Vec<Arc<Entry>>,
    /// Entries that were left out, and why.
    pub skipped: Vec<String>,
    /// Why it could not be read or fetched.
    pub error: Option<String>,
}

impl List {
    /// One line about its state.
    pub fn status(&self) -> String {
        if !self.source.enabled {
            return "off".into();
        }
        let from = match self.origin {
            Origin::Nothing => return "not loaded yet".into(),
            Origin::BuiltIn => "built-in copy",
            Origin::Fetched => "from the Internet",
            Origin::File => "local file",
        };
        let mut s = format!("{} ISO images, {} cloud images, {from}", self.iso.len(), self.cloud.len());
        if !self.updated.is_empty() {
            s += &format!(", as of {}", self.updated);
        }
        if !self.skipped.is_empty() {
            s += &format!(", {} left out", self.skipped.len());
        }
        s
    }
}

/// The images of all lists that are turned on.
#[derive(Debug, Clone, Default)]
pub struct ImageLists {
    pub lists: Vec<List>,
}

impl ImageLists {
    pub fn iso(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.lists.iter().flat_map(|l| &l.iso)
    }

    pub fn cloud(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.lists.iter().flat_map(|l| &l.cloud)
    }

    pub fn find_iso(&self, id: &str) -> Option<&Arc<Entry>> {
        self.iso().find(|e| e.id.eq_ignore_ascii_case(id))
    }

    pub fn find_cloud(&self, id: &str) -> Option<&Arc<Entry>> {
        self.cloud().find(|e| e.id.eq_ignore_ascii_case(id))
    }
}

// ------------------------------------------------------------------ parsing

#[derive(Deserialize)]
struct RawEntry {
    id: String,
    name: String,
    version: String,
    #[serde(default)]
    kind: Option<String>,
    url: String,
    file: String,
    size: u64,
    #[serde(default)]
    checksums: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
}

/// The content of a list file.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub name: String,
    pub updated: String,
    pub iso: Vec<Entry>,
    pub cloud: Vec<Entry>,
    pub skipped: Vec<String>,
}

/// Shown in windows and terminals: no control or text direction characters.
fn plain_text(s: &str, max: usize) -> bool {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(odd)
}

fn is_date(s: &str) -> bool {
    s.len() == 10 && s.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
}

fn https(url: &str) -> bool {
    url.starts_with("https://") && url.len() <= 2000 && url.bytes().all(|b| b.is_ascii_graphic())
}

fn entry(value: toml::Value, endings: &[&str]) -> Result<Entry> {
    let r: RawEntry = value.try_into().map_err(|e: toml::de::Error| anyhow::anyhow!("{}", e.message().escape_debug()))?;
    let id_char = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b);
    if r.id.is_empty() || r.id.len() > 40 || !r.id.bytes().all(id_char) {
        bail!("the id may only have a-z, 0-9, “-” and “.”");
    }
    if !plain_text(&r.name, 80) || !plain_text(&r.version, 30) {
        bail!("name or version is empty, too long or has special characters");
    }
    let kind = match r.kind.as_deref() {
        None | Some("linux") => Kind::Linux,
        Some("bsd") => Kind::Bsd,
        Some(_) => bail!("this kind of system needs a newer VirtualCraft"),
    };
    if !https(&r.url) || !r.url.ends_with('/') || r.url.contains(['?', '#']) {
        bail!("the url must be an https:// folder that ends with “/”");
    }
    if r.file.matches('*').count() > 1 {
        bail!("the file name may have one “*”");
    }
    catalog::check_file_name(&r.file.replace('*', "x"))?;
    if !endings.iter().any(|e| r.file.ends_with(e)) {
        bail!("the file name must end with {}", endings.join(" or "));
    }
    let checksum = match (r.checksums, r.sha256) {
        (Some(f), None) if https(&f) => Checksum::File(f),
        (Some(f), None) => {
            catalog::check_file_name(&f).context("checksums")?;
            Checksum::File(f)
        }
        (None, Some(h)) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            if r.file.contains('*') {
                bail!("a fixed sha256 needs a fixed file name");
            }
            Checksum::Sha256(h.to_ascii_lowercase())
        }
        _ => bail!("either checksums (a file) or sha256 (64 digits) is needed"),
    };
    Ok(Entry {
        id: r.id,
        name: r.name,
        version: r.version,
        kind,
        base: r.url,
        file: r.file,
        size: r.size,
        checksum,
        list: None,
        folder: None,
    })
}

/// Reads the text of a list. Entries that are no good are left out and
/// named; so a newer list can have some an older VirtualCraft does not know.
pub fn parse(text: &str) -> Result<Parsed> {
    let table: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| anyhow::anyhow!("not a valid image list: {}", e.message().escape_debug()))?;
    match table.get("format").and_then(|f| f.as_integer()) {
        Some(1..=FORMAT) => {}
        Some(f) if f > FORMAT => bail!("the list needs a newer VirtualCraft version (format {f})"),
        _ => bail!("not an image list (it has no format number)"),
    }
    let text_of = |key: &str| table.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let name = text_of("name");
    if !plain_text(&name, 60) {
        bail!("the list has no usable name");
    }
    let updated = Some(text_of("updated")).filter(|d| is_date(d)).unwrap_or_default();
    let mut skipped = Vec::new();
    let mut ids = HashSet::new();
    let mut section = |key: &str, endings: &[&str]| -> Result<Vec<Entry>> {
        let Some(v) = table.get(key) else { return Ok(Vec::new()) };
        let entries = v.as_array().with_context(|| format!("“{key}” is not a list of images"))?;
        if entries.len() > MAX_ENTRIES {
            bail!("more than {MAX_ENTRIES} images");
        }
        let mut out = Vec::new();
        for (i, v) in entries.iter().enumerate() {
            match entry(v.clone(), endings) {
                Ok(e) if ids.insert(e.id.clone()) => out.push(e),
                Ok(e) => skipped.push(format!("{key} “{}”: the id is there twice", e.id)),
                Err(e) => {
                    // The ID only if it is harmless to print.
                    let id = v.get("id").and_then(|v| v.as_str()).filter(|s| plain_text(s, 40));
                    let what = id.map_or_else(|| format!("number {}", i + 1), |s| format!("“{s}”"));
                    skipped.push(format!("{key} {what}: {e:#}"));
                }
            }
        }
        Ok(out)
    };
    let iso = section("iso", &[".iso"])?;
    let cloud = section("cloud", &[".qcow2", ".img"])?;
    Ok(Parsed { name, updated, iso, cloud, skipped })
}

// ------------------------------------------------------------------ loading

fn read_limited(from: impl Read) -> Result<String> {
    let mut text = String::new();
    from.take(MAX_BYTES + 1).read_to_string(&mut text).context("read the list")?;
    if text.len() as u64 > MAX_BYTES {
        bail!("the file is too large for an image list");
    }
    Ok(text)
}

fn read_file(path: &Path) -> Result<String> {
    fs::File::open(path).map_err(anyhow::Error::from).and_then(read_limited).with_context(|| path.display().to_string())
}

/// What is known about a list without the network.
fn known(source: &Source, base: &Path) -> Result<Option<(Parsed, Origin)>> {
    if source.is_file() {
        return Ok(Some((parse(&read_file(Path::new(&source.location))?)?, Origin::File)));
    }
    // A damaged copy is fetched again (see `due`).
    let fetched = read_file(&source.cache(base)).ok().and_then(|t| parse(&t).ok());
    if source.official {
        let own = parse(BUILT_IN)?;
        // After an update of the program its own copy may be the newer one.
        return Ok(Some(match fetched {
            Some(f) if f.updated >= own.updated => (f, Origin::Fetched),
            _ => (own, Origin::BuiltIn),
        }));
    }
    Ok(fetched.map(|f| (f, Origin::Fetched)))
}

/// Gives the entries of list number `n` their final IDs: the first list
/// keeps an ID, later ones get a number behind it.
fn finish(entries: Vec<Entry>, n: usize, tag: &Option<(String, String)>, ids: &mut HashSet<String>) -> Vec<Arc<Entry>> {
    let own = |mut e: Entry| {
        if ids.contains(&e.id) {
            e.id = format!("{}@{n}", e.id);
        }
        ids.insert(e.id.clone());
        (e.list, e.folder) = tag.clone().unzip();
        Arc::new(e)
    };
    entries.into_iter().map(own).collect()
}

/// All lists as they are known now; needs no network. `errors` come from
/// [`refresh`].
pub fn load(base: &Path, cfg: &AppConfig, errors: &HashMap<String, String>) -> ImageLists {
    let mut lists = Vec::new();
    let (mut iso_ids, mut cloud_ids) = (HashSet::new(), HashSet::new());
    for (i, source) in sources(cfg).into_iter().enumerate() {
        let mut list = List {
            name: if source.official { "VirtualCraft".into() } else { source.location.clone() },
            updated: String::new(),
            origin: Origin::Nothing,
            iso: Vec::new(),
            cloud: Vec::new(),
            skipped: Vec::new(),
            error: errors.get(&source.location).filter(|_| source.enabled).cloned(),
            source,
        };
        let content = if list.source.enabled { known(&list.source, base) } else { Ok(None) };
        match content {
            Ok(Some((p, origin))) => {
                let tag = (!list.source.official).then(|| (p.name.clone(), format!("list-{}", list.source.hash())));
                list.iso = finish(p.iso, i + 1, &tag, &mut iso_ids);
                list.cloud = finish(p.cloud, i + 1, &tag, &mut cloud_ids);
                list.name = p.name;
                list.updated = p.updated;
                list.skipped = p.skipped;
                list.origin = origin;
            }
            Ok(None) => {}
            Err(e) => list.error = Some(format!("{e:#}")),
        }
        lists.push(list);
    }
    ImageLists { lists }
}

fn younger(path: &Path, than: Duration) -> bool {
    let modified = fs::metadata(path).and_then(|m| m.modified()).ok();
    // A time in the future (the clock was changed) counts as old.
    modified.and_then(|m| SystemTime::now().duration_since(m).ok()).is_some_and(|age| age < than)
}

/// Whether the list should be fetched (again).
fn due(source: &Source, base: &Path) -> bool {
    if !source.enabled || source.is_file() || younger(&source.stamp(base), RETRY) {
        return false;
    }
    let cache = source.cache(base);
    !younger(&cache, FRESH) || read_file(&cache).and_then(|t| parse(&t)).is_err()
}

/// Whether [`refresh`] would use the network.
pub fn needs_refresh(base: &Path, cfg: &AppConfig) -> bool {
    sources(cfg).iter().any(|s| due(s, base))
}

fn fetch(url: &str) -> Result<String> {
    let agent = ureq::AgentBuilder::new()
        .user_agent(concat!("VirtualCraft/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build();
    match agent.get(url).call() {
        Ok(r) => read_limited(r.into_reader()),
        Err(ureq::Error::Status(404, _)) => bail!("there is no list at this address"),
        Err(ureq::Error::Status(s, _)) => bail!("the server answered with error {s}"),
        Err(e) => Err(e.into()),
    }
}

/// Text of the list at an address or in a file (to check it).
pub fn read(location: &str) -> Result<String> {
    if location.starts_with("https://") {
        fetch(location)
    } else {
        read_file(Path::new(location))
    }
}

/// Fetches the lists that are due, with `force` all. Returns what went
/// wrong by location; what was known before stays then.
pub fn refresh(base: &Path, cfg: &AppConfig, force: bool) -> HashMap<String, String> {
    refresh_with(base, cfg, force, &fetch)
}

fn refresh_with(
    base: &Path,
    cfg: &AppConfig,
    force: bool,
    fetch: &dyn Fn(&str) -> Result<String>,
) -> HashMap<String, String> {
    let mut errors = HashMap::new();
    for s in sources(cfg) {
        if !(due(&s, base) || force && s.enabled && !s.is_file()) {
            continue;
        }
        let update = || -> Result<()> {
            fs::create_dir_all(base.join("ImageLists"))?;
            // First, so that a computer without network does not wait each time.
            fs::write(s.stamp(base), "")?;
            let text = fetch(&s.location)?;
            parse(&text)?;
            let cache = s.cache(base);
            let tmp = cache.with_extension(format!("{}.tmp", std::process::id()));
            fs::write(&tmp, text)?;
            fs::rename(&tmp, &cache).inspect_err(|_| drop(fs::remove_file(&tmp)))?;
            let _ = fs::remove_file(s.stamp(base));
            Ok(())
        };
        if let Err(e) = update() {
            errors.insert(s.location.clone(), format!("{e:#}"));
        }
    }
    errors
}

/// Removes what was kept of a list that is no longer used (not its ISOs).
pub fn forget(base: &Path, location: &str) {
    let s = Source { location: location.into(), official: false, enabled: false };
    let _ = fs::remove_file(s.cache(base));
    let _ = fs::remove_file(s.stamp(base));
}

/// The images built into the program.
#[cfg(test)]
pub(crate) fn built_in() -> Parsed {
    parse(BUILT_IN).unwrap()
}

#[cfg(test)]
#[path = "imagelist_tests.rs"]
mod tests;
