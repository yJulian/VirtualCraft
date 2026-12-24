use super::*;

struct Temp(PathBuf);

impl Temp {
    fn new() -> Temp {
        let dir = std::env::temp_dir().join(format!("vc-imagelist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn image(id: &str, more: &str) -> String {
    format!(
        "[[iso]]\nid = \"{id}\"\nname = \"Test\"\nversion = \"1\"\nurl = \"https://example.org/iso/\"\n\
         file = \"test.iso\"\nsize = 5\n{more}\n"
    )
}

fn list(updated: &str, ids: &[&str]) -> String {
    let images: String = ids.iter().map(|id| image(id, "checksums = \"SUMS\"")).collect();
    format!("format = 1\nname = \"Mine\"\nupdated = \"{updated}\"\n{images}")
}

fn with(locations: &[&str]) -> AppConfig {
    let image_lists = locations.iter().map(|l| ListSetting { location: l.to_string(), enabled: true }).collect();
    AppConfig { image_lists, ..Default::default() }
}

fn none() -> HashMap<String, String> {
    HashMap::new()
}

#[test]
fn the_built_in_list_is_flawless() {
    let own = built_in();
    assert_eq!(own.skipped, Vec::<String>::new());
    assert!(is_date(&own.updated) && own.iso.len() >= 10 && own.cloud.len() >= 3);
    for e in own.iso.iter().chain(&own.cloud) {
        assert!(matches!(e.checksum, Checksum::File(_)), "{}: use the published checksums", e.id);
    }
}

#[test]
fn bad_entries_are_left_out_and_named() {
    let sums = "checksums = \"SUMS\"";
    let mut text = list("2026-01-01", &["good"]);
    let bad = [
        ("path", "\"test.iso\"", "\"../../evil.iso\""),
        ("program", "\"test.iso\"", "\"test.exe\""),
        ("stars", "\"test.iso\"", "\"*-*.iso\""),
        ("http", "https://", "http://"),
        ("nofolder", "/iso/", "/iso"),
        ("future", sums, "checksums = \"SUMS\"\nkind = \"haiku\""),
        ("nosum", sums, ""),
        ("sumpath", "\"SUMS\"", "\"../SUMS\""),
        ("bothsums", sums, "checksums = \"SUMS\"\nsha256 = \"00\""),
        ("escape", "\"Test\"", "\"\\u001b[2J\""),
        ("bidi", "\"Test\"", "\"\\u202etxet\""),
        ("BIG", "", ""),
        // There already.
        ("good", "", ""),
    ];
    for (id, old, new) in bad {
        text += &image(id, sums).replacen(old, new, 1);
    }
    text += "[[iso]]\nid = \"\\u001b[2J\"\n";
    let p = parse(&text).unwrap();
    assert_eq!(p.iso.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["good"]);
    assert_eq!(p.skipped.len(), bad.len() + 1, "{:#?}", p.skipped);
    assert!(p.skipped.iter().all(|s| !s.contains(['\u{1b}', '\u{202e}'])), "{:#?}", p.skipped);
    assert!(p.skipped[0].contains("path") && p.skipped[13].contains("number 15"), "{:#?}", p.skipped);
    let fixed = format!("sha256 = \"{}\"", "A".repeat(64));
    let p = parse(&format!("format = 1\nname = \"x\"\n{}", image("fixed", &fixed))).unwrap();
    assert_eq!(p.iso[0].checksum, Checksum::Sha256("a".repeat(64)));
}

#[test]
fn other_files_are_refused() {
    for (text, why) in [
        ("<html>404</html>", "not a valid image list"),
        ("", "format"),
        ("format = 2\nname = \"x\"", "newer VirtualCraft"),
        ("format = 1", "name"),
        ("format = 1\nname = \"x\"\niso = 3", "not a list"),
    ] {
        let e = format!("{:#}", parse(text).unwrap_err());
        assert!(e.contains(why), "{text}: {e}");
    }
}

#[test]
fn a_newer_list_replaces_the_built_in_one() {
    let t = Temp::new();
    let cfg = AppConfig::default();
    let l = load(&t.0, &cfg, &none());
    assert_eq!((l.lists.len(), l.lists[0].origin), (1, Origin::BuiltIn));
    assert!(l.find_iso("FEDORA").is_some() && l.find_iso("nope").is_none() && l.find_cloud("ubuntu-cloud").is_some());
    assert!(l.iso().all(|e| e.list.is_none() && e.folder.is_none()));
    assert!(needs_refresh(&t.0, &cfg));

    // Older than what this version brings along: not used.
    assert_eq!(refresh_with(&t.0, &cfg, false, &|_| Ok(list("2020-01-01", &["old"]))), none());
    assert_eq!(load(&t.0, &cfg, &none()).lists[0].origin, Origin::BuiltIn);
    assert!(!needs_refresh(&t.0, &cfg), "looked up a moment ago");
    refresh_with(&t.0, &cfg, false, &|_| panic!("not due"));

    refresh_with(&t.0, &cfg, true, &|url| {
        assert_eq!(url, OFFICIAL_URL);
        Ok(list("2099-01-01", &["new"]))
    });
    let l = load(&t.0, &cfg, &none());
    assert_eq!((l.lists[0].origin, l.lists[0].updated.as_str()), (Origin::Fetched, "2099-01-01"));
    assert!(l.find_iso("new").is_some() && l.find_iso("fedora").is_none());

    // Turned off.
    let off = AppConfig { official_images_off: true, ..Default::default() };
    assert_eq!(load(&t.0, &off, &none()).iso().count(), 0);
    refresh_with(&t.0, &off, true, &|_| panic!("off"));
}

#[test]
fn failures_keep_the_last_good_list() {
    let t = Temp::new();
    let url = "https://example.org/mine.toml";
    let cfg = AppConfig { official_images_off: true, ..with(&[url]) };
    assert_eq!(load(&t.0, &cfg, &none()).lists[1].origin, Origin::Nothing);
    refresh_with(&t.0, &cfg, false, &|_| Ok(list("", &["mine"])));
    for answer in [Err("offline"), Ok("<html>hotel login</html>"), Ok("format = 9")] {
        let errors = refresh_with(&t.0, &cfg, true, &|_| answer.map(String::from).map_err(anyhow::Error::msg));
        assert_eq!(errors.len(), 1);
        let l = load(&t.0, &cfg, &errors);
        assert!(l.find_iso("mine").is_some() && l.lists[1].error.is_some());
    }
    // A damaged copy is looked up again, but not at once after a failure.
    fs::write(sources(&cfg)[1].cache(&t.0), "damaged").unwrap();
    assert!(!needs_refresh(&t.0, &cfg));
    fs::remove_file(sources(&cfg)[1].stamp(&t.0)).unwrap();
    assert!(needs_refresh(&t.0, &cfg));
    forget(&t.0, url);
    assert_eq!(fs::read_dir(t.0.join("ImageLists")).unwrap().count(), 0);
}

#[test]
fn lists_do_not_get_in_each_others_way() {
    let t = Temp::new();
    let (a, b) = (t.0.join("a.toml"), t.0.join("b.toml"));
    fs::write(&a, list("", &["ubuntu", "own"])).unwrap();
    fs::write(&b, list("", &["ubuntu"])).unwrap();
    let gone = t.0.join("gone.toml");
    let cfg = with(&[&a, &b, &gone].map(|p| p.to_str().unwrap()));
    let l = load(&t.0, &cfg, &none());
    assert_eq!(l.find_iso("ubuntu").unwrap().name, "Ubuntu Desktop", "the first list keeps its IDs");
    let (x, y) = (l.find_iso("ubuntu@2").unwrap(), l.find_iso("ubuntu@3").unwrap());
    assert_eq!(x.list.as_deref(), Some("Mine"));
    let iso = Path::new("ISOs");
    assert!(x.dir(iso) != y.dir(iso) && x.dir(iso) != iso && x.dir(iso).starts_with(iso));
    assert!(l.lists[3].error.is_some() && l.lists[1].error.is_none());
    assert!(l.lists[1].status().contains("local file"));
}

#[test]
fn locations_are_checked() {
    let cfg = with(&["https://example.org/a.toml"]);
    assert_eq!(check_location(&cfg, " https://example.org/b.toml ").unwrap(), "https://example.org/b.toml");
    let file = std::env::temp_dir().join("x.toml").display().to_string();
    assert_eq!(check_location(&cfg, &format!("\"{file}\"")).unwrap(), file);
    let bad = ["", "x.toml", "http://example.org/a.toml", "file:///a", "https://example.org/a b"];
    for l in bad.into_iter().chain(["https://example.org/a.toml", OFFICIAL_URL]) {
        assert!(check_location(&cfg, l).is_err(), "{l}");
    }
}

#[test]
fn settings_survive_the_library_file() {
    let plain = toml::to_string_pretty(&AppConfig::default()).unwrap();
    assert!(!plain.contains("image"), "{plain}");
    let cfg = AppConfig { official_images_off: true, ..with(&["https://example.org/a.toml"]) };
    let back: AppConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
    assert_eq!((back.image_lists, back.official_images_off), (cfg.image_lists, true));
}
