// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! cargo xtask lint | brand | licenses | package

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "\
cargo xtask lint
    Checks license headers, the use of names, and that copied files agree.
cargo xtask brand
    Copies brand/ to the extension and to both websites.
cargo xtask licenses
    Prints the libraries in our programs with their license texts.
cargo xtask package --edge FILE --windows FOLDER --drill FILE [--out FOLDER]
    Puts together everything a release needs from finished builds: the server
    kit, the Windows package, the website and the interception drill (FILE is
    pqn-bench). See docs/BUILD.md.
";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask lives in the workspace").to_owned()
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("lint") => lint(),
        Some("brand") => brand(),
        Some("licenses") => licenses().map(|t| print!("{t}")),
        Some("package") => package(args.collect()),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

// --- lint ---------------------------------------------------------------------

/// Every file of the project, without build output.
fn files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(fs::DirEntry::path);
    for e in entries {
        let name = e.file_name();
        if ["target", "node_modules", "corpus", "artifacts", ".git", "dist", "results"].iter().any(|n| name == *n) {
            continue;
        }
        if e.file_type()?.is_dir() { files(&e.path(), out)? } else { out.push(e.path()) }
    }
    Ok(())
}

const HEADER: [&str; 3] = [
    "Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.",
    "Licensed under the Business Source License 1.1 (BSL-1.1).",
    "See LICENSE file in the repository root for full terms.",
];

/// Written by tools, or by others. LICENSE-BOUNDARIES.md has the reasons.
const WITHOUT_HEADER: [&str; 2] = ["tests/e2e/package-lock.json", "crates/pqn-kem/tests/xwing-draft-11.json"];

/// The header opens a file. Only `#!` or the start of a comment may come first.
fn has_header(kind: &str, text: &str) -> bool {
    if kind == "json" {
        return serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| v["_license"] == HEADER.join(" "));
    }
    let top: Vec<&str> = text.lines().take(4).collect();
    (0..2).any(|i| (0..3).all(|k| top.get(i + k).is_some_and(|l| l.ends_with(HEADER[k]))))
}

fn lint() -> Result<()> {
    let root = root();
    let mut all = vec![];
    files(&root, &mut all)?;
    let mut problems = vec![];
    // Written in two parts so that this file passes its own check.
    let mark = ["wire", "guard"].concat();
    let scheme = ["wg", "://"].concat();
    let may_name = ["NOTICE", "LICENSE-BOUNDARIES.md", "docs/PLAN.md", "crates/pqn-tunnel/src/engine.rs"];
    let kinds = ["rs", "js", "mjs", "css", "html", "sh", "ps1", "cmd", "bat", "py", "md", "svg", "toml", "yml", "json", "spthy"];
    let names = [".gitignore", "_headers", "_redirects", "NOTICE"];
    for path in &all {
        let rel = path.strip_prefix(&root)?.to_string_lossy().replace('\\', "/");
        let Ok(text) = fs::read_to_string(path) else { continue };
        let lower = text.to_lowercase();
        if !may_name.contains(&rel.as_str()) && !rel.starts_with("LICENSES/") && lower.contains(&mark) {
            problems.push(format!("{rel} uses a protected name; see LICENSE-BOUNDARIES.md"));
        }
        if rel != "docs/PLAN.md" && lower.contains(&scheme) {
            problems.push(format!("{rel} uses the old address scheme"));
        }
        let kind = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if (kinds.contains(&kind) || names.contains(&name)) && !WITHOUT_HEADER.contains(&rel.as_str()) && !has_header(kind, &text) {
            problems.push(format!("{rel} does not start with the license header"));
        }
    }
    for (from, to) in brand_copies() {
        if fs::read(root.join(&from))? != fs::read(root.join(&to)).unwrap_or_default() {
            problems.push(format!("{to} differs from {from}; run cargo xtask brand"));
        }
    }
    // The host that Chrome starts holds no key, and cannot: no cryptography
    // may be linked into it, on any platform.
    let crypto = [
        "pqn-proto",
        "pqn-kem",
        "pqn-tunnel",
        "ml-kem",
        "x25519-dalek",
        "chacha20poly1305",
        "sha2",
        "sha3",
        "hkdf",
        "rustls",
        "aws-lc-rs",
        "ring",
        "getrandom",
        "rand_core",
        "zeroize",
    ];
    for target in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-gnu"] {
        let tree = String::from_utf8(cargo(&[
            "tree", "-p", "pqn-host", "--target", target, "-e", "normal", "--prefix", "none", "--format", "{p}",
        ])?)?;
        for name in tree.lines().filter_map(|l| l.split_whitespace().next()) {
            if crypto.contains(&name) {
                problems.push(format!("pqn-host links {name} on {target}; it must stay free of cryptography"));
            }
        }
    }
    let version = env!("CARGO_PKG_VERSION");
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(root.join("extension/manifest.json"))?)?;
    if manifest["version"] != version {
        problems.push(format!("the extension is version {}, the programs are {version}", manifest["version"]));
    }
    if problems.is_empty() {
        println!("lint: {} files are fine", all.len());
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

// --- brand ----------------------------------------------------------------------

fn brand_copies() -> Vec<(String, String)> {
    let mut v = vec![];
    for to in ["extension", "website", "site"] {
        for (from, name) in [
            ("base.css", "base.css"),
            ("logo.svg", "logo.svg"),
            ("overpass.woff2", "fonts/overpass.woff2"),
            ("overpass-mono.woff2", "fonts/overpass-mono.woff2"),
        ] {
            v.push((format!("brand/{from}"), format!("{to}/{name}")));
        }
    }
    v
}

fn brand() -> Result<()> {
    for (from, to) in brand_copies() {
        let to = root().join(to);
        fs::create_dir_all(to.parent().ok_or("no folder")?)?;
        fs::copy(root().join(from), to)?;
    }
    Ok(())
}

// --- licenses -------------------------------------------------------------------

fn cargo(args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into())).args(args).current_dir(root()).output()?;
    if o.status.success() { Ok(o.stdout) } else { Err(String::from_utf8_lossy(&o.stderr).into()) }
}

/// The libraries that end up in our programs, on Linux or Windows.
fn linked() -> Result<BTreeSet<(String, String)>> {
    let mut set = BTreeSet::new();
    for target in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-gnu"] {
        for program in ["pqn-host", "pqn-bridge", "pqn-edge"] {
            let out = cargo(&[
                "tree",
                "--package",
                program,
                "--target",
                target,
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
                "--no-dedupe",
            ])?;
            for line in String::from_utf8(out)?.lines() {
                let mut words = line.split_whitespace();
                if let (Some(name), Some(version)) = (words.next(), words.next())
                    && !line.contains("(proc-macro)")
                    && !name.starts_with("pqn-")
                {
                    set.insert((name.to_owned(), version.trim_start_matches('v').to_owned()));
                }
            }
        }
    }
    Ok(set)
}

fn licenses() -> Result<String> {
    let meta: serde_json::Value = serde_json::from_slice(&cargo(&["metadata", "--format-version", "1"])?)?;
    let linked = linked()?;
    let mut list = String::new();
    // Many packages carry the same text, so each text is printed once.
    let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut without = vec![];
    for p in meta["packages"].as_array().ok_or("no packages")? {
        let (name, version) = (p["name"].as_str().unwrap_or_default(), p["version"].as_str().unwrap_or_default());
        if !linked.contains(&(name.to_owned(), version.to_owned())) {
            continue;
        }
        let id = format!("{name} {version}");
        writeln!(list, "  {id}  ({})", p["license"].as_str().unwrap_or("see text"))?;
        let dir = Path::new(p["manifest_path"].as_str().ok_or("no path")?).parent().ok_or("no folder")?;
        let mut found = false;
        for e in fs::read_dir(dir)? {
            let e = e?;
            let upper = e.file_name().to_string_lossy().to_uppercase();
            if ["LICEN", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE"].iter().any(|n| upper.starts_with(n)) && e.path().is_file() {
                let text = String::from_utf8_lossy(&fs::read(e.path())?).replace("\r\n", "\n").trim().to_owned();
                texts.entry(text).or_default().push(id.clone());
                found = true;
            }
        }
        if !found {
            without.push((
                id,
                p["license"].as_str().unwrap_or_default().to_owned(),
                p["authors"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            ));
        }
    }
    // The published BoringTun package has no license file.
    let boringtun = fs::read_to_string(root().join("LICENSES/BSD-3-Clause-BoringTun.txt"))?;
    let font = fs::read_to_string(root().join("LICENSES/OFL-1.1-Overpass.txt"))?;
    without.retain(|(id, ..)| {
        let known = id.starts_with("boringtun ");
        if known {
            texts.entry(boringtun.trim().to_owned()).or_default().push(id.clone());
        }
        !known
    });
    texts.entry(font.trim().to_owned()).or_default().push("Overpass and Overpass Mono (fonts)".into());

    let mut out = format!("Libraries and fonts in PostQNet {}\n\n{list}\n", env!("CARGO_PKG_VERSION"));
    if !without.is_empty() {
        out += "These packages name their license but contain no text of it. The texts of the\nstandard licenses are further down.\n\n";
        for (id, license, authors) in without {
            writeln!(out, "  {id}  ({license})  {authors}")?;
        }
        out.push('\n');
    }
    for (text, users) in texts {
        writeln!(out, "{}\n{}\n\n{text}\n", "=".repeat(78), users.join(", "))?;
    }
    Ok(out)
}

// --- package ---------------------------------------------------------------------

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let to = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &to)?;
        } else {
            fs::copy(e.path(), to)?;
        }
    }
    Ok(())
}

fn checksums(dir: &Path) -> Result<()> {
    let mut all = vec![];
    files(dir, &mut all)?;
    let mut out = String::new();
    for f in all {
        let rel = f.strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
        let hash = Sha256::digest(fs::read(&f)?).iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(out, "{hash}  {rel}")?;
    }
    Ok(fs::write(dir.join("SHA256SUMS"), out)?)
}

fn zip_folder(dir: &Path, name: &str, to: &Path) -> Result<()> {
    let mut all = vec![];
    files(dir, &mut all)?;
    let mut z = zip::ZipWriter::new(fs::File::create(to)?);
    for f in all {
        let rel = f.strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
        z.start_file(
            format!("{name}/{rel}"),
            zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )?;
        z.write_all(&fs::read(&f)?)?;
    }
    z.finish()?;
    Ok(())
}

/// Windows programs show text files correctly only with these line ends.
fn crlf(dir: &Path) -> Result<()> {
    let mut all = vec![];
    files(dir, &mut all)?;
    for f in all.iter().filter(|f| f.extension().is_some_and(|e| ["cmd", "bat", "ps1", "txt"].iter().any(|x| e == *x))) {
        fs::write(f, fs::read_to_string(f)?.replace("\r\n", "\n").replace('\n', "\r\n"))?;
    }
    Ok(())
}

/// A build with test hooks trusts extra certificates. It must never ship.
fn release_build(p: &Path) -> Result<()> {
    let b = fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let hook = b"PQN_TEST_";
    if b.windows(hook.len()).any(|w| w == hook) {
        return Err(format!("{} contains test hooks; build it again without them", p.display()).into());
    }
    Ok(())
}

fn package(args: Vec<String>) -> Result<()> {
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let (Some(edge), Some(windows), Some(bench)) = (get("--edge"), get("--windows"), get("--drill")) else { return Err(HELP.into()) };
    let root = root();
    let out = get("--out").map_or(root.join("dist"), PathBuf::from).join("PostQNet");
    if out.exists() {
        fs::remove_dir_all(&out)?;
    }
    lint()?;
    let third_party = licenses()?;
    let legal = |dir: &Path| -> Result<()> {
        for f in ["LICENSE", "NOTICE"] {
            fs::copy(root.join(f), dir.join(format!("{f}.txt")))?;
        }
        Ok(fs::write(dir.join("THIRD-PARTY.txt"), &third_party)?)
    };

    // Windows
    let win = out.join("windows");
    fs::create_dir_all(&win)?;
    for f in ["pqn-host.exe", "pqn-bridge.exe"] {
        let from = Path::new(&windows).join(f);
        release_build(&from)?;
        fs::copy(from, win.join(f))?;
    }
    copy_tree(&root.join("deploy/windows"), &win)?;
    copy_tree(&root.join("extension"), &win.join("extension"))?;
    legal(&win)?;
    crlf(&win)?;
    checksums(&win)?;

    // Server
    let server = out.join("server");
    fs::create_dir_all(&server)?;
    release_build(Path::new(&edge))?;
    fs::copy(&edge, server.join("pqn-edge"))?;
    copy_tree(&root.join("deploy/server"), &server)?;
    copy_tree(&root.join("site"), &server.join("site"))?;
    legal(&server)?;
    crlf(&server)?;

    // Website, with the Windows package to download
    let web = out.join("website");
    copy_tree(&root.join("website"), &web)?;
    fs::create_dir_all(web.join(".well-known"))?;
    let download = web.join("download");
    fs::create_dir_all(&download)?;
    zip_folder(&win, "PostQNet-Windows", &download.join("PostQNet-Windows.zip"))?;
    checksums(&download)?;

    // The interception drill
    let drill = out.join("drill");
    copy_tree(&root.join("deploy/drill"), &drill)?;
    release_build(Path::new(&bench))?;
    fs::copy(&bench, drill.join("pqn-bench"))?;
    legal(&drill)?;
    crlf(&drill)?;

    // The two guides, side by side here and in different folders there
    fs::copy(root.join("deploy/START-HERE.md"), out.join("START-HERE.md"))?;
    let testing = fs::read_to_string(root.join("docs/TESTING.md"))?;
    let testing = testing
        .replace("](../deploy/START-HERE.md", "](START-HERE.md")
        .replace("](BUILD.md", "](https://github.com/PacifAIst/postqnet/blob/main/docs/BUILD.md");
    if testing.contains("](../") {
        return Err("docs/TESTING.md has a link that leads nowhere in the download".into());
    }
    fs::write(out.join("TESTING.md"), testing)?;
    println!("packaged in {}", out.display());
    Ok(())
}
