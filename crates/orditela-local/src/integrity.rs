//! Source integrity is one consumer of the typed SDK registry, not its core.
use orditela_sdk::{
    capability::{Capability, Registry},
    coordination::resource::{self, CheckedFile},
    work::{
        artifact::{Proposal, files, sha256},
        valid_path,
    },
};
use serde_json::Value;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

mod publish;
pub mod verification;

const TARGET: &str = "SHA256SUMS";
pub type Hash = Capability<Vec<u8>, String>;

#[derive(Clone)]
pub struct Source {
    pub root: PathBuf,
    /// Required for replacement. None permits creation only.
    pub base: Option<String>,
}

pub struct Write {
    pub source: Source,
    pub state: PathBuf,
}

pub struct Product {
    pub root: PathBuf,
    pub receipt: Value,
}

pub struct Manifest {
    pub root: PathBuf,
    pub contents: String,
    pub count: usize,
}

struct Draft {
    root: PathBuf,
    proposal: Proposal,
    count: usize,
}

fn inventory(root: &Path, relative: &Path, paths: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let name = path
            .to_str()
            .ok_or_else(|| io::Error::other("non_utf8_path"))?;
        let kind = entry.file_type()?;
        if kind.is_dir() && matches!(name, ".git" | "target") {
            continue;
        }
        if kind.is_file() && name == TARGET {
            continue;
        }
        if (name != ".gitignore" && !valid_path(name)) || name.chars().any(char::is_control) {
            return Err(io::Error::other("unsupported_source_path"));
        }
        if kind.is_dir() {
            inventory(root, &path, paths)?;
        } else if kind.is_file() {
            paths.push(name.to_owned());
        } else {
            return Err(io::Error::other("non_regular_source"));
        }
    }
    Ok(())
}

fn render(root: PathBuf, hash: &Hash) -> io::Result<Manifest> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("invalid_source_root"));
    }
    let root = root.canonicalize()?;
    let mut paths = Vec::new();
    inventory(&root, Path::new(""), &mut paths)?;
    if paths.is_empty() {
        return Err(io::Error::other("empty_source"));
    }
    paths.sort_unstable();
    let mut contents = String::new();
    for path in &paths {
        let bytes = files::package_bytes(&root, path).map_err(io::Error::other)?;
        let digest = hash.call(bytes)?;
        if !orditela_sdk::work::artifact::digest_valid(&digest) {
            return Err(io::Error::other("invalid_digest"));
        }
        contents.push_str(&digest);
        contents.push_str("  ");
        contents.push_str(path);
        contents.push('\n');
    }
    Ok(Manifest {
        root,
        contents,
        count: paths.len(),
    })
}

/// Register either real implementation under one stable name and type.
pub fn hash_provider(name: &str) -> io::Result<(&'static str, Hash)> {
    match name {
        "sha2" => Ok(("sha2", Capability::new(|bytes: Vec<u8>| Ok(sha256(&bytes))))),
        "ring" => Ok((
            "ring",
            Capability::new(|bytes: Vec<u8>| {
                use ring::digest::{SHA256, digest};
                Ok(digest(&SHA256, &bytes)
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect())
            }),
        )),
        _ => Err(io::Error::other("unknown_sha256_provider")),
    }
}

/// Wire once after choosing the hash contract. Application code can register
/// another provider instead of changing these consumers.
pub fn register(registry: &mut Registry) -> io::Result<()> {
    let hash: Hash = registry.get("hash")?;
    let provider = registry.entries().find(|(k, _)| *k == "hash").unwrap().1;
    let manifest = Capability::new(move |root| render(root, &hash));
    registry.register("manifest", "sorted-source-v1", manifest.clone())?;
    let render = manifest.clone();
    let draft = Capability::new(move |source: Source| {
        let m = render.call(source.root)?;
        let proposal = Proposal::parse(
            serde_json::json!({"path":TARGET,"baseSha256":source.base,"content":m.contents}),
            &[TARGET.into()],
        )
        .map_err(io::Error::other)?;
        Ok(Draft {
            root: m.root,
            proposal,
            count: m.count,
        })
    });
    let gate = Capability::new(|draft: Draft| resource::check_file(&draft.root, draft.proposal));
    registry.register("check", "aor", draft.then(gate.clone()))?;
    registry.register(
        "write",
        "aor+acativa+runtime",
        publish::compose(draft, gate, manifest, provider),
    )?;
    registry.register(
        "lookup",
        "runtime+acativa",
        Capability::new(publish::lookup),
    )?;
    Ok(())
}

pub fn registry() -> io::Result<Registry> {
    let selected = match env::var("ORDITELA_SHA256") {
        Ok(name) => name,
        Err(env::VarError::NotPresent) => "sha2".to_owned(),
        Err(_) => return Err(io::Error::other("unknown_sha256_provider")),
    };
    let (provider, hash) = hash_provider(&selected)?;
    let mut registry = Registry::default();
    registry.register("hash", provider, hash)?;
    register(&mut registry)?;
    verification::register(&mut registry)?;
    Ok(registry)
}
