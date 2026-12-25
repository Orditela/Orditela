use orditela_local::integrity::{self, Manifest, Product, Source, Write};
use orditela_sdk::{coordination::resource::CheckedFile, work::artifact::files};
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
};

pub fn command(args: &[&str]) -> io::Result<()> {
    let (registry, args) = match args {
        ["--sha256", name, rest @ ..] => (integrity::registry_with_hash(name)?, rest),
        _ => (integrity::registry()?, args),
    };
    let result = match args {
        ["list"] => json!(
            registry
                .entries()
                .collect::<std::collections::BTreeMap<_, _>>()
        ),
        ["hash", file] => {
            let path = Path::new(file);
            let root = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = path
                .file_name()
                .and_then(|p| p.to_str())
                .ok_or_else(|| io::Error::other("invalid_file"))?;
            let bytes = files::package_bytes(root, name).map_err(io::Error::other)?;
            json!({"sha256":registry.get::<Vec<u8>,String>("hash")?.call(bytes)?})
        }
        ["manifest", root] => {
            let result = registry
                .get::<PathBuf, Manifest>("manifest")?
                .call(root.into())?;
            print!("{}", result.contents);
            return Ok(());
        }
        ["check", root] => {
            let checked = registry.get::<Source, CheckedFile>("check")?.call(Source {
                root: root.into(),
                base: None,
            })?;
            json!({"dispatch":"allow","binding":checked.binding()})
        }
        ["write", state, root, base @ ..] if base.len() <= 1 => {
            let request = Write {
                state: state.into(),
                source: Source {
                    root: root.into(),
                    base: base.first().map(|s| s.to_string()),
                },
            };
            registry
                .get::<Write, Product>("write")?
                .call(request)?
                .receipt
        }
        [op @ ("lookup" | "verify"), path] => {
            registry.get::<PathBuf, Value>(op)?.call(path.into())?
        }
        _ => return Err(io::Error::other("invalid_integrity_command")),
    };
    println!("{result}");
    Ok(())
}
