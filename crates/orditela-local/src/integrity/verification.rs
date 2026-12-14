//! An independently registered extension; the SDK knows nothing about
//! source manifests or this verification policy.
use super::{Manifest, TARGET};
use orditela_sdk::{
    capability::{Capability, Registry},
    work::artifact::{files, sha256},
};
use serde_json::json;
use std::{io, path::PathBuf};

pub fn register(registry: &mut Registry) -> io::Result<()> {
    let manifest = registry.get::<PathBuf, Manifest>("manifest")?;
    let verify = manifest.then(Capability::new(|m: Manifest| {
        let bytes = files::package_bytes(&m.root, TARGET).map_err(io::Error::other)?;
        if bytes != m.contents.as_bytes() {
            return Err(io::Error::other("manifest_mismatch"));
        }
        Ok(json!({"verified":m.count,"sha256":sha256(&bytes)}))
    }));
    registry.register("verify", "exact-tree-v1", verify)
}
