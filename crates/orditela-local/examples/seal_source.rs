//! A second host: reuse the registered write unit, then verify the actual tree.
#![forbid(unsafe_code)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn main() -> std::io::Result<()> {
    use orditela_local::integrity::{self, Product, Source, Write};
    use orditela_sdk::capability::Capability;
    use serde_json::{Value, json};
    use std::path::PathBuf;
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [root, state] = args.as_slice() else {
        return Err(std::io::Error::other("usage: seal_source ROOT NEW_STATE"));
    };
    let mut registry = integrity::registry_with_hash("ring")?;
    let write = registry.get::<Write, Product>("write")?;
    let verify = registry.get::<PathBuf, Value>("verify")?;
    let confirm = Capability::new(move |product: Product| {
        let result = verify.call(product.root)?;
        if result["sha256"] != product.receipt["artifact"]["sha256"] {
            return Err(std::io::Error::other("changed_after_commit"));
        }
        Ok(json!({"receipt":product.receipt,"verification":result}))
    });
    registry.register("seal", "write+verify", write.then(confirm))?;
    let seal = registry.get::<Write, Value>("seal")?;
    let output = seal.call(Write {
        source: Source {
            root: root.into(),
            base: None,
        },
        state: state.into(),
    })?;
    println!("{output}");
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("requires macOS or Linux"))
}
