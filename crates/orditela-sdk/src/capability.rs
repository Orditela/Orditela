//! In-process composition for trusted adapters. A capability binds types,
//! not authority: effectful adapters still use the host's original Runtime.
use std::{any::Any, collections::BTreeMap, io, sync::Arc};

pub struct Capability<I, O>(Arc<dyn Fn(I) -> io::Result<O> + Send + Sync>);

impl<I, O> Clone for Capability<I, O> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<I: 'static, O: 'static> Capability<I, O> {
    pub fn new(f: impl Fn(I) -> io::Result<O> + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
    pub fn call(&self, input: I) -> io::Result<O> {
        (self.0)(input)
    }
    pub fn then<T: 'static>(&self, next: Capability<O, T>) -> Capability<I, T> {
        let first = self.clone();
        Capability::new(move |input| next.call(first.call(input)?))
    }
}

struct Entry {
    implementation: &'static str,
    body: Box<dyn Any + Send + Sync>,
}

#[derive(Default)]
pub struct Registry(BTreeMap<&'static str, Entry>);

impl Registry {
    pub fn register<I: 'static, O: 'static>(
        &mut self,
        name: &'static str,
        implementation: &'static str,
        body: Capability<I, O>,
    ) -> io::Result<()> {
        if name.trim().is_empty() || implementation.trim().is_empty() || self.0.contains_key(name) {
            return Err(io::Error::other("invalid_or_duplicate_capability"));
        }
        self.0.insert(
            name,
            Entry {
                implementation,
                body: Box::new(body),
            },
        );
        Ok(())
    }

    pub fn get<I: 'static, O: 'static>(&self, name: &str) -> io::Result<Capability<I, O>> {
        self.0
            .get(name)
            .ok_or_else(|| io::Error::other("unregistered_capability"))?
            .body
            .downcast_ref::<Capability<I, O>>()
            .cloned()
            .ok_or_else(|| io::Error::other("contract_mismatch"))
    }

    pub fn entries(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.0
            .iter()
            .map(|(&name, entry)| (name, entry.implementation))
    }
}
