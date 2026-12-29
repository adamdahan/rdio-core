//! The relay must not contain the code that could open what it stores.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

/// The crates that rdio encrypts messages, files and keys with.
const FORBIDDEN: &[&str] = &["rdio-crypto", "chacha20poly1305", "x25519-dalek"];

/// Everything in `Cargo.lock` that `root` needs, directly or not. Different versions of a crate
/// count as one, which can only find too much.
fn needed_by<'a>(lock: &'a str, root: &'a str) -> BTreeSet<&'a str> {
    let mut packages: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for package in lock.split("[[package]]").skip(1) {
        let name = package.split("name = \"").nth(1).unwrap();
        let name = name.split('"').next().unwrap();
        let listed = package.split("dependencies = [").nth(1).unwrap_or("");
        let listed = listed.split(']').next().unwrap();
        // Each is quoted, and has a version after its name if there are several.
        let dependencies = listed.split('"').skip(1).step_by(2);
        let dependencies = dependencies.filter_map(|entry| entry.split(' ').next());
        packages.entry(name).or_default().extend(dependencies);
    }
    let (mut found, mut next) = (BTreeSet::new(), vec![root]);
    while let Some(name) = next.pop() {
        if found.insert(name) {
            next.extend(packages.get(name).into_iter().flatten());
        }
    }
    found
}

#[test]
fn the_relay_cannot_decrypt() {
    let lock = include_str!("../../../Cargo.lock");
    let relay = needed_by(lock, "rdio-relay");
    assert!(relay.contains("ed25519-dalek"), "{relay:?}");
    for name in FORBIDDEN {
        assert!(!relay.contains(name), "rdio-relay must not need {name}");
        // Otherwise a renamed crate would go unnoticed.
        assert!(needed_by(lock, "rdio-core").contains(name), "{name}");
    }
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("\nhkdf"));
}
