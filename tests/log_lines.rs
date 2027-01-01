//! One ikigai-log line per secret read, write and delete (ledger #4493,
//! `docs/storage-backends.md` section 10, task 8), in the logged routed space
//! ([`logged_routed_space_with_gate`]).
//!
//! ## The fixture
//!
//! ```toml
//! default = "local"
//! [store.local]    kind = "file"
//! [store.team]     kind = "file"                 # route `team.*`
//! [store.archive]  kind = "file", write = false  # route `old.*`
//! ```
//!
//! beside ikigai-log's space, its lines captured in memory, under a fixed clock.
//!
//! ## What is pinned
//!
//! - [`each_read_write_and_delete_is_one_line_naming_the_secret_store_verb_outcome_and_principal`]
//! - [`no_value_bytes_reach_the_log`]: not the value, any part of it, its length or a hash.
//! - [`a_call_refused_by_a_capability_writes_nothing_and_touches_no_store`], the log grant
//!   missing included.
//! - [`a_read_whose_line_cannot_be_written_answers_no_value`].
//! - [`exists_and_the_unlogged_space_write_nothing_and_need_no_log_grant`].

#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use ikigai_core::{
    ArgRef, Capability, Error, Fallback, FixedClock, Iri, Kernel, Request, Space, Verb,
};
use ikigai_secret::{
    logged_routed_space_with_gate, routed_space_with_gate, Backend, FileBackend, RoutingBackend,
    SecretConfig, SecretSection, ACCESS_CLASS, CAP_LOG_WRITE,
};

const SECTION: &str = r#"
default = "local"

[store.local]
kind = "file"
path = "/never/local"

[store.team]
kind = "file"
path = "/never/team"

[store.archive]
kind = "file"
path = "/never/archive"
write = false

[[route]]
match = "team.*"
store = "team"

[[route]]
match = "old.*"
store = "archive"
"#;

/// Who calls in these tests: the principal ikigai-log attributes each line to.
const OPERATOR: &str = "urn:principal:operator";

/// The value written, with a distinctive run of bytes to look for in the log.
const VALUE: &[u8] = b"zq7-VALUE-never-logged-4493";

const NOW: u64 = 1_798_761_600_000;

struct World {
    kernel: Kernel,
    lines: Arc<Mutex<Vec<String>>>,
    stores: BTreeMap<String, Arc<dyn Backend>>,
    _dirs: Vec<tempfile::TempDir>,
}

/// The routing backend, its stores by name, and their directories (kept alive).
type Routed = (
    Arc<RoutingBackend>,
    BTreeMap<String, Arc<dyn Backend>>,
    Vec<tempfile::TempDir>,
);

fn routing() -> Routed {
    let section: SecretSection = toml::from_str(SECTION).unwrap();
    let config = SecretConfig::from_section(Some(&section), None).unwrap();
    let mut backends: BTreeMap<String, Arc<dyn Backend>> = BTreeMap::new();
    let mut dirs = Vec::new();
    for spec in config.stores() {
        let dir = tempfile::tempdir().unwrap();
        // The file store refuses a directory its group can write, whatever the umask.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        backends.insert(
            spec.name().to_string(),
            Arc::new(FileBackend::new(dir.path())),
        );
        dirs.push(dir);
    }
    let routing = Arc::new(RoutingBackend::with_stores(config, backends.clone()).unwrap());
    (routing, backends, dirs)
}

/// The logged space, with ikigai-log mounted beside it when `with_log`.
fn world(with_log: bool) -> World {
    let (routing, stores, dirs) = routing();
    let present = |_: &str| -> ikigai_core::Result<()> { Ok(()) };
    let mut spaces: Vec<Arc<dyn Space>> = vec![Arc::new(logged_routed_space_with_gate(
        routing,
        Arc::new(present),
    ))];
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    if with_log {
        let handle = Arc::new(ikigai_log::LogHandle::new(
            None,
            None,
            ikigai_log::LogConfig::default().with_instance("secret:test"),
        ));
        let sink = lines.clone();
        handle
            .open_with_sink(
                Arc::new(ikigai_log::Vocabulary::builtin().clone()),
                ikigai_log::Timestamp::from_millis(NOW),
                Box::new(ikigai_log::ClosureSink(move |line: &str| {
                    sink.lock().unwrap().push(line.to_owned())
                })),
            )
            .unwrap();
        spaces.push(Arc::new(ikigai_log::endpoints::space(handle)));
    }
    let kernel =
        Kernel::new(Arc::new(Fallback::new(spaces))).with_clock(Arc::new(FixedClock::at(NOW)));
    World {
        kernel,
        lines,
        stores,
        _dirs: dirs,
    }
}

impl World {
    fn call(&self, verb: Verb, name: &str, cap: &Capability) -> ikigai_core::Result<Vec<u8>> {
        let mut request = Request::new(verb, Iri::parse(format!("urn:secret:{name}")).unwrap());
        if verb == Verb::Sink {
            request = request.with_arg("content", ArgRef::Inline(VALUE.to_vec()));
        }
        futures::executor::block_on(self.kernel.issue(request, cap)).map(|r| r.bytes)
    }

    /// Every line of this module's class, in order.
    fn access(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains(ACCESS_CLASS))
            .cloned()
            .collect()
    }

    fn everything(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }
}

/// Every grant on `name`, the log's, and the operator's principal.
fn grant(name: &str) -> Capability {
    Capability::scoped([
        format!("urn:cap:secret:read:{name}"),
        format!("urn:cap:secret:write:{name}"),
        format!("urn:cap:secret:delete:{name}"),
        CAP_LOG_WRITE.to_string(),
    ])
    .with_principal(OPERATOR)
    .unwrap()
}

/// `<stamp> <class> <subject> key=value…`, checked column by column.
fn assert_line(line: &str, name: &str, verb: &str, store: &str, outcome: &str) {
    let columns: Vec<&str> = line.split(' ').collect();
    assert_eq!(columns[1], format!("<{ACCESS_CLASS}>"), "{line}");
    assert_eq!(columns[2], format!("urn:secret:{name}"), "{line}");
    for field in [
        format!("verb={verb}"),
        format!("store={store}"),
        format!("outcome={outcome}"),
        format!("principal={OPERATOR}"),
    ] {
        assert!(columns.contains(&field.as_str()), "{field} in {line}");
    }
}

#[test]
fn each_read_write_and_delete_is_one_line_naming_the_secret_store_verb_outcome_and_principal() {
    let world = world(true);
    let cap = grant("team.zoom");

    assert_eq!(
        world.call(Verb::Sink, "team.zoom", &cap).unwrap(),
        b"stored"
    );
    assert_eq!(world.call(Verb::Source, "team.zoom", &cap).unwrap(), VALUE);
    assert_eq!(
        world.call(Verb::Delete, "team.zoom", &cap).unwrap(),
        b"deleted"
    );
    assert!(matches!(
        world.call(Verb::Source, "team.zoom", &cap),
        Err(Error::NotFound(_))
    ));
    // The default store, and a read-only store refusing a write the caller may make.
    let local = grant("plain");
    world.call(Verb::Sink, "plain", &local).unwrap();
    let old = grant("old.key");
    assert!(world.call(Verb::Sink, "old.key", &old).is_err());

    let lines = world.access();
    assert_eq!(lines.len(), 6, "{lines:#?}");
    assert_line(&lines[0], "team.zoom", "sink", "team", "ok");
    assert_line(&lines[1], "team.zoom", "source", "team", "ok");
    assert_line(&lines[2], "team.zoom", "delete", "team", "ok");
    assert_line(&lines[3], "team.zoom", "source", "team", "not-found");
    assert_line(&lines[4], "plain", "sink", "local", "ok");
    assert_line(&lines[5], "old.key", "sink", "archive", "refused");
}

#[test]
fn no_value_bytes_reach_the_log() {
    let world = world(true);
    let cap = grant("team.zoom");
    world.call(Verb::Sink, "team.zoom", &cap).unwrap();
    world.call(Verb::Source, "team.zoom", &cap).unwrap();
    world.call(Verb::Delete, "team.zoom", &cap).unwrap();

    let log = world.everything();
    assert_eq!(world.access().len(), 3, "{log}");
    let value = std::str::from_utf8(VALUE).unwrap();
    // Not the value, nor any 6-byte run of it.
    for start in 0..=value.len() - 6 {
        let run = &value[start..start + 6];
        assert!(!log.contains(run), "`{run}` of the value in {log}");
    }
    // Nor its length, nor a hash, nor any field beyond the four the line is made of (and the
    // log's own `seq=`).
    for line in world.access() {
        let keys: Vec<&str> = line
            .split(' ')
            .skip(3)
            .filter_map(|field| field.split_once('=').map(|(key, _)| key))
            .collect();
        for key in &keys {
            assert!(
                ["seq", "verb", "store", "outcome", "principal"].contains(key),
                "unexpected field `{key}` in {line}"
            );
        }
        // The length is checked by field, since the stamp's year holds digits of its own.
        let length = VALUE.len().to_string();
        assert!(
            line.split(' ')
                .skip(3)
                .all(|field| field.split_once('=').map(|(_, v)| v) != Some(length.as_str())),
            "{line}"
        );
    }
}

#[test]
fn a_call_refused_by_a_capability_writes_nothing_and_touches_no_store() {
    let world = world(true);
    world.stores["team"].set("team.zoom", VALUE).unwrap();
    let without_log = Capability::scoped([
        "urn:cap:secret:read:team.zoom",
        "urn:cap:secret:write:team.zoom",
        "urn:cap:secret:delete:team.zoom",
    ])
    .with_principal(OPERATOR)
    .unwrap();
    let other_name = grant("team.other");

    for cap in [&without_log, &other_name] {
        for verb in [Verb::Source, Verb::Sink, Verb::Delete] {
            let refused = world.call(verb, "team.zoom", cap).unwrap_err();
            assert!(matches!(refused, Error::Denied(_)), "{verb:?}: {refused:?}");
        }
    }
    // The log grant is named in the refusal, so a host learns what to grant.
    let refused = world
        .call(Verb::Source, "team.zoom", &without_log)
        .unwrap_err();
    assert!(refused.to_string().contains(CAP_LOG_WRITE), "{refused}");
    // Nothing logged, nothing written over, nothing deleted.
    assert!(world.access().is_empty(), "{}", world.everything());
    assert_eq!(
        world.stores["team"].get("team.zoom").unwrap().unwrap(),
        VALUE
    );
}

#[test]
fn a_read_whose_line_cannot_be_written_answers_no_value() {
    // No ikigai-log mounted: the read reaches the store, but its line has nowhere to go.
    let world = world(false);
    world.stores["team"].set("team.zoom", VALUE).unwrap();
    let error = world
        .call(Verb::Source, "team.zoom", &grant("team.zoom"))
        .unwrap_err();
    let text = error.to_string();
    assert!(text.contains("urn:log:write"), "{text}");
    assert!(
        !text.contains(std::str::from_utf8(VALUE).unwrap()),
        "{text}"
    );
}

#[test]
fn exists_and_the_unlogged_space_write_nothing_and_need_no_log_grant() {
    let world = world(true);
    let cap = grant("team.zoom");
    world.call(Verb::Sink, "team.zoom", &cap).unwrap();
    assert_eq!(
        world.call(Verb::Exists, "team.zoom", &cap).unwrap(),
        b"true"
    );
    assert_eq!(world.access().len(), 1, "{}", world.everything());

    // The space without the log is as before: the name's own scope is enough.
    let (routing, stores, _dirs) = routing();
    stores["team"].set("team.zoom", VALUE).unwrap();
    let kernel = Kernel::new(Arc::new(routed_space_with_gate(
        routing,
        Arc::new(|_: &str| Ok(())),
    )));
    let request = Request::new(Verb::Source, Iri::parse("urn:secret:team.zoom").unwrap());
    let read = Capability::scoped(["urn:cap:secret:read:team.zoom"]);
    let bytes = futures::executor::block_on(kernel.issue(request, &read))
        .unwrap()
        .bytes;
    assert_eq!(bytes, VALUE);
}
