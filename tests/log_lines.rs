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
//! [store.vault]    kind = "age-file"             # route `vault.*`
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
//! - The operations (second round): [`generate_logs_a_sink_line_for_each_name_it_stores`],
//!   [`copy_logs_the_read_and_the_write_each_in_its_store`],
//!   [`reencrypt_logs_a_sink_line_for_each_item_it_rewrites`], each also refused without the
//!   log grant before any store is asked, with no line and nothing stored; and
//!   [`an_operation_whose_line_cannot_be_written_says_what_is_stored`];
//!   [`the_operations_declare_the_log_grant_in_the_logged_space_alone`].

#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use ikigai_core::{
    ArgRef, Capability, Error, Fallback, FixedClock, Iri, Kernel, Request, Space, Verb,
};
use ikigai_secret::{
    logged_routed_space_with_gate, routed_space_with_gate, AgeFileBackend, Backend, FileBackend,
    RoutingBackend, SecretConfig, SecretSection, X25519Keys, ACCESS_CLASS, AGE_HEADER,
    CAP_LOG_WRITE,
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

[store.vault]
kind = "age-file"
path = "/never/vault"
identity = "file:/never/vault.key"

[[route]]
match = "team.*"
store = "team"

[[route]]
match = "old.*"
store = "archive"

[[route]]
match = "vault.*"
store = "vault"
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
    dirs: BTreeMap<String, tempfile::TempDir>,
}

/// The routing backend, its stores by name, and their directories by store (kept alive).
type Routed = (
    Arc<RoutingBackend>,
    BTreeMap<String, Arc<dyn Backend>>,
    BTreeMap<String, tempfile::TempDir>,
);

fn routing() -> Routed {
    let section: SecretSection = toml::from_str(SECTION).unwrap();
    let config = SecretConfig::from_section(Some(&section), None).unwrap();
    let mut backends: BTreeMap<String, Arc<dyn Backend>> = BTreeMap::new();
    let mut dirs = BTreeMap::new();
    for spec in config.stores() {
        let dir = tempfile::tempdir().unwrap();
        // The file store refuses a directory its group can write, whatever the umask.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let backend: Arc<dyn Backend> = if spec.name() == "vault" {
            let keys = X25519Keys::new(&X25519Keys::new_identity_text(), &[]).unwrap();
            Arc::new(AgeFileBackend::new(dir.path(), Arc::new(keys)))
        } else {
            Arc::new(FileBackend::new(dir.path()))
        };
        backends.insert(spec.name().to_string(), backend);
        dirs.insert(spec.name().to_string(), dir);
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
        dirs,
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

    /// Any request, its inline arguments given by name.
    fn issue(
        &self,
        verb: Verb,
        iri: &str,
        args: &[(&str, &[u8])],
        cap: &Capability,
    ) -> ikigai_core::Result<Vec<u8>> {
        let mut request = Request::new(verb, Iri::parse(iri).unwrap());
        for (name, value) in args {
            request = request.with_arg(*name, ArgRef::Inline(value.to_vec()));
        }
        futures::executor::block_on(self.kernel.issue(request, cap)).map(|r| r.bytes)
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
    // A direct call's line names no operation.
    for line in &lines {
        assert!(!line.contains("operation="), "{line}");
    }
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

// =====================================================================================
// The operations that store or read a secret: generate, copy, reencrypt (second round).
// =====================================================================================

/// `scopes` and, when `log`, the log grant, under the operator's principal.
fn scoped(scopes: &[String], log: bool) -> Capability {
    let mut all = scopes.to_vec();
    if log {
        all.push(CAP_LOG_WRITE.to_string());
    }
    Capability::scoped(all).with_principal(OPERATOR).unwrap()
}

/// `line` carries `operation=<operation>`.
fn assert_operation(line: &str, operation: &str) {
    let field = format!("operation={operation}");
    assert!(line.split(' ').any(|f| f == field), "{field} in {line}");
}

/// No run of `len` bytes of `secret` (as text) appears anywhere in `log`.
fn assert_absent(log: &str, secret: &[u8], len: usize) {
    let secret = String::from_utf8_lossy(secret);
    let chars: Vec<char> = secret.chars().collect();
    for start in 0..=chars.len().saturating_sub(len) {
        let run: String = chars[start..(start + len).min(chars.len())]
            .iter()
            .collect();
        assert!(!log.contains(&run), "`{run}` of a value in {log}");
    }
}

/// The refusal names the log grant, so a host learns what to grant.
fn assert_refused_for_the_log(answer: ikigai_core::Result<Vec<u8>>) {
    let refused = answer.unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused:?}");
    assert!(refused.to_string().contains(CAP_LOG_WRITE), "{refused}");
}

fn generate_grants() -> Vec<String> {
    vec![
        "urn:cap:secret:generate".to_string(),
        "urn:cap:secret:write:team.k".to_string(),
        "urn:cap:secret:write:team.k.pub".to_string(),
    ]
}

#[test]
fn generate_logs_a_sink_line_for_each_name_it_stores() {
    // Without the log grant: refused with the other grants, before any store is asked.
    let world = world(true);
    let generate = |cap: &Capability| {
        world.issue(
            Verb::Source,
            "urn:secret:generate",
            &[("into", b"team.k"), ("type", b"age")],
            cap,
        )
    };
    assert_refused_for_the_log(generate(&scoped(&generate_grants(), false)));
    assert!(world.access().is_empty(), "{}", world.everything());
    assert!(!world.stores["team"].exists("team.k").unwrap());
    assert!(!world.stores["team"].exists("team.k.pub").unwrap());

    // With it: both halves stored, one line each, naming the store it went to.
    let public = generate(&scoped(&generate_grants(), true)).unwrap();
    let lines = world.access();
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_line(&lines[0], "team.k", "sink", "team", "ok");
    assert_line(&lines[1], "team.k.pub", "sink", "team", "ok");
    for line in &lines {
        assert_operation(line, "generate");
    }
    // Neither half's bytes reach the log.
    let private = world.stores["team"].get("team.k").unwrap().unwrap();
    let log = world.everything();
    assert_absent(&log, &private, 12);
    assert_absent(&log, &public, 12);
}

#[test]
fn copy_logs_the_read_and_the_write_each_in_its_store() {
    let world = world(true);
    world.stores["local"].set("team.zoom", VALUE).unwrap();
    let grants = vec![
        "urn:cap:secret:read:team.zoom".to_string(),
        "urn:cap:secret:write:team.zoom".to_string(),
    ];
    let copy = |cap: &Capability| {
        world.issue(
            Verb::Sink,
            "urn:secret:store:name:team:copy",
            &[("from", b"local"), ("name", b"team.zoom")],
            cap,
        )
    };
    assert_refused_for_the_log(copy(&scoped(&grants, false)));
    assert!(world.access().is_empty(), "{}", world.everything());
    assert!(!world.stores["team"].exists("team.zoom").unwrap());

    copy(&scoped(&grants, true)).unwrap();
    assert_eq!(
        world.stores["team"].get("team.zoom").unwrap().unwrap(),
        VALUE
    );
    let lines = world.access();
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_line(&lines[0], "team.zoom", "source", "local", "ok");
    assert_line(&lines[1], "team.zoom", "sink", "team", "ok");
    for line in &lines {
        assert_operation(line, "copy");
    }
    // A source that holds no such name: the read's line says so, and nothing is written.
    let missing = vec![
        "urn:cap:secret:read:team.gone".to_string(),
        "urn:cap:secret:write:team.gone".to_string(),
    ];
    let gone = world.issue(
        Verb::Sink,
        "urn:secret:store:name:team:copy",
        &[("from", b"local"), ("name", b"team.gone")],
        &scoped(&missing, true),
    );
    assert!(matches!(gone, Err(Error::NotFound(_))), "{gone:?}");
    let lines = world.access();
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert_line(&lines[2], "team.gone", "source", "local", "not-found");
    assert_operation(&lines[2], "copy");
    assert_absent(&world.everything(), VALUE, 6);
}

#[test]
fn reencrypt_logs_a_sink_line_for_each_item_it_rewrites() {
    let world = world(true);
    // Two plaintext items, as a `file` store wrote them before the store became age-file.
    let plain = FileBackend::new(world.dirs["vault"].path());
    plain.set("vault.a", VALUE).unwrap();
    plain.set("vault.b", b"second-value-4493").unwrap();
    let grants = vec![
        "urn:cap:secret:write:vault.a".to_string(),
        "urn:cap:secret:write:vault.b".to_string(),
    ];
    let reencrypt = |cap: &Capability| {
        world.issue(
            Verb::Sink,
            "urn:secret:store:name:vault:reencrypt",
            &[],
            cap,
        )
    };
    assert_refused_for_the_log(reencrypt(&scoped(&grants, false)));
    assert!(world.access().is_empty(), "{}", world.everything());
    assert_eq!(plain.get("vault.a").unwrap().unwrap(), VALUE);

    reencrypt(&scoped(&grants, true)).unwrap();
    assert!(plain
        .get("vault.a")
        .unwrap()
        .unwrap()
        .starts_with(AGE_HEADER));
    let lines = world.access();
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_line(&lines[0], "vault.a", "sink", "vault", "ok");
    assert_line(&lines[1], "vault.b", "sink", "vault", "ok");
    for line in &lines {
        assert_operation(line, "reencrypt");
    }
    // A second run rewrites nothing, so it writes no line.
    reencrypt(&scoped(&grants, true)).unwrap();
    assert_eq!(world.access().len(), 2, "{}", world.everything());
    let log = world.everything();
    assert_absent(&log, VALUE, 6);
    assert_absent(&log, b"second-value-4493", 6);
}

#[test]
fn an_operation_whose_line_cannot_be_written_says_what_is_stored() {
    // No ikigai-log mounted: the stores are asked, but no line has anywhere to go.
    let world = world(false);
    let generated = world
        .issue(
            Verb::Source,
            "urn:secret:generate",
            &[("into", b"team.k"), ("type", b"age")],
            &scoped(&generate_grants(), true),
        )
        .unwrap_err()
        .to_string();
    assert!(generated.contains("urn:log:write"), "{generated}");
    assert!(
        generated
            .contains("already stored `team.k` in the store team, `team.k.pub` in the store team"),
        "{generated}"
    );
    assert!(!generated.contains("age1"), "no public half in {generated}");

    // A copy whose read cannot be logged stores nothing, and says so.
    world.stores["local"].set("team.zoom", VALUE).unwrap();
    let grants = vec![
        "urn:cap:secret:read:team.zoom".to_string(),
        "urn:cap:secret:write:team.zoom".to_string(),
    ];
    let copied = world
        .issue(
            Verb::Sink,
            "urn:secret:store:name:team:copy",
            &[("from", b"local"), ("name", b"team.zoom")],
            &scoped(&grants, true),
        )
        .unwrap_err()
        .to_string();
    assert!(copied.contains("It has stored nothing."), "{copied}");
    assert!(!world.stores["team"].exists("team.zoom").unwrap());
}

#[test]
fn the_operations_declare_the_log_grant_in_the_logged_space_alone() {
    let logged = world(true);
    let (routing, _stores, _dirs) = routing();
    let plain = Kernel::new(Arc::new(routed_space_with_gate(
        routing,
        Arc::new(|_: &str| Ok(())),
    )));
    for (pattern, verb) in [
        ("urn:secret:generate", Verb::Source),
        ("urn:secret:store:name:{to}:copy", Verb::Sink),
        ("urn:secret:store:name:{store}:reencrypt", Verb::Sink),
    ] {
        let declared = logged
            .kernel
            .describe_pattern(pattern)
            .unwrap_or_else(|| panic!("{pattern} describes itself"))
            .required_scopes(verb);
        assert!(
            declared.iter().any(|s| s == CAP_LOG_WRITE),
            "{pattern}: {declared:?}"
        );
        let declared = plain
            .describe_pattern(pattern)
            .unwrap()
            .required_scopes(verb);
        assert!(
            !declared.iter().any(|s| s == CAP_LOG_WRITE),
            "{pattern}: {declared:?}"
        );
    }
}
