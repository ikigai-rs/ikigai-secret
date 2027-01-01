//! One ikigai-log line per secret read, write and delete (ledger #4493,
//! `docs/storage-backends.md` section 10, task 8).
//!
//! The logged space ([`logged_routed_space_with_gate`](crate::logged_routed_space_with_gate))
//! writes one entry through ikigai-log's [`LOG_WRITE`] for every `Source`, `Sink` and `Delete` on
//! `urn:secret:{name}` that passed its capability check: class [`ACCESS_CLASS`], about the
//! secret's own IRI, with the verb, the store the name routed to and the outcome. ikigai-log
//! attributes it to the caller's principal itself. The value never reaches the log, nor its
//! length, nor a hash of it: the entry is built from the name, the verb, the store and the
//! outcome alone, before the value is looked at.
//!
//! The operations that store or read a secret in that space (`urn:secret:generate`, a store's
//! `copy` and `reencrypt`) write the same lines, one per secret they store or read, each with
//! `operation=` naming the operation; a direct call's line has no `operation=` field.
//!
//! A call refused by a capability writes nothing here: it never reached the store.

use ikigai_core::{ArgRef, Error, Invocation, Iri, Request, Result, Verb, PRINCIPAL_SCOPE_PREFIX};

/// ikigai-log's append point, where the logged space writes one entry per secret read, write
/// and delete.
pub const LOG_WRITE: &str = "urn:log:write";

/// ikigai-log's capability to append an entry. The logged space's `Source`, `Sink` and
/// `Delete` require it beside the name's own scope, and its sub-request to [`LOG_WRITE`] runs
/// under it (and the caller's principal) alone.
pub const CAP_LOG_WRITE: &str = "urn:cap:log:write";

/// The class of the entry: one secret read, written or deleted.
pub const ACCESS_CLASS: &str = "https://ikigai-rs.dev/ns/secret#Access";

/// What happened, as the log's `outcome=` field: `ok`, `not-found` (the store holds no such
/// name), `refused` (a read-only store, or the presence gate said no) or `failed` (the store
/// answered an error). Never the error's text, which a store may fill with more than a name.
pub(crate) fn outcome<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(Error::NotFound(_)) => "not-found",
        Err(Error::Denied(_) | Error::Conflict(_)) => "refused",
        Err(_) => "failed",
    }
}

/// The verb as the log's `verb=` field.
fn verb_field(verb: Verb) -> &'static str {
    match verb {
        Verb::Source => "source",
        Verb::Sink => "sink",
        Verb::Delete => "delete",
        _ => "other",
    }
}

/// Write the one entry for `verb` on the secret `name`, answered by `store` with `outcome`, by a
/// direct call on `urn:secret:{name}` (no `operation=` field). Nothing in the entry is derived
/// from a value: its arguments are all it sees.
pub(crate) async fn write(
    inv: &Invocation<'_>,
    name: &str,
    verb: Verb,
    store: &str,
    outcome: &str,
) -> Result<()> {
    append(inv, name, verb, store, outcome, None)
        .await
        .map_err(|e| {
            // A read answers no value without its line; a write or delete has happened.
            let done = match (verb, outcome) {
                (Verb::Source, _) => "so its value is not answered",
                (_, "ok") => "though the store has done it",
                _ => "and the store did not do it",
            };
            Error::Endpoint(format!(
                "the {LOG_WRITE} entry for the {} of secret `{name}` failed, {done}: {e}",
                verb_field(verb)
            ))
        })
}

/// Write the one entry for `verb` on the secret `name` done by `operation` (`generate`, `copy`
/// or `reencrypt`), which the entry carries as `operation=`. When it cannot be written, the
/// error names every secret the operation has already stored (`stored`, each with its store),
/// or says that it stored none; the operation then goes no further.
pub(crate) async fn write_for(
    inv: &Invocation<'_>,
    operation: &str,
    name: &str,
    verb: Verb,
    store: &str,
    outcome: &str,
    stored: &[(String, String)],
) -> Result<()> {
    append(inv, name, verb, store, outcome, Some(operation))
        .await
        .map_err(|e| {
            let done = if stored.is_empty() {
                "It has stored nothing.".to_string()
            } else {
                let names: Vec<String> = stored
                    .iter()
                    .map(|(name, store)| format!("`{name}` in the store {store}"))
                    .collect();
                format!("It has already stored {}.", names.join(", "))
            };
            Error::Endpoint(format!(
                "{operation} stopped: the {LOG_WRITE} entry for the {} of secret `{name}` \
                 failed ({e}). {done}",
                verb_field(verb)
            ))
        })
}

/// The sub-request to [`LOG_WRITE`], under [`CAP_LOG_WRITE`] and the caller's principal alone.
async fn append(
    inv: &Invocation<'_>,
    name: &str,
    verb: Verb,
    store: &str,
    outcome: &str,
    operation: Option<&str>,
) -> Result<()> {
    let subject = format!("urn:secret:{name}");
    let mut fields = format!("verb={} store={store} outcome={outcome}", verb_field(verb));
    if let Some(operation) = operation {
        fields.push_str(&format!(" operation={operation}"));
    }
    let request = Request::new(Verb::Sink, Iri::parse(LOG_WRITE).expect("a fixed IRI"))
        .with_arg("class", ArgRef::Inline(ACCESS_CLASS.as_bytes().to_vec()))
        .with_arg("subject", ArgRef::Inline(subject.into_bytes()))
        .with_arg("fields", ArgRef::Inline(fields.into_bytes()));
    let mut scopes = vec![CAP_LOG_WRITE.to_owned()];
    if let Some(principal) = inv.capability.principal() {
        scopes.push(format!("{PRINCIPAL_SCOPE_PREFIX}{principal}"));
    }
    inv.issue_attenuated(request, scopes).await.map(|_| ())
}

/// The refusal of a caller without [`CAP_LOG_WRITE`] in the logged space, `doing` what it asked.
pub(crate) fn require_grant(inv: &Invocation<'_>, doing: &str) -> Result<()> {
    if inv.capability.allows(CAP_LOG_WRITE) {
        return Ok(());
    }
    Err(Error::Denied(
        format!(
            "{doing} requires `{CAP_LOG_WRITE}` too: every read, write and delete here is logged"
        )
        .into(),
    ))
}
