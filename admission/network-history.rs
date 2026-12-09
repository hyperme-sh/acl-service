// JSON adapter for the image's pinned SociACL verifier.
use serde::Deserialize;
use serde_json::{json, Value};
use sociacl_ids::{resolve_network_history, NetworkContext, NetworkHistory, Reason};
use std::io;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Context {
    principal: String,
    founder_key: String,
    now: u64,
    head_seq: Option<u64>,
    head_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    genesis: Value,
    entries: Vec<Value>,
    context: Context,
}

fn resolve(query: Query) -> Result<NetworkHistory, Reason> {
    let context = query.context;
    let anchor = match (context.head_seq, context.head_id.as_deref()) {
        (Some(seq), Some(id)) => Some((seq, id)),
        (None, None) => None,
        _ => return Err(Reason::BadRecord),
    };
    resolve_network_history(
        &query.genesis,
        &query.entries,
        &NetworkContext {
            principal: &context.principal,
            founder_key: &context.founder_key,
            now: context.now,
            anchor,
        },
    )
}

fn main() -> Result<(), serde_json::Error> {
    let query = serde_json::from_reader(io::stdin().lock())?;
    let response = match resolve(query) {
        Ok(state) => json!({"ok": true, "value": state}),
        Err(reason) => json!({"ok": false, "reason": reason}),
    };
    serde_json::to_writer(io::stdout().lock(), &response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_adapter_recognizes_genesis_and_rejects_a_substituted_anchor() {
        let fixture: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/network-history.json"
        )))
        .unwrap();
        let mut query = json!({
            "genesis": fixture["rows"]["founding-organization-break-glass"],
            "entries": [],
            "context": {"principal": fixture["principal"], "founderKey": fixture["founderKey"], "now": 100}
        });
        let resolved = resolve(serde_json::from_value(query.clone()).unwrap()).unwrap();
        assert_eq!(
            json!(resolved)["headId"],
            fixture["ids"]["founding-organization-break-glass"]
        );
        let mut legacy = query.clone();
        legacy["genesis"]["alg"] = json!("ES256");
        assert!(resolve(serde_json::from_value(legacy).unwrap()).is_err());
        query["context"]["headSeq"] = json!(0);
        query["context"]["headId"] = fixture["ids"]["pending"].clone();
        assert!(resolve(serde_json::from_value(query).unwrap()).is_err());
    }
}
