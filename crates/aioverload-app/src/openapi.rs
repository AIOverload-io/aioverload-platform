//! In-process OpenAPI and Cedar contract assembly (ADR-0038 §7, ADR-0039 §4).
//!
//! Every hosted module's committed OpenAPI document is assembled in pure
//! Rust — never fetched over HTTP at boot. Modules declare only their own
//! business paths; `/healthz`, `/openapi.json` and `/v0/openapi/{module}`
//! belong exclusively to the app, so any module declaring them collides and
//! fails the boot closed instead of silently overwriting a contract.

use aioverload_iam::guard::RouteContract;
use aioverload_shared::SharedResult;
use serde_json::{Map, Value, json};

/// The hosted module names served at `/v0/openapi/{module}`.
pub const MODULES: [&str; 6] = [
    "iam",
    "launcher",
    "workflows",
    "workitems",
    "sandbox",
    "connectors",
];

/// One hosted module's OpenAPI document.
///
/// # Errors
///
/// Returns an error when the module's document cannot be assembled.
pub fn module_doc(module: &str) -> SharedResult<Option<Value>> {
    match module {
        "iam" => aioverload_iam_server::openapi::api_doc_json().map(Some),
        "launcher" => aioverload_launcher::openapi::api_doc_json().map(Some),
        "workflows" => aioverload_workflows::openapi::api_doc_json().map(Some),
        "workitems" => aioverload_workitems::openapi::api_doc_json().map(Some),
        "sandbox" => aioverload_sandbox::openapi::api_doc_json().map(Some),
        "connectors" => Ok(Some(
            aioverload_connectors::github::contracts::openapi_document(),
        )),
        _ => Ok(None),
    }
}

/// Every hosted guarded route contract (excluding the HMAC webhook vendor
/// boundary, which carries no IAM route contract), refusing any duplicate
/// `(method, path)` pair.
///
/// # Errors
///
/// Returns an error on contract parse failure or route collision.
pub fn all_route_contracts() -> SharedResult<Vec<RouteContract>> {
    let mut all = Vec::new();
    for module in ["iam", "launcher", "workflows", "workitems", "sandbox"] {
        let contracts = match module {
            "iam" => aioverload_iam_server::openapi::contracts()?,
            "launcher" => aioverload_launcher::openapi::contracts()?,
            "workflows" => aioverload_workflows::openapi::contracts()?,
            "workitems" => aioverload_workitems::openapi::contracts()?,
            "sandbox" => aioverload_sandbox::openapi::contracts()?,
            _ => unreachable!(),
        };
        for contract in contracts {
            if all.iter().any(|existing: &RouteContract| {
                existing.method == contract.method && existing.path == contract.path
            }) {
                return Err(format!(
                    "route contract collision on {} {} ({module})",
                    contract.method, contract.path
                )
                .into());
            }
            all.push(contract);
        }
    }
    Ok(all)
}

/// The app's composite OpenAPI document: every hosted module's `/v0` and
/// webhook paths (a module declaring `/healthz` or `/openapi.json` fails on
/// collision) plus the app's public `/healthz`, `/openapi.json` and
/// `/v0/openapi/{module}`.
///
/// # Errors
///
/// Returns an error on any path/method or incompatible schema collision.
pub fn composite_doc() -> SharedResult<Value> {
    let mut paths = Map::new();
    let mut schemas = Map::new();
    let mut tags = Map::new();

    for module in MODULES {
        let mut doc = module_doc(module)?.expect("every listed module has a document");
        let mut renames = std::collections::BTreeMap::new();
        if let Some(module_schemas) = doc
            .pointer("/components/schemas")
            .and_then(Value::as_object)
        {
            for (name, schema) in module_schemas {
                match schemas.get(name) {
                    None => {}
                    Some(existing) if existing == schema => {}
                    Some(_) => {
                        let mut candidate = format!("{module}_{name}");
                        let mut suffix = 2;
                        while schemas.contains_key(&candidate) {
                            candidate = format!("{module}_{name}_{suffix}");
                            suffix += 1;
                        }
                        renames.insert(name.clone(), candidate);
                    }
                }
            }
        }
        if !renames.is_empty() {
            rewrite_schema_refs(&mut doc, &renames);
        }

        let module_paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("the {module} OpenAPI document has no paths"))?;
        for (path, item) in module_paths {
            let incoming_ops = item
                .as_object()
                .ok_or_else(|| format!("the {module} path `{path}` is not an object"))?;
            let entry = paths
                .entry(path.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            let existing_ops = entry
                .as_object_mut()
                .ok_or_else(|| format!("the composed path `{path}` is not an object"))?;
            for (method, operation) in incoming_ops {
                if existing_ops.contains_key(method) {
                    return Err(format!(
                        "OpenAPI path collision on `{method} {path}` while merging `{module}`"
                    )
                    .into());
                }
                existing_ops.insert(method.clone(), operation.clone());
            }
        }
        if let Some(module_schemas) = doc
            .pointer("/components/schemas")
            .and_then(Value::as_object)
        {
            for (name, schema) in module_schemas {
                let target = renames.get(name).unwrap_or(name);
                schemas.insert(target.clone(), schema.clone());
            }
        }
        if let Some(module_tags) = doc.get("tags").and_then(Value::as_array) {
            for tag in module_tags {
                let key = tag
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !key.is_empty() {
                    tags.entry(key).or_insert_with(|| tag.clone());
                }
            }
        }
    }

    paths.insert(
        "/healthz".to_string(),
        json!({
            "get": {
                "operationId": "app.healthz",
                "summary": "Coarse liveness/readiness of the control plane",
                "security": [],
                "responses": {
                    "200": { "description": "Serving and reachable stores/bus are healthy" },
                    "503": { "description": "A required store or bus is unreachable" }
                }
            }
        }),
    );
    paths.insert(
        "/openapi.json".to_string(),
        json!({
            "get": {
                "operationId": "app.openapi",
                "summary": "The composite OpenAPI document of all hosted modules",
                "security": [],
                "responses": { "200": { "description": "The composite OpenAPI document" } }
            }
        }),
    );
    paths.insert(
        "/v0/openapi/{module}".to_string(),
        json!({
            "get": {
                "operationId": "app.module_openapi",
                "summary": "One hosted module's OpenAPI document",
                "security": [],
                "parameters": [{
                    "name": "module",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string", "enum": MODULES }
                }],
                "responses": {
                    "200": { "description": "The module's OpenAPI document" },
                    "404": { "description": "No such hosted module" }
                }
            }
        }),
    );

    Ok(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "AiOverload Control Plane",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "The composed AiOverload control plane (aioverload-app): IAM, launcher, Flow workflows, Factory workitems, sandbox, official GitHub connector and the presentation-only Portal. v0 is unstable."
        },
        "servers": [{ "url": "/", "description": "this control plane" }],
        "paths": paths,
        "components": { "schemas": schemas },
        "tags": tags.into_values().collect::<Vec<_>>(),
    }))
}

fn rewrite_schema_refs(value: &mut Value, renames: &std::collections::BTreeMap<String, String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get_mut("$ref")
                && let Some(name) = reference.strip_prefix("#/components/schemas/")
                && let Some(target) = renames.get(name)
            {
                *reference = format!("#/components/schemas/{target}");
            }
            for child in map.values_mut() {
                rewrite_schema_refs(child, renames);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_schema_refs(item, renames);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_module_document_is_available_and_unknown_modules_are_none() {
        for module in MODULES {
            let doc = module_doc(module).unwrap().unwrap();
            assert!(
                doc.get("paths").and_then(Value::as_object).is_some(),
                "{module}"
            );
        }
        assert!(module_doc("harness").unwrap().is_none());
        assert!(module_doc("github").unwrap().is_none());
        assert!(module_doc("nope").unwrap().is_none());
    }

    #[test]
    fn the_composite_document_has_no_duplicate_paths_and_covers_every_v0_route() {
        let doc = composite_doc().expect("the composite document assembles without collisions");
        let paths = doc["paths"].as_object().unwrap();
        assert!(paths.contains_key("/healthz"));
        assert!(paths.contains_key("/openapi.json"));
        assert!(paths.contains_key("/v0/openapi/{module}"));
        assert!(paths.contains_key("/v0/tokens/exchange"));
        assert!(paths.contains_key("/v0/agents"));
        assert!(paths.contains_key("/v0/agents/{id}/stop"));
        assert!(paths.contains_key("/v0/envs"));
        assert!(paths.contains_key("/v0/items/{id}/assign"));
        assert!(paths.contains_key("/v0/projects/{id}/repositories"));
        assert!(paths.contains_key("/v0/executions/{id}/approvals/decide"));
        assert!(paths.contains_key("/webhooks/github"));
        assert_eq!(
            doc.pointer("/info/title").and_then(Value::as_str),
            Some("AiOverload Control Plane")
        );
        let schemas = doc
            .pointer("/components/schemas")
            .and_then(Value::as_object)
            .unwrap();
        assert!(schemas.contains_key("workflows_ErrorDto"));
        assert!(schemas.contains_key("workitems_ErrorDto"));
        let decide = &paths["/v0/executions/{id}/approvals/decide"]["post"];
        let encoded = serde_json::to_string(decide).unwrap();
        assert!(
            encoded.contains("#/components/schemas/workflows_ErrorDto"),
            "workflows' error refs point at its namespaced ErrorDto: {encoded}"
        );
    }

    #[test]
    fn route_contracts_cover_every_guarded_module_without_collision() {
        let contracts = all_route_contracts().expect("no route collisions");
        let expected = aioverload_iam_server::openapi::contracts().unwrap().len()
            + aioverload_launcher::openapi::contracts().unwrap().len()
            + aioverload_workflows::openapi::contracts().unwrap().len()
            + aioverload_workitems::openapi::contracts().unwrap().len()
            + aioverload_sandbox::openapi::contracts().unwrap().len();
        assert_eq!(contracts.len(), expected);
    }
}
