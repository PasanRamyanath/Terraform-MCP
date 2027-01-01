use std::sync::Arc;

use serde_json::{Map, Value, json};

/// Build a Google Gemini-safe JSON Schema object (draft-agnostic, zero `$schema`,
/// zero `additionalProperties` inside `anyOf`).
pub fn obj_schema(props: Vec<(&str, Value)>, required: &[&str]) -> Arc<Map<String, Value>> {
    let mut properties = Map::new();
    for (k, v) in props {
        properties.insert(k.to_string(), v);
    }

    let mut root = Map::new();
    root.insert("type".to_string(), json!("object"));
    root.insert("properties".to_string(), Value::Object(properties));
    if !required.is_empty() {
        root.insert(
            "required".to_string(),
            Value::Array(required.iter().map(|s| json!(*s)).collect()),
        );
    }
    Arc::new(root)
}

/// Build an action-dispatched consolidated tool schema with a required `action` enum.
pub fn action_schema(
    actions: &[&str],
    extra_props: Vec<(&str, Value)>,
    extra_required: &[&str],
) -> Arc<Map<String, Value>> {
    let mut props = Vec::with_capacity(extra_props.len() + 1);
    props.push((
        "action",
        json!({
            "type": "string",
            "enum": actions,
            "description": format!("Operation to perform: {}", actions.join(", "))
        }),
    ));
    props.extend(extra_props);

    let mut req = Vec::with_capacity(extra_required.len() + 1);
    req.push("action");
    req.extend_from_slice(extra_required);
    obj_schema(props, &req)
}

pub fn str_prop(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

pub fn str_enum_prop(description: &str, values: &[&str]) -> Value {
    json!({ "type": "string", "enum": values, "description": description })
}

pub fn bool_prop(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

pub fn int_prop(description: &str) -> Value {
    json!({ "type": "integer", "description": description })
}

pub fn num_prop(description: &str) -> Value {
    json!({ "type": "number", "description": description })
}

pub fn str_array_prop(description: &str) -> Value {
    json!({
        "type": "array",
        "items": { "type": "string" },
        "description": description
    })
}

pub fn obj_prop(description: &str) -> Value {
    json!({ "type": "object", "description": description })
}
