use crate::sys;
use serde_json::json;

pub(crate) fn log_event(event: &str, fields: serde_json::Value) {
    let mut object = serde_json::Map::new();
    object.insert("event".to_string(), json!(event));
    if let serde_json::Value::Object(extra) = fields {
        for (key, value) in extra {
            if !value.is_null() {
                object.insert(key, value);
            }
        }
    }
    let _ = sys::emit_json(&serde_json::Value::Object(object));
}
