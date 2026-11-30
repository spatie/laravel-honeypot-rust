use std::fmt;

use laravel::validation::{InputObject, InputValue};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

pub(crate) struct JsonInput(pub InputObject);

impl<'de> Deserialize<'de> for JsonInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = JsonInput;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut input = InputObject::new();
                while let Some((name, value)) = map.next_entry::<String, serde_json::Value>()? {
                    // A duplicate trap/token must not disappear when decoding a JSON object.
                    input
                        .entry(name)
                        .and_modify(|value| *value = InputValue::Array(Vec::new()))
                        .or_insert_with(|| InputValue::from(value));
                }
                Ok(JsonInput(input))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}
