//! Object tags (§18a.10): the `Tagging` document, the `x-amz-tagging`
//! header (a query string), S3's limits.

use crate::S3Error;
use crate::xml::{self, elem};

pub type Tags = Vec<(String, String)>;

pub const MAX_TAGS: usize = 10;

fn bad(msg: &str) -> S3Error {
    S3Error {
        code: "InvalidTag",
        status: 400,
        message: msg.into(),
    }
}

/// Check a tag set against S3's limits.
pub fn check(tags: &Tags) -> Result<(), S3Error> {
    if tags.len() > MAX_TAGS {
        return Err(bad("Object tags cannot be greater than 10"));
    }
    for (i, (k, v)) in tags.iter().enumerate() {
        if k.is_empty() || k.chars().count() > 128 {
            return Err(bad("The TagKey you have provided is invalid"));
        }
        if v.chars().count() > 256 {
            return Err(bad("The TagValue you have provided is invalid"));
        }
        if tags.iter().skip(i + 1).any(|(o, _)| o == k) {
            return Err(bad("Cannot provide multiple Tags with the same key"));
        }
        if k.contains(['\n', '\r', '\0']) || v.contains(['\n', '\r', '\0']) {
            return Err(bad("Tags can't contain line breaks"));
        }
    }
    Ok(())
}

/// A tag set sorted by key, as it is kept and answered.
pub fn sorted(mut tags: Tags) -> Tags {
    tags.sort();
    tags
}

/// Tags from `x-amz-tagging` (`k1=v1&k2=v2`, URL-encoded).
pub fn from_header(h: &str) -> Result<Tags, S3Error> {
    let tags = crate::uri::parse_query(h).ok_or_else(|| bad("malformed x-amz-tagging"))?;
    check(&tags)?;
    Ok(sorted(tags))
}

/// Tags from a `Tagging` document.
pub fn from_xml(doc: &[u8]) -> Result<Tags, S3Error> {
    let root = xml::parse(doc)?;
    if root.name != "Tagging" {
        return Err(S3Error::malformed_xml());
    }
    let set = root.child("TagSet").ok_or_else(S3Error::malformed_xml)?;
    let mut tags = Vec::new();
    for t in set.children_named("Tag") {
        let k = t
            .child("Key")
            .ok_or_else(S3Error::malformed_xml)?
            .text
            .clone();
        let v = t.child("Value").map(|v| v.text.clone()).unwrap_or_default();
        tags.push((k, v));
    }
    check(&tags)?;
    Ok(sorted(tags))
}

/// The `Tagging` document of a tag set.
pub fn to_xml(tags: &Tags) -> String {
    let mut x = format!("{}<Tagging xmlns=\"{}\"><TagSet>", xml::HEADER, xml::NS);
    for (k, v) in tags {
        x.push_str(&format!(
            "<Tag>{}{}</Tag>",
            elem("Key", k),
            elem("Value", v)
        ));
    }
    x.push_str("</TagSet></Tagging>");
    x
}

/// One tag as a record line value: `key=value`, both URL-encoded.
pub fn encode(k: &str, v: &str) -> String {
    format!(
        "{}={}",
        crate::uri::encode(k, true),
        crate::uri::encode(v, true)
    )
}

pub fn decode(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once('=')?;
    Some((crate::uri::decode(k, false)?, crate::uri::decode(v, false)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn tags() {
        let t = from_header("empty=&a=1&b%20c=d%26e").unwrap();
        assert_eq!(
            t,
            vec![
                ("a".into(), "1".into()),
                ("b c".into(), "d&e".into()),
                ("empty".into(), String::new())
            ]
        );
        let x = to_xml(&t);
        assert_eq!(from_xml(x.as_bytes()).unwrap(), t);
        for (k, v) in &t {
            assert_eq!(decode(&encode(k, v)).unwrap(), (k.clone(), v.clone()));
        }
        assert_eq!(from_header("a=1&a=2").unwrap_err().code, "InvalidTag");
        let many: String = (0..11).map(|i| format!("k{i}=v&")).collect();
        assert_eq!(from_header(&many).unwrap_err().code, "InvalidTag");
        assert_eq!(
            from_header(&format!("{}=v", "k".repeat(129)))
                .unwrap_err()
                .code,
            "InvalidTag"
        );
    }
}
