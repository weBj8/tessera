//! Lifecycle configurations (§18a.12): rules with a filter and the
//! actions GPFS CES S3 offers (expiration, noncurrent version expiration,
//! expired delete markers, abort of incomplete multipart uploads).

use crate::S3Error;
use crate::tagging::Tags;
use crate::xml::{self, Element, elem};

pub const MAX_RULES: usize = 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub prefix: String,
    pub tags: Tags,
    pub size_gt: Option<u64>,
    pub size_lt: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub enabled: bool,
    pub filter: Filter,
    /// `Expiration`: days after the object's modification, or a date
    /// (seconds since the epoch).
    pub expire_days: Option<u32>,
    pub expire_date: Option<i64>,
    pub expired_delete_marker: bool,
    /// `NoncurrentVersionExpiration`.
    pub noncurrent_days: Option<u32>,
    pub newer_noncurrent: Option<u32>,
    /// `AbortIncompleteMultipartUpload`.
    pub abort_days: Option<u32>,
}

fn malformed(msg: &str) -> S3Error {
    S3Error::malformed_xml().with_message(msg)
}

fn num<T: std::str::FromStr>(e: &Element, name: &str) -> Result<Option<T>, S3Error> {
    match e.text_of(name) {
        None => Ok(None),
        Some(t) => t
            .parse()
            .map(Some)
            .map_err(|_| S3Error::invalid_argument(format!("{name} must be a number"))),
    }
}

fn tag_of(t: &Element) -> Result<(String, String), S3Error> {
    Ok((
        t.child("Key")
            .ok_or_else(S3Error::malformed_xml)?
            .text
            .clone(),
        t.child("Value").map(|v| v.text.clone()).unwrap_or_default(),
    ))
}

fn filter(e: &Element) -> Result<Filter, S3Error> {
    let mut f = Filter::default();
    let parts = match e.child("And") {
        Some(and) => and,
        None => e,
    };
    if let Some(p) = parts.child("Prefix") {
        f.prefix = p.text.clone();
    }
    for t in parts.children_named("Tag") {
        f.tags.push(tag_of(t)?);
    }
    f.size_gt = num(parts, "ObjectSizeGreaterThan")?;
    f.size_lt = num(parts, "ObjectSizeLessThan")?;
    if e.child("And").is_none()
        && usize::from(!f.prefix.is_empty())
            + f.tags.len()
            + usize::from(f.size_gt.is_some())
            + usize::from(f.size_lt.is_some())
            > 1
    {
        return Err(malformed("a Filter with several conditions needs And"));
    }
    crate::tagging::check(&f.tags)?;
    Ok(f)
}

/// Parse and check a `LifecycleConfiguration`.
pub fn parse(doc: &[u8]) -> Result<Vec<Rule>, S3Error> {
    let root = xml::parse(doc)?;
    if root.name != "LifecycleConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let mut rules = Vec::new();
    for r in root.children_named("Rule") {
        let mut rule = Rule {
            id: r.text_of("ID").unwrap_or("").to_owned(),
            ..Rule::default()
        };
        if rule.id.chars().count() > 255 {
            return Err(S3Error::invalid_argument(
                "ID length should not exceed allowed limit of 255",
            ));
        }
        rule.enabled = match r.text_of("Status") {
            Some("Enabled") => true,
            Some("Disabled") => false,
            _ => return Err(malformed("Status must be Enabled or Disabled")),
        };
        rule.filter = match (r.child("Filter"), r.child("Prefix")) {
            (Some(f), None) => filter(f)?,
            (None, Some(p)) => Filter {
                prefix: p.text.clone(),
                ..Filter::default()
            },
            (None, None) => Filter::default(),
            (Some(_), Some(_)) => return Err(malformed("Filter and Prefix can't both be given")),
        };
        if r.child("Transition").is_some() || r.child("NoncurrentVersionTransition").is_some() {
            return Err(S3Error::not_implemented()
                .with_message("transitions to other storage classes are not offered"));
        }
        if let Some(e) = r.child("Expiration") {
            rule.expire_days = num(e, "Days")?;
            if let Some(d) = e.text_of("Date") {
                let t = crate::time::parse_http_date(d)
                    .ok_or_else(|| S3Error::invalid_argument("Date must be ISO 8601"))?;
                if t % 86_400 != 0 {
                    return Err(S3Error::invalid_argument("Date must be at midnight UTC"));
                }
                rule.expire_date = Some(t);
            }
            rule.expired_delete_marker = e.text_of("ExpiredObjectDeleteMarker") == Some("true");
            let n = usize::from(rule.expire_days.is_some())
                + usize::from(rule.expire_date.is_some())
                + usize::from(e.child("ExpiredObjectDeleteMarker").is_some());
            if n != 1 {
                return Err(malformed(
                    "Expiration has one of Days, Date, ExpiredObjectDeleteMarker",
                ));
            }
            if rule.expired_delete_marker && !rule.filter.tags.is_empty() {
                return Err(malformed(
                    "ExpiredObjectDeleteMarker can't be used with tags",
                ));
            }
            if rule.expire_days == Some(0) {
                return Err(S3Error::invalid_argument(
                    "'Days' for Expiration action must be a positive integer",
                ));
            }
        }
        if let Some(n) = r.child("NoncurrentVersionExpiration") {
            rule.noncurrent_days = num(n, "NoncurrentDays")?;
            rule.newer_noncurrent = num(n, "NewerNoncurrentVersions")?;
            if rule.noncurrent_days.is_none_or(|d| d == 0) {
                return Err(S3Error::invalid_argument(
                    "NoncurrentDays must be a positive integer",
                ));
            }
        }
        if let Some(a) = r.child("AbortIncompleteMultipartUpload") {
            rule.abort_days = num(a, "DaysAfterInitiation")?;
            if rule.abort_days.is_none_or(|d| d == 0) {
                return Err(S3Error::invalid_argument(
                    "DaysAfterInitiation must be a positive integer",
                ));
            }
            if !rule.filter.tags.is_empty() {
                return Err(malformed(
                    "AbortIncompleteMultipartUpload can't be used with tags",
                ));
            }
        }
        if rule.expire_days.is_none()
            && rule.expire_date.is_none()
            && !rule.expired_delete_marker
            && rule.noncurrent_days.is_none()
            && rule.abort_days.is_none()
        {
            return Err(malformed("a rule needs an action"));
        }
        rules.push(rule);
    }
    if rules.is_empty() || rules.len() > MAX_RULES {
        return Err(malformed("a configuration has 1 to 1000 rules"));
    }
    for (i, r) in rules.iter().enumerate() {
        if !r.id.is_empty() && rules.iter().skip(i + 1).any(|o| o.id == r.id) {
            return Err(S3Error::invalid_argument("Rule ID must be unique"));
        }
    }
    Ok(rules)
}

/// The configuration document of `rules`.
pub fn to_xml(rules: &[Rule]) -> String {
    let mut x = format!(
        "{}<LifecycleConfiguration xmlns=\"{}\">",
        xml::HEADER,
        xml::NS
    );
    for r in rules {
        x.push_str("<Rule>");
        if !r.id.is_empty() {
            x.push_str(&elem("ID", &r.id));
        }
        let f = &r.filter;
        let n = usize::from(!f.prefix.is_empty())
            + f.tags.len()
            + usize::from(f.size_gt.is_some())
            + usize::from(f.size_lt.is_some());
        let mut inner = String::new();
        if !f.prefix.is_empty() || n == 0 {
            inner.push_str(&elem("Prefix", &f.prefix));
        }
        for (k, v) in &f.tags {
            inner.push_str(&format!(
                "<Tag>{}{}</Tag>",
                elem("Key", k),
                elem("Value", v)
            ));
        }
        if let Some(g) = f.size_gt {
            inner.push_str(&elem("ObjectSizeGreaterThan", &g.to_string()));
        }
        if let Some(l) = f.size_lt {
            inner.push_str(&elem("ObjectSizeLessThan", &l.to_string()));
        }
        if n > 1 {
            x.push_str(&format!("<Filter><And>{inner}</And></Filter>"));
        } else {
            x.push_str(&format!("<Filter>{inner}</Filter>"));
        }
        x.push_str(&elem(
            "Status",
            if r.enabled { "Enabled" } else { "Disabled" },
        ));
        if let Some(d) = r.expire_days {
            x.push_str(&format!(
                "<Expiration>{}</Expiration>",
                elem("Days", &d.to_string())
            ));
        } else if let Some(t) = r.expire_date {
            x.push_str(&format!(
                "<Expiration>{}</Expiration>",
                elem("Date", &crate::time::iso8601(t, 0))
            ));
        } else if r.expired_delete_marker {
            x.push_str("<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>");
        }
        if let Some(d) = r.noncurrent_days {
            x.push_str("<NoncurrentVersionExpiration>");
            x.push_str(&elem("NoncurrentDays", &d.to_string()));
            if let Some(n) = r.newer_noncurrent {
                x.push_str(&elem("NewerNoncurrentVersions", &n.to_string()));
            }
            x.push_str("</NoncurrentVersionExpiration>");
        }
        if let Some(d) = r.abort_days {
            x.push_str(&format!(
                "<AbortIncompleteMultipartUpload>{}</AbortIncompleteMultipartUpload>",
                elem("DaysAfterInitiation", &d.to_string())
            ));
        }
        x.push_str("</Rule>");
    }
    x.push_str("</LifecycleConfiguration>");
    x
}

impl Rule {
    /// Whether an object (key, size, tags) is under this rule.
    pub fn matches(&self, key: &str, size: u64, tags: &Tags) -> bool {
        let f = &self.filter;
        self.enabled
            && key.starts_with(&f.prefix)
            && f.tags.iter().all(|t| tags.contains(t))
            && f.size_gt.is_none_or(|g| size > g)
            && f.size_lt.is_none_or(|l| size < l)
    }

    /// Whether a current object modified at `mtime` has expired at `now`,
    /// with `day` seconds to a day.
    pub fn expired(&self, mtime: i64, now: i64, day: i64) -> bool {
        self.expire_days
            .is_some_and(|d| mtime + i64::from(d) * day <= now)
            || self.expire_date.is_some_and(|t| t <= now)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn round_trip_and_matching() {
        let doc = br#"<LifecycleConfiguration>
  <Rule><ID>logs</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status>
    <Expiration><Days>30</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays><NewerNoncurrentVersions>2</NewerNoncurrentVersions></NoncurrentVersionExpiration></Rule>
  <Rule><ID>tmp</ID><Filter><And><Prefix>tmp/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag><ObjectSizeGreaterThan>10</ObjectSizeGreaterThan></And></Filter>
    <Status>Enabled</Status><Expiration><Date>2030-01-01T00:00:00Z</Date></Expiration></Rule>
  <Rule><Prefix></Prefix><Status>Disabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>3</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
</LifecycleConfiguration>"#;
        let r = parse(doc).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(parse(to_xml(&r).as_bytes()).unwrap(), r);
        let tags = vec![("k".to_string(), "v".to_string())];
        assert!(r[0].matches("logs/a", 1, &vec![]));
        assert!(!r[0].matches("other", 1, &vec![]));
        assert!(r[1].matches("tmp/a", 11, &tags));
        assert!(!r[1].matches("tmp/a", 10, &tags));
        assert!(!r[1].matches("tmp/a", 11, &vec![]));
        assert!(!r[2].matches("x", 1, &vec![]), "disabled");
        assert!(r[0].expired(0, 30, 1));
        assert!(!r[0].expired(0, 29, 1));
        for bad in [
            &b"<LifecycleConfiguration></LifecycleConfiguration>"[..],
            b"<LifecycleConfiguration><Rule><Status>On</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>",
            b"<LifecycleConfiguration><Rule><Status>Enabled</Status></Rule></LifecycleConfiguration>",
            b"<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>",
            b"<LifecycleConfiguration><Rule><Filter><Prefix>a</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let t = b"<LifecycleConfiguration><Rule><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>";
        assert_eq!(parse(t).unwrap_err().code, "NotImplemented");
    }
}
