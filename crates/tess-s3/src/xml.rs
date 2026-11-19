//! XML: escaping for the documents the gateway writes, and a small
//! parser for the few documents clients send (CompleteMultipartUpload,
//! DeleteObjects, CreateBucketConfiguration).

use crate::S3Error;

pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            // Control characters can't appear in XML 1.0 text.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {
                o.push_str(&format!("&#x{:X};", c as u32));
            }
            c => o.push(c),
        }
    }
    o
}

/// `<name>escaped text</name>`
pub fn elem(name: &str, text: &str) -> String {
    format!("<{name}>{}</{name}>", escape(text))
}

/// The start of every document written.
pub const HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
pub const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    /// Local name (any namespace prefix dropped).
    pub name: String,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Text of child `name`, trimmed.
    pub fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.trim())
    }
}

const MAX_DEPTH: usize = 16;
/// Largest document accepted (DeleteObjects of 1,000 keys of 1 KiB).
pub const MAX_DOC: usize = 2 << 20;

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

fn malformed() -> S3Error {
    S3Error::malformed_xml()
}

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn starts(&self, t: &str) -> bool {
        self.s
            .get(self.i..)
            .is_some_and(|r| r.starts_with(t.as_bytes()))
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }

    /// Skip up to and past `end`.
    fn skip_past(&mut self, end: &str) -> Result<(), S3Error> {
        let rest = self.s.get(self.i..).ok_or_else(malformed)?;
        let p = rest
            .windows(end.len())
            .position(|w| w == end.as_bytes())
            .ok_or_else(malformed)?;
        self.i += p + end.len();
        Ok(())
    }

    /// Skip the prolog, comments and processing instructions.
    fn misc(&mut self) -> Result<(), S3Error> {
        loop {
            self.skip_ws();
            if self.starts("<?") {
                self.skip_past("?>")?;
            } else if self.starts("<!--") {
                self.skip_past("-->")?;
            } else if self.starts("<!") {
                // No DTDs: they are how entity expansion attacks start.
                return Err(malformed());
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<String, S3Error> {
        let start = self.i;
        while self
            .peek()
            .is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'>' | b'/' | b'='))
        {
            self.i += 1;
        }
        let n = std::str::from_utf8(self.s.get(start..self.i).ok_or_else(malformed)?)
            .map_err(|_| malformed())?;
        if n.is_empty() {
            return Err(malformed());
        }
        Ok(n.rsplit(':').next().unwrap_or(n).to_owned())
    }

    fn element(&mut self, depth: usize) -> Result<Element, S3Error> {
        if depth > MAX_DEPTH || self.peek() != Some(b'<') {
            return Err(malformed());
        }
        self.i += 1;
        let name = self.name()?;
        // Attributes (namespaces) are skipped.
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'/') => {
                    self.i += 1;
                    if self.peek() != Some(b'>') {
                        return Err(malformed());
                    }
                    self.i += 1;
                    return Ok(Element {
                        name,
                        ..Element::default()
                    });
                }
                Some(b'>') => {
                    self.i += 1;
                    break;
                }
                Some(_) => {
                    self.name()?;
                    self.skip_ws();
                    if self.peek() != Some(b'=') {
                        return Err(malformed());
                    }
                    self.i += 1;
                    self.skip_ws();
                    let q = self
                        .peek()
                        .filter(|q| matches!(q, b'"' | b'\''))
                        .ok_or_else(malformed)?;
                    self.i += 1;
                    while self.peek().is_some_and(|c| c != q) {
                        self.i += 1;
                    }
                    if self.peek().is_none() {
                        return Err(malformed());
                    }
                    self.i += 1;
                }
                None => return Err(malformed()),
            }
        }
        let mut e = Element {
            name,
            ..Element::default()
        };
        let mut raw = Vec::new();
        loop {
            match self.peek() {
                None => return Err(malformed()),
                Some(b'<') if self.starts("</") => {
                    self.i += 2;
                    let close = self.name()?;
                    self.skip_ws();
                    if close != e.name || self.peek() != Some(b'>') {
                        return Err(malformed());
                    }
                    self.i += 1;
                    e.text = unescape(&raw)?;
                    return Ok(e);
                }
                Some(b'<') if self.starts("<!--") => self.skip_past("-->")?,
                Some(b'<') if self.starts("<![CDATA[") => {
                    let start = self.i + 9;
                    self.skip_past("]]>")?;
                    raw.extend(
                        self.s
                            .get(start..self.i - 3)
                            .ok_or_else(malformed)?
                            .iter()
                            .flat_map(|b| match b {
                                b'&' => b"&amp;".to_vec(),
                                b'<' => b"&lt;".to_vec(),
                                b => vec![*b],
                            }),
                    );
                }
                Some(b'<') => e.children.push(self.element(depth + 1)?),
                Some(c) => {
                    raw.push(c);
                    self.i += 1;
                }
            }
        }
    }
}

fn unescape(raw: &[u8]) -> Result<String, S3Error> {
    let s = std::str::from_utf8(raw).map_err(|_| malformed())?;
    let mut o = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        o.push_str(rest.get(..p).ok_or_else(malformed)?);
        let after = rest.get(p + 1..).ok_or_else(malformed)?;
        let end = after.find(';').ok_or_else(malformed)?;
        let ent = after.get(..end).ok_or_else(malformed)?;
        let c = match ent {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            e => {
                let n = if let Some(h) = e.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = e.strip_prefix('#') {
                    d.parse().ok()
                } else {
                    None
                };
                n.and_then(char::from_u32).ok_or_else(malformed)?
            }
        };
        o.push(c);
        rest = after.get(end + 1..).ok_or_else(malformed)?;
    }
    o.push_str(rest);
    Ok(o)
}

/// Parse a document into its root element.
pub fn parse(doc: &[u8]) -> Result<Element, S3Error> {
    if doc.len() > MAX_DOC {
        return Err(malformed());
    }
    let mut p = P { s: doc, i: 0 };
    p.misc()?;
    let root = p.element(0)?;
    p.misc()?;
    if p.i != doc.len() {
        return Err(malformed());
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn complete_multipart_upload() {
        let doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <!-- parts -->
  <Part><PartNumber>1</PartNumber><ETag>"a54357aff0632cce46d942af68356b38"</ETag></Part>
  <Part><ETag>&quot;0c78aef83f66abc1fa1e8477f296d394&quot;</ETag><PartNumber>2</PartNumber></Part>
</CompleteMultipartUpload>"#;
        let e = parse(doc).unwrap();
        assert_eq!(e.name, "CompleteMultipartUpload");
        let parts: Vec<_> = e.children_named("Part").collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].text_of("PartNumber"), Some("2"));
        assert_eq!(
            parts[1].text_of("ETag"),
            Some("\"0c78aef83f66abc1fa1e8477f296d394\"")
        );
    }

    #[test]
    fn text_and_errors() {
        let e = parse(
            b"<Delete><Object><Key>a&amp;b&#x41;<![CDATA[<c>]]></Key></Object><Quiet/></Delete>",
        )
        .unwrap();
        assert_eq!(e.child("Object").unwrap().text_of("Key"), Some("a&bA<c>"));
        assert!(e.child("Quiet").is_some());
        for bad in [
            &b"<a>"[..],
            b"<a></b>",
            b"<a>x</a><b/>",
            b"<!DOCTYPE a [<!ENTITY x \"y\">]><a/>",
            b"<a>&bogus;</a>",
            b"",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = "<a>".repeat(40) + &"</a>".repeat(40);
        assert!(parse(deep.as_bytes()).is_err());
        assert_eq!(escape("<a&'\"\u{1}>"), "&lt;a&amp;&apos;&quot;&#x1;&gt;");
    }
}
