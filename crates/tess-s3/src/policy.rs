//! Bucket policies (§18a.9): the subset of S3's JSON policy language GPFS
//! CES S3 (NooBaa) offers. A policy with anything outside it is refused
//! when set, so a policy in force is always fully understood.

use std::net::IpAddr;

use serde_json::Value;

use crate::S3Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principals {
    /// `*`: every account and the anonymous one.
    Any,
    /// Account names.
    Names(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondOp {
    StringEquals,
    StringNotEquals,
    StringLike,
    StringNotLike,
    IpAddress,
    NotIpAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cond {
    pub op: CondOp,
    pub key: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub effect: Effect,
    pub principals: Principals,
    pub not_principal: bool,
    pub actions: Vec<String>,
    pub not_action: bool,
    pub resources: Vec<String>,
    pub not_resource: bool,
    pub conds: Vec<Cond>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub statements: Vec<Statement>,
}

/// What a request asks, for evaluation.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// The requesting account's name; `None`: anonymous.
    pub account: Option<&'a str>,
    /// `s3:GetObject`
    pub action: &'a str,
    /// `arn:aws:s3:::bucket` or `arn:aws:s3:::bucket/key`
    pub resource: &'a str,
    /// Condition keys of the request (`s3:prefix`, …).
    pub keys: &'a [(&'a str, &'a str)],
    pub source_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    /// No statement applies.
    None,
}

fn malformed(msg: impl Into<String>) -> S3Error {
    S3Error {
        code: "MalformedPolicy",
        status: 400,
        message: msg.into(),
    }
}

/// Match `s` against `pat` with `*` (any run) and `?` (one character).
pub fn glob(pat: &str, s: &str, fold_case: bool) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = if fold_case {
        (
            pat.to_lowercase().chars().collect(),
            s.to_lowercase().chars().collect(),
        )
    } else {
        (pat.chars().collect(), s.chars().collect())
    };
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(c) if *c == '?' || Some(c) == t.get(ti) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

/// A string or a list of strings.
fn strings(v: &Value, what: &str) -> Result<Vec<String>, S3Error> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| malformed(format!("{what} must be strings")))
            })
            .collect(),
        _ => Err(malformed(format!("{what} must be a string or a list"))),
    }
}

/// An account name from `name`, `arn:aws:iam::name:root` or
/// `arn:aws:iam::name:user/…`.
fn principal_name(p: &str) -> String {
    match p.strip_prefix("arn:aws:iam::") {
        Some(rest) => rest.split(':').next().unwrap_or(rest).to_owned(),
        None => p.to_owned(),
    }
}

fn principals(v: &Value) -> Result<Principals, S3Error> {
    let list = match v {
        Value::String(s) if s == "*" => return Ok(Principals::Any),
        Value::Object(m) => {
            let mut names = Vec::new();
            for (k, v) in m {
                if k != "AWS" {
                    return Err(malformed(format!("principal type {k} is not offered")));
                }
                names.extend(strings(v, "principals")?);
            }
            names
        }
        _ => return Err(malformed("Principal must be \"*\" or {\"AWS\": …}")),
    };
    if list.iter().any(|n| n == "*") {
        return Ok(Principals::Any);
    }
    if list.is_empty() {
        return Err(malformed("empty principal"));
    }
    Ok(Principals::Names(
        list.iter().map(|n| principal_name(n)).collect(),
    ))
}

const CONDITION_KEYS: [&str; 4] = ["s3:prefix", "s3:delimiter", "s3:max-keys", "aws:SourceIp"];

fn conditions(v: &Value) -> Result<Vec<Cond>, S3Error> {
    let Value::Object(m) = v else {
        return Err(malformed("Condition must be an object"));
    };
    let mut out = Vec::new();
    for (op, block) in m {
        let op = match op.as_str() {
            "StringEquals" => CondOp::StringEquals,
            "StringNotEquals" => CondOp::StringNotEquals,
            "StringLike" => CondOp::StringLike,
            "StringNotLike" => CondOp::StringNotLike,
            "IpAddress" => CondOp::IpAddress,
            "NotIpAddress" => CondOp::NotIpAddress,
            other => {
                return Err(malformed(format!(
                    "condition operator {other} is not offered"
                )));
            }
        };
        let Value::Object(keys) = block else {
            return Err(malformed("a condition maps keys to values"));
        };
        for (key, vals) in keys {
            let ip_op = matches!(op, CondOp::IpAddress | CondOp::NotIpAddress);
            let known = CONDITION_KEYS.contains(&key.as_str())
                || key.to_ascii_lowercase().starts_with("s3:x-amz-");
            if !known || ip_op != (key == "aws:SourceIp") {
                return Err(malformed(format!(
                    "condition key {key} is not offered with this operator"
                )));
            }
            let values = strings(vals, "condition values")?;
            if ip_op {
                for c in &values {
                    cidr(c).ok_or_else(|| malformed(format!("bad address {c}")))?;
                }
            }
            out.push(Cond {
                op,
                key: key.clone(),
                values,
            });
        }
    }
    Ok(out)
}

/// `10.0.0.0/8` (or a bare address) as (network, prefix length).
fn cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, n) = s.split_once('/').unwrap_or((s, ""));
    let ip: IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n = if n.is_empty() { max } else { n.parse().ok()? };
    (n <= max).then_some((ip, n))
}

fn in_cidr(ip: IpAddr, (net, n): (IpAddr, u8)) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if n == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(n))
            };
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if n == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(n))
            };
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

/// Parse and check a policy for bucket `bucket`.
pub fn parse(text: &str, bucket: &str) -> Result<Policy, S3Error> {
    if text.len() > 20 << 10 {
        return Err(malformed("Policies must be at most 20 KiB"));
    }
    let v: Value = serde_json::from_str(text).map_err(|e| malformed(format!("not JSON: {e}")))?;
    let Value::Object(top) = v else {
        return Err(malformed("a policy is a JSON object"));
    };
    for k in top.keys() {
        if !matches!(k.as_str(), "Version" | "Id" | "Statement") {
            return Err(malformed(format!("unknown field {k}")));
        }
    }
    let stmts = match top.get("Statement") {
        Some(Value::Array(a)) => a.clone(),
        Some(o @ Value::Object(_)) => vec![o.clone()],
        _ => return Err(malformed("Statement is missing")),
    };
    if stmts.is_empty() {
        return Err(malformed("Statement is empty"));
    }
    let bucket_arn = format!("arn:aws:s3:::{bucket}");
    let mut statements = Vec::new();
    for s in &stmts {
        let Value::Object(m) = s else {
            return Err(malformed("a statement is an object"));
        };
        for k in m.keys() {
            if !matches!(
                k.as_str(),
                "Sid"
                    | "Effect"
                    | "Principal"
                    | "NotPrincipal"
                    | "Action"
                    | "NotAction"
                    | "Resource"
                    | "NotResource"
                    | "Condition"
            ) {
                return Err(malformed(format!("field {k} is not offered")));
            }
        }
        let effect = match m.get("Effect").and_then(Value::as_str) {
            Some("Allow") => Effect::Allow,
            Some("Deny") => Effect::Deny,
            _ => return Err(malformed("Effect must be Allow or Deny")),
        };
        let (principals, not_principal) = match (m.get("Principal"), m.get("NotPrincipal")) {
            (Some(p), None) => (principals(p)?, false),
            (None, Some(p)) => (principals(p)?, true),
            _ => return Err(malformed("a statement has Principal or NotPrincipal")),
        };
        if not_principal && effect == Effect::Allow {
            return Err(malformed("NotPrincipal can only be used with Deny"));
        }
        let (actions, not_action) = match (m.get("Action"), m.get("NotAction")) {
            (Some(a), None) => (strings(a, "actions")?, false),
            (None, Some(a)) => (strings(a, "actions")?, true),
            _ => return Err(malformed("a statement has Action or NotAction")),
        };
        for a in &actions {
            if !(a == "*" || a.to_ascii_lowercase().starts_with("s3:")) {
                return Err(malformed(format!("action {a} is not an S3 action")));
            }
        }
        let (resources, not_resource) = match (m.get("Resource"), m.get("NotResource")) {
            (Some(r), None) => (strings(r, "resources")?, false),
            (None, Some(r)) => (strings(r, "resources")?, true),
            _ => return Err(malformed("a statement has Resource or NotResource")),
        };
        for r in &resources {
            // A resource must name this bucket or objects in it.
            let rb = r
                .strip_prefix("arn:aws:s3:::")
                .map(|x| x.split('/').next().unwrap_or(x));
            if !rb.is_some_and(|rb| glob(rb, bucket, false)) {
                return Err(malformed(format!(
                    "Policy has invalid resource {r} (not {bucket_arn} or under it)"
                )));
            }
        }
        let conds = match m.get("Condition") {
            Some(c) => conditions(c)?,
            None => Vec::new(),
        };
        statements.push(Statement {
            effect,
            principals,
            not_principal,
            actions,
            not_action,
            resources,
            not_resource,
            conds,
        });
    }
    Ok(Policy { statements })
}

impl Statement {
    fn principal_matches(&self, account: Option<&str>) -> bool {
        let m = match (&self.principals, account) {
            (Principals::Any, _) => true,
            (Principals::Names(n), Some(a)) => n.iter().any(|x| x == a),
            (Principals::Names(_), None) => false,
        };
        m != self.not_principal
    }

    fn action_matches(&self, action: &str) -> bool {
        let m = self
            .actions
            .iter()
            .any(|p| p == "*" || glob(p, action, true));
        m != self.not_action
    }

    fn resource_matches(&self, resource: &str) -> bool {
        let m = self.resources.iter().any(|p| glob(p, resource, false));
        m != self.not_resource
    }

    fn conds_hold(&self, r: &Request<'_>) -> bool {
        self.conds.iter().all(|c| {
            if c.key == "aws:SourceIp" {
                let Some(ip) = r.source_ip else {
                    return c.op == CondOp::NotIpAddress;
                };
                let any = c
                    .values
                    .iter()
                    .filter_map(|v| cidr(v))
                    .any(|n| in_cidr(ip, n));
                return (c.op == CondOp::IpAddress) == any;
            }
            let Some(v) = r
                .keys
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&c.key))
                .map(|(_, v)| *v)
            else {
                // A key the request lacks: only the negated forms hold.
                return matches!(c.op, CondOp::StringNotEquals | CondOp::StringNotLike);
            };
            match c.op {
                CondOp::StringEquals => c.values.iter().any(|x| x == v),
                CondOp::StringNotEquals => !c.values.iter().any(|x| x == v),
                CondOp::StringLike => c.values.iter().any(|x| glob(x, v, false)),
                CondOp::StringNotLike => !c.values.iter().any(|x| glob(x, v, false)),
                CondOp::IpAddress | CondOp::NotIpAddress => false,
            }
        })
    }
}

impl Policy {
    pub fn evaluate(&self, r: &Request<'_>) -> Decision {
        let mut allowed = false;
        for s in &self.statements {
            if s.principal_matches(r.account)
                && s.action_matches(r.action)
                && s.resource_matches(r.resource)
                && s.conds_hold(r)
            {
                match s.effect {
                    Effect::Deny => return Decision::Deny,
                    Effect::Allow => allowed = true,
                }
            }
        }
        if allowed {
            Decision::Allow
        } else {
            Decision::None
        }
    }

    /// Whether the policy allows `*` anything (GetBucketPolicyStatus).
    pub fn is_public(&self) -> bool {
        self.statements.iter().any(|s| {
            s.effect == Effect::Allow
                && !s.not_principal
                && s.principals == Principals::Any
                && s.conds.is_empty()
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn req<'a>(account: Option<&'a str>, action: &'a str, resource: &'a str) -> Request<'a> {
        Request {
            account,
            action,
            resource,
            keys: &[],
            source_ip: None,
        }
    }

    #[test]
    fn globs() {
        assert!(glob("s3:Get*", "s3:GetObject", false));
        assert!(glob("s3:get*", "s3:GetObject", true));
        assert!(!glob("s3:Put*", "s3:GetObject", true));
        assert!(glob("arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y", false));
        assert!(glob("a?c*", "abcdef", false));
        assert!(!glob("a?c", "abcd", false));
        assert!(glob("*", "", false));
    }

    #[test]
    fn allow_deny_and_principals() {
        let p = parse(
            r#"{"Version":"2012-10-17","Statement":[
              {"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"},
              {"Effect":"Allow","Principal":{"AWS":["bob","arn:aws:iam::carol:root"]},"Action":["s3:PutObject","s3:ListBucket"],"Resource":["arn:aws:s3:::pub","arn:aws:s3:::pub/*"]},
              {"Effect":"Deny","Principal":{"AWS":"*"},"Action":"s3:*","Resource":"arn:aws:s3:::pub/secret/*"}]}"#,
            "pub",
        )
        .unwrap();
        assert!(p.is_public());
        assert_eq!(
            p.evaluate(&req(None, "s3:GetObject", "arn:aws:s3:::pub/a")),
            Decision::Allow
        );
        assert_eq!(
            p.evaluate(&req(None, "s3:PutObject", "arn:aws:s3:::pub/a")),
            Decision::None
        );
        assert_eq!(
            p.evaluate(&req(Some("carol"), "s3:PutObject", "arn:aws:s3:::pub/a")),
            Decision::Allow
        );
        assert_eq!(
            p.evaluate(&req(
                Some("bob"),
                "s3:GetObject",
                "arn:aws:s3:::pub/secret/x"
            )),
            Decision::Deny
        );
    }

    #[test]
    fn conditions_and_refusals() {
        let p = parse(
            r#"{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::b",
               "Condition":{"StringLike":{"s3:prefix":"home/*"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}}"#,
            "b",
        )
        .unwrap();
        let mut r = req(Some("x"), "s3:ListBucket", "arn:aws:s3:::b");
        let keys = [("s3:prefix", "home/x/")];
        r.keys = &keys;
        r.source_ip = "10.1.2.3".parse().ok();
        assert_eq!(p.evaluate(&r), Decision::Allow);
        r.source_ip = "192.168.0.1".parse().ok();
        assert_eq!(p.evaluate(&r), Decision::None);
        assert!(!p.is_public());
        // Request headers are condition keys too.
        let p = parse(
            r#"{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::b/*",
               "Condition":{"StringNotEquals":{"s3:x-amz-metadata-directive":"COPY"}}}}"#,
            "b",
        )
        .unwrap();
        let mut r = req(Some("x"), "s3:PutObject", "arn:aws:s3:::b/k");
        let keys = [("s3:x-amz-metadata-directive", "REPLACE")];
        r.keys = &keys;
        assert_eq!(p.evaluate(&r), Decision::Deny);
        let keys = [("s3:x-amz-metadata-directive", "COPY")];
        r.keys = &keys;
        assert_eq!(p.evaluate(&r), Decision::None);
        for bad in [
            "not json",
            r#"{"Statement":[]}"#,
            r#"{"Statement":{"Effect":"Maybe","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::b"}}"#,
            r#"{"Statement":{"Effect":"Allow","Principal":"*","Action":"ec2:*","Resource":"arn:aws:s3:::b"}}"#,
            r#"{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::other/*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::b","Condition":{"DateGreaterThan":{"aws:CurrentTime":"2020"}}}}"#,
            r#"{"Statement":{"Effect":"Allow","Principal":{"Service":"x"},"Action":"s3:*","Resource":"arn:aws:s3:::b"}}"#,
            r#"{"Statement":{"Effect":"Allow","NotPrincipal":{"AWS":"x"},"Action":"s3:*","Resource":"arn:aws:s3:::b"}}"#,
        ] {
            assert_eq!(
                parse(bad, "b").unwrap_err().code,
                "MalformedPolicy",
                "{bad}"
            );
        }
    }
}
