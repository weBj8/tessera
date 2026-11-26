//! Policy rules (§17): a small SQL-like language for placement at create
//! (`SET POOL`), migration between pools (`MIGRATE`), deletion (`DELETE`)
//! and listing (`LIST`).
//!
//! ```text
//! RULE 'ckpt' SET POOL 'fast' WHERE NAME LIKE '%.chk'
//! RULE 'default' SET POOL 'data'
//! RULE 'age-out' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'data'
//!     WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME) WHERE FILE_SIZE > 1 MiB
//! RULE 'purge' DELETE FROM POOL 'data' WHERE DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30
//! RULE 'changed' LIST 'backup' WHERE MODIFICATION_TIME > CURRENT_TIMESTAMP - 86400
//! ```
//!
//! The same parser runs in `tess` (validation, scans) and in the kernel
//! (placement), so it is bounded: at most [`MAX_TEXT`] bytes, [`MAX_RULES`]
//! rules, [`MAX_NODES`] expression nodes per rule and [`MAX_DEPTH`] levels
//! of nesting; evaluation has no loops. Values are 64-bit integers or
//! strings; an attribute that is not known (`PATH_NAME` at create) is
//! null, and any comparison with null is false. Times are seconds since
//! the epoch, sizes bytes (`KB_ALLOCATED` KiB); `KiB`/`MiB`/`GiB`/`TiB`
//! and `KB`/`MB`/`GB`/`TB` scale numbers.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_TEXT: usize = 64 * 1024;
pub const MAX_RULES: usize = 256;
pub const MAX_NODES: usize = 256;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// Byte offset of the problem in the text.
    pub at: usize,
    pub msg: &'static str,
}

/// One member of a `GROUP POOL` definition (§17.1, §17.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub pool: String,
    pub limit: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SetPool(String),
    GroupPool {
        group: String,
        members: Vec<GroupMember>,
    },
    Migrate {
        from: Option<String>,
        to: String,
        /// Maximum target pool occupancy percentage (default 99).
        limit: Option<u8>,
        /// Start when the source pool is at least `hi` % full, stop at
        /// `lo` %.
        threshold: Option<(u8, u8)>,
        weight: Option<Expr>,
    },
    Exclude {
        from: Option<String>,
    },
    Delete {
        from: Option<String>,
    },
    List(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    pub cond: Option<Expr>,
    /// `SET POOL 'p' REPLICATE(n)`: copies of each data block of the
    /// files the rule places (GPFS; at most the file system's maximum).
    pub replicate: Option<u8>,
    /// `SET POOL 'p' LIMIT(pct)`: skip this rule when `p` is at or above `pct`%.
    pub limit: Option<u8>,
    /// `FAST_TIER_RANGE(bytes)` on `SET POOL` or `MIGRATE` (§17.2).
    pub fast_tier_range: Option<u64>,
    /// `FOR FILESET('f1', ...)`: restrict the rule to named filesets.
    pub filesets: Vec<String>,
}

/// Placement chosen by a `SET POOL` rule (§17.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement<'a> {
    pub pool: &'a str,
    pub replicate: Option<u8>,
    pub fast_tier_range: Option<u64>,
}

/// 1.0 in 16.16 fixed-point `FILE_HEAT` units (§17.4).
pub const HEAT_ONE: u32 = 1 << 16;

/// Decay `heat` from `heat_period` to `cur_period` with `loss_pct`% loss per
/// period using bounded binary exponentiation in Q32 integer arithmetic.
pub fn decay_heat(heat: u32, heat_period: u32, cur_period: u32, loss_pct: u8) -> u32 {
    if heat == 0 || loss_pct == 0 || cur_period <= heat_period {
        return heat;
    }
    if loss_pct >= 100 {
        return 0;
    }
    let mut exp = cur_period - heat_period;
    let mut base: u64 = (((100 - u64::from(loss_pct)) << 32) + 50) / 100;
    let mut factor: u64 = 1u64 << 32;
    while exp > 0 {
        if exp & 1 != 0 {
            factor = ((u128::from(factor) * u128::from(base)) >> 32) as u64;
        }
        exp >>= 1;
        if exp > 0 {
            base = ((u128::from(base) * u128::from(base)) >> 32) as u64;
        }
    }
    (((u128::from(heat) * u128::from(factor)) + (1u128 << 31)) >> 32) as u32
}

/// Effective `FILE_HEAT` at `now_sec` (§17.4).
pub fn effective_heat(
    heat: u32,
    heat_period: u32,
    now_sec: i64,
    period_mins: u32,
    loss_pct: u8,
) -> u32 {
    if heat == 0 || period_mins == 0 || now_sec <= 0 {
        return heat;
    }
    let period_secs = u64::from(period_mins).saturating_mul(60).max(1);
    let cur = u32::try_from((now_sec as u64) / period_secs).unwrap_or(u32::MAX);
    decay_heat(heat, heat_period, cur, loss_pct)
}

/// Decay `heat` to `now_sec` and add one uncached access (`HEAT_ONE`).
pub fn bump_heat(
    heat: u32,
    heat_period: u32,
    now_sec: i64,
    period_mins: u32,
    loss_pct: u8,
) -> Option<(u32, u32)> {
    if period_mins == 0 || now_sec < 0 {
        return None;
    }
    let period_secs = u64::from(period_mins).saturating_mul(60).max(1);
    let cur = u32::try_from((now_sec as u64) / period_secs).unwrap_or(u32::MAX);
    let decayed = decay_heat(heat, heat_period, cur, loss_pct);
    Some((decayed.saturating_add(HEAT_ONE), cur))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attr {
    Name,
    PathName,
    FileSize,
    KbAllocated,
    UserId,
    GroupId,
    Mode,
    AccessTime,
    ModificationTime,
    ChangeTime,
    CreationTime,
    PoolName,
    FilesetName,
    Nlink,
    FileHeat,
    CurrentTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Func {
    Days,
    Hours,
    Lower,
    Upper,
    Length,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Int(i64),
    Str(String),
    Attr(Attr),
    Call(Func, Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Like(Box<Expr>, Box<Expr>, bool),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
}

/// What a rule is evaluated against. `None` fields are unknown (null).
#[derive(Debug, Clone, Default)]
pub struct Attrs<'a> {
    pub name: Option<&'a [u8]>,
    pub path: Option<&'a [u8]>,
    pub size: Option<u64>,
    pub kb_allocated: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub btime: Option<i64>,
    pub pool: Option<&'a [u8]>,
    pub fileset: Option<&'a [u8]>,
    pub nlink: Option<u32>,
    pub file_heat: Option<u64>,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Null,
    Int(i64),
    Str(Vec<u8>),
}

impl Expr {
    fn eval(&self, a: &Attrs<'_>) -> Val {
        match self {
            Expr::Int(i) => Val::Int(*i),
            Expr::Str(s) => Val::Str(s.as_bytes().to_vec()),
            Expr::Attr(x) => attr(*x, a),
            Expr::Call(f, e) => call(*f, e.eval(a)),
            Expr::Neg(e) => match e.eval(a) {
                Val::Int(i) => Val::Int(i.wrapping_neg()),
                _ => Val::Null,
            },
            Expr::Bin(op, l, r) => bin(*op, l.eval(a), r.eval(a)),
            Expr::Like(l, r, neg) => match (l.eval(a), r.eval(a)) {
                (Val::Str(s), Val::Str(p)) => Val::Int(i64::from(like(&s, &p) != *neg)),
                _ => Val::Int(0),
            },
            Expr::And(l, r) => Val::Int(i64::from(l.truth(a) && r.truth(a))),
            Expr::Or(l, r) => Val::Int(i64::from(l.truth(a) || r.truth(a))),
            Expr::Not(e) => Val::Int(i64::from(!e.truth(a))),
        }
    }

    /// Whether the expression holds (null and 0 are false).
    pub fn truth(&self, a: &Attrs<'_>) -> bool {
        matches!(self.eval(a), Val::Int(i) if i != 0)
    }

    /// Integer value (weights); null is 0.
    pub fn int(&self, a: &Attrs<'_>) -> i64 {
        match self.eval(a) {
            Val::Int(i) => i,
            _ => 0,
        }
    }

    /// Whether this expression references `NAME` or `PATH_NAME`.
    pub fn uses_name_or_path(&self) -> bool {
        match self {
            Expr::Attr(Attr::Name | Attr::PathName) => true,
            Expr::Int(_) | Expr::Str(_) | Expr::Attr(_) => false,
            Expr::Call(_, e) | Expr::Not(e) | Expr::Neg(e) => e.uses_name_or_path(),
            Expr::Bin(_, l, r) | Expr::Like(l, r, _) | Expr::And(l, r) | Expr::Or(l, r) => {
                l.uses_name_or_path() || r.uses_name_or_path()
            }
        }
    }

    /// Whether this expression references `FILESET_NAME`.
    pub fn uses_fileset(&self) -> bool {
        match self {
            Expr::Attr(Attr::FilesetName) => true,
            Expr::Int(_) | Expr::Str(_) | Expr::Attr(_) => false,
            Expr::Call(_, e) | Expr::Not(e) | Expr::Neg(e) => e.uses_fileset(),
            Expr::Bin(_, l, r) | Expr::Like(l, r, _) | Expr::And(l, r) | Expr::Or(l, r) => {
                l.uses_fileset() || r.uses_fileset()
            }
        }
    }
}

fn opt_int<T: Into<i64>>(v: Option<T>) -> Val {
    v.map_or(Val::Null, |x| Val::Int(x.into()))
}

fn opt_u64(v: Option<u64>) -> Val {
    v.map_or(Val::Null, |x| {
        Val::Int(i64::try_from(x).unwrap_or(i64::MAX))
    })
}

fn opt_str(v: Option<&[u8]>) -> Val {
    v.map_or(Val::Null, |s| Val::Str(s.to_vec()))
}

fn attr(x: Attr, a: &Attrs<'_>) -> Val {
    match x {
        Attr::Name => opt_str(a.name),
        Attr::PathName => opt_str(a.path),
        Attr::FileSize => opt_u64(a.size),
        Attr::KbAllocated => opt_u64(a.kb_allocated),
        Attr::UserId => opt_int(a.uid),
        Attr::GroupId => opt_int(a.gid),
        Attr::Mode => opt_int(a.mode),
        Attr::AccessTime => opt_int(a.atime),
        Attr::ModificationTime => opt_int(a.mtime),
        Attr::ChangeTime => opt_int(a.ctime),
        Attr::CreationTime => opt_int(a.btime),
        Attr::PoolName => opt_str(a.pool),
        Attr::FilesetName => opt_str(a.fileset),
        Attr::Nlink => opt_int(a.nlink),
        Attr::FileHeat => opt_u64(a.file_heat),
        Attr::CurrentTimestamp => Val::Int(a.now),
    }
}

fn call(f: Func, v: Val) -> Val {
    match (f, v) {
        (Func::Days, Val::Int(i)) => Val::Int(i / 86_400),
        (Func::Hours, Val::Int(i)) => Val::Int(i / 3_600),
        (Func::Lower, Val::Str(s)) => Val::Str(s.to_ascii_lowercase()),
        (Func::Upper, Val::Str(s)) => Val::Str(s.to_ascii_uppercase()),
        (Func::Length, Val::Str(s)) => Val::Int(s.len() as i64),
        _ => Val::Null,
    }
}

fn bin(op: Op, l: Val, r: Val) -> Val {
    use core::cmp::Ordering;
    let ord = match (&l, &r) {
        (Val::Int(a), Val::Int(b)) => Some(a.cmp(b)),
        (Val::Str(a), Val::Str(b)) => Some(a.cmp(b)),
        _ => None,
    };
    let cmp = |f: fn(Ordering) -> bool| Val::Int(i64::from(ord.is_some_and(f)));
    match op {
        Op::Eq => cmp(|o| o == Ordering::Equal),
        Op::Ne => cmp(|o| o != Ordering::Equal),
        Op::Lt => cmp(|o| o == Ordering::Less),
        Op::Le => cmp(|o| o != Ordering::Greater),
        Op::Gt => cmp(|o| o == Ordering::Greater),
        Op::Ge => cmp(|o| o != Ordering::Less),
        Op::Add | Op::Sub | Op::Mul | Op::Div => match (l, r) {
            (Val::Int(a), Val::Int(b)) => match op {
                Op::Add => Val::Int(a.wrapping_add(b)),
                Op::Sub => Val::Int(a.wrapping_sub(b)),
                Op::Mul => Val::Int(a.wrapping_mul(b)),
                _ => a.checked_div(b).map_or(Val::Null, Val::Int),
            },
            _ => Val::Null,
        },
    }
}

/// SQL `LIKE`: `%` any run, `_` one byte. Iterative with one backtrack
/// point, so linear-ish and never recursive.
fn like(s: &[u8], p: &[u8]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while i < s.len() {
        match p.get(j) {
            Some(b'%') => {
                star = Some((j, i));
                j += 1;
            }
            Some(c) if *c == b'_' || Some(c) == s.get(i) => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((sj, si)) => {
                    j = sj + 1;
                    i = si + 1;
                    star = Some((sj, si + 1));
                }
                None => return false,
            },
        }
    }
    p.get(j..)
        .is_some_and(|rest| rest.iter().all(|c| *c == b'%'))
}

impl Rule {
    /// Whether `a` satisfies both `FOR FILESET(...)` and `WHERE ...`.
    pub fn matches_attr(&self, a: &Attrs<'_>) -> bool {
        if !self.filesets.is_empty() {
            let Some(fs) = a.fileset else {
                return false;
            };
            if !self.filesets.iter().any(|w| w.as_bytes() == fs) {
                return false;
            }
        }
        self.cond.as_ref().is_none_or(|c| c.truth(a))
    }
}

impl Policy {
    /// The pool of the first matching `SET POOL` rule (ignoring pool occupancy).
    pub fn place(&self, a: &Attrs<'_>) -> Option<&str> {
        self.placement(a).map(|(p, _)| p)
    }

    /// The pool and copies (`REPLICATE`) of the first matching `SET POOL`
    /// rule (ignoring pool occupancy).
    pub fn placement(&self, a: &Attrs<'_>) -> Option<(&str, Option<u8>)> {
        self.placement_with(a, |_, _| true)
            .map(|p| (p.pool, p.replicate))
    }

    /// Evaluate `SET POOL` rules in order, calling `can_place(pool, limit)` to
    /// skip pools at or above their `LIMIT` or without ready space (§17.2).
    pub fn placement_with(
        &self,
        a: &Attrs<'_>,
        mut can_place: impl FnMut(&str, Option<u8>) -> bool,
    ) -> Option<Placement<'_>> {
        for r in &self.rules {
            if let Action::SetPool(p) = &r.action
                && r.matches_attr(a)
                && can_place(p.as_str(), r.limit)
            {
                return Some(Placement {
                    pool: p.as_str(),
                    replicate: r.replicate,
                    fast_tier_range: r.fast_tier_range,
                });
            }
        }
        None
    }

    /// Whether the policy has placement rules.
    pub fn places(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.action, Action::SetPool(_)))
    }

    /// Whether any `SET POOL` rule filters by `FOR FILESET` or `FILESET_NAME`.
    pub fn places_with_fileset(&self) -> bool {
        self.rules.iter().any(|r| {
            matches!(r.action, Action::SetPool(_))
                && (!r.filesets.is_empty() || r.cond.as_ref().is_some_and(Expr::uses_fileset))
        })
    }

    /// Members of group pool `name`, if defined by a `GROUP POOL` rule.
    pub fn group_of(&self, name: &str) -> Option<&[GroupMember]> {
        self.rules.iter().find_map(|r| match &r.action {
            Action::GroupPool { group, members } if group == name => Some(members.as_slice()),
            _ => None,
        })
    }

    /// Whether running non-placement rules needs directory paths (`LIST`,
    /// `DELETE`, or any rule referencing `NAME` or `PATH_NAME`).
    pub fn scan_needs_paths(&self) -> bool {
        self.rules.iter().any(|r| match &r.action {
            Action::SetPool(_) | Action::GroupPool { .. } => false,
            Action::List(_) | Action::Delete { .. } => true,
            Action::Migrate { weight, .. } => {
                r.cond.as_ref().is_some_and(Expr::uses_name_or_path)
                    || weight.as_ref().is_some_and(Expr::uses_name_or_path)
            }
            Action::Exclude { .. } => r.cond.as_ref().is_some_and(Expr::uses_name_or_path),
        })
    }

    /// Check that every pool or group pool named in `rules` is known (`known`
    /// returns true for real pools of the file system), and no group pool
    /// shadows a real pool or is empty. Returns the first unknown pool name.
    pub fn unknown_pool(&self, mut is_real_pool: impl FnMut(&str) -> bool) -> Option<&str> {
        for r in &self.rules {
            if let Action::GroupPool { group, members } = &r.action {
                if is_real_pool(group) {
                    return Some(group.as_str());
                }
                for m in members {
                    if !is_real_pool(&m.pool) {
                        return Some(m.pool.as_str());
                    }
                }
            }
        }
        let is_pool_or_group = |name: &str, me: &Self, real: &mut dyn FnMut(&str) -> bool| {
            real(name) || me.group_of(name).is_some()
        };
        for r in &self.rules {
            match &r.action {
                Action::SetPool(p) => {
                    if !is_real_pool(p) {
                        return Some(p.as_str());
                    }
                }
                Action::GroupPool { .. } => {}
                Action::Migrate { from, to, .. } => {
                    if let Some(f) = from
                        && !is_pool_or_group(f, self, &mut is_real_pool)
                    {
                        return Some(f.as_str());
                    }
                    if !is_pool_or_group(to, self, &mut is_real_pool) {
                        return Some(to.as_str());
                    }
                }
                Action::Exclude { from } | Action::Delete { from } => {
                    if let Some(f) = from
                        && !is_pool_or_group(f, self, &mut is_real_pool)
                    {
                        return Some(f.as_str());
                    }
                }
                Action::List(_) => {}
            }
        }
        None
    }
}

// ---- parser -------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Str(String),
    Int(i64),
    Sym(&'static str),
}

fn lex(text: &[u8]) -> Result<Vec<(usize, Tok)>, PolicyError> {
    let err = |at, msg| Err(PolicyError { at, msg });
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = text.get(i) {
        let start = i;
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'-' && text.get(i + 1) == Some(&b'-') {
            // Comment to the end of the line.
            while text.get(i).is_some_and(|c| *c != b'\n') {
                i += 1;
            }
        } else if c == b'\'' {
            i += 1;
            let mut s = Vec::new();
            loop {
                match text.get(i) {
                    None => return err(start, "unterminated string"),
                    // '' is a quote inside a string.
                    Some(b'\'') if text.get(i + 1) == Some(&b'\'') => {
                        s.push(b'\'');
                        i += 2;
                    }
                    Some(b'\'') => {
                        i += 1;
                        break;
                    }
                    Some(c) => {
                        s.push(*c);
                        i += 1;
                    }
                }
            }
            let s = String::from_utf8(s).map_err(|_| PolicyError {
                at: start,
                msg: "string is not UTF-8",
            })?;
            out.push((start, Tok::Str(s)));
        } else if c.is_ascii_digit() {
            let mut v: i64 = 0;
            while let Some(d) = text.get(i).filter(|c| c.is_ascii_digit()) {
                v = v
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(i64::from(d - b'0')))
                    .ok_or(PolicyError {
                        at: start,
                        msg: "number too large",
                    })?;
                i += 1;
            }
            out.push((start, Tok::Int(v)));
        } else if c.is_ascii_alphabetic() || c == b'_' {
            while text
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
            let w = text.get(start..i).unwrap_or_default();
            let w = String::from_utf8(w.to_ascii_uppercase()).unwrap_or_default();
            out.push((start, Tok::Word(w)));
        } else {
            let two = text.get(i..i + 2).unwrap_or_default();
            let sym = match two {
                b"<=" => Some("<="),
                b">=" => Some(">="),
                b"!=" | b"<>" => Some("!="),
                _ => None,
            };
            if let Some(s) = sym {
                i += 2;
                out.push((start, Tok::Sym(s)));
                continue;
            }
            let s = match c {
                b'(' => "(",
                b')' => ")",
                b',' => ",",
                b'=' => "=",
                b'<' => "<",
                b'>' => ">",
                b'+' => "+",
                b'-' => "-",
                b'*' => "*",
                b'/' => "/",
                b';' => ";",
                _ => return err(start, "unexpected character"),
            };
            i += 1;
            out.push((start, Tok::Sym(s)));
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    pos: usize,
    end: usize,
    nodes: usize,
    depth: usize,
}

type R<T> = Result<T, PolicyError>;

impl Parser {
    fn at(&self) -> usize {
        self.toks.get(self.pos).map_or(self.end, |t| t.0)
    }

    fn fail<T>(&self, msg: &'static str) -> R<T> {
        Err(PolicyError { at: self.at(), msg })
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.1)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|t| t.1.clone());
        self.pos += 1;
        t
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }

    fn eat_word(&mut self, w: &str) -> bool {
        let y = self.is_word(w);
        if y {
            self.pos += 1;
        }
        y
    }

    fn word(&mut self, w: &'static str) -> R<()> {
        if self.eat_word(w) {
            Ok(())
        } else {
            self.fail(w)
        }
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        let y = matches!(self.peek(), Some(Tok::Sym(x)) if *x == s);
        if y {
            self.pos += 1;
        }
        y
    }

    fn sym(&mut self, s: &'static str) -> R<()> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            self.fail(s)
        }
    }

    fn string(&mut self) -> R<String> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(s),
            _ => {
                self.pos -= 1;
                self.fail("expected a quoted string")
            }
        }
    }

    fn node(&mut self, e: Expr) -> R<Expr> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return self.fail("rule too complex");
        }
        Ok(e)
    }

    fn rule(&mut self) -> R<Rule> {
        self.nodes = 0;
        self.word("RULE")?;
        let name = self.string()?;
        let mut replicate = None;
        let mut limit = None;
        let mut fast_tier_range = None;
        let mut filesets = Vec::new();
        let action = if self.eat_word("SET") {
            self.word("POOL")?;
            let p = self.string()?;
            loop {
                if self.eat_word("LIMIT") && limit.is_none() {
                    self.sym("(")?;
                    limit = Some(self.percent()?);
                    self.sym(")")?;
                } else if self.eat_word("REPLICATE") && replicate.is_none() {
                    replicate = Some(self.replicate_arg()?);
                } else if self.eat_word("FAST_TIER_RANGE") && fast_tier_range.is_none() {
                    fast_tier_range = Some(self.size_arg()?);
                } else if self.eat_word("FOR") && filesets.is_empty() {
                    filesets = self.for_filesets()?;
                } else {
                    break;
                }
            }
            Action::SetPool(p)
        } else if self.eat_word("GROUP") {
            self.word("POOL")?;
            let group = self.string()?;
            if group.is_empty() {
                return self.fail("empty group pool name");
            }
            self.word("IS")?;
            let mut members = Vec::new();
            loop {
                let pool = self.string()?;
                let mlim = if self.eat_word("LIMIT") {
                    self.sym("(")?;
                    let l = self.percent()?;
                    self.sym(")")?;
                    l
                } else {
                    99
                };
                if members.iter().any(|m: &GroupMember| m.pool == pool) {
                    return self.fail("duplicate pool in GROUP POOL");
                }
                members.push(GroupMember { pool, limit: mlim });
                if !self.eat_word("THEN") {
                    break;
                }
            }
            Action::GroupPool { group, members }
        } else if self.eat_word("MIGRATE") {
            let mut from = None;
            let mut to = None;
            let mut mlimit = None;
            let mut threshold = None;
            let mut weight = None;
            loop {
                if self.eat_word("FROM") && from.is_none() {
                    self.word("POOL")?;
                    from = Some(self.string()?);
                } else if self.eat_word("THRESHOLD") && threshold.is_none() {
                    self.sym("(")?;
                    let hi = self.percent()?;
                    self.sym(",")?;
                    let lo = self.percent()?;
                    self.sym(")")?;
                    if lo > hi {
                        return self.fail("THRESHOLD low above high");
                    }
                    threshold = Some((hi, lo));
                } else if self.eat_word("TO") && to.is_none() {
                    self.word("POOL")?;
                    to = Some(self.string()?);
                } else if self.eat_word("LIMIT") && mlimit.is_none() {
                    self.sym("(")?;
                    mlimit = Some(self.percent()?);
                    self.sym(")")?;
                } else if self.eat_word("WEIGHT") && weight.is_none() {
                    self.sym("(")?;
                    weight = Some(self.expr()?);
                    self.sym(")")?;
                } else if self.eat_word("REPLICATE") && replicate.is_none() {
                    replicate = Some(self.replicate_arg()?);
                } else if self.eat_word("FAST_TIER_RANGE") && fast_tier_range.is_none() {
                    fast_tier_range = Some(self.size_arg()?);
                } else if self.eat_word("FOR") && filesets.is_empty() {
                    filesets = self.for_filesets()?;
                } else {
                    break;
                }
            }
            let Some(to) = to else {
                return self.fail("TO");
            };
            Action::Migrate {
                from,
                to,
                limit: mlimit,
                threshold,
                weight,
            }
        } else if self.eat_word("EXCLUDE") {
            let mut from = None;
            loop {
                if self.eat_word("FROM") && from.is_none() {
                    self.word("POOL")?;
                    from = Some(self.string()?);
                } else if self.eat_word("FOR") && filesets.is_empty() {
                    filesets = self.for_filesets()?;
                } else {
                    break;
                }
            }
            Action::Exclude { from }
        } else if self.eat_word("DELETE") {
            let mut from = None;
            loop {
                if self.eat_word("FROM") && from.is_none() {
                    self.word("POOL")?;
                    from = Some(self.string()?);
                } else if self.eat_word("FOR") && filesets.is_empty() {
                    filesets = self.for_filesets()?;
                } else {
                    break;
                }
            }
            Action::Delete { from }
        } else if self.eat_word("LIST") {
            let list = self.string()?;
            if self.eat_word("FOR") {
                filesets = self.for_filesets()?;
            }
            Action::List(list)
        } else {
            return self.fail("expected SET POOL, GROUP POOL, MIGRATE, EXCLUDE, DELETE or LIST");
        };
        let cond = if !matches!(action, Action::GroupPool { .. }) && self.eat_word("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        self.eat_sym(";");
        Ok(Rule {
            name,
            action,
            cond,
            replicate,
            limit,
            fast_tier_range,
            filesets,
        })
    }

    fn replicate_arg(&mut self) -> R<u8> {
        self.sym("(")?;
        let n = match self.next() {
            Some(Tok::Int(i)) if (1..=3).contains(&i) => i as u8,
            _ => {
                self.pos -= 1;
                return self.fail("REPLICATE takes 1, 2 or 3");
            }
        };
        self.sym(")")?;
        Ok(n)
    }

    fn size_arg(&mut self) -> R<u64> {
        self.sym("(")?;
        let e = self.primary()?;
        self.sym(")")?;
        match e {
            Expr::Int(i) if i >= 0 => Ok(i as u64),
            _ => self.fail("FAST_TIER_RANGE takes a non-negative byte size"),
        }
    }

    fn for_filesets(&mut self) -> R<Vec<String>> {
        self.word("FILESET")?;
        self.sym("(")?;
        let mut out = Vec::new();
        loop {
            out.push(self.string()?);
            if !self.eat_sym(",") {
                break;
            }
        }
        self.sym(")")?;
        Ok(out)
    }

    fn percent(&mut self) -> R<u8> {
        match self.next() {
            Some(Tok::Int(i)) if (0..=100).contains(&i) => Ok(i as u8),
            _ => {
                self.pos -= 1;
                self.fail("expected a percentage")
            }
        }
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.fail("expression nested too deeply");
        }
        Ok(())
    }

    fn expr(&mut self) -> R<Expr> {
        self.enter()?;
        let mut l = self.and()?;
        while self.eat_word("OR") {
            let r = self.and()?;
            l = self.node(Expr::Or(Box::new(l), Box::new(r)))?;
        }
        self.depth -= 1;
        Ok(l)
    }

    fn and(&mut self) -> R<Expr> {
        let mut l = self.not()?;
        while self.eat_word("AND") {
            let r = self.not()?;
            l = self.node(Expr::And(Box::new(l), Box::new(r)))?;
        }
        Ok(l)
    }

    fn not(&mut self) -> R<Expr> {
        if self.eat_word("NOT") {
            self.enter()?;
            let e = self.not()?;
            self.depth -= 1;
            return self.node(Expr::Not(Box::new(e)));
        }
        self.cmp()
    }

    fn cmp(&mut self) -> R<Expr> {
        let l = self.sum()?;
        let neg = self.is_word("NOT")
            && matches!(self.toks.get(self.pos + 1), Some((_, Tok::Word(w))) if w == "LIKE");
        if neg {
            self.pos += 1;
        }
        if self.eat_word("LIKE") {
            let r = self.sum()?;
            return self.node(Expr::Like(Box::new(l), Box::new(r), neg));
        }
        let op = match self.peek() {
            Some(Tok::Sym("=")) => Op::Eq,
            Some(Tok::Sym("!=")) => Op::Ne,
            Some(Tok::Sym("<")) => Op::Lt,
            Some(Tok::Sym("<=")) => Op::Le,
            Some(Tok::Sym(">")) => Op::Gt,
            Some(Tok::Sym(">=")) => Op::Ge,
            _ => return Ok(l),
        };
        self.pos += 1;
        let r = self.sum()?;
        self.node(Expr::Bin(op, Box::new(l), Box::new(r)))
    }

    fn sum(&mut self) -> R<Expr> {
        let mut l = self.prod()?;
        loop {
            let op = if self.eat_sym("+") {
                Op::Add
            } else if self.eat_sym("-") {
                Op::Sub
            } else {
                return Ok(l);
            };
            let r = self.prod()?;
            l = self.node(Expr::Bin(op, Box::new(l), Box::new(r)))?;
        }
    }

    fn prod(&mut self) -> R<Expr> {
        let mut l = self.unary()?;
        loop {
            let op = if self.eat_sym("*") {
                Op::Mul
            } else if self.eat_sym("/") {
                Op::Div
            } else {
                return Ok(l);
            };
            let r = self.unary()?;
            l = self.node(Expr::Bin(op, Box::new(l), Box::new(r)))?;
        }
    }

    fn unary(&mut self) -> R<Expr> {
        if self.eat_sym("-") {
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return self.node(Expr::Neg(Box::new(e)));
        }
        self.primary()
    }

    fn primary(&mut self) -> R<Expr> {
        let e = match self.next() {
            Some(Tok::Int(i)) => {
                let scale: i64 = match self.peek() {
                    Some(Tok::Word(w)) => match w.as_str() {
                        "KIB" | "K" => 1 << 10,
                        "MIB" | "M" => 1 << 20,
                        "GIB" | "G" => 1 << 30,
                        "TIB" | "T" => 1 << 40,
                        "KB" => 1_000,
                        "MB" => 1_000_000,
                        "GB" => 1_000_000_000,
                        "TB" => 1_000_000_000_000,
                        _ => 1,
                    },
                    _ => 1,
                };
                if scale != 1 {
                    self.pos += 1;
                }
                match i.checked_mul(scale) {
                    Some(v) => Expr::Int(v),
                    None => return self.fail("number too large"),
                }
            }
            Some(Tok::Str(s)) => Expr::Str(s),
            Some(Tok::Sym("(")) => {
                let e = self.expr()?;
                self.sym(")")?;
                return Ok(e);
            }
            Some(Tok::Word(w)) => {
                let func = match w.as_str() {
                    "DAYS" => Some(Func::Days),
                    "HOURS" => Some(Func::Hours),
                    "LOWER" => Some(Func::Lower),
                    "UPPER" => Some(Func::Upper),
                    "LENGTH" => Some(Func::Length),
                    _ => None,
                };
                if let Some(f) = func {
                    self.sym("(")?;
                    let e = self.expr()?;
                    self.sym(")")?;
                    Expr::Call(f, Box::new(e))
                } else {
                    let a = match w.as_str() {
                        "NAME" => Attr::Name,
                        "PATH_NAME" => Attr::PathName,
                        "FILE_SIZE" => Attr::FileSize,
                        "KB_ALLOCATED" => Attr::KbAllocated,
                        "USER_ID" => Attr::UserId,
                        "GROUP_ID" => Attr::GroupId,
                        "MODE" => Attr::Mode,
                        "ACCESS_TIME" => Attr::AccessTime,
                        "MODIFICATION_TIME" => Attr::ModificationTime,
                        "CHANGE_TIME" => Attr::ChangeTime,
                        "CREATION_TIME" => Attr::CreationTime,
                        "POOL_NAME" => Attr::PoolName,
                        "FILESET_NAME" => Attr::FilesetName,
                        "NLINK" => Attr::Nlink,
                        "FILE_HEAT" => Attr::FileHeat,
                        "CURRENT_TIMESTAMP" => Attr::CurrentTimestamp,
                        _ => {
                            self.pos -= 1;
                            return self.fail("unknown attribute or function");
                        }
                    };
                    Expr::Attr(a)
                }
            }
            _ => {
                self.pos = self.pos.saturating_sub(1);
                return self.fail("expected a value");
            }
        };
        self.node(e)
    }
}

/// Parse a policy.
pub fn parse(text: &[u8]) -> Result<Policy, PolicyError> {
    if text.len() > MAX_TEXT {
        return Err(PolicyError {
            at: MAX_TEXT,
            msg: "policy too large",
        });
    }
    let toks = lex(text)?;
    let mut p = Parser {
        toks,
        pos: 0,
        end: text.len(),
        nodes: 0,
        depth: 0,
    };
    let mut rules: Vec<Rule> = Vec::new();
    while p.peek().is_some() {
        if rules.len() == MAX_RULES {
            return p.fail("too many rules");
        }
        let r = p.rule()?;
        if let Action::GroupPool { group, .. } = &r.action
            && rules
                .iter()
                .any(|x| matches!(&x.action, Action::GroupPool { group: g, .. } if g == group))
        {
            return Err(PolicyError {
                at: p.at(),
                msg: "duplicate group pool name",
            });
        }
        if rules.iter().any(|x| x.name == r.name) {
            return Err(PolicyError {
                at: p.at(),
                msg: "duplicate rule name",
            });
        }
        rules.push(r);
    }
    Ok(Policy { rules })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "
        -- placement
        RULE 'ckpt' SET POOL 'fast' WHERE NAME LIKE '%.chk' AND USER_ID != 0
        RULE 'default' SET POOL 'data'
        RULE 'age-out' MIGRATE FROM POOL 'fast' THRESHOLD(85, 70) TO POOL 'data'
            WEIGHT(CURRENT_TIMESTAMP - ACCESS_TIME) WHERE FILE_SIZE > 1 MiB
        RULE 'purge' DELETE FROM POOL 'data'
            WHERE DAYS(CURRENT_TIMESTAMP - ACCESS_TIME) > 30 AND NOT NAME LIKE 'keep%'
        RULE 'changed' LIST 'backup' WHERE MODIFICATION_TIME > CURRENT_TIMESTAMP - 86400;
    ";

    fn file<'a>(name: &'a str, uid: u32) -> Attrs<'a> {
        Attrs {
            name: Some(name.as_bytes()),
            uid: Some(uid),
            size: Some(2 << 20),
            atime: Some(1000),
            mtime: Some(1000),
            now: 1000 + 40 * 86_400,
            pool: Some(b"data"),
            ..Attrs::default()
        }
    }

    #[test]
    fn parses_and_places() {
        let p = parse(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(p.rules.len(), 5);
        assert_eq!(p.place(&file("x.chk", 5)), Some("fast"));
        assert_eq!(p.place(&file("x.chk", 0)), Some("data"));
        assert_eq!(p.place(&file("x.dat", 5)), Some("data"));
        let Action::Migrate {
            from,
            to,
            threshold,
            weight,
            ..
        } = &p.rules[2].action
        else {
            panic!()
        };
        assert_eq!((from.as_deref(), to.as_str()), (Some("fast"), "data"));
        assert_eq!(*threshold, Some((85, 70)));
        assert_eq!(weight.as_ref().unwrap().int(&file("a", 1)), 40 * 86_400);
        assert!(p.rules[2].cond.as_ref().unwrap().truth(&file("a", 1)));
        let purge = p.rules[3].cond.as_ref().unwrap();
        assert!(purge.truth(&file("old", 1)));
        assert!(!purge.truth(&file("keep.me", 1)));
        assert!(!p.rules[4].cond.as_ref().unwrap().truth(&file("a", 1)));
    }

    #[test]
    fn null_compares_false_and_arithmetic_is_safe() {
        let p = parse(b"RULE 'a' LIST 'l' WHERE PATH_NAME LIKE '%' OR FILE_SIZE / 0 = 0").unwrap();
        assert!(!p.rules[0].cond.as_ref().unwrap().truth(&file("x", 1)));
        let p = parse(b"RULE 'a' LIST 'l' WHERE -9223372036854775807 - 10 < 0").unwrap();
        // Wrapping arithmetic: no panic, a defined result.
        let _ = p.rules[0].cond.as_ref().unwrap().truth(&file("x", 1));
    }

    #[test]
    fn like_patterns() {
        for (s, p, m) in [
            ("abc", "abc", true),
            ("abc", "a%", true),
            ("abc", "%c", true),
            ("abc", "%b%", true),
            ("abc", "a_c", true),
            ("abc", "a_", false),
            ("", "%", true),
            ("", "_", false),
            ("aaab", "%aab", true),
            ("mississippi", "%iss%ppi", true),
            ("mississippi", "%iss%pi%x", false),
        ] {
            assert_eq!(like(s.as_bytes(), p.as_bytes()), m, "{s} {p}");
        }
    }

    #[test]
    fn errors_point_at_the_problem() {
        for (t, at) in [
            ("RULE 'a' SET POOL", 17),
            ("RULE 'a' SET POOL 'x' WHERE FOO = 1", 28),
            ("RULE 'a' MIGRATE THRESHOLD(50, 60) TO POOL 'b'", 35),
            ("RULE 'a' LIST 'x' WHERE 'unterminated", 24),
            ("RULE 'a' LIST 'x' RULE 'a' LIST 'y'", 35),
        ] {
            let e = parse(t.as_bytes()).unwrap_err();
            assert_eq!(e.at, at, "{t}: {e:?}");
        }
        let deep = alloc::format!(
            "RULE 'a' LIST 'x' WHERE {}1{}",
            "(".repeat(100),
            ")".repeat(100)
        );
        assert!(parse(deep.as_bytes()).is_err());
        let wide = alloc::format!("RULE 'a' LIST 'x' WHERE 1{}", " + 1".repeat(300));
        assert_eq!(parse(wide.as_bytes()).unwrap_err().msg, "rule too complex");
    }

    #[test]
    fn limit_fallthrough_group_pool_and_file_heat() {
        let pol = parse(
            b"
            RULE 'hot' SET POOL 'fast' LIMIT(80) FAST_TIER_RANGE(64 MiB) FOR FILESET('work')
            RULE 'spill' SET POOL 'slow' FAST_TIER_RANGE(16 MiB)
            RULE 'pin' EXCLUDE WHERE NAME LIKE '%.pin'
            RULE 'grp' GROUP POOL 'tiers' IS 'fast' LIMIT(75) THEN 'slow' LIMIT(95)
            RULE 'repack' MIGRATE FROM POOL 'tiers' TO POOL 'tiers' WEIGHT(FILE_HEAT)
            ",
        )
        .unwrap();
        let mut a = file("run.bin", 1000);
        a.fileset = Some(b"work");
        // Below limit: lands in 'fast' with 64 MiB fast range.
        let p1 = pol.placement_with(&a, |pool, lim| match (pool, lim) {
            ("fast", Some(l)) => 70 < l,
            _ => true,
        });
        assert_eq!(
            p1,
            Some(Placement {
                pool: "fast",
                replicate: None,
                fast_tier_range: Some(64 << 20),
            })
        );
        // At or above limit (80%): falls through to 'spill' ('slow').
        let p2 = pol.placement_with(&a, |pool, lim| match (pool, lim) {
            ("fast", Some(l)) => 80 < l,
            _ => true,
        });
        assert_eq!(
            p2,
            Some(Placement {
                pool: "slow",
                replicate: None,
                fast_tier_range: Some(16 << 20),
            })
        );
        // Different fileset skips 'hot' as well.
        a.fileset = Some(b"other");
        let p3 = pol.placement_with(&a, |_, _| true);
        assert_eq!(p3.unwrap().pool, "slow");

        // Group pool lookup & pool validation.
        let grp = pol.group_of("tiers").unwrap();
        assert_eq!(grp.len(), 2);
        assert_eq!((grp[0].pool.as_str(), grp[0].limit), ("fast", 75));
        assert_eq!((grp[1].pool.as_str(), grp[1].limit), ("slow", 95));
        assert_eq!(
            pol.unknown_pool(|p| matches!(p, "system" | "fast" | "slow")),
            None
        );
        assert_eq!(
            pol.unknown_pool(|p| matches!(p, "system" | "fast")),
            Some("slow")
        );
        // `EXCLUDE WHERE NAME LIKE ...` uses NAME -> scan_needs_paths is true;
        // without it, pure FILE_HEAT repack needs no directory walk.
        assert!(pol.scan_needs_paths());
        let pure_repack = parse(
            b"RULE 'grp' GROUP POOL 'tiers' IS 'fast' LIMIT(75) THEN 'slow'
              RULE 'repack' MIGRATE FROM POOL 'tiers' TO POOL 'tiers' WEIGHT(FILE_HEAT) WHERE FILE_SIZE > 1 MiB",
        )
        .unwrap();
        assert!(!pure_repack.scan_needs_paths());

        // FILE_HEAT bump and exponential decay.
        let (h0, per0) = bump_heat(0, 0, 3600, 60, 10).unwrap();
        assert_eq!((h0, per0), (HEAT_ONE, 1));
        // After 1 period at 10% loss: 65536 * 0.9 = 58982.
        let h1 = effective_heat(h0, per0, 7200, 60, 10);
        assert!((58981..=58983).contains(&h1), "h1={h1}");
        // After many periods, decays cleanly to 0 without overflow.
        assert_eq!(decay_heat(h0, 1, 100_000, 10), 0);
    }
}
