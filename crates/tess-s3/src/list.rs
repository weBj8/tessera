//! Listing a bucket in S3's order over its directory tree (§18a.5).
//!
//! S3 lists keys in UTF-8 binary order, which a directory walk does not
//! give: `a-b` sorts before `a/b`. Each directory's entries are sorted
//! with a subdirectory compared as its name followed by `/`, and the walk
//! goes depth first, so keys come out in S3's order. With a delimiter, a
//! subdirectory whose path below the prefix already holds the delimiter
//! is one common prefix and is not read; a subtree wholly before the
//! marker is skipped without being read.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
}

impl Entry {
    /// The entry's place in S3 order: a directory as `name/`.
    fn cmp_key(&self, other: &Self) -> Ordering {
        let a = self.name.as_bytes().iter().chain(self.dir.then_some(&b'/'));
        let b = other
            .name
            .as_bytes()
            .iter()
            .chain(other.dir.then_some(&b'/'));
        a.cmp(b)
    }

    /// The entry's full key prefix below `dir`: `dir` + name (+ `/`).
    fn full(&self, dir: &str) -> String {
        let mut s = String::with_capacity(dir.len() + self.name.len() + 1);
        s.push_str(dir);
        s.push_str(&self.name);
        if self.dir {
            s.push('/');
        }
        s
    }
}

/// Sort a directory's entries into S3 order.
pub fn sort(v: &mut [Entry]) {
    v.sort_unstable_by(Entry::cmp_key);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeapEntry(Entry);

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp_key(&other.0)
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded-memory single-pass selection of up to `limit` smallest entries in
/// S3 order within directory `dir` that lie after `marker` and match optional
/// name prefix `np` (§18a.5). Returns `(selected_sorted, has_more)`, keeping
/// heap memory bounded to `O(limit)` regardless of total directory size.
pub fn select_top_k<I: IntoIterator<Item = Entry>>(
    entries: I,
    dir: &str,
    np: Option<&str>,
    marker: &str,
    limit: usize,
) -> (Vec<Entry>, bool) {
    if limit == 0 {
        return (Vec::new(), false);
    }
    let mut heap: BinaryHeap<HeapEntry> = BinaryHeap::with_capacity(limit.saturating_add(1));
    let mut overflowed = false;
    for e in entries {
        if let Some(p) = np
            && !e.name.starts_with(p)
        {
            continue;
        }
        let f = e.full(dir);
        let before = if e.dir {
            f.as_str() < marker && !marker.starts_with(&f)
        } else {
            f.as_str() <= marker
        };
        if before {
            continue;
        }
        let item = HeapEntry(e);
        if heap.len() < limit {
            heap.push(item);
        } else if let Some(top) = heap.peek() {
            overflowed = true;
            if item < *top {
                let _ = heap.pop();
                heap.push(item);
            }
        }
    }
    let mut out: Vec<Entry> = heap.into_sorted_vec().into_iter().map(|h| h.0).collect();
    // `BinaryHeap::into_sorted_vec` returns ascending order for a max-heap.
    let _ = &mut out;
    (out, overflowed)
}

/// The directory tree of a bucket.
pub trait Tree {
    /// The entries of directory `dir` (`""` for the bucket's directory,
    /// else `a/b/`), sorted with [`sort`], regular files and directories
    /// only, without the gateway's names; `None` if it isn't a directory.
    fn entries(&mut self, dir: &str) -> Option<Arc<Vec<Entry>>>;
    /// Bounded-memory window of up to `limit` entries after `marker` matching
    /// `np`, returning `(entries_sorted, has_more)`. Implementations backed
    /// by large uncached directories stream directly into [`select_top_k`].
    fn entries_window(
        &mut self,
        dir: &str,
        _np: Option<&str>,
        _marker: &str,
        _limit: usize,
    ) -> Option<(Arc<Vec<Entry>>, bool)> {
        self.entries(dir).map(|v| (v, false))
    }
    /// Whether directory `dir` (`a/b/`) is a directory object.
    fn is_dir_object(&mut self, dir: &str) -> bool;
}

#[derive(Debug, Clone, Copy)]
pub struct Params<'a> {
    pub prefix: &'a str,
    /// Empty: none.
    pub delimiter: &'a str,
    /// List keys after this one (`marker`, `start-after`, continuation).
    pub marker: &'a str,
    pub max: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Key(String),
    Prefix(String),
}

impl Item {
    pub fn text(&self) -> &str {
        match self {
            Self::Key(s) | Self::Prefix(s) => s,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub items: Vec<Item>,
    /// More items follow the last one.
    pub truncated: bool,
}

struct Walk<'a, T> {
    tree: &'a mut T,
    p: Params<'a>,
    out: Listing,
    last_prefix: Option<String>,
}

impl<T: Tree> Walk<'_, T> {
    /// Add an item; false once the page is full and another was found.
    fn push(&mut self, i: Item) -> bool {
        if self.out.items.len() >= self.p.max {
            self.out.truncated = true;
            return false;
        }
        self.out.items.push(i);
        true
    }

    fn prefix(&mut self, cp: &str) -> bool {
        if self.last_prefix.as_deref() == Some(cp) || cp <= self.p.marker {
            return true;
        }
        self.last_prefix = Some(cp.to_owned());
        self.push(Item::Prefix(cp.to_owned()))
    }

    /// The common prefix `key` rolls up into, if any.
    fn group<'k>(&self, key: &'k str) -> Option<&'k str> {
        if self.p.delimiter.is_empty() {
            return None;
        }
        let rest = key.get(self.p.prefix.len()..)?;
        let i = rest.find(self.p.delimiter)?;
        key.get(..self.p.prefix.len() + i + self.p.delimiter.len())
    }

    fn key(&mut self, key: String) -> bool {
        if let Some(cp) = self.group(&key) {
            let cp = cp.to_owned();
            return self.prefix(&cp);
        }
        self.push(Item::Key(key))
    }

    /// Walk directory `dir`; at the top, only names beginning `np`.
    fn walk(&mut self, dir: &str, np: Option<&str>) -> bool {
        let m = self.p.marker;
        if !dir.is_empty()
            && dir.starts_with(self.p.prefix)
            && dir > m
            && self.tree.is_dir_object(dir)
            && !self.key(dir.to_owned())
        {
            return false;
        }
        let mut cur_marker = m.to_owned();
        loop {
            let need = self
                .p
                .max
                .saturating_sub(self.out.items.len())
                .saturating_add(1);
            let Some((entries, has_more)) =
                self.tree.entries_window(dir, np, cur_marker.as_str(), need)
            else {
                return true;
            };
            // Skip what lies wholly before the marker, then what does not
            // match the prefix: both are runs at the start of the sorted list.
            let mut start = entries.partition_point(|e| {
                let f = e.full(dir);
                if e.dir {
                    f.as_str() < cur_marker.as_str() && !cur_marker.starts_with(&f)
                } else {
                    f.as_str() <= cur_marker.as_str()
                }
            });
            if let Some(np) = np {
                let probe = Entry {
                    name: np.to_owned(),
                    dir: false,
                };
                start = start.max(entries.partition_point(|e| e.cmp_key(&probe) == Ordering::Less));
            }
            let mut last_seen: Option<String> = None;
            for e in entries.get(start..).unwrap_or_default() {
                if let Some(np) = np
                    && !e.name.starts_with(np)
                {
                    break;
                }
                let full = e.full(dir);
                last_seen = Some(full.clone());
                let go_on = if e.dir {
                    if let Some(cp) = self.group(&full) {
                        let cp = cp.to_owned();
                        self.prefix(&cp)
                    } else {
                        self.walk(&full, None)
                    }
                } else {
                    self.key(full)
                };
                if !go_on {
                    return false;
                }
            }
            if !has_more {
                break;
            }
            let Some(next_m) = last_seen else {
                break;
            };
            if next_m <= cur_marker {
                break;
            }
            cur_marker = next_m;
        }
        true
    }
}

/// List the keys of `tree` as ListObjects does.
pub fn list<T: Tree>(tree: &mut T, p: Params<'_>) -> Listing {
    if p.max == 0 {
        return Listing::default();
    }
    let (dir, np) = match p.prefix.rfind('/') {
        Some(i) => (
            p.prefix.get(..=i).unwrap_or_default(),
            p.prefix.get(i + 1..).unwrap_or_default(),
        ),
        None => ("", p.prefix),
    };
    let mut w = Walk {
        tree,
        p,
        out: Listing::default(),
        last_prefix: None,
    };
    w.walk(dir, Some(np));
    w.out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// An in-memory tree built from keys (a key ending in '/' is a
    /// directory object).
    #[derive(Default)]
    struct Mem {
        dirs: BTreeMap<String, Vec<Entry>>,
        dir_objects: BTreeSet<String>,
        reads: usize,
    }

    impl Mem {
        fn new(keys: &[&str]) -> Self {
            let mut m = Self::default();
            m.dirs.insert(String::new(), Vec::new());
            for k in keys {
                let (body, is_dir) = match k.strip_suffix('/') {
                    Some(b) => (b, true),
                    None => (*k, false),
                };
                let segs: Vec<&str> = body.split('/').collect();
                let mut dir = String::new();
                for (i, s) in segs.iter().enumerate() {
                    let last = i + 1 == segs.len();
                    let e = Entry {
                        name: (*s).to_owned(),
                        dir: !last || is_dir,
                    };
                    let v = m.dirs.entry(dir.clone()).or_default();
                    if !v.contains(&e) {
                        v.push(e.clone());
                    }
                    if e.dir {
                        dir = format!("{dir}{s}/");
                        m.dirs.entry(dir.clone()).or_default();
                    }
                }
                if is_dir {
                    m.dir_objects.insert((*k).to_owned());
                }
            }
            for v in m.dirs.values_mut() {
                sort(v);
            }
            m
        }
    }

    impl Tree for Mem {
        fn entries(&mut self, dir: &str) -> Option<Arc<Vec<Entry>>> {
            self.reads += 1;
            self.dirs.get(dir).map(|v| Arc::new(v.clone()))
        }
        fn is_dir_object(&mut self, dir: &str) -> bool {
            self.dir_objects.contains(dir)
        }
    }

    /// S3's semantics over a sorted key list.
    fn reference(keys: &[&str], p: Params<'_>) -> Listing {
        let mut sorted: Vec<&str> = keys.to_vec();
        sorted.sort_unstable();
        let mut out = Listing::default();
        let mut last: Option<String> = None;
        for k in sorted {
            if !k.starts_with(p.prefix) || k <= p.marker {
                continue;
            }
            let item = match (!p.delimiter.is_empty())
                .then(|| k[p.prefix.len()..].find(p.delimiter))
                .flatten()
            {
                Some(i) => {
                    let cp = k[..p.prefix.len() + i + p.delimiter.len()].to_owned();
                    if last.as_deref() == Some(&cp) || cp.as_str() <= p.marker {
                        continue;
                    }
                    last = Some(cp.clone());
                    Item::Prefix(cp)
                }
                None => Item::Key(k.to_owned()),
            };
            if out.items.len() == p.max {
                out.truncated = true;
                break;
            }
            out.items.push(item);
        }
        out
    }

    const KEYS: &[&str] = &[
        "a",
        "a-b",
        "a/b",
        "a/b/c",
        "a/b-c",
        "a/c/",
        "a/c/d",
        "a0",
        "b/x/y/z",
        "b/x-",
        "photos/2024/jan.jpg",
        "photos/2024/feb.jpg",
        "photos/2025/",
        "photos/index.html",
        "z",
    ];

    fn all_pages(keys: &[&str], prefix: &str, delimiter: &str, max: usize) {
        let mut marker = String::new();
        loop {
            let p = Params {
                prefix,
                delimiter,
                marker: &marker,
                max,
            };
            let got = list(&mut Mem::new(keys), p);
            let want = reference(keys, p);
            assert_eq!(
                got, want,
                "prefix {prefix:?} delim {delimiter:?} marker {marker:?}"
            );
            if !got.truncated {
                break;
            }
            marker = got.items.last().unwrap().text().to_owned();
        }
    }

    #[test]
    fn matches_s3_order_and_grouping() {
        for prefix in ["", "a", "a/", "a/b", "photos/", "photos/2024/", "b/x", "q"] {
            for delimiter in ["", "/", "-", "x/"] {
                for max in [1, 2, 3, 1000] {
                    all_pages(KEYS, prefix, delimiter, max);
                }
            }
        }
    }

    #[test]
    fn delimiter_skips_subtrees() {
        let mut m = Mem::new(KEYS);
        let l = list(
            &mut m,
            Params {
                prefix: "",
                delimiter: "/",
                marker: "",
                max: 1000,
            },
        );
        assert_eq!(m.reads, 1, "only the top directory is read");
        assert_eq!(
            l.items,
            vec![
                Item::Key("a".into()),
                Item::Key("a-b".into()),
                Item::Prefix("a/".into()),
                Item::Key("a0".into()),
                Item::Prefix("b/".into()),
                Item::Prefix("photos/".into()),
                Item::Key("z".into()),
            ]
        );
    }

    /// Random trees against the reference.
    #[test]
    fn random_trees() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let alphabet = ["a", "b", "-", "0", "~", "ab"];
        for _ in 0..200 {
            let mut keys: BTreeSet<String> = BTreeSet::new();
            for _ in 0..rnd(20) + 1 {
                let depth = rnd(3) + 1;
                let mut k = String::new();
                for d in 0..depth {
                    if d > 0 {
                        k.push('/');
                    }
                    for _ in 0..rnd(2) + 1 {
                        k.push_str(alphabet[rnd(alphabet.len() as u64) as usize]);
                    }
                }
                if rnd(5) == 0 {
                    k.push('/');
                }
                keys.insert(k);
            }
            // A name can't be both a file and a directory.
            let dirs: BTreeSet<String> = keys
                .iter()
                .flat_map(|k| {
                    let b = k.trim_end_matches('/');
                    b.match_indices('/')
                        .map(|(i, _)| b[..i].to_owned())
                        .collect::<Vec<_>>()
                })
                .chain(
                    keys.iter()
                        .filter_map(|k| k.strip_suffix('/').map(str::to_owned)),
                )
                .collect();
            let keys: Vec<&str> = keys
                .iter()
                .filter(|k| !dirs.contains(k.as_str()))
                .map(String::as_str)
                .collect();
            for prefix in ["", "a", "a/", "ab/a", "-"] {
                for delimiter in ["", "/", "-"] {
                    all_pages(&keys, prefix, delimiter, (rnd(4) + 1) as usize);
                }
            }
        }
    }

    #[test]
    fn select_top_k_matches_full_sort_in_bounded_memory() {
        let mut raw: Vec<Entry> = (0..25_000u32)
            .map(|i| {
                let h = i.wrapping_mul(2_654_435_761);
                Entry {
                    name: format!("obj-{h:08x}-{i:05}"),
                    dir: i % 97 == 0,
                }
            })
            .collect();
        let mut full = raw.clone();
        sort(&mut full);

        for (np, marker) in [
            (None, ""),
            (None, "obj-80000000"),
            (Some("obj-a"), "obj-a4000000"),
        ] {
            let (got, has_more) = select_top_k(raw.clone(), "", np, marker, 1001);
            let want_all: Vec<Entry> = full
                .iter()
                .filter(|e| np.is_none_or(|p| e.name.starts_with(p)))
                .filter(|e| {
                    let f = e.full("");
                    if e.dir {
                        !(f.as_str() < marker && !marker.starts_with(&f))
                    } else {
                        f.as_str() > marker
                    }
                })
                .cloned()
                .collect();
            let want: Vec<Entry> = want_all.iter().take(1001).cloned().collect();
            assert_eq!(got, want);
            assert_eq!(has_more, want_all.len() > 1001);
        }
        raw.clear();
    }
}
