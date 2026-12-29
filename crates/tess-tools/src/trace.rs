//! `tess-tools check-trace`: what a node's workers did, as the event
//! `tessera:tessera_work` recorded it (`kernel/trace.h`), against the rules of
//! `tess_core::queues` (§11.10).

use std::collections::BTreeMap;
use std::io::{self, BufRead};

use tess_core::queues::{Did, Watch, Work};

/// A line of the trace.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// The thread, the time in µs, the step.
    Step(u32, u64, Did),
    /// Events are missing before the next line.
    Lost,
    /// Of another event, or a comment.
    Other,
}

/// `comm-pid [cpu] flags seconds: tessera_work: did=1 work=2 queue=0 id=ff`
fn parse(line: &str) -> Result<Line, String> {
    if line.starts_with("CPU:") && line.contains("[LOST ") {
        return Ok(Line::Lost);
    }
    let Some((head, fields)) = line.split_once(": tessera_work: ") else {
        return Ok(Line::Other);
    };
    let bad = || format!("not understood: {line}");
    let task = head
        .rfind(" [")
        .and_then(|i| head.get(..i))
        .and_then(|t| t.trim_end().rsplit_once('-'))
        .and_then(|(_, pid)| pid.parse().ok())
        .ok_or_else(bad)?;
    let (s, us) = head
        .rsplit(' ')
        .next()
        .and_then(|t| t.split_once('.'))
        .ok_or_else(bad)?;
    let s: u64 = s.parse().map_err(|_| bad())?;
    let us: u64 = us.parse().map_err(|_| bad())?;
    let mut f = BTreeMap::new();
    for kv in fields.split_whitespace() {
        let (k, v) = kv.split_once('=').ok_or_else(bad)?;
        let radix = if k == "id" { 16 } else { 10 };
        f.insert(k, u64::from_str_radix(v, radix).map_err(|_| bad())?);
    }
    let get = |k| f.get(k).copied().ok_or_else(bad);
    let small = |k| get(k).and_then(|v| u32::try_from(v).map_err(|_| bad()));
    let work = Work::from_u32(small("work")?).ok_or_else(bad)?;
    let (id, queue) = (get("id")?, small("queue")?);
    let did = match get("did")? {
        0 => Did::Queued { work, queue, id },
        1 => Did::Started { work, id },
        2 => Did::Left { work, id },
        3 => Did::Waits { on: work },
        4 => Did::Goes { on: work },
        5 => Did::Ended { work, id },
        _ => return Err(bad()),
    };
    Ok(Line::Step(task, s * 1_000_000 + us, did))
}

/// The time from which on every CPU has its events, if some were overwritten
/// (each CPU keeps its own last ones); else 0.
fn complete_from(trace: impl BufRead) -> io::Result<u64> {
    let mut first: BTreeMap<String, u64> = BTreeMap::new();
    let mut whole = false;
    for line in trace.lines() {
        let line = line?;
        if let Some((_, n)) = line.split_once("entries-in-buffer/entries-written: ") {
            let n = n.split_whitespace().next().and_then(|n| n.split_once('/'));
            whole = n.is_some_and(|(kept, written)| kept == written);
        }
        if whole {
            return Ok(0);
        }
        if let Ok(Line::Step(_, at, _)) = parse(&line)
            && let Some((_, cpu)) = line
                .split_once(": tessera_work: ")
                .and_then(|l| l.0.rsplit_once(" ["))
            && let Some((cpu, _)) = cpu.split_once(']')
            && !first.contains_key(cpu)
        {
            first.insert(cpu.to_owned(), at);
        }
    }
    Ok(first.into_values().max().unwrap_or(0))
}

/// Check the trace of one node and print what it saw. Whether it is sound: it
/// has events, no rule is broken, and nothing waits on a worker for over
/// `stuck` seconds at its end.
pub fn check<R: BufRead>(
    name: &str,
    open: impl Fn() -> io::Result<R>,
    stuck: u64,
) -> io::Result<bool> {
    let from = complete_from(open()?)?;
    let mut w = Watch::default();
    let mut wrong: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let (mut last, mut lost) = (0u64, 0u64);
    for line in open()?.lines() {
        let line = line?;
        match parse(&line).map_err(io::Error::other)? {
            Line::Step(_, at, _) if at < from => {}
            Line::Other => {}
            Line::Lost => {
                lost += 1;
                w.lost();
            }
            Line::Step(task, at, did) => {
                last = at;
                if let Err(e) = w.step(task, at, did) {
                    wrong.entry(format!("{e:?}")).or_insert((0, line)).0 += 1;
                }
            }
        }
    }
    let total: u64 = w.seen.values().sum();
    println!("{name}: {total} works queued or started, events lost {lost} times");
    for (work, n) in &w.seen {
        println!("  {work:?}: {n}");
    }
    for (e, (n, line)) in &wrong {
        println!("  WRONG {e}, {n} times, first: {}", line.trim());
    }
    if total == 0 {
        println!("  no event tessera_work: was it enabled?");
    }
    let mut ok = wrong.is_empty() && total > 0;
    for (work, on, since) in w.waiting(last.saturating_sub(stuck * 1_000_000)) {
        let s = (last - since) / 1_000_000;
        println!("  STUCK {work:?} waits for {on:?} for {s} s");
        ok = false;
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(task: &str, at: &str, rest: &str) -> String {
        format!("  {task} [002] ..... {at}: tessera_work: {rest}\n")
    }

    #[test]
    fn a_line_of_the_trace() {
        let l = line(
            "kworker/u16:3+tessera_wb-1234 ",
            "  77.000012",
            "did=1 work=2 queue=0 id=ffff8881",
        );
        let (work, id) = (Work::Block, 0xffff_8881);
        let did = Did::Started { work, id };
        assert_eq!(parse(l.trim_end()), Ok(Line::Step(1234, 77_000_012, did)));
        assert_eq!(parse("CPU:2 [LOST 17 EVENTS]"), Ok(Line::Lost));
        assert_eq!(parse("# tracer: nop"), Ok(Line::Other));
        for bad in ["did=9 work=2", "did=1 work=99", "did=1"] {
            let l = format!("x-1 [0] 1.0: tessera_work: {bad} queue=0 id=0");
            assert!(parse(&l).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_trace_is_sound_or_not() {
        let good = line("a-1", "1.000000", "did=0 work=8 queue=5 id=a")
            + &line("k b-2", "1.000001", "did=1 work=8 queue=0 id=a")
            + &line("k b-2", "1.000002", "did=3 work=1 queue=0 id=0");
        let end = line("k b-2", "2.000000", "did=5 work=8 queue=0 id=a");
        let late = line("a-1", "99.000000", "did=0 work=8 queue=5 id=b");
        let old = line("a-1", "1.000000", "did=0 work=8 queue=6 id=a");
        let lost = "CPU:1 [LOST 3 EVENTS]\n";
        for (trace, sound) in [
            (format!("{good}{end}"), true),
            (format!("{good}{late}"), false),
            (format!("{good}{lost}{late}"), true),
            (old, false),
            (String::new(), false),
        ] {
            let whole = "# entries-in-buffer/entries-written: 4/4   #P:4\n";
            let trace = format!("{whole}{trace}");
            let ok = check("n", || Ok(trace.as_bytes()), 60).ok();
            assert_eq!(ok, Some(sound), "{trace}");
        }
    }
    /// CPU 2 kept less than CPU 1: the end of the first work and the start of
    /// the next are gone.
    #[test]
    fn what_a_cpu_overwrote_is_not_missed() {
        let cpu1 = |at, rest| line("k-2", at, rest).replace("[002]", "[001]");
        let trace = "# entries-in-buffer/entries-written: 4/9   #P:4\n".to_owned()
            + &cpu1("1.000000", "did=1 work=8 queue=0 id=a")
            + &line("k-3", "2.000000", "did=0 work=8 queue=5 id=c")
            + &cpu1("3.000000", "did=5 work=8 queue=0 id=b");
        assert_eq!(complete_from(trace.as_bytes()).ok(), Some(2_000_000));
        assert_eq!(check("n", || Ok(trace.as_bytes()), 60).ok(), Some(true));
        let whole = trace.replace("4/9", "4/4");
        assert_eq!(check("n", || Ok(whole.as_bytes()), 60).ok(), Some(false));
    }
}
