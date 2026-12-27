//! Joins the two halves of a process start that arrive from two ETW sessions.
//!
//! The kernel logger knows the command line, the `Microsoft-Windows-Kernel-Process` provider
//! knows the image path. Events are kept in per-pid queues ordered by event time, so a start is
//! always delivered before the end of the same process. The caller passes the current time in.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Duration;

use crate::event::{RawEvent, RawProcess, filetime_to_unix_ms};

/// Largest gap between the two timestamps of one process start, in FILETIME ticks (50 ms).
const TOLERANCE: u64 = 500_000;

/// A process start as seen by the kernel logger.
#[derive(Debug, Clone)]
pub(crate) struct KernelStart {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// Event time, which is within microseconds of the process creation time.
    pub filetime: i64,
    pub command_line: Option<String>,
}

/// A process start as seen by the manifest provider.
#[derive(Debug, Clone)]
pub(crate) struct ManifestStart {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// Process creation time.
    pub created: i64,
    pub image: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Kernel,
    Manifest,
}

#[derive(Debug)]
enum Item {
    Start {
        kernel: Option<KernelStart>,
        manifest: Option<ManifestStart>,
    },
    End,
}

#[derive(Debug)]
struct Held {
    pid: u32,
    filetime: i64,
    deadline: Duration,
    item: Item,
}

/// Holds events until their partner arrives, their time is up or room is needed.
#[derive(Debug)]
pub(crate) struct Joiner {
    capacity: usize,
    hold: Duration,
    next_seq: u64,
    /// Held events in arrival order, which is also deadline order.
    held: BTreeMap<u64, Held>,
    /// Per pid, the sequence numbers of its held events in event-time order.
    queues: HashMap<u32, VecDeque<u64>>,
    /// Starts delivered without one half: a late partner must not become a second start.
    delivered_alone: VecDeque<(u32, i64, Source)>,
    /// Pids whose start has been delivered and whose end has not.
    running: HashSet<u32>,
}

impl Joiner {
    /// `capacity` bounds the held events, `hold` is the longest one waits.
    pub(crate) fn new(capacity: usize, hold: Duration) -> Self {
        Self {
            capacity,
            hold,
            next_seq: 0,
            held: BTreeMap::new(),
            queues: HashMap::new(),
            delivered_alone: VecDeque::new(),
            running: HashSet::new(),
        }
    }

    pub(crate) fn kernel_start(
        &mut self,
        start: KernelStart,
        now: Duration,
        out: &mut Vec<RawEvent>,
    ) {
        let (pid, filetime) = (start.pid, start.filetime);
        match self.partner(pid, filetime, Source::Kernel) {
            Some(Item::Start { kernel, .. }) => *kernel = Some(start),
            _ => {
                if self.already_delivered(pid, filetime, Source::Kernel) {
                    return;
                }
                let item = Item::Start {
                    kernel: Some(start),
                    manifest: None,
                };
                self.hold_event(pid, filetime, item, now);
            }
        }
        self.settle(pid, out);
    }

    pub(crate) fn manifest_start(
        &mut self,
        start: ManifestStart,
        now: Duration,
        out: &mut Vec<RawEvent>,
    ) {
        let (pid, filetime) = (start.pid, start.created);
        match self.partner(pid, filetime, Source::Manifest) {
            Some(Item::Start { manifest, .. }) => *manifest = Some(start),
            _ => {
                if self.already_delivered(pid, filetime, Source::Manifest) {
                    return;
                }
                let item = Item::Start {
                    kernel: None,
                    manifest: Some(start),
                };
                self.hold_event(pid, filetime, item, now);
            }
        }
        self.settle(pid, out);
    }

    /// A process end, as seen by the kernel logger.
    pub(crate) fn end(&mut self, pid: u32, filetime: i64, now: Duration, out: &mut Vec<RawEvent>) {
        self.hold_event(pid, filetime, Item::End, now);
        self.settle(pid, out);
    }

    /// Delivers, with what is known, every event whose time is up.
    pub(crate) fn expire(&mut self, now: Duration, out: &mut Vec<RawEvent>) {
        while let Some((&seq, held)) = self.held.first_key_value() {
            if held.deadline > now {
                break;
            }
            self.force(seq, held.pid, out);
        }
    }

    /// Delivers everything still held.
    pub(crate) fn drain(&mut self, out: &mut Vec<RawEvent>) {
        while let Some((&seq, held)) = self.held.first_key_value() {
            self.force(seq, held.pid, out);
        }
    }

    /// The held start of `pid` closest in time to `filetime` that still lacks the `source` half.
    fn partner(&mut self, pid: u32, filetime: i64, source: Source) -> Option<&mut Item> {
        let seq = self
            .queues
            .get(&pid)?
            .iter()
            .filter_map(|seq| {
                let held = self.held.get(seq)?;
                let lacks = match (&held.item, source) {
                    (Item::Start { kernel, .. }, Source::Kernel) => kernel.is_none(),
                    (Item::Start { manifest, .. }, Source::Manifest) => manifest.is_none(),
                    (Item::End, _) => false,
                };
                let gap = held.filetime.abs_diff(filetime);
                (lacks && gap <= TOLERANCE).then_some((gap, *seq))
            })
            .min()?
            .1;
        self.held.get_mut(&seq).map(|held| &mut held.item)
    }

    /// Whether this half belongs to a start already delivered without it; forgets it if so.
    fn already_delivered(&mut self, pid: u32, filetime: i64, source: Source) -> bool {
        let found = self.delivered_alone.iter().position(|&(p, t, delivered)| {
            p == pid && delivered != source && t.abs_diff(filetime) <= TOLERANCE
        });
        if let Some(index) = found {
            self.delivered_alone.remove(index);
        }
        found.is_some()
    }

    fn hold_event(&mut self, pid: u32, filetime: i64, item: Item, now: Duration) {
        let seq = self.next_seq;
        self.next_seq += 1;

        let held = &self.held;
        let queue = self.queues.entry(pid).or_default();
        let position = queue
            .iter()
            .position(|s| held.get(s).is_some_and(|h| h.filetime > filetime))
            .unwrap_or(queue.len());
        queue.insert(position, seq);

        self.held.insert(
            seq,
            Held {
                pid,
                filetime,
                deadline: now.saturating_add(self.hold),
                item,
            },
        );
    }

    /// Delivers what needs no more waiting, then makes room if over capacity.
    fn settle(&mut self, pid: u32, out: &mut Vec<RawEvent>) {
        self.release(pid, out);
        while self.held.len() > self.capacity {
            let Some((&seq, held)) = self.held.first_key_value() else {
                break;
            };
            self.force(seq, held.pid, out);
        }
    }

    /// Delivers from the head of the queue of `pid` while the head is complete.
    fn release(&mut self, pid: u32, out: &mut Vec<RawEvent>) {
        while let Some(queue) = self.queues.get(&pid) {
            let Some(head) = queue.front().and_then(|seq| self.held.get(seq)) else {
                break;
            };
            let ready = match &head.item {
                Item::Start {
                    kernel: Some(_),
                    manifest: Some(_),
                } => true,
                // The kernel session is ordered: once it reports the end, its start is not coming.
                Item::Start { kernel: None, .. } => queue
                    .get(1)
                    .and_then(|seq| self.held.get(seq))
                    .is_some_and(|next| matches!(next.item, Item::End)),
                Item::Start { .. } => false,
                // An end with no known start waits in case the start is still on its way.
                Item::End => self.running.contains(&pid),
            };
            if !ready {
                break;
            }
            self.pop(pid, out);
        }
    }

    /// Delivers the queue of `pid` up to and including `seq`, complete or not.
    fn force(&mut self, seq: u64, pid: u32, out: &mut Vec<RawEvent>) {
        while self.held.contains_key(&seq) {
            if !self.pop(pid, out) {
                // Unreachable while queues and `held` agree; never loop on a broken invariant.
                self.held.remove(&seq);
            }
        }
        self.release(pid, out);
    }

    fn pop(&mut self, pid: u32, out: &mut Vec<RawEvent>) -> bool {
        let Some(queue) = self.queues.get_mut(&pid) else {
            return false;
        };
        let seq = queue.pop_front();
        if queue.is_empty() {
            self.queues.remove(&pid);
        }
        let Some(held) = seq.and_then(|seq| self.held.remove(&seq)) else {
            return false;
        };

        match held.item {
            Item::Start { kernel, manifest } => {
                let alone = match (&kernel, &manifest) {
                    (Some(_), None) => Some(Source::Kernel),
                    (None, Some(_)) => Some(Source::Manifest),
                    _ => None,
                };
                if let Some(source) = alone {
                    if self.delivered_alone.len() >= self.capacity {
                        self.delivered_alone.pop_front();
                    }
                    self.delivered_alone.push_back((pid, held.filetime, source));
                }
                // Forgetting the running set only makes later ends wait out their hold.
                if self.running.len() >= self.capacity.saturating_mul(16) {
                    self.running.clear();
                }
                self.running.insert(pid);

                let parent_pid = kernel
                    .as_ref()
                    .and_then(|k| k.parent_pid)
                    .or_else(|| manifest.as_ref().and_then(|m| m.parent_pid));
                out.push(RawEvent::Started(RawProcess {
                    pid,
                    parent_pid,
                    time_ms: filetime_to_unix_ms(held.filetime),
                    image: manifest.and_then(|m| m.image),
                    command_line: kernel.and_then(|k| k.command_line),
                }));
            }
            Item::End => {
                self.running.remove(&pid);
                out.push(RawEvent::Ended {
                    pid,
                    time_ms: filetime_to_unix_ms(held.filetime),
                });
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD: Duration = Duration::from_millis(1_750);
    /// Some FILETIME, and one second in FILETIME ticks.
    const T: i64 = 134_000_000_000_000_000;
    const SECOND: i64 = 10_000_000;

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn kernel(pid: u32, filetime: i64, command_line: &str) -> KernelStart {
        KernelStart {
            pid,
            parent_pid: Some(4),
            filetime,
            command_line: Some(command_line.to_owned()),
        }
    }

    fn manifest(pid: u32, created: i64, image: &str) -> ManifestStart {
        ManifestStart {
            pid,
            parent_pid: Some(4),
            created,
            image: Some(image.to_owned()),
        }
    }

    fn started(pid: u32, filetime: i64, image: Option<&str>, command: Option<&str>) -> RawEvent {
        RawEvent::Started(RawProcess {
            pid,
            parent_pid: Some(4),
            time_ms: filetime_to_unix_ms(filetime),
            image: image.map(str::to_owned),
            command_line: command.map(str::to_owned),
        })
    }

    fn ended(pid: u32, filetime: i64) -> RawEvent {
        RawEvent::Ended {
            pid,
            time_ms: filetime_to_unix_ms(filetime),
        }
    }

    #[test]
    fn joins_whichever_half_arrives_first() {
        for manifest_first in [true, false] {
            let mut joiner = Joiner::new(8, HOLD);
            let mut out = Vec::new();
            let k = kernel(10, T + 400, "a.exe -x");
            let m = manifest(10, T, r"C:\a.exe");
            if manifest_first {
                joiner.manifest_start(m, at(0), &mut out);
                assert!(out.is_empty());
                joiner.kernel_start(k, at(10), &mut out);
            } else {
                joiner.kernel_start(k, at(0), &mut out);
                assert!(out.is_empty());
                joiner.manifest_start(m, at(10), &mut out);
            }
            let time = if manifest_first { T } else { T + 400 };
            assert_eq!(
                out,
                [started(10, time, Some(r"C:\a.exe"), Some("a.exe -x"))]
            );
            joiner.drain(&mut out);
            assert_eq!(out.len(), 1, "nothing is delivered twice");
        }
    }

    #[test]
    fn missing_partner_is_delivered_with_what_is_known() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.kernel_start(kernel(10, T, "a"), at(0), &mut out);
        joiner.manifest_start(manifest(11, T, r"C:\b.exe"), at(100), &mut out);

        joiner.expire(at(1_749), &mut out);
        assert!(out.is_empty());
        joiner.expire(at(1_750), &mut out);
        assert_eq!(out, [started(10, T, None, Some("a"))]);
        joiner.expire(at(1_850), &mut out);
        assert_eq!(out[1], started(11, T, Some(r"C:\b.exe"), None));
    }

    #[test]
    fn partner_arriving_too_late_is_not_a_second_start() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.kernel_start(kernel(10, T, "a"), at(0), &mut out);
        joiner.manifest_start(manifest(11, T, r"C:\b.exe"), at(0), &mut out);
        joiner.expire(at(2_000), &mut out);
        assert_eq!(out.len(), 2);

        joiner.manifest_start(manifest(10, T, r"C:\a.exe"), at(2_100), &mut out);
        joiner.kernel_start(kernel(11, T, "b"), at(2_100), &mut out);
        joiner.drain(&mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn reused_pid_is_joined_by_creation_time() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        let later = T + SECOND;
        joiner.kernel_start(kernel(10, T, "old"), at(0), &mut out);
        joiner.end(10, T + SECOND / 2, at(1), &mut out);
        joiner.kernel_start(kernel(10, later, "new"), at(2), &mut out);

        // The partner of the newer process must not complete the older one, nor overtake it.
        joiner.manifest_start(manifest(10, later, r"C:\new.exe"), at(3), &mut out);
        assert!(out.is_empty());
        joiner.manifest_start(manifest(10, T, r"C:\old.exe"), at(4), &mut out);
        assert_eq!(
            out,
            [
                started(10, T, Some(r"C:\old.exe"), Some("old")),
                ended(10, T + SECOND / 2),
                started(10, later, Some(r"C:\new.exe"), Some("new")),
            ]
        );
    }

    #[test]
    fn end_never_overtakes_its_start() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.kernel_start(kernel(10, T, "a"), at(0), &mut out);
        joiner.end(10, T + 100, at(1), &mut out);
        assert!(out.is_empty());
        joiner.manifest_start(manifest(10, T, r"C:\a.exe"), at(2), &mut out);
        assert_eq!(
            out,
            [
                started(10, T, Some(r"C:\a.exe"), Some("a")),
                ended(10, T + 100)
            ]
        );
    }

    #[test]
    fn end_before_the_only_start_half_waits_for_it() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        // The kernel start was lost: the end arrives first, then the manifest start.
        joiner.end(10, T + 100, at(0), &mut out);
        assert!(out.is_empty());
        joiner.manifest_start(manifest(10, T, r"C:\a.exe"), at(1), &mut out);
        assert_eq!(
            out,
            [started(10, T, Some(r"C:\a.exe"), None), ended(10, T + 100)]
        );
    }

    #[test]
    fn end_of_a_process_started_before_the_trace_is_delivered() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.end(10, T, at(0), &mut out);
        joiner.expire(at(1_750), &mut out);
        assert_eq!(out, [ended(10, T)]);
    }

    #[test]
    fn end_after_a_delivered_start_does_not_wait() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.kernel_start(kernel(10, T, "a"), at(0), &mut out);
        joiner.manifest_start(manifest(10, T, r"C:\a.exe"), at(0), &mut out);
        joiner.end(10, T + 100, at(1), &mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn drain_delivers_everything_in_process_order() {
        let mut joiner = Joiner::new(8, HOLD);
        let mut out = Vec::new();
        joiner.kernel_start(kernel(10, T, "a"), at(0), &mut out);
        joiner.manifest_start(manifest(11, T, r"C:\b.exe"), at(0), &mut out);
        joiner.end(10, T + 100, at(0), &mut out);
        joiner.drain(&mut out);
        assert_eq!(
            out,
            [
                started(10, T, None, Some("a")),
                ended(10, T + 100),
                started(11, T, Some(r"C:\b.exe"), None),
            ]
        );
    }

    #[test]
    fn capacity_delivers_the_oldest_and_loses_nothing() {
        let mut joiner = Joiner::new(2, HOLD);
        let mut out = Vec::new();
        for pid in 1..=5 {
            joiner.kernel_start(kernel(pid, T, "a"), at(0), &mut out);
            assert!(joiner.held.len() <= 2);
        }
        assert_eq!(out, [1, 2, 3].map(|pid| started(pid, T, None, Some("a"))));
        joiner.drain(&mut out);
        assert_eq!(out.len(), 5);
        assert!(joiner.queues.is_empty());
        assert!(joiner.delivered_alone.len() <= 2);
    }
}
