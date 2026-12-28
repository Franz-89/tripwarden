//! What the service control manager is told while the service starts, runs and stops.

use std::time::Duration;

/// Longest time for the core to start.
pub(crate) const START_LIMIT: Duration = Duration::from_secs(5 * 60);
/// Longest time for a stop: the limit of the service and room to end.
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(30);
/// How often the service is looked at.
pub(crate) const LOOK: Duration = Duration::from_millis(200);

/// What did not work, as the specific exit code of the service.
pub(crate) const NEVER_STARTED: u32 = 1;
pub(crate) const FAILED: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Report {
    StartPending {
        checkpoint: u32,
    },
    Running,
    StopPending {
        checkpoint: u32,
    },
    /// Zero, or the specific exit code.
    Stopped {
        code: u32,
    },
}

/// What is seen of the service at one moment.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Seen {
    pub ready: bool,
    pub stopping: bool,
    /// The stop was asked for, and is not the end of a service that failed.
    pub asked: bool,
    /// Ended, and whether it ended well.
    pub ended: Option<bool>,
}

/// Reports what `look` sees until the service ends or takes too long. A stop that was asked for
/// is reported as done however it went, or Windows would start the service again; what went
/// badly is returned, for the log.
pub(crate) fn supervise(
    mut look: impl FnMut() -> Seen,
    mut report: impl FnMut(Report),
    mut pause: impl FnMut(Duration),
) -> Option<&'static str> {
    let (mut starting, mut stopping) = (Duration::ZERO, Duration::ZERO);
    let (mut checkpoint, mut ran, mut told_running) = (0, false, false);
    let mut asked = false;
    let (code, problem) = loop {
        let seen = look();
        ran |= seen.ready;
        asked |= seen.asked;
        if let Some(well) = seen.ended {
            break match (well, ran || (well && seen.stopping)) {
                (true, true) => (0, None),
                _ if asked => (0, Some("the service did not stop cleanly")),
                (_, false) => (NEVER_STARTED, None),
                (false, true) => (FAILED, None),
            };
        }
        if seen.stopping {
            if stopping == Duration::ZERO {
                checkpoint = 0;
            }
            if stopping >= STOP_LIMIT {
                let code = if asked { 0 } else { FAILED };
                break (code, Some("the service did not stop in time"));
            }
            stopping += LOOK;
            checkpoint += 1;
            report(Report::StopPending { checkpoint });
        } else if seen.ready {
            if !told_running {
                told_running = true;
                report(Report::Running);
            }
        } else {
            if starting >= START_LIMIT {
                break (NEVER_STARTED, Some("the service did not start in time"));
            }
            starting += LOOK;
            checkpoint += 1;
            report(Report::StartPending { checkpoint });
        }
        pause(LOOK);
    };
    report(Report::Stopped { code });
    problem
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs with what is seen at each look, staying with the last.
    fn reports(seen: &[Seen]) -> Vec<Report> {
        let mut looks = 0;
        let mut reports = Vec::new();
        let mut waited = Duration::ZERO;
        supervise(
            || {
                let now = seen[looks.min(seen.len() - 1)];
                looks += 1;
                now
            },
            |report| reports.push(report),
            |pause| {
                waited += pause;
                assert!(waited < Duration::from_secs(3600), "no end");
            },
        );
        reports
    }

    const STARTING: Seen = Seen {
        ready: false,
        stopping: false,
        asked: false,
        ended: None,
    };
    const RUNNING: Seen = Seen {
        ready: true,
        ..STARTING
    };
    const STOPPING: Seen = Seen {
        stopping: true,
        asked: true,
        ..RUNNING
    };

    fn ended(seen: Seen, well: bool) -> Seen {
        Seen {
            ended: Some(well),
            ..seen
        }
    }

    #[test]
    fn a_start_and_a_stop_are_told_in_order() {
        use Report::{Running, StartPending, StopPending, Stopped};
        let told = reports(&[
            STARTING,
            STARTING,
            RUNNING,
            RUNNING,
            STOPPING,
            STOPPING,
            ended(STOPPING, true),
        ]);
        assert_eq!(
            told,
            [
                StartPending { checkpoint: 1 },
                StartPending { checkpoint: 2 },
                Running,
                StopPending { checkpoint: 1 },
                StopPending { checkpoint: 2 },
                Stopped { code: 0 },
            ]
        );
    }

    #[test]
    fn a_core_that_is_not_there_is_never_told_as_running() {
        let told = reports(&[STARTING, ended(STARTING, false)]);
        assert_eq!(
            told.last(),
            Some(&Report::Stopped {
                code: NEVER_STARTED
            })
        );
        assert!(!told.contains(&Report::Running));

        let told = reports(&[STARTING]);
        assert_eq!(
            told.last(),
            Some(&Report::Stopped {
                code: NEVER_STARTED
            })
        );
        assert!(!told.contains(&Report::Running));
    }

    /// A service that stops because something failed in it.
    const FAILING: Seen = Seen {
        asked: false,
        ..STOPPING
    };

    #[test]
    fn a_failure_is_an_error() {
        for seen in [&[RUNNING, ended(RUNNING, false)][..], &[RUNNING, FAILING]] {
            let told = reports(seen);
            assert_eq!(told.last(), Some(&Report::Stopped { code: FAILED }));
        }
    }

    /// Or Windows would start again what was just stopped.
    #[test]
    fn a_stop_that_was_asked_for_is_never_an_error() {
        for seen in [
            &[RUNNING, STOPPING][..],
            &[RUNNING, STOPPING, ended(STOPPING, false)],
            &[
                STARTING,
                ended(
                    Seen {
                        asked: true,
                        stopping: true,
                        ..STARTING
                    },
                    false,
                ),
            ],
        ] {
            let told = reports(seen);
            assert_eq!(told.last(), Some(&Report::Stopped { code: 0 }), "{seen:?}");
        }
    }
}
