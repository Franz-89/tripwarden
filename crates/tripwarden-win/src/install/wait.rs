//! Starting and stopping a service, and waiting for it within a limit. What is asked of the
//! service control manager is behind [`Control`].

use super::flow::Step;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// With the exit code it left.
    Stopped(u32),
    StartPending,
    StopPending,
    Running,
}

pub(crate) trait Control {
    fn phase(&mut self) -> Step<Phase>;
    fn send_start(&mut self) -> Step;
    /// A service that takes no stop yet is not a failure: it is asked again.
    fn send_stop(&mut self) -> Step;
    fn pause(&mut self);
}

/// Starts the service and waits until it runs, looking at most `looks` times.
pub(crate) fn until_running(control: &mut impl Control, looks: u32) -> Step {
    let mut sent = false;
    for _ in 0..looks {
        match control.phase()? {
            Phase::Running => return Ok(()),
            Phase::Stopped(_) if !sent => {
                control.send_start()?;
                sent = true;
            }
            Phase::Stopped(code) => {
                return Err(format!("the service stopped while starting (code {code})"));
            }
            Phase::StartPending | Phase::StopPending => {}
        }
        control.pause();
    }
    Err("the service did not start in time".into())
}

/// Stops the service and waits until it has stopped, looking at most `looks` times.
pub(crate) fn until_stopped(control: &mut impl Control, looks: u32) -> Step {
    for _ in 0..looks {
        match control.phase()? {
            Phase::Stopped(_) => return Ok(()),
            Phase::Running => control.send_stop()?,
            Phase::StartPending | Phase::StopPending => {}
        }
        control.pause();
    }
    Err("the service did not stop in time".into())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// Goes through the phases given, staying in the last.
    struct Fake {
        phases: VecDeque<Phase>,
        sent: Vec<&'static str>,
        pauses: u32,
    }

    impl Fake {
        fn new(phases: &[Phase]) -> Self {
            Self {
                phases: phases.iter().copied().collect(),
                sent: Vec::new(),
                pauses: 0,
            }
        }
    }

    impl Control for Fake {
        fn phase(&mut self) -> Step<Phase> {
            Ok(match self.phases.len() {
                1 => self.phases[0],
                _ => self.phases.pop_front().expect("a phase"),
            })
        }

        fn send_start(&mut self) -> Step {
            self.sent.push("start");
            Ok(())
        }

        fn send_stop(&mut self) -> Step {
            self.sent.push("stop");
            Ok(())
        }

        fn pause(&mut self) {
            self.pauses += 1;
        }
    }

    use Phase::{Running, StartPending, StopPending, Stopped};

    #[test]
    fn a_start_is_sent_once_and_waited_for() {
        let mut fake = Fake::new(&[Stopped(0), StartPending, StartPending, Running]);
        until_running(&mut fake, 10).unwrap();
        assert_eq!(fake.sent, ["start"]);

        let mut fake = Fake::new(&[Running]);
        until_running(&mut fake, 10).unwrap();
        assert_eq!(fake.sent, [""; 0]);
    }

    #[test]
    fn a_service_that_falls_back_is_told_with_its_code() {
        let mut fake = Fake::new(&[Stopped(0), StartPending, Stopped(1066)]);
        let error = until_running(&mut fake, 10).unwrap_err();
        assert!(error.contains("1066"), "{error}");
    }

    #[test]
    fn a_wait_ends() {
        let mut fake = Fake::new(&[StartPending]);
        until_running(&mut fake, 5).unwrap_err();
        assert_eq!(fake.pauses, 5);
        let mut fake = Fake::new(&[StopPending]);
        until_stopped(&mut fake, 5).unwrap_err();
        assert_eq!(fake.pauses, 5);
    }

    #[test]
    fn a_stop_is_asked_again_until_it_is_taken() {
        let mut fake = Fake::new(&[StartPending, Running, Running, StopPending, Stopped(0)]);
        until_stopped(&mut fake, 10).unwrap();
        assert_eq!(fake.sent, ["stop", "stop"]);

        let mut fake = Fake::new(&[Stopped(0)]);
        until_stopped(&mut fake, 10).unwrap();
        assert_eq!(fake.sent, [""; 0]);
    }
}
