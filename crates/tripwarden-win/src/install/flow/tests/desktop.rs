//! The window, the icon and what Windows shows of them.

use super::*;

fn says(told: &[String], words: &str) -> bool {
    told.iter().any(|line| line.contains(words))
}

#[test]
fn icons_that_do_not_close_do_not_prevent_an_upgrade() {
    let mut pc = Pc::with(1, State::Active);
    pc.running = 2;
    let fake = Fake::new(pc);
    // lock, state, open, two folders, three copies, close
    fake.0.borrow_mut().fail_at = Some(9);
    let told = fake.install(false).unwrap();
    assert!(says(&told, "warning: close failed"), "{told:?}");
    assert!(says(&told, "the old version until"), "{told:?}");
    assert_eq!(fake.pc().versions(), [NEW; 3]);
    assert_eq!(fake.pc().service, State::Active);
}

#[test]
fn icons_that_do_not_close_do_not_keep_an_uninstall_from_its_work() {
    let fake = Fake::new(Pc::with(1, State::Active));
    // lock, state, autostart, close
    fake.0.borrow_mut().fail_at = Some(4);
    let told = fake.uninstall(false, false).unwrap();
    assert!(says(&told, "warning: close failed"), "{told:?}");
    assert!(fake.pc().installed.is_empty() && fake.pc().parts.is_empty());
}

#[test]
fn the_icon_is_not_started_and_the_user_is_told_when_it_does() {
    let fake = Fake::new(Pc::new());
    let told = fake.install(true).unwrap();
    assert!(says(&told, "next sign in"), "{told:?}");
    assert!(says(&told, "Start menu"), "{told:?}");
    assert_eq!(fake.pc().running, 0);
}

#[test]
fn an_upgrade_that_goes_back_says_that_the_icon_was_closed() {
    let mut pc = Pc::with(1, State::Active);
    pc.running = 1;
    let fake = Fake::new(pc);
    // The start, after the steps counted in the test of a version that cannot be stopped.
    fake.0.borrow_mut().fail_at = Some(16);
    let error = fake.install(false).unwrap_err();
    assert!(error.contains("were closed"), "{error}");
    assert_eq!(fake.pc().versions(), [1; 3]);
}

#[test]
fn what_another_has_put_there_is_told_and_left() {
    for part in PARTS {
        let mut pc = Pc::new();
        pc.taken.insert(part);
        let fake = Fake::new(pc);
        let told = fake.install(true).unwrap();
        assert!(says(&told, "is not ours"), "{part:?}: {told:?}");
        // Nothing is promised that will not happen.
        assert_eq!(
            says(&told, "at the next sign in"),
            part != Part::Autostart,
            "{told:?}"
        );
        assert_eq!(
            says(&told, "is in the Start menu"),
            part != Part::Shortcut,
            "{told:?}"
        );
        assert_eq!(fake.pc().versions(), [NEW; 3]);
        assert_eq!(fake.pc().service, State::Active);
        assert_eq!(fake.pc().parts.len(), 2);

        let told = fake.uninstall(false, false).unwrap();
        assert!(says(&told, "left alone"), "{part:?}: {told:?}");
        assert!(fake.pc().parts.is_empty() && fake.pc().installed.is_empty());
    }
}

#[test]
fn an_autostart_that_was_not_there_is_not_put_back() {
    let mut pc = Pc::with(1, State::Active);
    pc.parts.remove(&Part::Autostart);
    let fake = Fake::new(pc.clone());
    // lock, state, autostart, close, stop
    fake.0.borrow_mut().fail_at = Some(5);
    fake.uninstall(false, false).unwrap_err();
    assert_eq!(fake.pc(), pc);
}

#[test]
fn an_installation_from_before_the_window_gets_everything() {
    let mut pc = Pc::with(1, State::Active);
    pc.installed.remove(Program::Window.file_name());
    pc.parts.clear();
    let fake = Fake::new(pc);
    fake.install(false).unwrap();
    assert_eq!(fake.pc().versions(), [NEW; 3]);
    assert_eq!(fake.pc().parts, PARTS.into());
}

#[test]
fn an_uninstall_that_cannot_remove_the_service_puts_everything_back() {
    let mut before = Pc::with(1, State::Active);
    before.running = 2;
    // lock, state, autostart, close, stop, hold, stop, delete
    for fail_at in 5..=8 {
        let fake = Fake::new(before.clone());
        fake.0.borrow_mut().fail_at = Some(fail_at);
        let error = fake.uninstall(false, false).unwrap_err();
        let call = fake.calls()[fail_at - 1].clone();
        assert!(error.contains(&format!("{call} failed")), "{error}");
        // The icons were closed all the same.
        assert!(error.contains("were closed"), "{call}: {error}");
        assert!(error.contains("next sign in"), "{call}: {error}");
        // One that has not stopped yet cannot be started again now.
        let stopping = error.contains("start it with `tripwarden start`");
        assert_eq!(stopping, fail_at == 5, "{call}: {error}");
        let mut after = before.clone();
        after.running = 0;
        assert_eq!(fake.pc(), after, "{call}");
    }
}
