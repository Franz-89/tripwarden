//! Installations made before there was a window.

use super::*;

#[test]
fn an_installation_from_before_the_window_gets_it_or_stays_as_it_was() {
    // Copying the window, then putting the programs in place.
    for fail_at in [7, 11, 0] {
        let root = Root::new();
        root.offer("old");
        root.install().unwrap();
        fs::remove_file(root.program().join("tripwarden-ui.exe")).unwrap();
        let mut old = version("old");
        old.retain(|(name, _)| name != "tripwarden-ui.exe");
        assert_eq!(root.installed(), old);
        root.offer("new");
        let steps = std::rc::Rc::default();
        let mut disk = Faulty {
            inner: root.files(),
            steps: std::rc::Rc::clone(&steps),
            fail_at,
        };
        let mut service = Faulty {
            inner: Service(Some(State::Active)),
            steps,
            fail_at,
        };
        let done = flow::install(&mut disk, &mut service, &mut NoDesktop, true, false);
        assert_eq!(done.is_err(), fail_at != 0);
        let expected = if fail_at == 0 { version("new") } else { old };
        assert_eq!(root.installed(), expected, "step {fail_at}");
        assert_eq!(service.inner.0, Some(State::Active), "step {fail_at}");
    }
}
