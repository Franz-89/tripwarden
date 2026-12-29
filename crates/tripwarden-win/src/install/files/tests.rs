//! On real files and folders below a temporary one. The service control manager is a fake:
//! no service of this PC is looked at or changed, and nothing is left for the next start.

use std::cell::RefCell;
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::process::{Child, Command, Stdio};

use super::super::flow::{self, Closed, Desktop, Outcome, Part, Remove, Services, State};
use super::*;

thread_local! {
    static AT_RESTART: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

fn record(path: &Path) -> io::Result<()> {
    AT_RESTART.with_borrow_mut(|paths| paths.push(path.to_owned()));
    Ok(())
}

/// Stands for the folders of one PC, removed on drop.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        // With the process too: some runners give each test a process of its own.
        let name = format!("tripwarden-install-{}-{}", std::process::id(), unique());
        let path = std::env::temp_dir().join(name);
        for folder in ["downloads", "programs", "data", "elsewhere"] {
            fs::create_dir_all(path.join(folder)).unwrap();
        }
        let root = Self(path);
        root.offer("new");
        fs::write(root.source().with_file_name("planted.dll"), "planted").unwrap();
        root
    }

    /// Puts the programs, of a version, in the folder they are installed from.
    fn offer(&self, version: &str) {
        for program in PROGRAMS {
            let path = self.0.join("downloads").join(program.file_name());
            fs::write(path, format!("{version} {program:?}")).unwrap();
        }
    }

    fn source(&self) -> PathBuf {
        self.0.join("downloads").join("tripwarden.exe")
    }

    fn program(&self) -> PathBuf {
        self.0.join("programs").join("Tripwarden")
    }

    fn data(&self) -> PathBuf {
        self.0.join("data").join("Tripwarden")
    }

    fn files(&self) -> Files {
        Files::new(self.source(), self.program(), self.data(), record)
    }

    fn install(&self) -> Step<Vec<String>> {
        let mut service = Service::default();
        flow::install(&mut self.files(), &mut service, &mut NoDesktop, true, false)
    }

    fn uninstall(&self, data: bool, quarantine: bool) -> Step<Vec<String>> {
        let remove = Remove { data, quarantine };
        let mut service = Service::default();
        flow::uninstall(
            &mut self.files(),
            &mut service,
            &mut NoDesktop,
            true,
            remove,
        )
    }

    /// The names in the program folder, and what the programs hold.
    fn installed(&self) -> Vec<(String, String)> {
        let Ok(entries) = fs::read_dir(self.program()) else {
            return Vec::new();
        };
        let mut found: Vec<_> = entries
            .map(|entry| {
                let entry = entry.unwrap();
                let content = fs::read(entry.path()).unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    String::from_utf8_lossy(&content[..content.len().min(40)]).into_owned(),
                )
            })
            .collect();
        found.sort();
        found
    }

    fn aside(&self, of: &Path) -> PathBuf {
        let start = format!("{}.set-aside-", of.file_name().unwrap().to_str().unwrap());
        fs::read_dir(of.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(&start)
            })
            .expect("set aside")
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn version(version: &str) -> Vec<(String, String)> {
    vec![
        ("tripwarden-scan.exe".into(), format!("{version} Analyzer")),
        ("tripwarden-ui.exe".into(), format!("{version} Window")),
        ("tripwarden.exe".into(), format!("{version} Service")),
    ]
}

#[derive(Default)]
struct Service(Option<State>);

impl Services for Service {
    fn state(&mut self) -> Step<State> {
        Ok(self.0.unwrap_or(State::Absent))
    }

    fn hold(&mut self) -> Step {
        Ok(())
    }

    fn configure(&mut self) -> Step {
        self.0.get_or_insert(State::Stopped);
        Ok(())
    }

    fn delete(&mut self) -> Step {
        self.0 = None;
        Ok(())
    }

    fn start(&mut self) -> Step {
        self.0 = Some(State::Active);
        Ok(())
    }

    fn stop(&mut self) -> Step {
        self.0 = Some(State::Stopped);
        Ok(())
    }
}

mod locks;
mod switching;
mod window;

/// Nothing runs, and what is added is nowhere.
struct NoDesktop;

impl Desktop for NoDesktop {
    fn close(&mut self) -> Closed {
        Closed::default()
    }

    fn add(&mut self, _part: Part) -> Step<Outcome> {
        Ok(Outcome::Unchanged)
    }

    fn remove(&mut self, _part: Part) -> Step<Outcome> {
        Ok(Outcome::Unchanged)
    }
}

fn opened(folder: &Path) -> File {
    OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(folder)
        .unwrap()
}

/// Makes a folder that others may write in, as an attacker would, with a file in it.
fn planted(folder: &Path, sddl: &str) {
    create_folder(folder, sddl).unwrap();
    fs::write(folder.join("rules.bin"), "planted").unwrap();
}

/// The identifier of the account that runs the tests.
fn own_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let sid = text.trim().rsplit(',').next().unwrap();
    sid.trim_matches('"').to_owned()
}

fn junction(link: &Path, target: &Path) {
    let done = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
}

#[test]
fn only_the_programs_are_installed_and_only_the_system_may_change_them() {
    let root = Root::new();
    let told = root.install().unwrap();
    assert_eq!(root.installed(), version("new"));
    assert_eq!(
        told.iter().filter(|line| line.contains("SHA-256")).count(),
        3
    );

    let program = opened(&root.program());
    assert!(access::trusted(&program, CHANGES).unwrap());
    // Others may read it.
    assert!(!access::trusted(&program, u32::MAX).unwrap());
    let file = File::open(root.program().join("tripwarden.exe")).unwrap();
    assert!(access::trusted(&file, CHANGES).unwrap());
    assert!(access::trusted(&opened(&root.data()), u32::MAX).unwrap());
}

#[test]
fn installing_again_keeps_the_data() {
    let root = Root::new();
    root.install().unwrap();
    fs::write(root.data().join("kept"), "kept").unwrap();
    root.offer("later");
    let told = root.install().unwrap();
    assert!(
        !told.iter().any(|line| line.contains("set-aside")),
        "{told:?}"
    );
    assert_eq!(root.installed(), version("later"));
    assert_eq!(
        fs::read_to_string(root.data().join("kept")).unwrap(),
        "kept"
    );
}

#[test]
fn folders_made_by_others_are_set_aside_and_nothing_in_them_is_used() {
    for sddl in [
        // Owned by an ordinary account.
        format!("O:{}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", own_sid()),
        // Owned by administrators, open to users.
        format!("{DATA_FOLDER_SDDL}(A;OICI;FA;;;BU)"),
    ] {
        let root = Root::new();
        planted(&root.data(), &sddl);
        planted(&root.program(), &sddl);
        // What is open to users can still be kept open by them: it stays with the old folder.
        let told = root.install().unwrap();
        let warnings = told.iter().filter(|line| line.starts_with("warning:"));
        assert_eq!(warnings.count(), 2, "{told:?}");
        assert!(!root.data().join("rules.bin").exists());
        assert_eq!(root.installed(), version("new"));
        for folder in [root.data(), root.program()] {
            let content = fs::read_to_string(root.aside(&folder).join("rules.bin"));
            assert_eq!(content.unwrap(), "planted");
        }
    }
}

#[test]
fn a_link_or_a_file_in_place_of_a_folder_is_set_aside_without_following_it() {
    let root = Root::new();
    let elsewhere = root.0.join("elsewhere");
    fs::write(elsewhere.join("precious"), "precious").unwrap();
    junction(&root.program(), &elsewhere);
    fs::write(root.data(), "a file").unwrap();
    root.install().unwrap();
    assert_eq!(root.installed(), version("new"));
    assert!(root.data().is_dir());
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
}

#[test]
fn a_folder_that_another_holds_stops_the_installation() {
    let root = Root::new();
    planted(&root.data(), &format!("{DATA_FOLDER_SDDL}(A;OICI;FA;;;BU)"));
    // As a program that does not let the folder be renamed.
    let _held = OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.data())
        .unwrap();
    let error = root.install().unwrap_err();
    assert!(error.contains("cannot be set aside"), "{error}");
    assert_eq!(root.installed(), []);
}

#[test]
fn a_program_that_is_a_link_or_is_missing_stops_before_anything_is_made() {
    for name in ["tripwarden-scan.exe", "tripwarden-ui.exe"] {
        let root = Root::new();
        let beside = root.source().with_file_name(name);
        fs::remove_file(&beside).unwrap();
        let error = root.install().unwrap_err();
        assert!(error.contains(name), "{error}");
        assert!(!root.program().exists() && !root.data().exists());

        fs::write(root.0.join("elsewhere/other.exe"), "other").unwrap();
        symlink_file(root.0.join("elsewhere/other.exe"), &beside).unwrap();
        let error = root.install().unwrap_err();
        assert!(error.contains("ordinary file"), "{error}");
        assert!(!root.program().exists() && !root.data().exists());
    }
}

/// Fails at one step, after the programs have been moved as far as that step.
struct Faulty<T> {
    inner: T,
    steps: std::rc::Rc<std::cell::Cell<u32>>,
    fail_at: u32,
}

impl<T> Faulty<T> {
    fn step(&self) -> Step {
        self.steps.set(self.steps.get() + 1);
        if self.steps.get() == self.fail_at {
            return Err("failed on purpose".into());
        }
        Ok(())
    }
}

impl Disk for Faulty<Files> {
    fn open_sources(&mut self) -> Step {
        self.step()?;
        self.inner.open_sources()
    }
    fn prepare(&mut self, folder: Folder) -> Step<Vec<String>> {
        self.step()?;
        self.inner.prepare(folder)
    }
    fn stage(&mut self, program: Program) -> Step<Vec<String>> {
        self.step()?;
        self.inner.stage(program)
    }
    fn lock(&mut self) -> Step {
        self.step()?;
        self.inner.lock()
    }
    fn switch_in(&mut self) -> Step {
        self.step()?;
        self.inner.switch_in()
    }
    fn switch_back(&mut self) -> Step {
        self.inner.switch_back()
    }
    fn finish(&mut self) -> Vec<String> {
        self.inner.finish()
    }
    fn grant_rules(&mut self) -> Step {
        self.step()?;
        self.inner.grant_rules()
    }
    fn data(&mut self) -> Step<Data> {
        self.inner.data()
    }
    fn remove_programs(&mut self) -> Step<Vec<String>> {
        self.inner.remove_programs()
    }
    fn remove_data(&mut self) -> Step {
        self.inner.remove_data()
    }
}

impl Services for Faulty<Service> {
    fn state(&mut self) -> Step<State> {
        self.inner.state()
    }
    fn hold(&mut self) -> Step {
        self.step()?;
        self.inner.hold()
    }
    fn configure(&mut self) -> Step {
        self.step()?;
        self.inner.configure()
    }
    fn delete(&mut self) -> Step {
        self.inner.delete()
    }
    fn start(&mut self) -> Step {
        self.step()?;
        self.inner.start()
    }
    fn stop(&mut self) -> Step {
        self.step()?;
        self.inner.stop()
    }
}

#[test]
fn an_upgrade_that_fails_at_any_step_keeps_the_old_programs() {
    // Every step of an upgrade of a running service but the rules, which only warn.
    for fail_at in (1..=14).filter(|&step| step != 12) {
        let root = Root::new();
        root.offer("old");
        root.install().unwrap();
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
        flow::install(&mut disk, &mut service, &mut NoDesktop, true, false).unwrap_err();
        assert_eq!(root.installed(), version("old"), "step {fail_at}");
        assert_eq!(service.inner.0, Some(State::Active), "step {fail_at}");
        drop(disk);
        root.install().unwrap();
        assert_eq!(root.installed(), version("new"), "step {fail_at}");
    }
}

#[test]
fn what_an_interrupted_run_left_is_repaired() {
    let root = Root::new();
    root.install().unwrap();
    // Stopped between the two renames of a replacement.
    let program = root.program();
    fs::rename(
        program.join("tripwarden.exe"),
        program.join("tripwarden.exe.old-1-0"),
    )
    .unwrap();
    fs::write(program.join("tripwarden.exe.new"), "half").unwrap();
    root.offer("later");
    root.install().unwrap();
    assert_eq!(root.installed(), version("later"));
}

#[test]
fn running_it_from_the_installed_folder_replaces_nothing() {
    let root = Root::new();
    root.install().unwrap();
    let running = root.program().join("tripwarden.exe");
    let mut files = Files::new(running, root.program(), root.data(), record);
    let mut service = Service::default();
    flow::install(&mut files, &mut service, &mut NoDesktop, true, false).unwrap();
    assert_eq!(root.installed(), version("new"));
}

/// The probe of the sandbox, which `cargo test` builds.
fn probe() -> PathBuf {
    let test = std::env::current_exe().unwrap();
    test.ancestors()
        .map(|folder| folder.join("examples/sandbox_probe.exe"))
        .find(|path| path.is_file())
        .expect("the probe is built by `cargo test` without a target filter")
}

/// An installed program that is running.
struct Running(Child);

impl Running {
    fn new(root: &Root) -> Self {
        fs::copy(probe(), root.source()).unwrap();
        root.install().unwrap();
        let child = Command::new(root.program().join("tripwarden.exe"))
            .arg("wait")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }

    fn end(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

#[test]
fn a_running_program_is_replaced_and_the_old_one_deleted_later() {
    let root = Root::new();
    let running = Running::new(&root);
    root.offer("later");
    let told = root.install().unwrap();
    let later = AT_RESTART.take();
    running.end();
    assert!(
        told.iter().any(|line| line.contains("next start")),
        "{told:?}"
    );
    assert_eq!(later.len(), 1);
    assert!(later[0].to_str().unwrap().contains("tripwarden.exe.old-"));
    let program = fs::read_to_string(root.program().join("tripwarden.exe")).unwrap();
    assert_eq!(program, "later Service");
}

#[test]
fn uninstalling_from_the_installed_program_leaves_the_name_free() {
    let root = Root::new();
    let running = Running::new(&root);
    root.uninstall(false, false).unwrap();
    let later = AT_RESTART.take();
    running.end();
    assert!(!root.program().join("tripwarden.exe").exists());
    // The renamed program, then its folder, which by then may hold nothing else.
    assert_eq!(later.len(), 2, "{later:?}");
    assert!(
        later[0]
            .to_str()
            .unwrap()
            .contains("tripwarden.exe.removed-")
    );
    assert_eq!(later[1], root.program());
}

#[test]
fn uninstalling_removes_its_own_files_and_keeps_the_data() {
    let root = Root::new();
    root.install().unwrap();
    // Left by an interrupted replacement.
    fs::write(root.program().join("tripwarden.exe.old-1-0"), "older").unwrap();
    root.uninstall(false, false).unwrap();
    assert!(!root.program().exists());
    assert!(root.data().is_dir());

    root.install().unwrap();
    fs::write(root.program().join("notes.txt"), "mine").unwrap();
    let told = root.uninstall(false, false).unwrap();
    assert_eq!(root.installed(), [("notes.txt".into(), "mine".into())]);
    assert!(told.iter().any(|line| line.contains("is left")), "{told:?}");
}

#[test]
fn deleting_the_data_counts_the_quarantine_and_follows_no_link() {
    let root = Root::new();
    root.install().unwrap();
    let elsewhere = root.0.join("elsewhere");
    fs::write(elsewhere.join("precious"), "precious").unwrap();
    junction(&root.data().join("link"), &elsewhere);
    let quarantine = root.data().join("quarantine");
    fs::create_dir(&quarantine).unwrap();
    junction(&quarantine.join("out"), &elsewhere);
    fs::write(quarantine.join("1.twq"), "held").unwrap();

    let error = root.uninstall(true, false).unwrap_err();
    assert!(error.contains("2 files"), "{error}");
    assert_eq!(root.installed(), version("new"));

    root.uninstall(true, true).unwrap();
    assert!(!root.data().exists());
    assert_eq!(
        fs::read_to_string(elsewhere.join("precious")).unwrap(),
        "precious"
    );
}

#[test]
fn folders_of_others_are_not_removed() {
    let root = Root::new();
    let open = format!("{DATA_FOLDER_SDDL}(A;OICI;FA;;;BU)");
    planted(&root.data(), &open);
    root.uninstall(true, true).unwrap_err();
    assert!(root.data().join("rules.bin").exists());
    planted(&root.program(), &open);
    root.uninstall(false, false).unwrap_err();
    assert!(root.program().join("rules.bin").exists());
}

#[test]
fn the_analyzer_container_reads_the_rules_and_nothing_else_of_the_data() {
    let root = Root::new();
    let data = root.data();
    create_folder(&data, DATA_FOLDER_SDDL).unwrap();
    fs::write(data.join(RULES), "rules").unwrap();
    fs::write(data.join("service.log"), "log").unwrap();
    // Outside the data, where the container can be given the program as in Program Files.
    let program = root.0.join("elsewhere/sandbox_probe.exe");
    fs::copy(probe(), &program).unwrap();
    let read = |path: PathBuf| {
        let mut child = sandbox::start(&program, &["read".as_ref(), path.as_os_str()]).unwrap();
        let mut answer = String::new();
        let mut output = child.stdout.take().unwrap();
        output.read_to_string(&mut answer).unwrap();
        answer.trim().to_owned()
    };
    assert!(read(data.join(RULES)).starts_with("refused"));
    grant_rules(&data.join(RULES)).unwrap();
    grant_rules(&data.join(RULES)).unwrap();
    assert_eq!(read(data.join(RULES)), "done");
    assert!(read(data.join("service.log")).starts_with("refused"));
    // Without rules there is nothing to do.
    grant_rules(&data.join("missing")).unwrap();
    fs::hard_link(data.join(RULES), data.join("second")).unwrap();
    grant_rules(&data.join(RULES)).unwrap_err();
}

#[test]
fn an_installation_gives_the_analyzer_the_downloaded_rules_too() {
    let root = Root::new();
    let data = root.data();
    create_folder(&data, DATA_FOLDER_SDDL).unwrap();
    let rules = data.join("rules");
    fs::create_dir(&rules).unwrap();
    let name = "yara-rules-20260101-000000000.compiled";
    let digest = Sha256::digest(b"rules")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let manifest = format!(
        "tripwarden-rules 1\ncreated 1\nrules 1\npackage {digest}\nfile {name}\nlength 5\n\
         sha256 {digest}\ncompiler {digest}\n"
    );
    fs::write(rules.join("yara-rules.manifest"), manifest).unwrap();
    fs::write(rules.join(name), "rules").unwrap();
    let program = root.0.join("elsewhere/sandbox_probe.exe");
    fs::copy(probe(), &program).unwrap();
    let read = || {
        let file = rules.join(name);
        let mut child = sandbox::start(&program, &["read".as_ref(), file.as_os_str()]).unwrap();
        let mut answer = String::new();
        let mut output = child.stdout.take().unwrap();
        output.read_to_string(&mut answer).unwrap();
        answer.trim().to_owned()
    };
    assert!(read().starts_with("refused"));
    root.files().grant_rules().unwrap();
    assert_eq!(read(), "done");
}

#[test]
fn a_folder_that_is_held_keeps_its_name() {
    let root = Root::new();
    create_folder(&root.data(), DATA_FOLDER_SDDL).unwrap();
    let Found::Ours(held) = inspect(&root.data(), u32::MAX).unwrap() else {
        panic!("not ours");
    };
    let renamed = root.0.join("renamed");
    fs::rename(root.data(), &renamed).unwrap_err();
    drop(held);
    fs::rename(root.data(), &renamed).unwrap();
}

#[test]
fn one_installation_or_removal_at_a_time() {
    let root = Root::new();
    let mut first = root.files();
    first.lock().unwrap();
    let error = root.install().unwrap_err();
    assert!(error.contains("already"), "{error}");
    root.uninstall(false, false).unwrap_err();
    assert_eq!(root.installed(), []);
    drop(first);
    root.install().unwrap();
    // Nothing is left of the lock.
    assert_eq!(fs::read_dir(root.0.join("programs")).unwrap().count(), 1);
}

#[test]
fn an_installed_program_stays_when_the_one_before_is_gone() {
    let root = Root::new();
    root.install().unwrap();
    root.offer("later");
    let mut files = root.files();
    files.open_sources().unwrap();
    for program in PROGRAMS {
        files.stage(program).unwrap();
    }
    files.switch_in().unwrap();
    for entry in fs::read_dir(root.program()).unwrap() {
        let path = entry.unwrap().path();
        if path.to_str().unwrap().contains(OLD) {
            fs::remove_file(path).unwrap();
        }
    }
    files.switch_back().unwrap_err();
    let program = fs::read_to_string(root.program().join("tripwarden.exe")).unwrap();
    assert_eq!(program, "later Service");
}
