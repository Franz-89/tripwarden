use std::time::Instant;

use super::*;

fn redactor_for(user: &str, computer: &str) -> Redactor {
    let text = str::to_string;
    Redactor::new(
        user,
        computer,
        Placeholders {
            user: text("[user]"),
            computer: text("[pc]"),
            email: text("[email]"),
            address: text("[address]"),
            secret: text("[secret]"),
            encoded: text("[encoded]"),
        },
    )
}

fn redactor() -> Redactor {
    redactor_for("mario", "DESKTOP-AB12CD3")
}

fn check(cases: &[(&str, &str)]) {
    let redactor = redactor();
    for &(input, expected) in cases {
        let out = redactor.redact(input);
        assert_eq!(out, expected, "{input:?}");
        assert_eq!(redactor.redact(&out), out, "twice: {input:?}");
    }
}

#[test]
fn leaves_ordinary_text_alone() {
    let cases = [
        "",
        r"C:\Program Files\App\tool.exe --verbose",
        r"powershell -NoProfile -File C:\x\job.ps1",
        r"powershell.exe -ExecutionPolicy Bypass -File C:\x\job.ps1",
        "powershell -ep bypass -enc",
        "version 10.0.19041.1 and 1.2.3 and 4.18.24090.11",
        "https://example.invalid/a?id=5",
        "ping 8.8.8.8 and 127.0.0.1:8080 and 172.32.0.1 and [2001:db8::1]:443",
        r"C:\Users\Public\a.exe C:\Users\Default\b C:\Users\All Users\c C:\Users\Default User\d",
        r"%USERPROFILE%\a.exe C:\Users\%USERNAME%\b C:\Users\*\c",
        r"HKLM\SYSTEM\CurrentControlSet001\Services\Winmgmt",
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
        r"C:\x\{1A2B3C4D-1111-2222-3333-444455556666}\setup.exe",
        "/tasks/1a2b3c4d-1111-2222-3333-444455556666",
        "Microsoft-Windows-10-Client-Features-x64-Package",
        "setup_tool_v2_x64_release_2024.msi",
        r"xcopy /e C:\from C:\to",
        r#"schtasks /create /tn "Updater" /tr "C:\x\a.exe" /sc onlogon"#,
        "git commit --author someone",
        "marionette and DESKTOP-AB12CD34",
        "00:1a:2b:3c:4d:5e at 12:30:45",
    ];
    for input in cases {
        assert_eq!(redactor().redact(input), input);
    }
}

#[test]
fn removes_user_folder_names() {
    check(&[
        (r"C:\Users\Anna\a.exe", r"C:\Users\[user]\a.exe"),
        (r"d:\USERS\Anna Rossi\a.exe", r"d:\USERS\[user]\a.exe"),
        (
            "\\\\?\\C:\\Users\\ANNARO~1\\a",
            "\\\\?\\C:\\Users\\[user]\\a",
        ),
        ("/Users/anna/x", "/Users/[user]/x"),
        ("file:///C:/Users/anna/x", "file:///C:/Users/[user]/x"),
        (
            r#"dir "C:\Users\Anna Rossi" now"#,
            r#"dir "C:\Users\[user]" now"#,
        ),
        (r"cd 'C:\Users\Anna O'Brien'", r"cd 'C:\Users\[user]'"),
        (r"C:\Users\Anna Rossi", r"C:\Users\[user]"),
        (r"C:\Us^ers\Anna\a", r"C:\Us^ers\[user]\a"),
        (r"C:\Users\x\a", r"C:\Users\[user]\a"),
    ]);
}

#[test]
fn removes_known_names_and_identifiers() {
    check(&[
        ("hello MARIO!", "hello [user]!"),
        (r"runas /user:CORP\Mario x", r"runas /user:CORP\[user] x"),
        ("mario@nas", "[user]@nas"),
        (r"\\desktop-ab12cd3\share", r"\\[pc]\share"),
        ("ma^ri`o ma\u{fffd}rio ma\"r\"io", "[user] [user] [user]"),
        ("mail a.b+c@mail.example.invalid.", "mail [email]."),
        ("josé.ñ@exämple.invalid", "[email]"),
        ("mailto:a@example.invalid", "mailto:[email]"),
        ("S-1-5-21-1111-2222-3333-1001_Classes", "[user]_Classes"),
        // An account of an organisation on Entra ID.
        (r"HKU\S-1-12-1-1111-2222-3333-4444\Run", r"HKU\[user]\Run"),
    ]);
    let redactor = redactor_for("a.b (1)+*", "Straße-İ");
    assert_eq!(redactor.redact("x A.B (1)+* y STRAẞE-i"), "x [user] y [pc]");
    let short = redactor_for("a", "");
    assert_eq!(short.redact(r"a b \\a\c"), r"a b \\[user]\c");
    let unknown = redactor_for("", " ");
    assert_eq!(unknown.redact("mario a b"), "mario a b");
}

#[test]
fn removes_private_addresses_only() {
    check(&[
        ("10.1.2.3:445", "[address]:445"),
        ("172.16.0.1 172.31.255.255", "[address] [address]"),
        ("192.168.1.10/24", "[address]/24"),
        (
            "169.254.0.7 100.64.0.1 100.128.0.1",
            "[address] [address] 100.128.0.1",
        ),
        ("http://192.168.0.1.:80", "http://[address].:80"),
        ("[fe80::1%12]:80", "[[address]]:80"),
        ("fd12:3456::9 and FC00::1", "[address] and [address]"),
        ("::ffff:10.0.0.1", "::ffff:[address]"),
    ]);
}

#[test]
fn removes_values_named_as_secrets() {
    check(&[
        ("--password Fake1 -v", "--password [secret] -v"),
        ("--PASSWORD=Fake1", "--PASSWORD=[secret]"),
        ("-Password 'two words' -x", "-Password '[secret]' -x"),
        (r#"/password:"two words""#, r#"/password:"[secret]""#),
        ("tool /p:Fake1", "tool /p:[secret]"),
        ("tool -pw Fake1", "tool -pw [secret]"),
        ("--pa^ss`wo\"\"rd Fake1", "--pa^ss`wo\"\"rd [secret]"),
        ("--pass\u{200b}word Fake1", "--pass\u{200b}word [secret]"),
        ("\u{2013}token Fake1", "\u{2013}token [secret]"),
        ("set DB_PWD=Fake1&& x", "set DB_PWD=[secret]&& x"),
        ("$env:API_KEY = \"Fake1\"", "$env:API_KEY = \"[secret]\""),
        (
            r#"{"client_secret": "Fake1"}"#,
            r#"{"client_secret": "[secret]"}"#,
        ),
        (
            r#""Server=db;Password=Fa ke;Db=x""#,
            r#""Server=db;Password=[secret] ke;Db=x""#,
        ),
        ("Password=Fake1;Db=x", "Password=[secret];Db=x"),
        ("--password=Fa;ke", "--password=[secret]"),
        (
            r#"-H "Authorization: Bearer Fake1""#,
            r#"-H "Authorization: Bearer [secret]""#,
        ),
        (
            "Authorization: Basic Fake1",
            "Authorization: Basic [secret]",
        ),
        ("curl -u anna:Fake1 x", "curl -u [secret] x"),
        ("sort -u list.txt", "sort -u [user]"),
        (
            "ftp://anna:Fa@ke@files.example.invalid/a",
            "ftp://[secret]@files.example.invalid/a",
        ),
        ("anna:Fake1@host", "[secret]@host"),
        (
            "https://example.invalid/a?id=5&sig=Fake1&key=Fake2#x",
            "https://example.invalid/a?id=5&sig=[secret]&key=[secret]",
        ),
        ("--key Fake1", "--key [secret]"),
        ("pass'= --password Fake1", "pass'= [secret] [secret]"),
        (
            r#"ConvertTo-SecureString "Fake1" -AsPlainText"#,
            r#"ConvertTo-SecureString "[secret]" -AsPlainText"#,
        ),
        (
            r#"-Password (ConvertTo-SecureString "Fake1" -Force) -x"#,
            "-Password [secret] -x",
        ),
    ]);
}

#[test]
fn removes_names_and_passwords_known_by_their_place() {
    check(&[
        ("net user anna Fake1 /add", "net user [user] [secret] /add"),
        (
            r"C:\Windows\System32\NET1.EXE USER anna Fake1",
            r"C:\Windows\System32\NET1.EXE USER [user] [secret]",
        ),
        (
            r#"net user "Anna Rossi" "two words" /add & dir x"#,
            r#"net user "[user]" "[secret]" /add & dir x"#,
        ),
        (
            r#"cmd /c "net user anna Fake1""#,
            r#"cmd /c "net user [user] [secret]""#,
        ),
        (
            r"net use Z: \\nas\share Fake1 /user:CORP\anna /persistent:no",
            r"net use Z: \\nas\share [secret] /user:CORP\[user] /persistent:no",
        ),
        (
            r"net use * \\nas\c$ /user:anna Fake1",
            r"net use * \\nas\c$ /user:[user] [secret]",
        ),
        ("x /u:anna /p Fake1", "x /u:[user] /p [secret]"),
        ("tool -u anna -p Fake1", "tool -u [user] -p [secret]"),
        ("tool -P \"two words\"", "tool -P \"[secret]\""),
        (r"runas /user:PC7\anna cmd", r"runas /user:PC7\[user] cmd"),
        ("mysql -u root -pFake1 db", "mysql -u [user] -p[secret] db"),
        ("mysqldump -P3306 -p1234", "mysqldump -P3306 -p[secret]"),
        (
            r"C:\t\PsExec64.exe \\host -pFake1",
            r"C:\t\PsExec64.exe \\host -p[secret]",
        ),
        ("sshpass -pFake1 ssh h", "sshpass -p[secret] ssh h"),
        ("7z a -pFake1 a.7z", "7z a -p[secret] a.7z"),
        ("rar a -hpFake1 a.rar", "rar a -hp[secret] a.rar"),
        (
            "cmdkey /add:h /user:anna /pass:Fake1",
            "cmdkey /add:h /user:[user] /pass:[secret]",
        ),
        (
            "schtasks /create /ru anna /rp Fake1",
            "schtasks /create /ru [user] /rp [secret]",
        ),
        ("wmic /password:Fake1", "wmic /password:[secret]"),
        (
            "sc create s obj= x password= Fake1",
            "sc create s obj= x password= [secret]",
        ),
        ("cargo -p tripwarden", "cargo -p [secret]"),
    ]);
    for input in [
        "docker run -p 8080:80 -p 127.0.0.1:53:53/udp image",
        "ssh -p 443 host",
        r"mkdir -p C:\x\y",
        "mkdir -p ./x/y /p /quiet",
        r"tar -pxf C:\a.tar",
        "net user",
        "net user /domain",
        r"net use Z: \\nas\share /delete",
        "net start spooler",
        r"schtasks /run /ru SYSTEM /tn x",
        r"python -u C:\x\job.py",
    ] {
        assert_eq!(redactor().redact(input), input);
    }
}

#[test]
fn removes_keys_recognised_by_shape() {
    let tail = "FAKEfake00000000FAKE";
    let prefixes = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "AKIA",
        "ASIA",
        "AIza",
        "eyJ",
    ];
    for prefix in prefixes {
        let key = [prefix, tail].concat();
        assert_eq!(redactor().redact(&format!("x {key} y")), "x [secret] y");
    }
    let dashes = "-".repeat(5);
    let begin = [&dashes, "BEGIN RSA PRIVATE", " KEY", &dashes].concat();
    let end = [&dashes, "END RSA PRIVATE", " KEY", &dashes].concat();
    let out = redactor().redact(&format!("a {begin} MIIfake {end} b"));
    assert_eq!(out, "a [secret] b");
    assert_eq!(
        redactor().redact(&format!("a {begin} MIIfake")),
        "a [secret]"
    );
    check(&[
        ("x 0123456789abcdef0123 y", "x [secret] y"),
        ("ab12-cd34-ef56-gh78-ij90", "[secret]"),
        ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "[secret]"),
        (r"C:\t\a8f3k2j9d0s1l4m7n5b6.tmp", r"C:\t\[secret].tmp"),
    ]);
}

#[test]
fn removes_encoded_commands() {
    let value = "SQBFAFgAIABmAGEAawBlAA==";
    for option in [
        "-e",
        "-ec",
        "-en",
        "-enc",
        "-EncodedCommand",
        "/enc",
        "-e^nc",
    ] {
        let out = redactor().redact(&format!("powershell {option} {value}"));
        assert_eq!(out, format!("powershell {option} [encoded]"));
    }
    check(&[
        ("-enc \"SQBFAFgAIABmAGEA\" -x", "-enc \"[encoded]\" -x"),
        ("-enc:SQBFAFgAIABmAGEA", "-enc:[encoded]"),
    ]);
}

#[test]
fn placeholders_may_contain_spaces_and_names() {
    let text = str::to_string;
    let redactor = Redactor::new(
        "user",
        "secret",
        Placeholders {
            user: text("[nome user]"),
            computer: text("[nome del pc]"),
            email: text("[indirizzo email]"),
            address: text("[indirizzo privato]"),
            secret: text("[dato secret]"),
            encoded: text("[testo codificato]"),
        },
    );
    let input = r"C:\Users\x\a user secret --token abc password=10.0.0.1 -enc SQBFAFgAIABmAGEA";
    let once = redactor.redact(input);
    assert_eq!(redactor.redact(&once), once);
}

#[test]
fn shortens_after_redacting() {
    let input = format!("{} --password {}", "a ".repeat(30), "Fake1".repeat(30));
    for max in 0..80 {
        let out = redactor().safe(&input, max);
        assert!(out.chars().count() <= max, "{out}");
        assert!(!out.contains("Fake"), "{out}");
    }
    assert_eq!(
        redactor().safe("a\u{202e}\nb --token x", 100),
        "a\u{fffd} b --token [secret]"
    );
}

#[test]
fn long_hostile_texts_do_not_take_quadratic_time() {
    let pieces = [
        r"\users\",
        "password=",
        "pass",
        "password=\"\\",
        "token ((",
        "sk-",
        "-----begin ",
        "a@",
        "a:b@",
        "://",
        "abuse.ch/",
        "://abuse.ch/exports/",
        "fd00:",
        "10.0.0.",
        "-e ",
        "-enc \"",
        "mario ",
        "net user ",
        "mysql -pa ",
        "-p ",
        "\" ",
        "^",
    ];
    let redactor = redactor();
    for piece in pieces {
        let input = piece.repeat(250_000 / piece.len());
        let start = Instant::now();
        redactor.safe(&input, 500);
        let elapsed = start.elapsed();
        // Far above linear time on a slow machine, far below quadratic time.
        assert!(elapsed.as_secs() < 20, "{piece:?}: {elapsed:?}");
    }
}

#[test]
fn random_text_never_panics_nor_shows_planted_secrets() {
    let parts = [
        " ",
        " ",
        "\n",
        "a",
        "Z",
        "1",
        "é",
        "İ",
        "ß",
        "🙂",
        "\"",
        "'",
        "^",
        "`",
        "\\",
        "/",
        ":",
        ";",
        "=",
        "-",
        "&",
        "?",
        "@",
        ".",
        "(",
        ")",
        "%",
        "[",
        "]",
        "\0",
        "\u{202e}",
        "\u{200b}",
        "\u{e0041}",
        "users",
        "pass",
        "-e",
        "mario",
        "10.",
        "fe80::",
        "://",
        "[secret]",
        "[user]",
    ];
    let plants = [
        (" --password ", "Zq9Fake", " "),
        (" token=", "Zq9Fake", " "),
        (" & net user bob ", "Zq9Fake", " "),
        (" & mysql -p", "Zq9Fake", " "),
        (" ", "Zq9FakeZq9FakeZq9Fake1", " "),
        (" ", "192.168.77.88", " "),
        (" ", "who@example.invalid", " "),
        (r" C:\Users\", "Zq9Person", r"\ "),
    ];
    // xorshift, so that a failure can be repeated.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let redactor = redactor();
    for _ in 0..20_000 {
        let mut noise = || -> String { (0..next(12)).map(|_| parts[next(parts.len())]).collect() };
        let (before, after) = (noise(), noise());
        let both = format!("{before}{after}");
        let once = redactor.redact(&both);
        redactor.redact(&once);

        let (lead, secret, tail) = plants[next(plants.len())];
        // Text before the plant may open a quote or a name that swallows it
        // whole, but must not leave the secret readable.
        let input = format!("{before}{lead}{secret}{tail}{after}");
        let out = redactor.safe(&input, 1000);
        assert!(!out.contains(secret), "{input:?} -> {out:?}");
        assert_eq!(redactor.safe(&out, 1000), out, "twice: {input:?}");
        assert!(
            out.chars().all(|c| !c.is_control() && !is_invisible(c)),
            "{input:?} -> {out:?}"
        );
    }
}

#[test]
fn a_path_keeps_random_names_but_not_personal_data() {
    let cases = [
        (
            r"C:\Users\mario\a8f3k2l9d0s8a7f6d5s4.exe",
            r"C:\Users\[user]\a8f3k2l9d0s8a7f6d5s4.exe",
        ),
        (
            r"\\DESKTOP-AB12CD3\share\mario.txt",
            r"\\[pc]\share\[user].txt",
        ),
        (r"\\192.168.1.5\x\a@b.invalid.exe", r"\\[address]\x\[email]"),
        (r"C:\x\ghp_abcdef123456.txt", r"C:\x\[secret]"),
    ];
    for (input, expected) in cases {
        assert_eq!(redactor().safe_path(input, 260), expected, "{input:?}");
    }
}

#[test]
fn reads_the_password_options_of_common_programs() {
    // Every `Fake1` and every number after a password option must go.
    let secrets = [
        "curl -u a:Fake1 https://example.invalid",
        "curl -ua:Fake1 x",
        "curl -sSu a:Fake1 x",
        "curl --user=a:Fake1 x",
        "curl --user a:Fake1 x",
        "curl -U a:Fake1 -x proxy.invalid x",
        "curl --proxy-user a:Fake1 x",
        "curl -b session=Fake1 x",
        "curl --cookie \"a=Fake1; b=Fake1\" x",
        "curl -H \"Cookie: a=Fake1; b=Fake1\" x",
        "curl -H \"Authorization: Digest Fake1\" x",
        "curl -E cert.pem:Fake1 x",
        "curl --oauth2-bearer Fake1 x",
        r#""C:\Program Files\curl\CURL.EXE" -u a:Fake1 x"#,
        "cmd /c curl -u a:Fake1 x",
        "cmd /ccurl -u a:Fake1 x",
        "curl.exe. -u a:Fake1 x",
        "wget --password Fake1 x",
        "wget --http-password=Fake1 x",
        "tool -u a:Fake1",
        "sshpass -p 1234 ssh h",
        "sshpass -p1234 ssh h",
        r#"cmd /c "sshpass -p 1234 ssh h""#,
        "mysql -pFake1 db",
        "mariadb -p1234 db",
        "mysqldump.exe -p1234 db",
        "redis-cli -a 1234 ping",
        "redis-cli -h db.invalid --pass 1234",
        "net user anna 1234",
        "net user anna -Fake1 /add",
        "plink -pw 1234 h",
        "pscp -pw 1234 a h:b",
        "psftp -pw 1234 h",
        "psexec \\\\host -p 1234 cmd",
        "7z a -p1234 a.7z",
        "rar a -p1234 a.rar",
        "zip -P 1234 a.zip f",
        "schtasks /create /s host /u anna /p 1234",
        "schtasks /create /ru anna /rp 1234",
        "schtasks /create /ru anna /rp -Fake1",
        "tasklist /s host /u anna /p 1234",
        "cmdkey /add:h /user:anna /pass:1234",
        "cmdkey /add:h /user:anna /pass 1234",
        "docker login -u anna -p 1234 registry.invalid",
        "az login -u a@b.invalid -p 1234",
        "sqlcmd -S db -U anna -P 1234",
        "certutil -p 1234 -importpfx a.pfx",
        "ssh-keygen -N 1234 -f k",
        "unknown-tool -p 1234",
    ];
    for input in secrets {
        let out = redactor().redact(input);
        assert!(
            !out.contains("Fake1") && !out.contains("1234"),
            "{input:?} -> {out:?}"
        );
        assert_eq!(redactor().redact(&out), out, "twice: {input:?}");
    }
    // Ports of programs that take no password there, and ordinary values.
    for input in [
        "ssh -p 8080 host",
        "docker run -p 8080:80 image",
        "psql -h db.invalid -p 5432",
        "redis-cli -p 6379 ping",
        "plink -P 2222 h",
        "scp -P 2222 a h:b",
        "mysql -P 3306",
        "curl -o a.txt -s https://example.invalid",
        r"sort -o C:\a C:\b",
    ] {
        assert_eq!(redactor().redact(input), input);
    }
}

#[test]
fn hides_the_keys_carried_in_a_web_address() {
    // Made up: the service puts the user's key in the path.
    let cases = [
        (
            "curl https://mb-api.abuse.ch/v2/files/exports/abc/sha256_full.txt.zip",
            "curl https://mb-api.abuse.ch/v2/files/exports/[secret]/sha256_full.txt.zip",
        ),
        (
            "MB-API.ABUSE.CH:443/V2/Files/Exports/OnlyLetters/x.zip",
            "MB-API.ABUSE.CH:443/V2/Files/Exports/[secret]/x.zip",
        ),
        (
            "iwr 'https://mb-api.abuse.ch/v2/files/exports/abc123/sha256_full.txt.zip' -o a",
            "iwr 'https://mb-api.abuse.ch/v2/files/exports/[secret]/sha256_full.txt.zip' -o a",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(redactor().safe(input, 500), expected, "{input:?}");
        assert_eq!(redactor().safe_path(input, 500), expected, "{input:?}");
    }
    // In a command the whole long run goes; in a name or a path only the part.
    let random = "https://files.example.invalid/dl/0a1b2c3d4e5f6a7b8c9d0e1f/a.zip";
    assert_eq!(
        redactor().safe_path(random, 500),
        "https://files.example.invalid/dl/[secret]/a.zip"
    );
    assert!(!redactor().safe(random, 500).contains("0a1b2c3d"));
    for input in [
        "https://example.invalid/downloads/setup-tool-windows-x64-2024/a.zip",
        "https://bazaar.abuse.ch/export/",
    ] {
        assert_eq!(redactor().safe_path(input, 500), input);
    }
}

#[test]
fn only_the_start_of_an_enormous_text_is_read() {
    let out = redactor().safe(&format!("tool {}end-marker", "a ".repeat(40_000)), 1000);
    assert!(
        out.starts_with("tool a a") && out.ends_with(" […]"),
        "{out}"
    );
    assert!(out.chars().count() <= 1000);

    let started = Instant::now();
    for piece in ["password=", "pass ", "token (", "\\users\\", "://a@"] {
        redactor().safe(&piece.repeat(4_000_000 / piece.len()), 500);
    }
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
}

#[test]
fn the_cut_of_an_enormous_text_shows_no_part_of_a_secret() {
    // What comes first is one long secret, so that the result is short enough
    // to reach the cut, which falls after `shown` characters of `end`.
    let cases = [
        (" sk-abcdefghijklmnopqrstuvwx", 6),
        (" --password \"abcd efgh\"", 17),
        (" tool -p 'abcd efgh'", 15),
        (" net user anna abcdefgh", 19),
        (r" C:\Users\abcd\x", 13),
    ];
    for (end, shown) in cases {
        let start = "--token=";
        let filler = "z".repeat(INPUT_CHARS - start.len() - shown);
        let out = redactor().safe(&format!("{start}{filler}{end}"), 1000);
        assert!(out.starts_with("--token=[secret]"), "{out}");
        assert!(!out.contains("abc") && !out.contains("sk-"), "{end}: {out}");
    }
}

#[test]
fn a_name_of_a_secret_hides_the_value_after_it() {
    for input in [
        "aws configure set aws_secret_access_key S3cretX",
        "setx API_KEY S3cretX",
        "setx GITHUB_TOKEN S3cretX /M",
        r"reg add HKCU\Environment /v API_KEY /t REG_SZ /d S3cretX",
        r"reg add HKCU\x /d S3cretX /v password",
        "[Environment]::SetEnvironmentVariable('API_KEY','S3cretX')",
        "git config --global x.token S3cretX",
        "npm config set //r.invalid/:_authToken S3cretX",
        "set-thing MY_KEY S3cretX",
        "gh secret set NAME --body S3cretX",
        "gh secret set NAME -b S3cretX",
        "openssl enc -aes-256-cbc -k S3cretX -in a",
        "openssl enc -aes-256-cbc -K 53637265745833 -iv 00 -in a",
    ] {
        let out = redactor().redact(input);
        assert!(
            !out.contains("S3cretX") && !out.contains("53637265745833"),
            "{input:?} -> {out:?}"
        );
        assert_eq!(redactor().redact(&out), out, "twice: {input:?}");
    }
    for input in [
        "the key point is here",
        "a token ring network",
        "the token. Then more",
        "monkey.exe runs fine",
        r"type C:\x\server.key other",
        r"reg add HKCU\x /v Colour /t REG_SZ /d blue",
        "gh pr create --body text",
    ] {
        assert_eq!(redactor().redact(input), input);
    }
}
