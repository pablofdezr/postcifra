//! The command, run as a person would.

use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_postcifra"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let out = run(dir, args);
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {error}");
    String::from_utf8(out.stdout).unwrap()
}

fn fails(dir: &Path, args: &[&str]) -> String {
    let out = run(dir, args);
    assert!(!out.status.success(), "{args:?} should fail");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn a_whole_day_of_use() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pass"), "correct horse\n").unwrap();
    fs::write(dir.join("wrong"), "battery staple\n").unwrap();
    fs::write(dir.join("plan.txt"), "a las nueve").unwrap();

    ok(dir, &["keygen", "ana", "--passphrase-file", "pass"]);
    ok(dir, &["keygen", "luis", "--no-passphrase"]);
    assert!(fails(dir, &["keygen", "luis", "--no-passphrase", "--force"]).contains("exists"));

    ok(
        dir,
        &["encrypt", "plan.txt", "-t", "ana.pub", "-t", "luis.pub"],
    );
    assert!(ok(dir, &["inspect", "plan.txt.postcifra"]).contains("2 recipient"));
    assert!(fails(dir, &["encrypt", "plan.txt", "-t", "ana.pub"]).contains("exists"));

    let sealed = "plan.txt.postcifra";
    ok(
        dir,
        &["decrypt", sealed, "-i", "luis.identity", "-o", "luis.txt"],
    );
    assert_eq!(
        fs::read_to_string(dir.join("luis.txt")).unwrap(),
        "a las nueve"
    );
    let by_ana = |pass, out| {
        [
            "decrypt",
            sealed,
            "-i",
            "ana.identity",
            "--passphrase-file",
            pass,
            "-o",
            out,
        ]
    };
    ok(dir, &by_ana("pass", "ana.txt"));
    assert_eq!(
        fs::read_to_string(dir.join("ana.txt")).unwrap(),
        "a las nueve"
    );
    assert!(fails(dir, &by_ana("wrong", "no.txt")).contains("does not open"));
    assert!(fails(dir, &["decrypt", sealed, "-o", "no.txt"]).contains("--identity"));

    // Nothing is left behind when the file has been cut, not even a piece of it.
    let bytes = fs::read(dir.join(sealed)).unwrap();
    fs::write(dir.join("cut.postcifra"), &bytes[..bytes.len() - 1]).unwrap();
    fails(dir, &["decrypt", "cut.postcifra", "-i", "luis.identity"]);
    assert!(!dir.join("cut").exists() && !dir.join("no.txt").exists());
    let strays = fs::read_dir(dir).unwrap().filter(|f| {
        f.as_ref()
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp")
    });
    assert_eq!(strays.count(), 0);

    ok(dir, &["sign", "plan.txt", "-i", "luis.identity"]);
    let said = ok(dir, &["verify", "plan.txt", "-k", "luis.pub"]);
    assert!(said.contains(ok(dir, &["fingerprint", "luis.pub"]).trim()));
    assert!(fails(dir, &["verify", "plan.txt", "-k", "ana.pub"]).contains("NOT valid"));
    fs::write(dir.join("plan.txt"), "a las diez").unwrap();
    assert!(fails(dir, &["verify", "plan.txt", "-k", "luis.pub"]).contains("NOT valid"));

    ok(
        dir,
        &[
            "encrypt",
            "plan.txt",
            "-p",
            "--passphrase-file",
            "pass",
            "-o",
            "p.postcifra",
        ],
    );
    assert_eq!(
        ok(
            dir,
            &[
                "decrypt",
                "p.postcifra",
                "--passphrase-file",
                "pass",
                "-o",
                "-"
            ]
        ),
        "a las diez"
    );
}

#[cfg(unix)]
#[test]
fn the_identity_is_readable_only_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    ok(tmp.path(), &["keygen", "k", "--no-passphrase"]);
    let mode = |f: &str| {
        fs::metadata(tmp.path().join(f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!((mode("k.identity"), mode("k.pub")), (0o600, 0o644));
}
