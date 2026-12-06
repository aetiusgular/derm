//! The real macOS `derm agents` host (integration B3-R2), on temp folders.

use super::*;
use crate::agents::macos::cli::Host;
use std::os::unix::fs::PermissionsExt;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir() -> Dir {
    let d = std::env::temp_dir().join(format!("derm-machost-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}
fn me() -> u32 {
    derm_core::platform::effective_user()
}
fn host(d: &Dir) -> MacHost {
    MacHost {
        registry: d.0.join("agents.json"),
        registry_root: d.0.clone(),
        registry_owner: me(),
        settings: d.0.join("settings.json"),
        lib: d.0.join("lib"),
        lib_root: d.0.clone(),
        lib_owner: me(),
        plans: d.0.join("plans"),
    }
}

#[test]
fn b3r2_accounts_are_the_macos_registrys_and_none_when_it_is_not_there() {
    let d = dir();
    let mut h = host(&d);
    assert_eq!(h.accounts(), Ok(vec![]));
    std::fs::write(
        &h.registry,
        r#"{"version":1,"group":"derm-agents","gid":601,"accounts":[
        {"name":"derm-max","uid":601,"subscription":"Claude Max","home":"/private/var/lib/derm/agents/max"}]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&h.registry, std::fs::Permissions::from_mode(0o644)).unwrap();
    let a = h.accounts().unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].slug, "max");
    assert_eq!(a[0].home, "/private/var/lib/derm/agents/max");
    // A Linux file (no gid) is refused on macOS.
    std::fs::write(
        &h.registry,
        r#"{"version":1,"group":"derm-agents","accounts":[]}"#,
    )
    .unwrap();
    assert!(h.accounts().is_err());
    // Writable by others: refused.
    std::fs::set_permissions(&h.registry, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(h.accounts().is_err());
}

#[test]
fn b3r2_a_harness_is_a_root_copy_under_the_lib_folder_or_the_install_line() {
    let d = dir();
    let h = host(&d);
    std::fs::create_dir_all(d.0.join("lib/bin")).unwrap();
    for f in ["lib", "lib/bin"] {
        std::fs::set_permissions(d.0.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let p = d.0.join("lib/bin/claude");
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(h.harness_path("claude"), Ok(p.display().to_string()));
    let why = h.harness_path("codex").unwrap_err();
    assert!(why.contains("codex") && why.contains("install"), "{why}");
    for bad in ["../claude", "", "a/b", ".claude"] {
        assert!(h.harness_path(bad).is_err(), "{bad}");
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(h.harness_path("claude").is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert!(h.harness_path("claude").is_err());
}

#[test]
fn b3r2_the_plan_is_a_new_0600_file_of_the_persons_and_is_removed() {
    let d = dir();
    let mut h = host(&d);
    let env = vec![("HTTPS_PROXY".to_string(), "http://127.0.0.1:9".to_string())];
    let p = h.write_plan(&env).unwrap();
    let meta = std::fs::symlink_metadata(&p).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let dmeta = std::fs::symlink_metadata(&h.plans).unwrap();
    assert_eq!(dmeta.permissions().mode() & 0o777, 0o700);
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(
        crate::run::user::macos::launch::decode_plan(&text),
        Ok(env.clone())
    );
    let q = h.write_plan(&env).unwrap();
    assert_ne!(p, q);
    // Only its own files are removed.
    let other = d.0.join("keep");
    std::fs::write(&other, "x").unwrap();
    h.remove_plan(&other.display().to_string());
    assert!(other.exists());
    h.remove_plan(&p);
    assert!(!Path::new(&p).exists());
    // A plans folder others can enter is refused.
    std::fs::set_permissions(&h.plans, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(h.write_plan(&env).is_err());
}

#[test]
fn b3r2_run_passes_no_environment_and_gives_the_exit() {
    let d = dir();
    let mut h = host(&d);
    let argv: Vec<String> = [
        "/bin/sh",
        "-c",
        "[ -z \"$HOME$USER$LOGNAME$CARGO\" ] && exit 7; exit 1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(h.run(&argv, false), Ok(Some(7)));
    assert!(h.run(&[], false).is_err());
}

#[test]
fn b3r2_install_does_not_run_and_names_the_installer_line() {
    let d = dir();
    let mut h = host(&d);
    let why = h.install("max", "Claude Max").unwrap_err();
    assert!(why.contains("install.sh --account max"), "{why}");
    // B3-R4: with the label.
    assert!(
        why.contains("install.sh --account max --subscription 'Claude Max'"),
        "{why}"
    );
}

/// Fix 1a (review 1 M1): the line `install` names is never relative to the
/// current folder.
#[test]
fn fix1a_the_install_line_names_no_script_relative_to_the_current_folder() {
    let d = dir();
    let mut h = host(&d);
    let why = h.install("work", "Max").unwrap_err();
    assert_eq!(
        crate::agents::macos::install::relative_root_commands(&why),
        Vec::<String>::new(),
        "{why}"
    );
    assert!(
        why.contains("sudo <derm's macOS installer folder>/install.sh --account work"),
        "{why}"
    );
}
