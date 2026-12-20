use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_files_with_exts(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                "target" | ".git" | ".cargo"
            ) {
                continue;
            }
            collect_files_with_exts(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if exts.iter().any(|allowed| ext.eq_ignore_ascii_case(allowed)) {
                out.push(path);
            }
        }
    }
}

fn contains_standalone_hex_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel_idx) = haystack[start..].find(token) {
        let idx = start + rel_idx;
        let end = idx + token.len();
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let next_ok =
            end == bytes.len() || (!bytes[end].is_ascii_hexdigit() && bytes[end] != b'_');
        if prev_ok && next_ok {
            return true;
        }
        start = end;
    }
    false
}

fn contains_us_usage_6(haystack: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let p1 = ["us", "usage=6"].concat();
    let p2 = ["us", "usage==6"].concat();
    let p3 = ["us_", "usage=6"].concat();
    let p4 = ["us_", "usage==6"].concat();
    for pat in [&p1, &p2, &p3, &p4] {
        let mut start = 0;
        while let Some(rel) = compact[start..].find(pat.as_str()) {
            let end = start + rel + pat.len();
            let next_char = compact.as_bytes().get(end).copied();
            if next_char.map_or(true, |b| !b.is_ascii_digit()) {
                return true;
            }
            start = end;
        }
    }
    false
}

#[test]
fn cargo_toml_has_version_0_5_0_and_empty_dependencies() {
    let cargo_toml_path = repo_root().join("Cargo.toml");
    let content = fs::read_to_string(&cargo_toml_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", cargo_toml_path.display(), e));

    let mut in_package = false;
    let mut found_version_0_5_0 = false;
    let mut current_section = String::new();
    let mut saw_dependencies_section = false;
    let mut dep_entries: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line[1..line.len() - 1].trim().to_string();
            in_package = current_section == "package";
            if current_section == "dependencies" {
                saw_dependencies_section = true;
            }
            continue;
        }

        if in_package {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "version" {
                    let v_clean = v.trim().trim_matches('"');
                    if v_clean == "0.5.0" {
                        found_version_0_5_0 = true;
                    }
                }
            }
        }

        if current_section == "dependencies"
            || current_section == "dev-dependencies"
            || current_section == "build-dependencies"
            || current_section.ends_with(".dependencies")
        {
            dep_entries.push(format!("[{}] {}", current_section, line));
        }
    }

    assert!(
        found_version_0_5_0,
        "Cargo.toml [package] must specify version = \"0.5.0\""
    );
    assert!(
        saw_dependencies_section,
        "Cargo.toml must explicitly declare an empty [dependencies] section"
    );
    assert!(
        dep_entries.is_empty(),
        "Cargo.toml must have zero external dependencies, found: {:?}",
        dep_entries
    );
}

#[test]
fn repo_contains_zero_keyboard_logging_apis() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_files_with_exts(&root, &["rs", "toml", "md"], &mut files);
    assert!(
        !files.is_empty(),
        "expected source/doc files under {}",
        root.display()
    );

    let forbidden_literals = [
        ["WH_", "KEYBOARD"].concat(),
        ["WH_", "KEYBOARD_LL"].concat(),
        ["WM_", "KEYDOWN"].concat(),
        ["WM_", "KEYUP"].concat(),
        ["WM_", "SYSKEYDOWN"].concat(),
        ["GetAsync", "KeyState"].concat(),
        ["Get", "KeyState"].concat(),
    ];
    let hex_kbd_usage = ["0x", "06"].concat();

    for path in files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
        for lit in &forbidden_literals {
            assert!(
                !content.contains(lit.as_str()),
                "forbidden keyboard-logging API `{}` found in {}",
                lit,
                path.display()
            );
        }
        assert!(
            !contains_standalone_hex_token(&content, &hex_kbd_usage),
            "forbidden keyboard RawInput usage `{}` found in {}",
            hex_kbd_usage,
            path.display()
        );
        assert!(
            !contains_us_usage_6(&content),
            "forbidden keyboard RawInput usage id (6) found in {}",
            path.display()
        );
    }
}

#[test]
fn repo_contains_zero_personal_paths_or_usernames() {
    let root = repo_root();
    let mut files = Vec::new();

    for rel in ["Cargo.toml", ".gitignore", "README.md"] {
        let p = root.join(rel);
        if p.exists() {
            files.push(p);
        }
    }
    collect_files_with_exts(&root.join("src"), &["rs", "toml", "md"], &mut files);
    collect_files_with_exts(&root.join("tests"), &["rs", "toml", "md"], &mut files);
    collect_files_with_exts(&root.join("docs"), &["rs", "toml", "md"], &mut files);

    let forbidden_patterns = [
        ["to", "mas"].concat(),
        ["c:", "\\", "users", "\\"].concat(),
        [".gem", "ini"].concat(),
        ["anti", "gravity"].concat(),
    ];

    for path in files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
        let lower = content.to_ascii_lowercase();
        for pat in &forbidden_patterns {
            assert!(
                !lower.contains(pat.as_str()),
                "personal path/username `{}` leaked in {}",
                pat,
                path.display()
            );
        }
    }
}

#[test]
fn gitignore_ignores_dot_cargo_and_config_toml_is_untracked() {
    let root = repo_root();
    let gitignore_path = root.join(".gitignore");
    let gitignore = fs::read_to_string(&gitignore_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", gitignore_path.display(), e));

    let ignores_cargo = gitignore.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "/.cargo/" || trimmed == ".cargo/" || trimmed == "/.cargo" || trimmed == ".cargo"
    });
    assert!(
        ignores_cargo,
        ".gitignore must ignore /.cargo/:\n{}",
        gitignore
    );

    if root.join(".git").exists() {
        match Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["ls-files", ".cargo/config.toml"])
            .output()
        {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "git ls-files failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let tracked = String::from_utf8_lossy(&out.stdout);
                assert!(
                    tracked.trim().is_empty(),
                    ".cargo/config.toml must NOT be tracked in git, found: {}",
                    tracked
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // git CLI not installed in this environment; .gitignore check already passed
            }
            Err(err) => panic!("failed to invoke git: {}", err),
        }
    }
}

#[test]
fn compiled_binary_self_test_passes_and_writes_clean_report() {
    let bin_path = option_env!("CARGO_BIN_EXE_idle-guardian")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_idle-guardian").map(PathBuf::from));

    let Some(exe) = bin_path else {
        // Cargo did not expose CARGO_BIN_EXE_idle-guardian in this invocation.
        return;
    };
    assert!(
        exe.exists(),
        "CARGO_BIN_EXE_idle-guardian path does not exist: {}",
        exe.display()
    );

    let report_path = std::env::temp_dir().join(format!(
        "idle_guardian_acceptance_selftest_{}.txt",
        std::process::id()
    ));
    let _ = fs::remove_file(&report_path);

    let output = Command::new(&exe)
        .arg("--self-test")
        .arg(&report_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} --self-test: {}", exe.display(), e));

    let report = fs::read_to_string(&report_path).unwrap_or_default();
    let _ = fs::remove_file(&report_path);

    assert!(
        output.status.success(),
        "--self-test exited with {:?}; report:\n{}",
        output.status.code(),
        report
    );
    assert!(
        report.contains("SELF_TEST_RESULT: PASS"),
        "expected SELF_TEST_RESULT: PASS in report:\n{}",
        report
    );
    assert!(
        report.contains("sysmon_alive: true") && report.contains("inputmon_alive: true"),
        "expected live monitors in report:\n{}",
        report
    );
    assert!(
        report.contains("sysmon_joined: true") && report.contains("inputmon_joined: true"),
        "expected clean thread shutdown in report:\n{}",
        report
    );
}
