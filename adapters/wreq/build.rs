use std::fs;
use std::path::Path;

fn parse_lock_wreq_version(lock_content: &str) -> Option<String> {
    let mut in_wreq = false;
    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            in_wreq = false;
            continue;
        }
        if line == r#"name = "wreq""# {
            in_wreq = true;
            continue;
        }
        if in_wreq {
            if let Some(rest) = line.strip_prefix("version = ") {
                let ver = rest.trim().trim_matches('"').trim();
                if !ver.is_empty() {
                    return Some(ver.to_string());
                }
            }
        }
    }
    None
}

fn parse_toml_wreq_version(toml_content: &str) -> Option<String> {
    for raw_line in toml_content.lines() {
        let line = raw_line.trim();
        if !line.starts_with("wreq") {
            continue;
        }
        let rest = line.strip_prefix("wreq")?.trim_start();
        if !rest.starts_with('=') {
            continue;
        }
        if let Some(idx) = rest.find("version") {
            let after = &rest[idx + "version".len()..];
            if let Some(eq_idx) = after.find('=') {
                let val_part = after[eq_idx + 1..].trim_start();
                if let Some(quoted) = val_part.strip_prefix('"') {
                    if let Some(end) = quoted.find('"') {
                        let ver = quoted[..end].trim().trim_start_matches('=');
                        if !ver.is_empty() {
                            return Some(ver.to_string());
                        }
                    }
                }
            }
        } else if let Some(val_part) = rest.strip_prefix('=').map(str::trim_start) {
            if let Some(quoted) = val_part.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    let ver = quoted[..end].trim().trim_start_matches('=');
                    if !ver.is_empty() {
                        return Some(ver.to_string());
                    }
                }
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let version = fs::read_to_string(Path::new("Cargo.lock"))
        .ok()
        .and_then(|c| parse_lock_wreq_version(&c))
        .or_else(|| {
            fs::read_to_string(Path::new("Cargo.toml"))
                .ok()
                .and_then(|c| parse_toml_wreq_version(&c))
        })
        .expect("failed to resolve pinned wreq version from Cargo.lock or Cargo.toml");

    println!("cargo:rustc-env=WREQ_TOOL_VERSION={version}");
}
