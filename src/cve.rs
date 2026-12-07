//! Second opinion for advisory groups without a fixed version.
//!
//! The Arch tracker is not always updated when upstream releases a fix, which
//! leaves a group "Vulnerable" for every later version. For those groups only,
//! the CVE records are consulted. A group is cleared when every one of its CVEs
//! states an upstream version range and the installed version is past it.
//! Anything missing or ambiguous keeps the warning.

use crate::feed::{Avg, FetchPolicy};
use crate::util::{cache_dir, now_secs, write_atomic};
use crate::vercmp::vercmp;
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

/// Cached records are fetched again after this long, as ranges get corrected.
const MAX_AGE_SECS: u64 = 7 * 24 * 3600;

/// Arch package names that differ from the name used in CVE records.
const ALIASES: &[(&str, &str)] = &[("pam", "linux-pam")];

#[derive(Debug, Default, Deserialize)]
struct Record {
    #[serde(default)]
    containers: Containers,
}

/// Only the CNA container: ADP entries describe third party products.
#[derive(Debug, Default, Deserialize)]
struct Containers {
    #[serde(default)]
    cna: Cna,
}

#[derive(Debug, Default, Deserialize)]
struct Cna {
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    vendor: Option<String>,
    product: Option<String>,
    package_name: Option<String>,
    default_status: Option<String>,
    #[serde(default)]
    versions: Vec<Range>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Range {
    version: Option<String>,
    status: Option<String>,
    version_type: Option<String>,
    less_than: Option<String>,
    less_than_or_equal: Option<String>,
    /// Status changes inside a range; not interpreted.
    changes: Option<serde_json::Value>,
}

/// `[epoch:]pkgver[-pkgrel]` -> `pkgver`.
fn upstream_version(installed: &str) -> &str {
    let v = installed.split_once(':').map_or(installed, |(_, v)| v);
    v.rsplit_once('-').map_or(v, |(v, _)| v)
}

/// A release number such as `2.14.5` or `262`, not e.g. a commit hash.
fn is_plain_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        && (v.contains('.') || v.chars().all(|c| c.is_ascii_digit()))
}

/// Does this entry describe the upstream project (not a distribution's package)?
fn is_upstream_entry(a: &Affected, package: &str) -> bool {
    if a.vendor.as_deref().is_some_and(|v| v.starts_with("Red Hat")) {
        return false;
    }
    if a.versions.iter().any(|r| r.version_type.as_deref() == Some("rpm")) {
        return false;
    }
    let alias = ALIASES.iter().find(|(arch, _)| *arch == package).map(|(_, cve)| *cve);
    [a.package_name.as_deref(), a.product.as_deref()]
        .into_iter()
        .flatten()
        .any(|n| n.eq_ignore_ascii_case(package) || alias.is_some_and(|al| n.eq_ignore_ascii_case(al)))
}

/// Is `version` past every affected range of this entry?
fn entry_clears(a: &Affected, version: &str) -> bool {
    if a.default_status.as_deref() != Some("unaffected") {
        return false;
    }
    let mut bounded = false;
    for r in &a.versions {
        match r.status.as_deref() {
            Some("unaffected") => continue,
            Some("affected") => {}
            _ => return false,
        }
        if r.changes.is_some() || r.version.is_none() || r.version_type.as_deref() == Some("git") {
            return false;
        }
        let past = match (r.less_than.as_deref(), r.less_than_or_equal.as_deref()) {
            (Some(end), None) if is_plain_version(end) => vercmp(version, end) != Ordering::Less,
            (None, Some(end)) if is_plain_version(end) => vercmp(version, end) == Ordering::Greater,
            _ => false,
        };
        if !past {
            return false;
        }
        bounded = true;
    }
    bounded
}

/// Does the record say that `installed` of `package` is not affected?
fn record_clears(record: &Record, package: &str, installed: &str) -> bool {
    let version = upstream_version(installed);
    if !is_plain_version(version) {
        return false;
    }
    let mut entries = record.containers.cna.affected.iter().filter(|a| is_upstream_entry(a, package)).peekable();
    entries.peek().is_some() && entries.all(|a| entry_clears(a, version))
}

/// Safe to put into a URL or file name.
fn is_cve_id(id: &str) -> bool {
    id.starts_with("CVE-") && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Loads CVE records from a URL template (cached) or a local directory.
pub struct CveDb {
    source: String,
    policy: FetchPolicy,
    /// Set after a connection error so one outage costs only one timeout.
    unreachable: Cell<bool>,
    memo: RefCell<HashMap<String, Option<std::rc::Rc<Record>>>>,
}

impl CveDb {
    /// `source` is a URL containing `{id}`, a directory, or empty (disabled).
    pub fn new(source: &str, policy: FetchPolicy) -> CveDb {
        CveDb {
            source: source.trim().to_string(),
            policy,
            unreachable: Cell::new(false),
            memo: RefCell::default(),
        }
    }

    /// True only if every CVE of the group clears the installed version.
    pub fn clears(&self, avg: &Avg, package: &str, installed: &str) -> bool {
        !self.source.is_empty()
            && !avg.issues.is_empty()
            && avg
                .issues
                .iter()
                .all(|id| self.record(id).is_some_and(|r| record_clears(&r, package, installed)))
    }

    fn record(&self, id: &str) -> Option<std::rc::Rc<Record>> {
        if !is_cve_id(id) {
            return None;
        }
        if let Some(r) = self.memo.borrow().get(id) {
            return r.clone();
        }
        let record = self
            .read(id)
            .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
            .map(std::rc::Rc::new);
        self.memo.borrow_mut().insert(id.to_string(), record.clone());
        record
    }

    fn read(&self, id: &str) -> Option<Vec<u8>> {
        if !self.source.starts_with("https://") && !self.source.starts_with("http://") {
            return std::fs::read(PathBuf::from(&self.source).join(format!("{id}.json"))).ok();
        }
        let path = cache_dir().join("cve").join(format!("{id}.json"));
        let age = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| now_secs().saturating_sub(d.as_secs()));
        let fresh = match (self.policy, age) {
            (_, None) => false,
            (FetchPolicy::Offline, Some(_)) => true,
            (FetchPolicy::MaxAge(_), Some(age)) => age < MAX_AGE_SECS,
        };
        if !fresh && !self.unreachable.get() {
            if let Some(body) = self.fetch(id) {
                let _ = write_atomic(&path, &body);
                return Some(body);
            }
        }
        std::fs::read(path).ok()
    }

    fn fetch(&self, id: &str) -> Option<Vec<u8>> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .user_agent(concat!("gengar/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        match agent.get(self.source.replace("{id}", id)).call() {
            Ok(mut resp) => {
                let body = resp.body_mut().with_config().limit(8 * 1024 * 1024).read_to_vec().ok()?;
                // Never replace a good cache with garbage.
                serde_json::from_slice::<Record>(&body).ok().map(|_| body)
            }
            // The server answered, e.g. 404 for a reserved ID.
            Err(ureq::Error::StatusCode(_)) => None,
            Err(e) => {
                eprintln!("gengar: cannot reach the CVE database: {e}");
                self.unreachable.set(true);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cve");

    fn avg(cves: &[&str]) -> Avg {
        Avg {
            name: "AVG-1".into(),
            packages: vec![],
            status: "Vulnerable".into(),
            severity: "High".into(),
            kind: String::new(),
            fixed: None,
            issues: cves.iter().map(|s| s.to_string()).collect(),
            advisories: vec![],
        }
    }

    fn record(affected: &str) -> Record {
        serde_json::from_str(&format!(r#"{{"containers":{{"cna":{{"affected":[{affected}]}}}}}}"#)).unwrap()
    }

    #[test]
    fn real_records() {
        let db = CveDb::new(DIR, FetchPolicy::Offline);
        let pam = avg(&["CVE-2025-6020"]);
        assert!(db.clears(&pam, "pam", "1.7.3-1"));
        assert!(db.clears(&pam, "pam", "1.7.1-1"));
        assert!(!db.clears(&pam, "pam", "1.7.0-2"));
        assert!(!db.clears(&pam, "pam", "1.7.0-3"), "a rebuild is not a fix");
        let xml = avg(&["CVE-2025-49795"]);
        assert!(db.clears(&xml, "libxml2", "2.15.4-1.1"));
        assert!(!db.clears(&xml, "libxml2", "2.14.4-1"));
    }

    #[test]
    fn keeps_warning_without_proof() {
        let db = CveDb::new(DIR, FetchPolicy::Offline);
        assert!(!db.clears(&avg(&["CVE-2025-6020", "CVE-1999-0000"]), "pam", "1.7.3-1"));
        assert!(!db.clears(&avg(&[]), "pam", "1.7.3-1"));
        assert!(!db.clears(&avg(&["CVE-2025-6020"]), "otherpkg", "9.0-1"));
        assert!(!CveDb::new("", FetchPolicy::Offline).clears(&avg(&["CVE-2025-6020"]), "pam", "1.7.3-1"));
    }

    #[test]
    fn ambiguous_ranges() {
        let clears = |a: &str| record_clears(&record(a), "x", "1:2.0-1");
        let ok = r#"{"product":"x","defaultStatus":"unaffected","versions":[{"version":"0","status":"affected","lessThan":"2.0"}]}"#;
        assert!(clears(ok));
        assert!(!clears(&ok.replace("lessThan", "lessThanOrEqual")));
        assert!(!clears(&ok.replace(r#""2.0""#, r#""*""#)));
        assert!(!clears(&ok.replace(r#""defaultStatus":"unaffected""#, r#""defaultStatus":"affected""#)));
        assert!(!clears(r#"{"product":"x","defaultStatus":"unaffected","versions":[{"version":"1.0","status":"affected"}]}"#));
        assert!(!clears(r#"{"product":"x","defaultStatus":"unaffected"}"#));
        assert!(!clears(&ok.replace(r#""product":"x""#, r#""vendor":"Red Hat","product":"x""#)));
        // Git ranges end in commit hashes, which are not version numbers.
        assert!(!clears(&ok.replace(r#""2.0""#, r#""1da177e4c3f4","versionType":"git""#)));
        assert!(!clears(&ok.replace(r#""2.0""#, r#""1da177e4c3f4""#)));
        // Several branches: the version must be past all of them.
        let newer = ok.replace(r#""2.0""#, r#""3.0""#);
        assert!(!clears(&format!("{ok},{newer}")));
    }
}
