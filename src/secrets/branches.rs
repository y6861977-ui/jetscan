//! Удалённые ветки, которые есть на сервере, но не были подтянуты локально.
//!
//! `git log --all` / `git rev-list --all` (см. `history.rs`) видят только ЛОКАЛЬНЫЕ
//! ссылки — это все `refs/heads/*` и уже скачанные `refs/remotes/*`. Эмпирически
//! проверено: в клоне `--single-branch` под `refs/remotes/<remote>/*` лежит ровно одна
//! ветка, а `--all` секрет из другой серверной ветки НЕ находит. Полный клон, наоборот,
//! держит `refs/remotes/<remote>/*` для всех веток, и `--all` их покрывает даже без
//! локальной ветки.
//!
//! Значит единственная дыра — ветки на сервере, ещё не скачанные в `refs/remotes`.
//! Её закрывает `--fetch-branches`: перед сканом истории дотягиваем все серверные
//! ветки явным рефспеком. Это СЕТЬ, поэтому строго opt-in.
//!
//! БЕЗОПАСНОСТЬ: репозиторий может быть чужим, его `.git/config` способен запускать
//! команды. git вызываем с теми же защитными флагами, что в `history.rs`/`gitstatus.rs`,
//! и с `GIT_TERMINAL_PROMPT=0`, чтобы fetch не завис на запросе пароля, а честно упал.

use std::path::Path;
use std::process::{Command, Stdio};

/// Явный рефспек не годится как `--all`: `git fetch --all` в клоне `--single-branch`
/// уважает узкий настроенный рефспек и других веток НЕ тянет (проверено). Форсированный
/// `+refs/heads/*:refs/remotes/<remote>/*` приносит все серверные ветки в `refs/remotes`,
/// которые затем сканирует `--all`.
fn wildcard_refspec(remote: &str) -> String {
    format!("+refs/heads/*:refs/remotes/{remote}/*")
}

/// Fetches every configured remote's branches into `refs/remotes` so that the history
/// scan (`git log --all`) will see them. Network. Returns the remotes that were fetched.
///
/// Partial success is still success: if one of several remotes is unreachable we fetch the
/// rest and report the failures. Only when nothing could be fetched do we return `Err` — and
/// the caller still continues scanning whatever is local.
pub fn fetch_remote_branches(root: &Path) -> Result<Fetched, String> {
    let remotes = remotes(root)?;
    if remotes.is_empty() {
        return Err("no git remote is configured — nothing to fetch".to_string());
    }
    let mut fetched = Vec::new();
    let mut errors = Vec::new();
    for remote in &remotes {
        let refspec = wildcard_refspec(remote);
        match git(root, &["fetch", "--no-tags", "--quiet", remote, &refspec]) {
            Some((0, _, _)) => fetched.push(remote.clone()),
            Some((_, _, stderr)) => {
                errors.push(format!("{remote}: {}", first_line(&stderr)));
            }
            None => errors.push(format!("{remote}: could not start git")),
        }
    }
    if fetched.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(Fetched { fetched, errors })
}

/// Outcome of a `--fetch-branches` run.
#[derive(Debug)]
pub struct Fetched {
    /// Remotes we successfully fetched from.
    pub fetched: Vec<String>,
    /// Remotes that failed (one honest line each); the rest were still fetched.
    pub errors: Vec<String>,
}

/// Cheap, offline check for whether the repo likely has remote branches that the history
/// scan will miss. Returns a one-line hint (already path-filled) when so, else `None`.
///
/// What is detectable without the network: a remote whose fetch refspec is *restricted*
/// (no `*`), i.e. a `--single-branch` clone, or a remote with no fetch refspec at all.
/// There `refs/remotes` holds only part of the server, so server branches are excluded by
/// configuration. A normal clone has a wildcard refspec; `--all` already covers every
/// fetched remote branch, and whether the server grew a new branch since the last fetch is
/// NOT knowable offline — so we stay silent there instead of guessing.
pub fn unfetched_hint(root: &Path, display_path: &str) -> Option<String> {
    let remotes = remotes(root).ok()?;
    if remotes.is_empty() {
        return None;
    }
    let restricted: Vec<String> = remotes
        .into_iter()
        .filter(|remote| !tracks_all_branches(root, remote))
        .collect();
    if restricted.is_empty() {
        return None;
    }
    Some(format!(
        "Note: remote {} tracks only part of the server locally (single-branch clone); \
         branches on the server that were never fetched are not scanned. \
         Run `jetscan secrets {} --fetch-branches` to fetch and include them.",
        restricted.join(", "),
        display_path,
    ))
}

/// Does this remote's fetch refspec bring in all branches (`refs/heads/*`)?
/// A wildcard (`*`) means a normal clone; no refspec or a single-branch refspec means not.
fn tracks_all_branches(root: &Path, remote: &str) -> bool {
    let key = format!("remote.{remote}.fetch");
    match git(root, &["config", "--get-all", &key]) {
        Some((0, out, _)) => out.lines().any(|line| line.contains('*')),
        _ => false,
    }
}

/// Configured remote names, one per line of `git remote`.
fn remotes(root: &Path) -> Result<Vec<String>, String> {
    match git(root, &["remote"]) {
        Some((0, out, _)) => Ok(out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()),
        Some((_, _, stderr)) => Err(if stderr.trim().is_empty() {
            "not a git repository".to_string()
        } else {
            first_line(&stderr)
        }),
        None => Err("git not found in PATH".to_string()),
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Runs git with the same hardening as `history.rs`/`gitstatus.rs`, plus no terminal
/// prompt so a `fetch` without credentials fails fast instead of hanging. `None` — git did
/// not start. Returns `(exit code, stdout, stderr)`.
fn git(root: &Path, args: &[&str]) -> Option<(i32, String, String)> {
    let out = Command::new("git")
        .arg("--no-pager")
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(["-c", "log.showSignature=false"])
        .args(["-c", "core.quotePath=false"])
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    Some((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before Unix epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "jetscan-branches-{}-{nanos}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Runs a git command in `dir`, failing the test on error.
    fn run(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn aws_secret() -> String {
        format!("{}{}", "AKIA", "A1".repeat(8))
    }

    /// Builds an `origin` repo with `main` plus a `secretbranch` that holds a secret, then
    /// returns its path. The branch is deleted from `origin`'s working clone but kept on the
    /// bare remote, so only a fetch of the remote exposes it.
    fn origin_with_secret_branch(base: &Path) -> PathBuf {
        let bare = base.join("origin.git");
        fs::create_dir_all(&bare).unwrap();
        run(&bare, &["init", "-q", "--bare"]);
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        run(&work, &["init", "-q", "-b", "main"]);
        fs::write(work.join("a.txt"), "main content\n").unwrap();
        run(&work, &["add", "."]);
        run(&work, &["commit", "-qm", "main"]);
        run(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
        run(&work, &["push", "-q", "origin", "main"]);
        run(&work, &["checkout", "-q", "-b", "secretbranch"]);
        fs::write(work.join("secret.txt"), format!("{}\n", aws_secret())).unwrap();
        run(&work, &["add", "."]);
        run(&work, &["commit", "-qm", "secret on branch"]);
        run(&work, &["push", "-q", "origin", "secretbranch"]);
        bare
    }

    #[test]
    fn no_remote_means_no_hint_and_fetch_errors() {
        if !git_available() {
            eprintln!("skipping: git not available");
            return;
        }
        let t = TempDir::new();
        run(t.path(), &["init", "-q", "-b", "main"]);
        assert_eq!(unfetched_hint(t.path(), "."), None);
        assert!(fetch_remote_branches(t.path()).is_err());
    }

    #[test]
    fn single_branch_clone_is_hinted_but_full_clone_is_not() {
        if !git_available() {
            eprintln!("skipping: git not available");
            return;
        }
        let t = TempDir::new();
        let bare = origin_with_secret_branch(t.path());

        let single = t.path().join("single");
        run(
            t.path(),
            &[
                "clone",
                "-q",
                "--single-branch",
                "--branch",
                "main",
                bare.to_str().unwrap(),
                single.to_str().unwrap(),
            ],
        );
        let hint = unfetched_hint(&single, ".");
        assert!(hint.is_some(), "single-branch clone should be hinted");
        assert!(hint.unwrap().contains("--fetch-branches"));

        let full = t.path().join("full");
        run(
            t.path(),
            &[
                "clone",
                "-q",
                bare.to_str().unwrap(),
                full.to_str().unwrap(),
            ],
        );
        assert_eq!(
            unfetched_hint(&full, "."),
            None,
            "a full clone already tracks all branches via a wildcard refspec"
        );
    }

    #[test]
    fn fetch_brings_in_a_remote_only_branch_for_the_history_scan() {
        if !git_available() {
            eprintln!("skipping: git not available");
            return;
        }
        let t = TempDir::new();
        let bare = origin_with_secret_branch(t.path());
        let single = t.path().join("single");
        run(
            t.path(),
            &[
                "clone",
                "-q",
                "--single-branch",
                "--branch",
                "main",
                bare.to_str().unwrap(),
                single.to_str().unwrap(),
            ],
        );

        // Before the fetch the remote-only secret is invisible to `git log --all`.
        let secret = aws_secret();
        let mut before = Vec::new();
        super::super::history::scan(&single, &mut |l| before.push(l.text.to_string())).unwrap();
        assert!(
            !before.iter().any(|t| t.contains(&secret)),
            "remote-only secret must not be visible before fetch"
        );

        let fetched = fetch_remote_branches(&single).expect("fetch should succeed locally");
        assert_eq!(fetched.fetched, vec!["origin".to_string()]);
        assert!(fetched.errors.is_empty());

        // After the fetch the branch is in refs/remotes and `--all` sees the secret.
        let mut after = Vec::new();
        super::super::history::scan(&single, &mut |l| after.push(l.text.to_string())).unwrap();
        assert!(
            after.iter().any(|t| t.contains(&secret)),
            "fetched remote branch must expose the secret to the history scan"
        );
    }

    #[test]
    fn fetch_fails_honestly_when_the_remote_is_unreachable() {
        if !git_available() {
            eprintln!("skipping: git not available");
            return;
        }
        let t = TempDir::new();
        run(t.path(), &["init", "-q", "-b", "main"]);
        // A remote pointing at a path that does not exist: fetch must fail, not hang, and
        // must return Err so the caller can warn and keep scanning local refs.
        let missing = t.path().join("does-not-exist.git");
        run(
            t.path(),
            &["remote", "add", "origin", missing.to_str().unwrap()],
        );
        let result = fetch_remote_branches(t.path());
        assert!(
            result.is_err(),
            "unreachable remote must fail, got {result:?}"
        );
    }
}
