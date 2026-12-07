//! Materialização segura de refs do git para `vexrs diff` (sem shell, sem worktree, sem `tar`).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_FILES: usize = 5_000;
const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

static GITREF_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub struct Materialized {
    dir: PathBuf,
}

impl Materialized {
    fn create() -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = GITREF_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("vexrs_gitref_{}_{}_{}", pid, nanos, seq));
            match create_private_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "falha ao criar diretório temporário `{}`: {}",
                        dir.display(),
                        e
                    ))
                }
            }
        }
        Err("não foi possível criar diretório temporário exclusivo para materialização git".into())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Materialized {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "git não encontrado no PATH (necessário para --base-ref/--head-ref)".to_string()
            } else {
                format!("falha ao executar git: {}", e)
            }
        })
}

pub fn repo_root() -> Result<PathBuf, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("falha ao obter diretório atual: {}", e))?;
    repo_root_from(&cwd)
}

pub fn repo_root_from(cwd: &Path) -> Result<PathBuf, String> {
    let out = run_git(cwd, &["rev-parse", "--show-toplevel"])?;
    if !out.status.success() {
        return Err(format!(
            "diretório `{}` não está em um repositório git (necessário para --base-ref/--head-ref)",
            cwd.display()
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| "saída não UTF-8 de `git rev-parse --show-toplevel`".to_string())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("não foi possível determinar a raiz do repositório git".to_string());
    }
    Ok(PathBuf::from(trimmed))
}

pub fn validate_ref_name(r: &str) -> Result<(), String> {
    if r.is_empty() || r.len() > 256 {
        return Err(format!("ref inválida `{}`", r));
    }
    if r.starts_with('-') {
        return Err(format!("ref inválida `{}` (não pode começar com `-`)", r));
    }
    if r.chars().any(|c| c.is_control()) {
        return Err("ref inválida (contém caracteres de controle)".to_string());
    }
    if r.contains("..") {
        return Err(format!("ref inválida `{}` (não pode conter `..`)", r));
    }
    Ok(())
}

pub fn validate_rel_path(rel: &str) -> Result<PathBuf, String> {
    let normalized = rel.replace('\\', "/");
    if normalized.is_empty() {
        return Err("caminho relativo vazio".to_string());
    }
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(format!("caminho inválido: `{}`", rel));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            _ => return Err(format!("caminho inválido: `{}`", rel)),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("caminho inválido: `{}`", rel));
    }
    Ok(clean)
}

fn is_valid_git_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn resolve_commit(root: &Path, r: &str) -> Result<String, String> {
    validate_ref_name(r)?;
    let spec = format!("{}^{{commit}}", r);
    let out = run_git(root, &["rev-parse", "--verify", "--quiet", &spec])?;
    if !out.status.success() {
        return Err(format!(
            "ref `{}` não encontrada (em CI use fetch-depth: 0 e busque a branch base)",
            r
        ));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !is_valid_git_sha(&sha) {
        return Err(format!("commit inválido retornado para ref `{}`", r));
    }
    Ok(sha)
}

fn is_shallow_repository(root: &Path) -> bool {
    run_git(root, &["rev-parse", "--is-shallow-repository"])
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

pub fn merge_base(root: &Path, a: &str, b: &str) -> Result<String, String> {
    validate_ref_name(a)?;
    validate_ref_name(b)?;
    let out = run_git(root, &["merge-base", a, b])?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || sha.is_empty() {
        let prefix = if is_shallow_repository(root) {
            "repositório shallow; "
        } else {
            ""
        };
        return Err(format!(
            "{}histórico insuficiente para calcular merge-base entre `{}` e `{}`; use actions/checkout com fetch-depth: 0",
            prefix, a, b
        ));
    }
    if !is_valid_git_sha(&sha) {
        return Err("SHA inválido retornado por `git merge-base`".to_string());
    }
    Ok(sha)
}

fn is_allowed_extension(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("proto" | "cedar" | "cedarschema")
    )
}

pub fn path_has_files_in_commit(root: &Path, commit: &str, rel_dir: &Path) -> Result<bool, String> {
    if !is_valid_git_sha(commit) {
        return Err(format!("SHA de commit inválido: `{}`", commit));
    }
    let clean = validate_rel_path(&rel_dir.to_string_lossy())?;
    let arg = clean.to_string_lossy().replace('\\', "/");
    let out = run_git(
        root,
        &["ls-tree", "-r", "-z", "--full-tree", commit, "--", &arg],
    )?;
    if !out.status.success() {
        return Err(format!(
            "falha em `git ls-tree`: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(!out.stdout.is_empty())
}

pub fn materialize(root: &Path, commit: &str, paths: &[PathBuf]) -> Result<Materialized, String> {
    if !is_valid_git_sha(commit) {
        return Err(format!("SHA de commit inválido: `{}`", commit));
    }
    let mat = Materialized::create()?;
    let mut total_files = 0usize;
    let mut total_bytes = 0usize;
    let mut written = BTreeSet::new();

    for raw_dir in paths {
        let clean_dir = validate_rel_path(&raw_dir.to_string_lossy())?;
        let dir_arg = clean_dir.to_string_lossy().replace('\\', "/");
        let out = run_git(
            root,
            &["ls-tree", "-r", "-z", "--full-tree", commit, "--", &dir_arg],
        )?;
        if !out.status.success() {
            return Err(format!(
                "falha ao listar `{}` na ref: {}",
                raw_dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let mut dir_allowed_count = 0usize;
        for record in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
                return Err("saída inesperada de `git ls-tree` (sem tab)".to_string());
            };
            let meta = std::str::from_utf8(&record[..tab_pos])
                .map_err(|_| "metadados não UTF-8 em `git ls-tree`".to_string())?;
            let entry_path_str = std::str::from_utf8(&record[tab_pos + 1..])
                .map_err(|_| "caminho não UTF-8 em `git ls-tree`".to_string())?;

            let mut parts = meta.split_ascii_whitespace();
            let (Some(mode), Some(kind), Some(sha)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(format!("metadados inválidos em `git ls-tree`: `{}`", meta));
            };

            if mode == "120000" || mode == "160000" {
                eprintln!(
                    "vexrs diff: aviso: ignorando entrada `{}` (modo {}) na ref",
                    entry_path_str, mode
                );
                continue;
            }
            if kind != "blob" || (mode != "100644" && mode != "100755") {
                continue;
            }

            let rel_path = validate_rel_path(entry_path_str)?;
            if !is_allowed_extension(&rel_path) {
                continue;
            }
            if !is_valid_git_sha(sha) {
                return Err(format!("SHA de objeto inválido para `{}`", entry_path_str));
            }

            dir_allowed_count += 1;
            if !written.insert(rel_path.clone()) {
                continue;
            }

            total_files += 1;
            if total_files > MAX_FILES {
                return Err(format!(
                    "materialização excedeu o limite de {} arquivos",
                    MAX_FILES
                ));
            }

            let size_out = run_git(root, &["cat-file", "-s", sha])?;
            if !size_out.status.success() {
                return Err(format!(
                    "falha ao consultar tamanho de `{}`: {}",
                    entry_path_str,
                    String::from_utf8_lossy(&size_out.stderr).trim()
                ));
            }
            let size: usize = String::from_utf8_lossy(&size_out.stdout)
                .trim()
                .parse()
                .map_err(|_| format!("tamanho inválido para objeto `{}`", entry_path_str))?;
            if size > MAX_FILE_BYTES {
                return Err(format!(
                    "arquivo `{}` excede o limite de 2 MiB ({} bytes)",
                    entry_path_str, size
                ));
            }
            if total_bytes.saturating_add(size) > MAX_TOTAL_BYTES {
                return Err("materialização excedeu o limite total de 64 MiB".to_string());
            }

            let blob_out = run_git(root, &["cat-file", "blob", sha])?;
            if !blob_out.status.success() {
                return Err(format!(
                    "falha ao extrair `{}` da ref: {}",
                    entry_path_str,
                    String::from_utf8_lossy(&blob_out.stderr).trim()
                ));
            }
            if blob_out.stdout.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "arquivo `{}` excede o limite de 2 MiB",
                    entry_path_str
                ));
            }
            total_bytes = total_bytes.saturating_add(blob_out.stdout.len());
            if total_bytes > MAX_TOTAL_BYTES {
                return Err("materialização excedeu o limite total de 64 MiB".to_string());
            }

            let dest = mat.dir().join(&rel_path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("falha ao criar diretório `{}`: {}", parent.display(), e)
                })?;
            }
            std::fs::write(&dest, &blob_out.stdout)
                .map_err(|e| format!("falha ao gravar `{}`: {}", dest.display(), e))?;
        }

        if dir_allowed_count == 0 {
            return Err(format!("a ref não contém `{}`", raw_dir.display()));
        }
    }

    Ok(mat)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .output()
            .expect("falha ao executar git")
    }

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = git(dir, args);
        assert!(
            out.status.success(),
            "git {:?} falhou:\n{}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn temp_repo(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vexrs_gitref_test_{}_{}_{}",
            name,
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git_ok(&dir, &["init"]);
        dir
    }

    #[test]
    fn rejects_ref_starting_with_dash() {
        let dir = std::env::temp_dir();
        let err = resolve_commit(&dir, "--output=x").unwrap_err();
        assert!(err.contains("inválida"), "{}", err);
    }

    #[test]
    fn rejects_ref_with_dotdot_and_control_chars() {
        let dir = std::env::temp_dir();
        let e1 = resolve_commit(&dir, "a..b").unwrap_err();
        let e2 = resolve_commit(&dir, "main\nfoo").unwrap_err();
        assert!(e1.contains("inválida"), "{}", e1);
        assert!(e2.contains("inválida"), "{}", e2);
    }

    #[test]
    fn resolve_branch_and_sha() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("resolve");
        std::fs::write(repo.join("a.txt"), "hi").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "init"]);
        let sha = resolve_commit(&repo, "main").unwrap();
        assert_eq!(resolve_commit(&repo, &sha).unwrap(), sha);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn unknown_ref_has_actionable_message() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("unknown_ref");
        std::fs::write(repo.join("a.txt"), "hi").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "init"]);
        let err = resolve_commit(&repo, "refs/heads/nao-existe").unwrap_err();
        assert!(err.contains("fetch-depth"), "{}", err);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn merge_base_ignores_commits_added_to_base_after_branch() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("merge_base");
        std::fs::write(repo.join("a.txt"), "1").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "base"]);
        let base_sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        git_ok(&repo, &["checkout", "-b", "feature"]);
        std::fs::write(repo.join("f.txt"), "f").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "feat"]);
        let feat_sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        git_ok(&repo, &["checkout", "main"]);
        std::fs::write(repo.join("m.txt"), "m").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "main-after"]);
        let main_sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        assert_eq!(merge_base(&repo, &main_sha, &feat_sha).unwrap(), base_sha);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn materialize_only_allowed_extensions() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("ext");
        std::fs::create_dir_all(repo.join("proto")).unwrap();
        std::fs::write(repo.join("proto/a.proto"), "syntax = \"proto3\";\n").unwrap();
        std::fs::write(
            repo.join("proto/b.cedar"),
            "permit(principal, action, resource);\n",
        )
        .unwrap();
        std::fs::write(repo.join("proto/c.cedarschema"), "namespace App;\n").unwrap();
        std::fs::write(repo.join("proto/README.md"), "# ignore\n").unwrap();
        std::fs::write(repo.join("proto/code.rs"), "fn main() {}\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "files"]);
        let sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let mat = materialize(&repo, &sha, &[PathBuf::from("proto")]).unwrap();
        assert!(mat.dir().join("proto/a.proto").exists());
        assert!(mat.dir().join("proto/b.cedar").exists());
        assert!(mat.dir().join("proto/c.cedarschema").exists());
        assert!(!mat.dir().join("proto/README.md").exists());
        assert!(!mat.dir().join("proto/code.rs").exists());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[cfg(unix)]
    #[test]
    fn materialize_skips_symlink_and_warns() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("symlink");
        std::fs::create_dir_all(repo.join("proto")).unwrap();
        std::fs::write(repo.join("proto/ok.proto"), "syntax = \"proto3\";\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", repo.join("proto/evil.proto")).unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "symlink"]);
        let sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let mat = materialize(&repo, &sha, &[PathBuf::from("proto")]).unwrap();
        assert!(mat.dir().join("proto/ok.proto").exists());
        assert!(!mat.dir().join("proto/evil.proto").exists());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn materialize_rejects_path_traversal() {
        assert!(validate_rel_path("../etc/passwd").is_err());
        assert!(validate_rel_path("proto/../../x").is_err());
        assert!(validate_rel_path("/abs/path").is_err());
        assert!(validate_rel_path("").is_err());
        assert!(validate_rel_path("proto/a.proto").is_ok());
    }

    #[test]
    fn materialize_limits() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("limits");
        std::fs::create_dir_all(repo.join("proto")).unwrap();
        let big = vec![b'a'; 2 * 1024 * 1024 + 1];
        std::fs::write(repo.join("proto/huge.proto"), &big).unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "huge"]);
        let sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let err = materialize(&repo, &sha, &[PathBuf::from("proto")]).unwrap_err();
        assert!(err.contains("limite") || err.contains("MiB"), "{}", err);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn materialize_missing_path_errors() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("missing_path");
        std::fs::write(repo.join("a.txt"), "hi").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "init"]);
        let sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let err = materialize(&repo, &sha, &[PathBuf::from("proto")]).unwrap_err();
        assert!(err.contains("a ref não contém"), "{}", err);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn temp_dir_removed_on_drop() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let repo = temp_repo("drop");
        std::fs::create_dir_all(repo.join("proto")).unwrap();
        std::fs::write(repo.join("proto/a.proto"), "syntax = \"proto3\";\n").unwrap();
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "init"]);
        let sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let mat = materialize(&repo, &sha, &[PathBuf::from("proto")]).unwrap();
        let dir = mat.dir().to_path_buf();
        assert!(dir.exists());
        drop(mat);
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn shallow_clone_merge_base_hint() {
        if !git_available() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let origin = temp_repo("shallow_origin");
        std::fs::write(origin.join("a.txt"), "1").unwrap();
        git_ok(&origin, &["add", "."]);
        git_ok(&origin, &["commit", "-m", "c1"]);

        git_ok(&origin, &["checkout", "-b", "other"]);
        std::fs::write(origin.join("b.txt"), "2").unwrap();
        git_ok(&origin, &["add", "."]);
        git_ok(&origin, &["commit", "-m", "c2"]);
        let other_sha = git_ok(&origin, &["rev-parse", "HEAD"]);

        git_ok(&origin, &["checkout", "main"]);
        std::fs::write(origin.join("c.txt"), "3").unwrap();
        git_ok(&origin, &["add", "."]);
        git_ok(&origin, &["commit", "-m", "c3"]);
        std::fs::write(origin.join("d.txt"), "4").unwrap();
        git_ok(&origin, &["add", "."]);
        git_ok(&origin, &["commit", "-m", "c4"]);

        let clone_parent = std::env::temp_dir().join(format!(
            "vexrs_shallow_clone_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&clone_parent);
        std::fs::create_dir_all(&clone_parent).unwrap();
        let url = format!(
            "file:///{}",
            origin.display().to_string().replace('\\', "/")
        );
        git_ok(&clone_parent, &["clone", "--depth", "1", &url, "work"]);
        let work = clone_parent.join("work");

        let err = merge_base(&work, "HEAD", &other_sha).unwrap_err();
        assert!(err.contains("fetch-depth"), "{}", err);
        let _ = std::fs::remove_dir_all(&origin);
        let _ = std::fs::remove_dir_all(&clone_parent);
    }
}
