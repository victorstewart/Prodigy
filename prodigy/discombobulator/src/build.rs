use crate::cli::{
    parse_key_value, BuildCommand, BundleFlatCommand, InternalRunCommand, OutputKindArg,
};
use crate::plan::{
    normalize_absolute_path, parse_build_spec, resolve_build_spec, resolve_container_path,
    Architecture, FromSource, OutputKind, ResolvedBuildSpec, ResolvedBuildStep, ResolvedRun,
};
use crate::registry::{
    sha256_file, ArtifactRecord, OciImportRecord, Registry, RemoteRecord, StorageRoot,
};
use anyhow::{bail, Context, Result};
use base64::Engine;
use flate2::read::GzDecoder;
use metalor::runtime::{
    build_unshare_reexec_command, helper_binary_path, prepare_runtime_emulator,
    run_isolated_container_command, ContainerRunCommand, RUN_HELPER_DIR,
};
use reqwest::blocking::Client as HttpClient;
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tar::Archive;
use tempfile::TempDir;
use walkdir::WalkDir;
use zstd::stream::read::Decoder as ZstdDecoder;

const STEP_CACHE_VERSION: &str = "discombobulator-step-cache-v1";
const ARTIFACT_CACHE_VERSION: &str = "discombobulator-artifact-cache-v4";
const METALOR_RUNTIME_DIR_NAME: &str = ".metalor-runtime";
const SESSION_STALE_AFTER: Duration = Duration::from_secs(6 * 60 * 60);
const LOCK_EXCLUSIVE: i32 = 2;
const LOCK_UNLOCK: i32 = 8;
const TEST_FAULT_ENV: &str = "DISCOMBOBULATOR_TEST_FAULT";
const LOOPBACK_BTRFS_SETUP_LOCK_PATH: &str = "/tmp/discombobulator-loopback-btrfs.lock";
const MAX_BUNDLE_CONTAINER_PLAN_BYTES: u64 = 1024 * 1024;
const REGISTRY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTRY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const REGISTRY_REDIRECT_LIMIT: usize = 5;
const MAX_OCI_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OCI_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OCI_LAYER_BYTES: u64 = 1024 * 1024 * 1024;
// Remote base images are untrusted input.  Their compressed size is bounded by
// the descriptors, but gzip and zstd can expand by orders of magnitude, so the
// decompressed tar stream and the number of archive entries are budgeted per
// layer and per image, and an import that exceeds any budget fails closed.
const MAX_OCI_IMAGE_COMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const OCI_IMPORT_LIMITS: OciImportLimits = OciImportLimits {
    layer_unpacked_bytes: 4 * 1024 * 1024 * 1024,
    image_unpacked_bytes: 8 * 1024 * 1024 * 1024,
    layer_entries: 500_000,
    image_entries: 1_000_000,
};
const OCI_LAYER_STREAM_BUFFER_BYTES: usize = 64 * 1024;
const MAX_REGISTRY_TOKEN_BYTES: u64 = 64 * 1024;
const MAX_REGISTRY_ERROR_BYTES: u64 = 64 * 1024;

struct MaterializedBase {
    root: PathBuf,
    identity: String,
}

enum FullyCachedBase {
    Artifact(PathBuf, String, i64),
    Rootfs(String, PathBuf),
}

struct BuildSession {
    work_root: PathBuf,
    tmp_root: PathBuf,
}

type CopyMatchCache = RefCell<BTreeMap<(String, String), Vec<PathBuf>>>;

struct BuildCtx<'a> {
    storage: &'a StorageRoot,
    session: &'a BuildSession,
    workspace_root: &'a Path,
    host_arch: Architecture,
    target_arch: Architecture,
    contexts: &'a BTreeMap<String, PathBuf>,
    copy_match_cache: CopyMatchCache,
}

#[derive(Deserialize, Serialize)]
struct SessionLease {
    pid: u32,
    started_at: u64,
    boot_id: Option<String>,
}

impl BuildSession {
    fn start(storage: &StorageRoot) -> Result<Self> {
        let session_id = format!(
            "session-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let work_root = storage.work_dir().join(&session_id);
        let tmp_root = storage.tmp_dir().join(&session_id);
        fs::create_dir_all(&work_root)?;
        fs::create_dir_all(&tmp_root)?;
        let lease = SessionLease {
            pid: std::process::id(),
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            boot_id: current_boot_id(),
        };
        let lease_bytes = serde_json::to_vec_pretty(&lease)?;
        fs::write(work_root.join("lease.json"), &lease_bytes)?;
        fs::write(tmp_root.join("lease.json"), &lease_bytes)?;
        Ok(Self {
            work_root,
            tmp_root,
        })
    }

    fn work_root(&self) -> &Path {
        &self.work_root
    }

    fn tmp_root(&self) -> &Path {
        &self.tmp_root
    }
}

impl Drop for BuildSession {
    fn drop(&mut self) {
        let _ = remove_existing_path(&self.work_root);
        let _ = remove_existing_path(&self.tmp_root);
    }
}

impl<'a> BuildCtx<'a> {
    fn new(
        storage: &'a StorageRoot,
        session: &'a BuildSession,
        workspace_root: &'a Path,
        target_arch: Architecture,
        contexts: &'a BTreeMap<String, PathBuf>,
    ) -> Result<Self> {
        Ok(Self {
            storage,
            session,
            workspace_root,
            host_arch: host_architecture()?,
            target_arch,
            contexts,
            copy_match_cache: RefCell::new(BTreeMap::new()),
        })
    }
}

struct FileLockGuard {
    file: fs::File,
}

impl FileLockGuard {
    fn acquire(storage: &StorageRoot, namespace: &str, key: &str) -> Result<Self> {
        let lock_path = storage.lock_path(namespace, key);
        Self::acquire_path(&lock_path)
    }

    fn acquire_path(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open lock file {}", lock_path.display()))?;
        let result = unsafe { libc_flock(file.as_raw_fd(), LOCK_EXCLUSIVE) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to lock {}", lock_path.display()));
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc_flock(self.file.as_raw_fd(), LOCK_UNLOCK) };
    }
}

pub fn run(command: BuildCommand) -> Result<()> {
    ensure_root()?;
    let cwd = std::env::current_dir()?;
    let storage = StorageRoot::discover(cwd);
    storage.ensure_layout()?;
    reap_stale_builder_state(&storage)?;
    let registry = Registry::open(&storage)?;

    let contexts = parse_contexts(&command.context)?;
    let build_args = parse_build_args(&command.build_arg)?;
    let contents = fs::read_to_string(&command.file)
        .with_context(|| format!("failed to read {}", command.file.display()))?;
    let spec = parse_build_spec(&contents)?;
    let output_kind = match command.kind {
        OutputKindArg::App => OutputKind::App,
        OutputKindArg::Base => OutputKind::Base,
    };
    let resolved = resolve_build_spec(&spec, output_kind, &build_args)?;

    execute_supported_subset(
        &registry,
        &storage,
        output_kind,
        command.publish_base.as_deref(),
        &resolved,
        &contexts,
        &command.output,
    )?;
    Ok(())
}

pub fn bundle_flat(command: BundleFlatCommand) -> Result<()> {
    if command.binary.is_file() == false {
        bail!(
            "bundle binary path does not exist: {}",
            command.binary.display()
        );
    }
    if command.build_dir.is_dir() == false {
        bail!(
            "bundle build dir does not exist: {}",
            command.build_dir.display()
        );
    }

    let output_parent = command
        .output
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(std::env::current_dir()?);
    fs::create_dir_all(&output_parent)?;

    let stage = TempDir::new_in(&output_parent)?;
    let stage_root = stage.path();
    let library_dir = stage_root.join("lib");
    fs::create_dir_all(&library_dir)?;

    install_bundle_executable(
        &command.binary,
        &stage_root.join(bundle_entry_name(&command.binary)?),
    )?;
    copy_bundle_runtime_dependencies(
        &command.binary,
        &library_dir,
        &command.library_search_dir,
        false,
    )?;
    copy_bundle_ebpf_objects(stage_root, &command.build_dir, &command.ebpf)?;
    copy_bundle_container_artifacts(stage_root, &command.container_artifact)?;
    copy_bundle_container_plans(stage_root, &command.container_plan)?;

    if command.tool_binary.is_empty() == false {
        let tools_dir = stage_root.join("tools");
        fs::create_dir_all(&tools_dir)?;
        for tool_binary in &command.tool_binary {
            if tool_binary.is_file() == false {
                bail!(
                    "bundle tool binary path does not exist: {}",
                    tool_binary.display()
                );
            }
            install_bundle_executable(
                tool_binary,
                &tools_dir.join(bundle_entry_name(tool_binary)?),
            )?;
            copy_bundle_runtime_dependencies(
                tool_binary,
                &library_dir,
                &command.library_search_dir,
                false,
            )?;
        }
    }

    emit_flat_bundle(stage_root, &command.output)?;
    println!("{}", command.output.display());
    Ok(())
}

pub fn fetch_remote(
    registry: &Registry,
    storage: &StorageRoot,
    remote_name: &str,
    image: &str,
    arch: Architecture,
    refresh: bool,
) -> Result<PathBuf> {
    ensure_root()?;
    reap_stale_builder_state(storage)?;
    let session = BuildSession::start(storage)?;
    let materialized = materialize_remote_base_root(
        registry,
        storage,
        &session,
        remote_name,
        image,
        arch,
        refresh,
    )?;
    Ok(materialized.root)
}

pub fn run_internal(command: InternalRunCommand) -> Result<()> {
    ensure_root()?;
    let env = command
        .env
        .iter()
        .map(|entry| parse_key_value(entry, "--env"))
        .collect::<Result<Vec<_>>>()?;
    let request = ContainerRunCommand {
        root: command.root,
        cwd: command.cwd,
        mounts: Vec::new(),
        env,
        emulator: command.emulator,
        executable: command.executable,
        argv: command.argv,
    };
    run_isolated_container_command(&request)
}

fn ensure_root() -> Result<()> {
    if unsafe { libc_geteuid() } != 0 {
        bail!("discombobulator must run as root");
    }

    Ok(())
}

unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }

    unsafe { geteuid() }
}

fn execute_supported_subset(
    registry: &Registry,
    storage: &StorageRoot,
    output_kind: OutputKind,
    publish_base: Option<&str>,
    resolved: &ResolvedBuildSpec,
    contexts: &BTreeMap<String, PathBuf>,
    output_path: &Path,
) -> Result<()> {
    let published_base = parse_named_base_ref(publish_base)?;
    if output_kind != OutputKind::Base && published_base.is_some() {
        bail!("--publish-base is only valid with --kind base");
    }

    match &resolved.from.source {
        FromSource::Scratch => {
            ensure_publishable_arch_matches_source(output_kind, published_base.as_ref(), resolved)?;
        }
        FromSource::LocalBase(_) => {}
        FromSource::Remote { remote, image, .. } => {
            registry
                .lookup_remote(remote)?
                .with_context(|| format!("unknown remote {remote}"))?;
            if image.trim().is_empty() {
                bail!("remote image reference must not be empty");
            }
        }
    }

    let fully_cached_base = if output_kind == OutputKind::Base {
        try_reuse_fully_cached_base(storage, resolved, contexts)?
    } else {
        None
    };
    let fully_cached_base = match fully_cached_base {
        Some(FullyCachedBase::Artifact(artifact_path, digest, size_bytes)) => {
            if let Some(parent) = output_path.parent() {
                fs::create_dir_all(parent)?;
            }
            materialize_output_blob(&artifact_path, output_path, None)?;
            maybe_inject_test_fault("registry-update");
            registry.upsert_artifact(&ArtifactRecord {
                kind: "base".to_string(),
                arch: resolved.from.arch.as_str().to_string(),
                name: published_base.as_ref().map(|(name, _)| name.clone()),
                tag: published_base.as_ref().map(|(_, tag)| tag.clone()),
                digest,
                path: artifact_path.display().to_string(),
                size_bytes,
            })?;
            println!("built {}", output_path.display());
            return Ok(());
        }
        other => other,
    };

    let session = BuildSession::start(storage)?;

    let runtime_root = session.work_root().join(METALOR_RUNTIME_DIR_NAME);
    let workspace_root = runtime_root.join("workspace");
    fs::create_dir_all(&workspace_root)?;

    let (final_step_key, artifact_root) = match fully_cached_base {
        Some(FullyCachedBase::Rootfs(step_key, rootfs)) => (step_key, rootfs),
        _ => {
            let base_identity = materialize_base_into_workspace(
                registry,
                storage,
                &session,
                &workspace_root,
                resolved,
            )?;
            let final_step_key = execute_steps(
                storage,
                &session,
                &workspace_root,
                &base_identity,
                resolved,
                contexts,
            )?;
            let artifact_root = match output_kind {
                OutputKind::App => {
                    let projected_root = session.work_root().join("final");
                    assemble_app_tree(&workspace_root, &projected_root, resolved)?;

                    let artifact_root = session.work_root().join("artifact");
                    // The isolated container user must traverse this host-owned
                    // envelope to reach its rootfs. Keep that access independent
                    // of the builder's umask.
                    fs::create_dir_all(&artifact_root)?;
                    fs::set_permissions(&artifact_root, fs::Permissions::from_mode(0o755))?;
                    let private_root = artifact_root.join(".prodigy-private");
                    fs::create_dir_all(&private_root)?;
                    fs::set_permissions(&private_root, fs::Permissions::from_mode(0o700))?;
                    fs::rename(&projected_root, artifact_root.join("rootfs"))?;
                    write_launch_metadata(
                        &artifact_root.join(".prodigy-private/launch.metadata"),
                        resolved,
                    )?;
                    artifact_root
                }
                OutputKind::Base => workspace_root.clone(),
            };
            (final_step_key, artifact_root)
        }
    };

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let artifact_kind = output_kind_name(output_kind);
    let (artifact_path, digest, size_bytes) = publish_cached_artifact(
        storage,
        &session,
        artifact_kind,
        resolved.from.arch,
        artifact_root.as_path(),
        if output_kind == OutputKind::Base {
            Some(base_artifact_cache_key_from_step_key(
                &final_step_key,
                resolved.from.arch,
            ))
        } else {
            None
        },
    )?;
    materialize_output_blob(&artifact_path, output_path, output_blob_header(output_kind))?;
    maybe_inject_test_fault("registry-update");
    registry.upsert_artifact(&ArtifactRecord {
        kind: artifact_kind.to_string(),
        arch: resolved.from.arch.as_str().to_string(),
        name: published_base.as_ref().map(|(name, _)| name.clone()),
        tag: published_base.as_ref().map(|(_, tag)| tag.clone()),
        digest,
        path: artifact_path.display().to_string(),
        size_bytes,
    })?;

    println!("built {}", output_path.display());
    Ok(())
}

fn output_kind_name(output_kind: OutputKind) -> &'static str {
    match output_kind {
        OutputKind::App => "app",
        OutputKind::Base => "base",
    }
}

fn reap_stale_builder_state(storage: &StorageRoot) -> Result<()> {
    let _lock = FileLockGuard::acquire(storage, "janitor", "global")?;
    remove_stale_entries_in_dir(&storage.work_dir(), true)?;
    remove_stale_entries_in_dir(&storage.tmp_dir(), false)?;
    reap_stale_unreferenced_cached_state(storage)?;
    Ok(())
}

fn remove_stale_entries_in_dir(root: &Path, session_only: bool) -> Result<()> {
    if root.exists() == false {
        return Ok(());
    }

    let now = SystemTime::now();
    let boot_id = current_boot_id();
    let mut entries =
        fs::read_dir(root)?.collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        let is_session_entry = file_name.starts_with("session-");
        if session_only && is_session_entry == false {
            continue;
        }
        let should_reap = if is_session_entry {
            is_stale_entry(&path, now)? || session_entry_process_is_dead(&path, boot_id.as_deref())?
        } else {
            is_stale_entry(&path, now)?
        };
        if should_reap {
            remove_existing_path(&path)?;
        }
    }

    Ok(())
}

fn is_stale_entry(path: &Path, now: SystemTime) -> Result<bool> {
    let metadata = fs::metadata(path)?;
    let modified = metadata.modified().unwrap_or(now);
    let age = now.duration_since(modified).unwrap_or_default();
    Ok(age >= SESSION_STALE_AFTER)
}

fn current_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| value.is_empty() == false)
}

fn session_entry_process_is_dead(path: &Path, current_boot_id: Option<&str>) -> Result<bool> {
    let lease_path = path.join("lease.json");
    if lease_path.exists() == false {
        return Ok(false);
    }
    let lease: SessionLease = serde_json::from_slice(&fs::read(&lease_path)?)
        .with_context(|| format!("failed to parse session lease {}", lease_path.display()))?;
    if let (Some(expected), Some(current)) = (lease.boot_id.as_deref(), current_boot_id) {
        if expected != current {
            return Ok(true);
        }
    }
    if lease.pid == std::process::id() {
        return Ok(false);
    }
    Ok(Path::new("/proc").join(lease.pid.to_string()).exists() == false)
}

fn reap_stale_unreferenced_cached_state(storage: &StorageRoot) -> Result<()> {
    let registry = Registry::open(storage)?;
    let referenced_artifacts: BTreeSet<PathBuf> =
        registry.list_artifact_paths()?.into_iter().collect();
    let referenced_imports: BTreeSet<PathBuf> =
        registry.list_oci_import_paths()?.into_iter().collect();
    remove_stale_unreferenced_artifacts(storage, &referenced_artifacts)?;
    remove_stale_unreferenced_imports(storage, &referenced_imports)?;
    Ok(())
}

fn remove_stale_unreferenced_artifacts(
    storage: &StorageRoot,
    referenced_artifacts: &BTreeSet<PathBuf>,
) -> Result<()> {
    for kind in ["apps", "bases"] {
        let kind_root = storage.root().join("artifacts").join(kind);
        remove_stale_unreferenced_leaf_entries(&kind_root, referenced_artifacts)?;
    }
    Ok(())
}

fn remove_stale_unreferenced_imports(
    storage: &StorageRoot,
    referenced_imports: &BTreeSet<PathBuf>,
) -> Result<()> {
    remove_stale_unreferenced_leaf_entries(&storage.imports_dir(), referenced_imports)
}

fn remove_stale_unreferenced_leaf_entries(
    root: &Path,
    referenced_paths: &BTreeSet<PathBuf>,
) -> Result<()> {
    if root.exists() == false {
        return Ok(());
    }

    let now = SystemTime::now();
    let mut arch_entries =
        fs::read_dir(root)?.collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
    arch_entries.sort_by_key(|entry| entry.file_name());
    for arch_entry in arch_entries {
        if arch_entry.file_type()?.is_dir() == false {
            continue;
        }
        let mut entries = fs::read_dir(arch_entry.path())?
            .collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            if referenced_paths.contains(&path) {
                continue;
            }
            if is_stale_entry(&path, now)? {
                remove_existing_path(&path)?;
            }
        }
    }

    Ok(())
}

fn parse_contexts(raw_contexts: &[String]) -> Result<BTreeMap<String, PathBuf>> {
    let mut contexts = BTreeMap::new();
    for raw in raw_contexts {
        let (name, value) = parse_key_value(raw, "--context")?;
        let path = PathBuf::from(value);
        let absolute = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        };
        if absolute.is_dir() == false {
            bail!("context {} is not a directory", absolute.display());
        }
        contexts.insert(name, absolute);
    }
    Ok(contexts)
}

fn bundle_entry_name(path: &Path) -> Result<&OsStr> {
    path.file_name()
        .with_context(|| format!("bundle path has no file name: {}", path.display()))
}

fn copy_bundle_container_artifacts(stage_root: &Path, artifacts: &[PathBuf]) -> Result<()> {
    let mut names = BTreeSet::new();
    let mut validated = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        let name = bundle_container_artifact_name(artifact)?;
        if names.insert(name.clone()) == false {
            bail!(
                "bundle container artifacts must have unique basenames: {}",
                name.to_string_lossy()
            );
        }
        let source = artifact.canonicalize().with_context(|| {
            format!(
                "failed to resolve bundle container artifact {}",
                artifact.display()
            )
        })?;
        if source.is_file() == false {
            bail!(
                "bundle container artifact path is not a regular file: {}",
                artifact.display()
            );
        }

        let mut prefix = Vec::new();
        fs::File::open(&source)?
            .take(discombobulator_blob_header().len() as u64)
            .read_to_end(&mut prefix)?;
        if prefix.starts_with(discombobulator_blob_header()) == false {
            bail!(
                "bundle container artifact is not a supported Discombobulator-built blob: {}",
                artifact.display()
            );
        }
        validated.push((source, name));
    }

    if validated.is_empty() {
        return Ok(());
    }
    let container_dir = stage_root.join("containers");
    fs::create_dir_all(&container_dir)?;
    for (source, name) in validated {
        let destination = container_dir.join(&name);
        if destination.parent() != Some(container_dir.as_path()) {
            bail!(
                "bundle container artifact destination escaped containers/: {}",
                name.to_string_lossy()
            );
        }
        fs::copy(&source, &destination).with_context(|| {
            format!(
                "failed to copy bundle container artifact {} to {}",
                source.display(),
                destination.display()
            )
        })?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn copy_bundle_container_plans(stage_root: &Path, plans: &[PathBuf]) -> Result<()> {
    let mut names = BTreeSet::new();
    let mut validated = Vec::with_capacity(plans.len());
    for plan in plans {
        let name = bundle_container_artifact_name(plan)?;
        if Path::new(&name).extension() != Some(OsStr::new("json")) {
            bail!(
                "bundle container plan requires a .json basename: {}",
                plan.display()
            );
        }
        if names.insert(name.clone()) == false {
            bail!(
                "bundle container plans must have unique basenames: {}",
                name.to_string_lossy()
            );
        }
        let source = plan.canonicalize().with_context(|| {
            format!("failed to resolve bundle container plan {}", plan.display())
        })?;
        if source.is_file() == false {
            bail!(
                "bundle container plan path is not a regular file: {}",
                plan.display()
            );
        }
        let file = fs::File::open(&source)?;
        let size = file.metadata()?.len();
        if size > MAX_BUNDLE_CONTAINER_PLAN_BYTES {
            bail!(
                "bundle container plan exceeds {}-byte limit: {}",
                MAX_BUNDLE_CONTAINER_PLAN_BYTES,
                plan.display()
            );
        }
        let mut contents = Vec::with_capacity(size as usize);
        file.take(MAX_BUNDLE_CONTAINER_PLAN_BYTES + 1)
            .read_to_end(&mut contents)?;
        if contents.len() as u64 > MAX_BUNDLE_CONTAINER_PLAN_BYTES {
            bail!(
                "bundle container plan exceeds {}-byte limit: {}",
                MAX_BUNDLE_CONTAINER_PLAN_BYTES,
                plan.display()
            );
        }
        let document: serde_json::Value = serde_json::from_slice(&contents).with_context(|| {
            format!(
                "bundle container plan is not valid JSON: {}",
                plan.display()
            )
        })?;
        if document.is_object() == false {
            bail!(
                "bundle container plan root must be an object: {}",
                plan.display()
            );
        }
        validated.push((contents, name));
    }

    if validated.is_empty() {
        return Ok(());
    }
    let plan_dir = stage_root.join("containers/plans");
    fs::create_dir_all(&plan_dir)?;
    for (contents, name) in validated {
        let destination = plan_dir.join(&name);
        if destination.parent() != Some(plan_dir.as_path()) {
            bail!(
                "bundle container plan destination escaped containers/plans/: {}",
                name.to_string_lossy()
            );
        }
        fs::write(&destination, contents).with_context(|| {
            format!(
                "failed to copy bundle container plan to {}",
                destination.display()
            )
        })?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn bundle_container_artifact_name(path: &Path) -> Result<OsString> {
    let name = path.file_name().with_context(|| {
        format!(
            "bundle container artifact must have a normal nonempty basename: {}",
            path.display()
        )
    })?;
    let mut components = Path::new(name).components();
    let Some(Component::Normal(normal)) = components.next() else {
        bail!(
            "bundle container artifact must have a normal nonempty basename: {}",
            path.display()
        );
    };
    if components.next().is_some() {
        bail!(
            "bundle container artifact basename must not contain a path: {}",
            path.display()
        );
    }
    Ok(normal.to_os_string())
}

fn install_bundle_executable(source: &Path, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination).with_context(|| {
        format!(
            "failed to install bundle executable {} to {}",
            source.display(),
            destination.display()
        )
    })?;
    fs::set_permissions(destination, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn copy_bundle_runtime_dependencies(
    binary_path: &Path,
    output_dir: &Path,
    library_search_dirs: &[PathBuf],
    copy_builder_toolchain_runtimes: bool,
) -> Result<()> {
    let mut copied_names = BTreeSet::new();
    for dependency in read_bundle_ldd_dependencies(binary_path)? {
        let Some(dep_name) = dependency.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if should_skip_bundle_dependency(dep_name, copy_builder_toolchain_runtimes) {
            continue;
        }
        if copied_names.insert(dep_name.to_string()) == false {
            continue;
        }
        copy_bundle_file_following_symlinks(&dependency, &output_dir.join(dep_name))?;
    }

    if is_elf(binary_path)? == false {
        return Ok(());
    }

    let mut unresolved = Vec::new();
    for dependency_name in read_elf_needed_libraries(binary_path)? {
        if should_skip_bundle_dependency(&dependency_name, copy_builder_toolchain_runtimes) {
            continue;
        }
        if copied_names.contains(&dependency_name) {
            continue;
        }
        if let Some(resolved_path) =
            resolve_bundle_dependency_by_name(library_search_dirs, &dependency_name)
        {
            copy_bundle_file_following_symlinks(
                &resolved_path,
                &output_dir.join(&dependency_name),
            )?;
            copied_names.insert(dependency_name);
        } else {
            unresolved.push(dependency_name);
        }
    }

    if unresolved.is_empty() == false {
        bail!(
            "unable to resolve bundle runtime dependencies for {}: {}",
            binary_path.display(),
            unresolved.join(" ")
        );
    }

    Ok(())
}

fn should_skip_bundle_dependency(
    dependency_name: &str,
    copy_builder_toolchain_runtimes: bool,
) -> bool {
    if dependency_name.starts_with("ld-linux-")
        || dependency_name.starts_with("libnss_")
        || matches!(
            dependency_name,
            "libc.so.6"
                | "libm.so.6"
                | "libresolv.so.2"
                | "libdl.so.2"
                | "libpthread.so.0"
                | "librt.so.1"
                | "libutil.so.1"
                | "libanl.so.1"
                | "libmemusage.so"
                | "libBrokenLocale.so.1"
        )
    {
        return true;
    }

    if copy_builder_toolchain_runtimes == false
        && matches!(dependency_name, "libstdc++.so.6" | "libgcc_s.so.1")
    {
        return true;
    }

    false
}

fn resolve_bundle_dependency_by_name(
    library_search_dirs: &[PathBuf],
    dependency_name: &str,
) -> Option<PathBuf> {
    for search_dir in library_search_dirs {
        if search_dir.is_dir() == false {
            continue;
        }
        let candidate = search_dir.join(dependency_name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn copy_bundle_file_following_symlinks(source: &Path, destination: &Path) -> Result<()> {
    let resolved = source
        .canonicalize()
        .unwrap_or_else(|_| source.to_path_buf());
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&resolved, destination).with_context(|| {
        format!(
            "failed to copy bundle dependency {} to {}",
            resolved.display(),
            destination.display()
        )
    })?;
    let permissions = fs::metadata(&resolved)?.permissions();
    fs::set_permissions(destination, permissions)?;
    Ok(())
}

fn copy_bundle_ebpf_objects(
    stage_root: &Path,
    build_dir: &Path,
    ebpf_files: &[PathBuf],
) -> Result<()> {
    for ebpf_file in ebpf_files {
        if ebpf_file.as_os_str().is_empty() {
            continue;
        }
        let destination = stage_root.join(bundle_entry_name(ebpf_file)?);
        fs::copy(ebpf_file, &destination).with_context(|| {
            format!(
                "failed to copy bundle eBPF object {} to {}",
                ebpf_file.display(),
                destination.display()
            )
        })?;
    }

    let mut entries =
        fs::read_dir(build_dir)?.collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_file() == false {
            continue;
        }
        if path
            .file_name()
            .and_then(OsStr::to_str)
            .map(|name| name.ends_with(".ebpf.o"))
            .unwrap_or(false)
            == false
        {
            continue;
        }
        let destination = stage_root.join(bundle_entry_name(&path)?);
        fs::copy(&path, &destination).with_context(|| {
            format!(
                "failed to copy generated bundle eBPF object {} to {}",
                path.display(),
                destination.display()
            )
        })?;
    }
    Ok(())
}

fn emit_flat_bundle(stage_root: &Path, output_path: &Path) -> Result<()> {
    let output_parent = output_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(std::env::current_dir()?);
    fs::create_dir_all(&output_parent)?;
    let output_temp = output_path.with_extension("tmp");
    let mut command = Command::new("tar");
    command
        .arg("--zstd")
        .arg("--sort=name")
        .arg("--mtime=UTC 2024-01-01")
        .arg("--owner=0")
        .arg("--group=0")
        .arg("--numeric-owner")
        .arg("--pax-option=delete=atime,delete=ctime")
        .arg("-cf")
        .arg(&output_temp)
        .arg("-C")
        .arg(stage_root)
        .arg(".");
    run_command(&mut command, "flat bundle archive creation")?;
    fs::rename(&output_temp, output_path)?;
    Ok(())
}

fn parse_build_args(raw_build_args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut build_args = BTreeMap::new();
    for raw in raw_build_args {
        let (name, value) = parse_key_value(raw, "--build-arg")?;
        build_args.insert(name, value);
    }
    Ok(build_args)
}

fn materialize_base_into_workspace(
    registry: &Registry,
    storage: &StorageRoot,
    session: &BuildSession,
    workspace_root: &Path,
    resolved: &ResolvedBuildSpec,
) -> Result<String> {
    match &resolved.from.source {
        FromSource::Scratch => Ok(format!("scratch:{}", resolved.from.arch.as_str())),
        FromSource::LocalBase(reference) => {
            let (base_name, base_tag) = split_named_base_ref(reference)?;
            let artifact = registry
                .lookup_named_base(&base_name, &base_tag, resolved.from.arch.as_str())?
                .with_context(|| {
                    format!(
                        "unknown local base {reference} for architecture {}",
                        resolved.from.arch.as_str()
                    )
                })?;
            let import_mount =
                LoopbackBtrfs::from_blob_in(session.tmp_root(), Path::new(&artifact.path))?;
            let imported_root = import_mount.receive_blob(Path::new(&artifact.path))?;
            copy_tree(&imported_root, workspace_root)?;
            Ok(format!("local-base:{}", artifact.digest))
        }
        FromSource::Remote {
            remote,
            image,
            force_refresh,
        } => {
            let materialized = materialize_remote_base_root(
                registry,
                storage,
                session,
                remote,
                image,
                resolved.from.arch,
                *force_refresh,
            )?;
            copy_tree(&materialized.root, workspace_root)?;
            Ok(materialized.identity)
        }
    }
}

fn execute_steps(
    storage: &StorageRoot,
    session: &BuildSession,
    workspace_root: &Path,
    base_identity: &str,
    resolved: &ResolvedBuildSpec,
    contexts: &BTreeMap<String, PathBuf>,
) -> Result<String> {
    let ctx = BuildCtx::new(
        storage,
        session,
        workspace_root,
        resolved.from.arch,
        contexts,
    )?;
    let mut parent_key = seed_step_cache_key(base_identity, resolved.from.arch);
    let mut pending_cached_rootfs: Option<PathBuf> = None;
    for step in &resolved.steps {
        ctx.copy_match_cache.borrow_mut().clear();
        let step_key = compute_step_cache_key(
            &parent_key,
            ctx.target_arch,
            step,
            ctx.contexts,
            Some(&ctx.copy_match_cache),
        )?;
        let cache_root = ctx
            .storage
            .step_cache_root(ctx.target_arch.as_str(), &step_key);
        let cached_rootfs = cache_root.join("rootfs");
        if cached_rootfs.exists() {
            pending_cached_rootfs = Some(cached_rootfs);
            parent_key = step_key;
            continue;
        }

        let _lock = FileLockGuard::acquire(
            ctx.storage,
            "step-cache",
            &format!("{}:{step_key}", ctx.target_arch.as_str()),
        )?;
        if cached_rootfs.exists() {
            pending_cached_rootfs = Some(cached_rootfs);
            parent_key = step_key;
            continue;
        }

        if let Some(rootfs) = pending_cached_rootfs.take() {
            restore_workspace_from_cache(&rootfs, ctx.workspace_root)?;
        }

        match step {
            ResolvedBuildStep::Copy(copy) => apply_copy(&ctx, copy)?,
            ResolvedBuildStep::Run(run) => {
                execute_run_step(ctx.workspace_root, ctx.host_arch, ctx.target_arch, run)?
            }
        }
        publish_step_cache(
            ctx.storage,
            ctx.session,
            ctx.target_arch,
            &step_key,
            ctx.workspace_root,
        )?;
        parent_key = step_key;
    }
    if let Some(rootfs) = pending_cached_rootfs {
        restore_workspace_from_cache(&rootfs, ctx.workspace_root)?;
    }
    Ok(parent_key)
}

fn execute_run_step(
    workspace_root: &Path,
    host_arch: Architecture,
    target_arch: Architecture,
    run: &ResolvedRun,
) -> Result<()> {
    let env_pairs = build_run_env_pairs(&run.env);
    fs::create_dir_all(workspace_root.join(run.workdir.trim_start_matches('/')))?;
    let executable =
        resolve_run_executable(workspace_root, &run.workdir, &run.argv[0], &env_pairs)?;
    let emulator = install_run_emulator(workspace_root, host_arch, target_arch)?;
    let current_exe =
        std::env::current_exe().context("failed to locate discombobulator executable")?;
    let request = ContainerRunCommand {
        root: workspace_root.to_path_buf(),
        cwd: run.workdir.clone(),
        mounts: Vec::new(),
        env: env_pairs,
        emulator,
        executable,
        argv: run.argv[1..].to_vec(),
    };
    let mut command = build_unshare_reexec_command(
        &current_exe,
        "internal-run",
        workspace_root.parent().with_context(|| {
            format!(
                "missing metalor runtime root for workspace {}",
                workspace_root.display()
            )
        })?,
        &request,
    )?;
    let result = run_command(&mut command, "RUN execution");
    cleanup_run_emulator(workspace_root)?;
    result
}

fn seed_step_cache_key(base_identity: &str, arch: Architecture) -> String {
    let mut hasher = Sha256::new();
    hasher.update(STEP_CACHE_VERSION.as_bytes());
    hasher.update(b"\nbase\n");
    hasher.update(base_identity.as_bytes());
    hasher.update(b"\narch\n");
    hasher.update(arch.as_str().as_bytes());
    hex::encode(hasher.finalize())
}

fn base_artifact_cache_key_from_step_key(step_key: &str, arch: Architecture) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ARTIFACT_CACHE_VERSION.as_bytes());
    hasher.update(b"\nbase-step\n");
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(step_key.as_bytes());
    hex::encode(hasher.finalize())
}

fn try_reuse_fully_cached_base(
    storage: &StorageRoot,
    resolved: &ResolvedBuildSpec,
    contexts: &BTreeMap<String, PathBuf>,
) -> Result<Option<FullyCachedBase>> {
    if matches!(&resolved.from.source, FromSource::Scratch) == false {
        return Ok(None);
    }

    let mut parent_key = seed_step_cache_key(
        &format!("scratch:{}", resolved.from.arch.as_str()),
        resolved.from.arch,
    );
    let mut final_cached_rootfs = None;
    for step in &resolved.steps {
        let step_key =
            compute_step_cache_key(&parent_key, resolved.from.arch, step, contexts, None)?;
        let cached_rootfs = storage
            .step_cache_root(resolved.from.arch.as_str(), &step_key)
            .join("rootfs");
        if cached_rootfs.exists() == false {
            return Ok(None);
        }
        parent_key = step_key;
        final_cached_rootfs = Some(cached_rootfs);
    }

    let artifact_key = base_artifact_cache_key_from_step_key(&parent_key, resolved.from.arch);
    let cached_artifact =
        storage.artifact_blob_path("base", resolved.from.arch.as_str(), &artifact_key);
    if cached_artifact.exists() {
        let (path, digest, size_bytes) = cached_artifact_metadata(cached_artifact)?;
        return Ok(Some(FullyCachedBase::Artifact(path, digest, size_bytes)));
    }

    Ok(final_cached_rootfs.map(|rootfs| FullyCachedBase::Rootfs(parent_key, rootfs)))
}

fn compute_step_cache_key(
    parent_key: &str,
    arch: Architecture,
    step: &ResolvedBuildStep,
    contexts: &BTreeMap<String, PathBuf>,
    copy_match_cache: Option<&CopyMatchCache>,
) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(STEP_CACHE_VERSION.as_bytes());
    hasher.update(b"\nparent\n");
    hasher.update(parent_key.as_bytes());
    hasher.update(b"\narch\n");
    hasher.update(arch.as_str().as_bytes());
    match step {
        ResolvedBuildStep::Copy(copy) => {
            let (context_root, matches) =
                resolve_context_matches_for_copy(contexts, copy_match_cache, copy)?;
            hasher.update(b"\nstep\nCOPY\n");
            hasher.update(serde_json::to_vec(copy)?);
            for source in matches {
                hash_copy_source(&mut hasher, &context_root, &source)?;
            }
        }
        ResolvedBuildStep::Run(run) => {
            hasher.update(b"\nstep\nRUN\n");
            hasher.update(serde_json::to_vec(run)?);
            hasher.update(b"\nnetwork\nenabled\n");
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_copy_source(hasher: &mut Sha256, context_root: &Path, source: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    let relative = source.strip_prefix(context_root).with_context(|| {
        format!(
            "COPY source escapes the named context root: {}",
            source.display()
        )
    })?;
    let relative = path_to_unix(relative);
    hasher.update(b"\npath\n");
    hasher.update(relative.as_bytes());
    hasher.update(b"\nmode\n");
    hasher.update(metadata.permissions().mode().to_le_bytes());

    if metadata.file_type().is_socket() {
        bail!("COPY rejects sockets: {}", source.display());
    }
    if metadata.file_type().is_block_device()
        || metadata.file_type().is_char_device()
        || metadata.file_type().is_fifo()
    {
        bail!("COPY rejects special files: {}", source.display());
    }

    if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)?;
        ensure_context_symlink_target(context_root, source, &target)?;
        hasher.update(b"\ntype\nsymlink\n");
        hasher.update(target.as_os_str().as_bytes());
        return Ok(());
    }

    if metadata.is_dir() {
        hasher.update(b"\ntype\ndir\n");
        let mut children =
            fs::read_dir(source)?.collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            hash_copy_source(hasher, context_root, &child.path())?;
        }
        return Ok(());
    }

    hasher.update(b"\ntype\nfile\n");
    hasher.update(b"sha256:");
    hasher.update(sha256_file(source)?.as_bytes());
    Ok(())
}

fn resolve_context_matches_for_copy(
    contexts: &BTreeMap<String, PathBuf>,
    copy_match_cache: Option<&CopyMatchCache>,
    copy: &crate::plan::ResolvedCopy,
) -> Result<(PathBuf, Vec<PathBuf>)> {
    let context_root = contexts
        .get(&copy.context)
        .with_context(|| format!("undefined context {}", copy.context))?
        .clone();
    let cache_key = (copy.context.clone(), copy.source.clone());
    if let Some(cache) = copy_match_cache {
        if let Some(matches) = cache.borrow().get(&cache_key).cloned() {
            return Ok((context_root, matches));
        }
    }

    let matches = resolve_context_matches(&context_root, &copy.source)?;
    if matches.is_empty() {
        bail!(
            "COPY source {} matched nothing in context {}",
            copy.source,
            copy.context
        );
    }

    if let Some(cache) = copy_match_cache {
        cache.borrow_mut().insert(cache_key, matches.clone());
    }

    Ok((context_root, matches))
}

fn ensure_context_symlink_target(context_root: &Path, source: &Path, target: &Path) -> Result<()> {
    let resolved_target = if target.is_absolute() {
        PathBuf::from(target)
    } else {
        source.parent().unwrap_or(context_root).join(target)
    };
    let canonical_root = context_root
        .canonicalize()
        .unwrap_or_else(|_| context_root.to_path_buf());
    let canonical_target = resolved_target.canonicalize().unwrap_or(resolved_target);
    if canonical_target.starts_with(&canonical_root) == false {
        bail!(
            "COPY symlink escapes the named context root: {}",
            source.display()
        );
    }
    Ok(())
}

fn restore_workspace_from_cache(cached_rootfs: &Path, workspace_root: &Path) -> Result<()> {
    clear_directory(workspace_root)?;
    copy_tree(cached_rootfs, workspace_root)
}

fn publish_step_cache(
    storage: &StorageRoot,
    session: &BuildSession,
    arch: Architecture,
    step_key: &str,
    workspace_root: &Path,
) -> Result<()> {
    let cache_root = storage.step_cache_root(arch.as_str(), step_key);
    if cache_root.exists() {
        return Ok(());
    }

    let staging = TempDir::new_in(session.tmp_root())?;
    let staged_cache_root = staging.path().join("step-cache");
    let staged_rootfs = staged_cache_root.join("rootfs");
    copy_tree(workspace_root, &staged_rootfs)?;
    fs::write(
        staged_cache_root.join("metadata.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": STEP_CACHE_VERSION,
            "arch": arch.as_str(),
            "step_key": step_key,
        }))?,
    )?;

    if let Some(parent) = cache_root.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(&staged_cache_root, &cache_root) {
        Ok(()) => Ok(()),
        Err(error) if cache_root.exists() => {
            let _ = error;
            Ok(())
        }
        Err(error) => Err(error)
            .with_context(|| format!("failed to publish step cache {}", cache_root.display())),
    }
}

fn build_run_env_pairs(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut pairs = env.to_vec();
    if env.iter().any(|(key, _)| key == "PATH") == false {
        pairs.push((
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        ));
    }
    pairs
}

fn resolve_run_executable(
    workspace_root: &Path,
    workdir: &str,
    executable: &str,
    env_pairs: &[(String, String)],
) -> Result<String> {
    let candidate = if executable.contains('/') {
        resolve_container_path(workdir, executable)?
    } else {
        let path_value = env_pairs
            .iter()
            .rev()
            .find(|(key, _)| key == "PATH")
            .map(|(_, value)| value.as_str())
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        find_executable_in_path(workspace_root, path_value, executable)?
            .with_context(|| format!("RUN executable {executable} was not found in build root"))?
    };

    let host_path = workspace_root.join(candidate.trim_start_matches('/'));
    if host_path.exists() == false {
        bail!(
            "RUN executable {candidate} was not found in build root at {}",
            host_path.display()
        );
    }
    Ok(candidate)
}

fn find_executable_in_path(
    workspace_root: &Path,
    path_value: &str,
    executable: &str,
) -> Result<Option<String>> {
    for directory in path_value.split(':') {
        if directory.is_empty() {
            continue;
        }
        let candidate = normalize_absolute_path(&Path::new(directory).join(executable))?;
        let host_path = workspace_root.join(candidate.trim_start_matches('/'));
        if host_path.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn host_architecture() -> Result<Architecture> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(Architecture::X86_64),
        "aarch64" => Ok(Architecture::Arm64),
        "riscv64" => Ok(Architecture::Riscv64),
        other => bail!("unsupported host architecture {other}"),
    }
}

fn required_qemu_binary(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86_64 => "qemu-x86_64-static",
        Architecture::Arm64 => "qemu-aarch64-static",
        Architecture::Riscv64 => "qemu-riscv64-static",
    }
}

fn find_tool_in_path(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(tool);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn install_run_emulator(
    workspace_root: &Path,
    host_arch: Architecture,
    target_arch: Architecture,
) -> Result<Option<String>> {
    if host_arch == target_arch {
        return Ok(None);
    }

    let required_qemu = required_qemu_binary(target_arch);
    if find_tool_in_path(required_qemu).is_none() {
        bail!(
            "RUN execution for target architecture {} on host {} requires {} because this build step executes foreign-architecture binaries inside the target rootfs. Install qemu-user-static or otherwise make {} available in PATH. Cross-architecture builds that do not execute foreign-architecture RUN steps do not require QEMU.",
            target_arch.as_str(),
            host_arch.as_str(),
            required_qemu,
            required_qemu
        );
    }
    // The target rootfs comes from a base image, so its helper directory may be
    // a symlink.  Metalor stages the emulator through its confined mount-target
    // walk, which refuses symlinked components instead of writing through them.
    prepare_runtime_emulator(workspace_root, host_arch.as_str(), target_arch.as_str())
        .with_context(|| {
            format!(
                "failed to install {} into build root {}",
                required_qemu,
                workspace_root.display()
            )
        })
}

fn cleanup_run_emulator(workspace_root: &Path) -> Result<()> {
    let helper_root = workspace_root.join(RUN_HELPER_DIR.trim_start_matches('/'));
    if helper_root.exists() {
        remove_existing_path(&helper_root)?;
    }
    Ok(())
}

fn materialize_remote_base_root(
    registry: &Registry,
    storage: &StorageRoot,
    session: &BuildSession,
    remote_name: &str,
    image: &str,
    arch: Architecture,
    force_refresh: bool,
) -> Result<MaterializedBase> {
    if force_refresh == false {
        if let Some(import_record) =
            registry.lookup_oci_import(remote_name, image, arch.as_str())?
        {
            let rootfs = Path::new(&import_record.path).join("rootfs");
            if rootfs.exists() {
                registry.touch_remote_last_used(remote_name)?;
                registry.touch_oci_import_last_used(remote_name, image, arch.as_str())?;
                return Ok(MaterializedBase {
                    root: rootfs,
                    identity: format!("remote-manifest:{}", import_record.manifest_digest),
                });
            }
        }
    }

    let remote = registry
        .lookup_remote(remote_name)?
        .with_context(|| format!("unknown remote {remote_name}"))?;
    let _lock = FileLockGuard::acquire(
        storage,
        "oci-import",
        &format!("{}:{remote_name}:{image}", arch.as_str()),
    )?;
    if force_refresh == false {
        if let Some(import_record) =
            registry.lookup_oci_import(remote_name, image, arch.as_str())?
        {
            let rootfs = Path::new(&import_record.path).join("rootfs");
            if rootfs.exists() {
                registry.touch_remote_last_used(remote_name)?;
                registry.touch_oci_import_last_used(remote_name, image, arch.as_str())?;
                return Ok(MaterializedBase {
                    root: rootfs,
                    identity: format!("remote-manifest:{}", import_record.manifest_digest),
                });
            }
        }
    }
    let client = RegistryHttpClient::new(&remote)?;
    let image_reference = parse_remote_image_reference(image)?;
    let resolved_image = resolve_remote_image(&client, &remote, &image_reference, arch)?;
    let import_root = storage.import_root(arch.as_str(), &resolved_image.manifest_digest);
    let rootfs = import_root.join("rootfs");
    if rootfs.exists() {
        let identity = format!("remote-manifest:{}", resolved_image.manifest_digest);
        maybe_inject_test_fault("registry-update");
        registry.upsert_oci_import(&OciImportRecord {
            remote_name: remote_name.to_string(),
            image: image.to_string(),
            arch: arch.as_str().to_string(),
            manifest_digest: resolved_image.manifest_digest,
            path: import_root.display().to_string(),
        })?;
        registry.touch_remote_last_used(remote_name)?;
        return Ok(MaterializedBase {
            root: rootfs,
            identity,
        });
    }

    let import_staging = TempDir::new_in(session.tmp_root())?;
    let staged_import_root = import_staging.path().join("import");
    let staged_rootfs = staged_import_root.join("rootfs");
    fs::create_dir_all(&staged_rootfs)?;

    // Layers are streamed to private files beside the staged import rather
    // than buffered in memory, then unpacked through the expansion budget.
    let mut budget = OciImportBudget::new(OCI_IMPORT_LIMITS);
    for (index, layer) in resolved_image.layers.iter().enumerate() {
        let layer_path = import_staging.path().join(format!("layer-{index}.blob"));
        client.fetch_blob_to_file(
            &resolved_image.repository,
            &layer.digest,
            descriptor_size(layer.size, "layer")?,
            MAX_OCI_LAYER_BYTES,
            &layer_path,
        )?;
        budget.unpack_layer(&layer_path, layer.media_type.as_deref(), &staged_rootfs)?;
        fs::remove_file(&layer_path)?;
        maybe_inject_test_fault("remote-layer-unpack");
    }

    fs::write(
        staged_import_root.join("metadata.json"),
        serde_json::to_vec_pretty(&ImportedOciMetadata {
            remote_name: remote_name.to_string(),
            image: image.to_string(),
            arch: arch.as_str().to_string(),
            repository: resolved_image.repository.clone(),
            manifest_digest: resolved_image.manifest_digest.clone(),
        })?,
    )?;

    if let Some(parent) = import_root.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(&staged_import_root, &import_root) {
        Ok(()) => {}
        Err(error) if import_root.exists() => {
            let _ = error;
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to publish cached OCI import {}",
                    import_root.display()
                )
            });
        }
    }

    let identity = format!("remote-manifest:{}", resolved_image.manifest_digest);
    maybe_inject_test_fault("registry-update");
    registry.upsert_oci_import(&OciImportRecord {
        remote_name: remote_name.to_string(),
        image: image.to_string(),
        arch: arch.as_str().to_string(),
        manifest_digest: resolved_image.manifest_digest,
        path: import_root.display().to_string(),
    })?;
    registry.touch_remote_last_used(remote_name)?;
    Ok(MaterializedBase {
        root: import_root.join("rootfs"),
        identity,
    })
}

#[derive(Clone, Debug)]
struct ParsedRemoteImage {
    repository: String,
    reference: String,
}

#[derive(Clone, Debug)]
struct ResolvedRemoteImage {
    repository: String,
    manifest_digest: String,
    layers: Vec<OciBlobDescriptor>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciManifestList {
    manifests: Vec<OciPlatformDescriptor>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciPlatformDescriptor {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    digest: String,
    size: Option<u64>,
    platform: Option<OciPlatform>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciManifest {
    config: OciBlobDescriptor,
    layers: Vec<OciBlobDescriptor>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciBlobDescriptor {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    digest: String,
    size: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciPlatform {
    architecture: Option<String>,
    os: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciConfigBlob {
    architecture: Option<String>,
    os: Option<String>,
}

#[derive(Serialize)]
struct ImportedOciMetadata {
    remote_name: String,
    image: String,
    arch: String,
    repository: String,
    manifest_digest: String,
}

struct HttpBytesResponse {
    bytes: Vec<u8>,
    digest: Option<String>,
}

struct RegistryHttpClient {
    client: HttpClient,
    base_url: String,
    basic_auth: Option<(String, String)>,
    bearer_token: RefCell<Option<String>>,
}

impl RegistryHttpClient {
    fn new(remote: &RemoteRecord) -> Result<Self> {
        let base_url = registry_base_url(&remote.registry_host);
        validate_tooling_url(&reqwest::Url::parse(&base_url)?)?;
        Ok(Self {
            client: HttpClient::builder()
                .connect_timeout(REGISTRY_CONNECT_TIMEOUT)
                .timeout(REGISTRY_REQUEST_TIMEOUT)
                .redirect(RedirectPolicy::custom(|attempt| {
                    if attempt.previous().len() >= REGISTRY_REDIRECT_LIMIT {
                        return attempt.error("registry redirect limit exceeded");
                    }
                    let target = attempt.url();
                    if target.scheme() != "https" && is_loopback_http(target) == false {
                        return attempt.error("registry redirect rejected insecure target");
                    }
                    if attempt
                        .previous()
                        .last()
                        .is_some_and(|previous| previous.scheme() == "https")
                        && target.scheme() != "https"
                    {
                        return attempt.error("registry redirect rejected HTTPS downgrade");
                    }
                    attempt.follow()
                }))
                .build()?,
            base_url,
            basic_auth: load_registry_basic_auth(&remote.registry_host),
            bearer_token: RefCell::new(None),
        })
    }

    // A manifest reached through an index descriptor must be exactly the
    // descriptor's size; a root manifest named by tag or pin has no
    // descriptor and is bounded only by MAX_OCI_MANIFEST_BYTES.
    fn fetch_manifest(
        &self,
        repository: &str,
        reference: &str,
        declared_size: Option<u64>,
    ) -> Result<HttpBytesResponse> {
        if declared_size.is_some_and(|size| size > MAX_OCI_MANIFEST_BYTES) {
            bail!("registry manifest exceeds its declared byte limit");
        }
        let response = self.get_bytes(
            &format!("/v2/{repository}/manifests/{reference}"),
            Some(
                "application/vnd.oci.image.index.v1+json,\
                 application/vnd.docker.distribution.manifest.list.v2+json,\
                 application/vnd.oci.image.manifest.v1+json,\
                 application/vnd.docker.distribution.manifest.v2+json",
            ),
            declared_size.unwrap_or(MAX_OCI_MANIFEST_BYTES),
        )?;
        if declared_size.is_some_and(|size| size != response.bytes.len() as u64) {
            bail!("registry manifest size differs from its descriptor");
        }
        if let Some(digest) = response.digest.as_deref() {
            validate_oci_sha256_digest(digest)?;
            if sha256_prefixed(&response.bytes) != digest {
                bail!("registry manifest digest verification failed");
            }
        }
        maybe_inject_test_fault("remote-manifest-fetch");
        Ok(response)
    }

    fn fetch_blob(
        &self,
        repository: &str,
        digest: &str,
        declared_size: u64,
        maximum_bytes: u64,
    ) -> Result<Vec<u8>> {
        validate_oci_sha256_digest(digest)?;
        if declared_size > maximum_bytes {
            bail!("registry blob exceeds its declared byte limit");
        }
        let bytes = self
            .get_bytes(
                &format!("/v2/{repository}/blobs/{digest}"),
                None,
                declared_size,
            )?
            .bytes;
        if declared_size != bytes.len() as u64 {
            bail!("registry blob size differs from its descriptor");
        }
        if sha256_prefixed(&bytes) != digest {
            bail!("registry blob digest verification failed");
        }
        maybe_inject_test_fault("remote-layer-download");
        Ok(bytes)
    }

    // Streams a blob to a new private file, hashing it as it arrives, so a
    // layer never has to fit in memory.  The body must be exactly the
    // descriptor's size and digest; anything else fails closed.
    fn fetch_blob_to_file(
        &self,
        repository: &str,
        digest: &str,
        declared_size: u64,
        maximum_bytes: u64,
        destination: &Path,
    ) -> Result<()> {
        validate_oci_sha256_digest(digest)?;
        if declared_size > maximum_bytes {
            bail!("registry blob exceeds its declared byte limit");
        }
        let mut response = self.get_response(&format!("/v2/{repository}/blobs/{digest}"), None)?;
        let status = response.status();
        if status.is_success() == false {
            let _ = read_bounded_response(response, MAX_REGISTRY_ERROR_BYTES, "registry response");
            bail!("registry request failed with {status}");
        }
        if response
            .content_length()
            .is_some_and(|length| length > declared_size)
        {
            bail!("registry response exceeds its declared byte limit");
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination)
            .with_context(|| format!("failed to create {}", destination.display()))?;
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = vec![0_u8; OCI_LAYER_STREAM_BUFFER_BYTES];
        loop {
            let count = response
                .read(&mut buffer)
                .context("failed to stream registry blob")?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > declared_size {
                bail!("registry response exceeds its streamed byte limit");
            }
            hasher.update(&buffer[..count]);
            output
                .write_all(&buffer[..count])
                .context("failed to write streamed registry blob")?;
        }
        output.flush()?;
        if total != declared_size {
            bail!("registry blob size differs from its descriptor");
        }
        if format!("sha256:{}", hex::encode(hasher.finalize())) != digest {
            bail!("registry blob digest verification failed");
        }
        maybe_inject_test_fault("remote-layer-download");
        Ok(())
    }

    fn get_bytes(
        &self,
        path: &str,
        accept: Option<&str>,
        maximum_bytes: u64,
    ) -> Result<HttpBytesResponse> {
        let response = self.get_response(path, accept)?;
        self.finish_response(response, maximum_bytes)
    }

    fn get_response(
        &self,
        path: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::blocking::Response> {
        let url = format!("{}{}", self.base_url, path);
        let first = self.issue_request(&url, accept, self.bearer_token.borrow().as_deref())?;
        if first.status() == StatusCode::UNAUTHORIZED {
            let challenge = first
                .headers()
                .get(WWW_AUTHENTICATE)
                .context("registry returned 401 without WWW-Authenticate")?
                .to_str()
                .context("registry returned invalid WWW-Authenticate header")?
                .to_string();
            let (scheme, _) = parse_www_authenticate(&challenge)?;
            if scheme.eq_ignore_ascii_case("Basic") {
                if self.basic_auth.is_some() {
                    bail!(
                        "registry request failed: configured DOCKER_CONFIG basic auth was rejected"
                    );
                }
                bail!(
                    "registry request requires basic auth and no matching DOCKER_CONFIG credentials were found"
                );
            }
            let token = self.obtain_bearer_token(&challenge)?;
            self.bearer_token.replace(Some(token.clone()));
            return self.issue_request(&url, accept, Some(&token));
        }

        Ok(first)
    }

    fn issue_request(
        &self,
        url: &str,
        accept: Option<&str>,
        bearer_token: Option<&str>,
    ) -> Result<reqwest::blocking::Response> {
        let mut request = self.client.get(url);
        if let Some(value) = accept {
            request = request.header(ACCEPT, value);
        }
        if let Some((username, password)) = &self.basic_auth {
            request = request.basic_auth(username, Some(password));
        }
        if let Some(token) = bearer_token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        request.send().context("registry request failed")
    }

    fn finish_response(
        &self,
        response: reqwest::blocking::Response,
        maximum_bytes: u64,
    ) -> Result<HttpBytesResponse> {
        let status = response.status();
        let digest = response
            .headers()
            .get("Docker-Content-Digest")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string());
        let bytes = read_bounded_response(
            response,
            if status.is_success() {
                maximum_bytes
            } else {
                MAX_REGISTRY_ERROR_BYTES
            },
            "registry response",
        )?;
        if status.is_success() == false {
            bail!("registry request failed with {status}");
        }
        Ok(HttpBytesResponse { bytes, digest })
    }

    fn obtain_bearer_token(&self, challenge: &str) -> Result<String> {
        let (scheme, parameters) = parse_www_authenticate(challenge)?;
        if scheme.eq_ignore_ascii_case("Bearer") == false {
            bail!("unsupported registry auth challenge");
        }

        let realm = parameters
            .get("realm")
            .context("registry auth challenge missing realm")?;
        let mut url = reqwest::Url::parse(realm)?;
        validate_tooling_url(&url)?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(service) = parameters.get("service") {
                query.append_pair("service", service);
            }
            if let Some(scope) = parameters.get("scope") {
                query.append_pair("scope", scope);
            }
        }

        let mut request = self.client.get(url);
        if let Some((username, password)) = &self.basic_auth {
            request = request.basic_auth(username, Some(password));
        }
        let response = request
            .send()
            .context("failed to request registry bearer token")?;
        let status = response.status();
        let body = read_bounded_response(
            response,
            if status.is_success() {
                MAX_REGISTRY_TOKEN_BYTES
            } else {
                MAX_REGISTRY_ERROR_BYTES
            },
            "registry token response",
        )?;
        if status.is_success() == false {
            bail!("registry token request failed with {status}");
        }
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        value
            .get("token")
            .or_else(|| value.get("access_token"))
            .and_then(|token| token.as_str())
            .map(|token| token.to_string())
            .context("registry token response missing token")
    }
}

fn is_loopback_http(url: &reqwest::Url) -> bool {
    url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        })
}

fn validate_tooling_url(url: &reqwest::Url) -> Result<()> {
    if url.scheme() == "https" || is_loopback_http(url) {
        return Ok(());
    }
    bail!("registry tooling requires verified HTTPS outside loopback")
}

fn read_bounded_response(
    mut response: reqwest::blocking::Response,
    maximum_bytes: u64,
    kind: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes)
    {
        bail!("{kind} exceeds its declared byte limit");
    }
    let mut bytes =
        Vec::with_capacity(response.content_length().unwrap_or(0).min(maximum_bytes) as usize);
    response
        .by_ref()
        .take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read bounded {kind}"))?;
    if bytes.len() as u64 > maximum_bytes {
        bail!("{kind} exceeds its streamed byte limit");
    }
    Ok(bytes)
}

fn resolve_remote_image(
    client: &RegistryHttpClient,
    remote: &RemoteRecord,
    image: &ParsedRemoteImage,
    arch: Architecture,
) -> Result<ResolvedRemoteImage> {
    let repository =
        apply_remote_repository_prefix(remote.repository_prefix.as_deref(), &image.repository);
    validate_oci_repository_name(&repository)?;
    let manifest_response = client.fetch_manifest(&repository, &image.reference, None)?;
    let manifest_value: serde_json::Value = serde_json::from_slice(&manifest_response.bytes)?;

    if manifest_value.get("manifests").is_some() {
        let manifest_list: OciManifestList = serde_json::from_value(manifest_value)?;
        let selected = manifest_list
            .manifests
            .into_iter()
            .find(|descriptor| platform_matches_target(descriptor.platform.as_ref(), arch))
            .with_context(|| {
                format!(
                    "no linux/{} manifest found for remote image {}",
                    arch.as_str(),
                    image.reference
                )
            })?;
        if let Some(media_type) = selected.media_type.as_deref() {
            let supported = media_type.contains("manifest");
            if supported == false {
                bail!("unsupported manifest descriptor media type {media_type}");
            }
        }
        validate_oci_sha256_digest(&selected.digest)?;
        let child_size = descriptor_size(selected.size, "manifest")?;
        let child_response =
            client.fetch_manifest(&repository, &selected.digest, Some(child_size))?;
        let child_digest = verify_manifest_digest(
            &child_response.bytes,
            Some(&selected.digest),
            child_response.digest.as_deref(),
        )?;
        return resolve_remote_manifest(
            client,
            &repository,
            &child_response.bytes,
            &child_digest,
            arch,
        );
    }

    let manifest_digest = verify_manifest_digest(
        &manifest_response.bytes,
        reference_digest(&image.reference),
        manifest_response.digest.as_deref(),
    )?;
    resolve_remote_manifest(
        client,
        &repository,
        &manifest_response.bytes,
        &manifest_digest,
        arch,
    )
}

fn resolve_remote_manifest(
    client: &RegistryHttpClient,
    repository: &str,
    manifest_bytes: &[u8],
    manifest_digest: &str,
    arch: Architecture,
) -> Result<ResolvedRemoteImage> {
    let manifest: OciManifest = serde_json::from_slice(manifest_bytes)?;
    validate_oci_sha256_digest(&manifest.config.digest)?;
    let config_size = descriptor_size(manifest.config.size, "config")?;
    let mut compressed_bytes = 0_u64;
    for layer in &manifest.layers {
        validate_oci_sha256_digest(&layer.digest)?;
        compressed_bytes = compressed_bytes
            .checked_add(descriptor_size(layer.size, "layer")?)
            .context("OCI image compressed byte count overflow")?;
    }
    if compressed_bytes > MAX_OCI_IMAGE_COMPRESSED_BYTES {
        bail!(
            "OCI image exceeds its compressed byte budget of {MAX_OCI_IMAGE_COMPRESSED_BYTES} bytes"
        );
    }
    let config_bytes = client.fetch_blob(
        repository,
        &manifest.config.digest,
        config_size,
        MAX_OCI_CONFIG_BYTES,
    )?;
    let config: OciConfigBlob = serde_json::from_slice(&config_bytes)?;
    validate_remote_platform(config.os.as_deref(), config.architecture.as_deref(), arch)?;
    Ok(ResolvedRemoteImage {
        repository: repository.to_string(),
        manifest_digest: manifest_digest.to_string(),
        layers: manifest.layers,
    })
}

// OCI descriptors must declare the exact byte size of what they reference;
// Discombobulator binds every downloaded manifest and blob to that size in
// addition to its digest, so a descriptor without one fails closed.
fn descriptor_size(size: Option<u64>, kind: &str) -> Result<u64> {
    size.with_context(|| format!("OCI {kind} descriptor is missing its declared size"))
}

fn parse_remote_image_reference(image: &str) -> Result<ParsedRemoteImage> {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        bail!("remote image reference must not be empty");
    }
    if let Some((repository, digest)) = trimmed.split_once('@') {
        if repository.is_empty() || digest.is_empty() {
            bail!("remote image reference is invalid: {image}");
        }
        validate_oci_repository_name(repository)?;
        validate_oci_sha256_digest(digest)?;
        return Ok(ParsedRemoteImage {
            repository: repository.to_string(),
            reference: digest.to_string(),
        });
    }

    let last_slash = trimmed.rfind('/');
    let last_colon = trimmed.rfind(':');
    if let Some(index) = last_colon {
        if last_slash.map(|slash| index > slash).unwrap_or(true) {
            let repository = &trimmed[..index];
            let tag = &trimmed[index + 1..];
            if repository.is_empty() || tag.is_empty() {
                bail!("remote image reference is invalid: {image}");
            }
            validate_oci_repository_name(repository)?;
            validate_oci_tag(tag)?;
            return Ok(ParsedRemoteImage {
                repository: repository.to_string(),
                reference: tag.to_string(),
            });
        }
    }

    validate_oci_repository_name(trimmed)?;
    Ok(ParsedRemoteImage {
        repository: trimmed.to_string(),
        reference: "latest".to_string(),
    })
}

// Repository names and tags are spliced into registry URLs, so they must match
// the OCI distribution grammar exactly: lowercase path components made of
// alphanumeric runs joined by ".", "_", "__" or "-"+, separated by single
// "/", and tags of at most 128 word characters, "." or "-".  Anything else
// (dot segments, empty components, "?", "#", "%", whitespace, uppercase)
// could change which URL is requested, so it fails closed.
fn validate_oci_repository_name(repository: &str) -> Result<()> {
    let valid = repository.is_empty() == false
        && repository.len() <= 255
        && repository.split('/').all(oci_repository_component_is_valid);
    if valid == false {
        bail!("OCI repository name is invalid: {repository:?}");
    }
    Ok(())
}

fn oci_repository_component_is_valid(component: &str) -> bool {
    let bytes = component.as_bytes();
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if bytes.first().is_some_and(|byte| alphanumeric(*byte)) == false
        || bytes.last().is_some_and(|byte| alphanumeric(*byte)) == false
    {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        if alphanumeric(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && alphanumeric(bytes[index]) == false {
            index += 1;
        }
        let separator = &bytes[start..index];
        let allowed = separator == b"."
            || separator == b"_"
            || separator == b"__"
            || separator.iter().all(|byte| *byte == b'-');
        if allowed == false {
            return false;
        }
    }
    true
}

fn validate_oci_tag(tag: &str) -> Result<()> {
    let bytes = tag.as_bytes();
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let valid = (1..=128).contains(&bytes.len())
        && word(bytes[0])
        && bytes[1..]
            .iter()
            .all(|byte| word(*byte) || *byte == b'.' || *byte == b'-');
    if valid == false {
        bail!("OCI tag is invalid: {tag:?}");
    }
    Ok(())
}

fn apply_remote_repository_prefix(prefix: Option<&str>, repository: &str) -> String {
    match prefix {
        Some(prefix)
            if prefix.is_empty() == false
                && repository.starts_with(&(prefix.to_string() + "/")) == false =>
        {
            format!("{prefix}/{repository}")
        }
        _ => repository.to_string(),
    }
}

fn registry_base_url(registry_host: &str) -> String {
    let trimmed = registry_host.trim().trim_end_matches('/');
    let normalized = trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    if normalized == "docker.io" || normalized == "index.docker.io" {
        return "https://registry-1.docker.io".to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn load_registry_basic_auth(registry_host: &str) -> Option<(String, String)> {
    let docker_config = std::env::var_os("DOCKER_CONFIG")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".docker")));
    let config_path = docker_config?.join("config.json");
    let bytes = fs::read(config_path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let auths = value.get("auths")?.as_object()?;
    let normalized = registry_host
        .trim()
        .trim_end_matches('/')
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let mut candidates = vec![
        normalized.clone(),
        format!("https://{normalized}"),
        format!("http://{normalized}"),
    ];
    if normalized == "docker.io"
        || normalized == "index.docker.io"
        || normalized == "registry-1.docker.io"
    {
        candidates.push("https://index.docker.io/v1/".to_string());
        candidates.push("https://registry-1.docker.io".to_string());
    }
    for candidate in candidates {
        if let Some(auth) = auths
            .get(&candidate)
            .and_then(|entry| entry.get("auth"))
            .and_then(|value| value.as_str())
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(auth)
                .ok()?;
            let decoded = String::from_utf8(decoded).ok()?;
            let (username, password) = decoded.split_once(':')?;
            return Some((username.to_string(), password.to_string()));
        }
    }
    None
}

fn parse_www_authenticate(value: &str) -> Result<(String, BTreeMap<String, String>)> {
    let (scheme, rest) = value
        .split_once(' ')
        .context("invalid WWW-Authenticate header")?;
    let mut parameters = BTreeMap::new();
    for raw_pair in rest.split(',') {
        let (key, raw_value) = raw_pair
            .trim()
            .split_once('=')
            .context("invalid WWW-Authenticate parameter")?;
        parameters.insert(
            key.to_string(),
            raw_value.trim().trim_matches('"').to_string(),
        );
    }
    Ok((scheme.to_string(), parameters))
}

fn platform_matches_target(platform: Option<&OciPlatform>, arch: Architecture) -> bool {
    let Some(platform) = platform else {
        return false;
    };
    platform.os.as_deref().unwrap_or("linux") == "linux"
        && oci_architecture_matches(platform.architecture.as_deref(), arch)
}

fn validate_remote_platform(
    os: Option<&str>,
    architecture: Option<&str>,
    target_arch: Architecture,
) -> Result<()> {
    if os.unwrap_or("linux") != "linux" {
        bail!("remote OCI base is not a linux image");
    }
    if oci_architecture_matches(architecture, target_arch) == false {
        bail!(
            "remote OCI base architecture {:?} does not match requested {}",
            architecture,
            target_arch.as_str()
        );
    }
    Ok(())
}

fn oci_architecture_matches(value: Option<&str>, target_arch: Architecture) -> bool {
    let Some(value) = value else {
        return false;
    };
    match target_arch {
        Architecture::X86_64 => value == "amd64" || value == "x86_64",
        Architecture::Arm64 => value == "arm64" || value == "aarch64",
        Architecture::Riscv64 => value == "riscv64" || value == "riscv",
    }
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

// Every digest Discombobulator puts into a registry URL, a cache path or a
// comparison must be the canonical OCI sha256 form.  Other algorithms,
// uppercase hex and anything carrying URL or path syntax fail closed here.
fn validate_oci_sha256_digest(digest: &str) -> Result<()> {
    let canonical = digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if canonical == false {
        bail!("OCI digest must use canonical sha256 form: {digest:?}");
    }
    Ok(())
}

fn reference_digest(reference: &str) -> Option<&str> {
    reference.contains(':').then_some(reference)
}

// A manifest's identity is the hash of the bytes we received.  Neither the
// referencing descriptor nor the registry's Docker-Content-Digest header may
// substitute for it: an index or a pinned reference binds the child's exact
// bytes, and that binding is what makes layer digests trustworthy.
fn verify_manifest_digest(
    bytes: &[u8],
    expected: Option<&str>,
    advertised: Option<&str>,
) -> Result<String> {
    let actual = sha256_prefixed(bytes);
    for (label, digest) in [("referenced", expected), ("advertised", advertised)] {
        let Some(digest) = digest else { continue };
        validate_oci_sha256_digest(digest)
            .with_context(|| format!("unsupported {label} manifest digest"))?;
        if digest != actual {
            bail!("{label} manifest digest {digest} does not match received manifest {actual}");
        }
    }
    Ok(actual)
}

#[cfg(test)]
mod run_emulator_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn run_emulator_refuses_a_symlinked_helper_directory_in_the_rootfs() {
        let temp = tempfile::tempdir().unwrap();
        let tools = temp.path().join("tools");
        let outside = temp.path().join("outside");
        let workspace = temp.path().join("workspace");
        fs::create_dir_all(&tools).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        let (host, target) = match host_architecture().unwrap() {
            Architecture::X86_64 => (Architecture::X86_64, Architecture::Arm64),
            host => (host, Architecture::X86_64),
        };
        let qemu = tools.join(required_qemu_binary(target));
        fs::write(&qemu, b"fake qemu").unwrap();
        fs::set_permissions(&qemu, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, workspace.join(RUN_HELPER_DIR.trim_start_matches('/'))).unwrap();

        let original = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![tools.clone()];
        paths.extend(std::env::split_paths(&original));
        std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
        let result = install_run_emulator(&workspace, host, target);
        std::env::set_var("PATH", original);

        assert!(result.is_err(), "symlinked helper directory was written through");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}

#[cfg(test)]
mod manifest_digest_tests {
    use super::*;

    #[test]
    fn manifest_digest_binds_received_bytes() {
        let bytes = br#"{"schemaVersion":2}"#;
        let actual = sha256_prefixed(bytes);
        assert_eq!(verify_manifest_digest(bytes, None, None).unwrap(), actual);
        assert_eq!(
            verify_manifest_digest(bytes, Some(&actual), Some(&actual)).unwrap(),
            actual
        );
        let other = sha256_prefixed(b"tampered");
        assert!(verify_manifest_digest(bytes, Some(&other), None).is_err());
        assert!(verify_manifest_digest(bytes, Some(&actual), Some(&other)).is_err());
        assert!(verify_manifest_digest(bytes, None, Some(&other)).is_err());
        assert!(verify_manifest_digest(bytes, Some("sha512:00"), None).is_err());
    }

    #[test]
    fn only_digest_references_pin_manifest_bytes() {
        assert_eq!(reference_digest("sha256:abc"), Some("sha256:abc"));
        assert_eq!(reference_digest("latest"), None);
    }

    #[test]
    fn oci_digests_must_be_canonical_sha256() {
        let valid = format!("sha256:{}", "0123456789abcdef".repeat(4));
        validate_oci_sha256_digest(&valid).unwrap();
        for invalid in [
            String::new(),
            "sha256:".to_string(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "0".repeat(63)),
            format!("sha256:{}", "0".repeat(65)),
            format!("sha512:{}", "0".repeat(128)),
            format!("SHA256:{}", "0".repeat(64)),
            format!("sha256:{}/../x", "0".repeat(60)),
            format!("sha256:{}?x", "0".repeat(63)),
            format!(" sha256:{}", "0".repeat(64)),
        ] {
            assert!(
                validate_oci_sha256_digest(&invalid).is_err(),
                "{invalid:?} was accepted"
            );
        }
        let uppercase = format!("sha256:{}", "AB".repeat(32));
        assert!(verify_manifest_digest(b"{}", Some(&uppercase), None).is_err());
        assert!(parse_remote_image_reference(&format!("sample@{uppercase}")).is_err());
        assert!(parse_remote_image_reference(&format!("sample@{valid}")).is_ok());
    }

    #[test]
    fn oci_repository_names_and_tags_follow_the_distribution_grammar() {
        for valid in [
            "sample",
            "library/ubuntu",
            "a/b/c",
            "my-org/my.app",
            "a__b",
            "a---b",
            "docker.io/library/ubuntu",
            "0a/1b",
        ] {
            validate_oci_repository_name(valid).unwrap();
        }
        for invalid in [
            "",
            "Sample",
            "sample/",
            "/sample",
            "a//b",
            "..",
            "a/../b",
            "a/./b",
            "-a",
            "a-",
            "a..b",
            "a___b",
            "a._b",
            "a?b",
            "a#b",
            "a%2fb",
            "a b",
            "a\tb",
            "host:5000/a",
            "a@b",
        ] {
            assert!(
                validate_oci_repository_name(invalid).is_err(),
                "{invalid:?} was accepted"
            );
        }
        for valid in ["latest", "24.04", "v1.2-rc_3", "_x", "A"] {
            validate_oci_tag(valid).unwrap();
        }
        let long_tag = "a".repeat(129);
        for invalid in [
            "",
            ".x",
            "-x",
            "a?b",
            "a#b",
            "a/b",
            "a b",
            "a%20",
            long_tag.as_str(),
        ] {
            assert!(
                validate_oci_tag(invalid).is_err(),
                "{invalid:?} was accepted"
            );
        }
        assert!(parse_remote_image_reference("library/ubuntu:24.04").is_ok());
        assert!(parse_remote_image_reference("library/../ubuntu:24.04").is_err());
        assert!(parse_remote_image_reference("ubuntu:24.04?x=1").is_err());
        assert!(parse_remote_image_reference("Ubuntu").is_err());
    }
}

#[derive(Clone, Copy, Debug)]
struct OciImportLimits {
    layer_unpacked_bytes: u64,
    image_unpacked_bytes: u64,
    layer_entries: u64,
    image_entries: u64,
}

// Tracks what one image import has consumed so far.  Each layer may use the
// smaller of its own budget and what remains of the image's.
struct OciImportBudget {
    limits: OciImportLimits,
    unpacked_bytes: u64,
    entries: u64,
}

impl OciImportBudget {
    fn new(limits: OciImportLimits) -> Self {
        Self {
            limits,
            unpacked_bytes: 0,
            entries: 0,
        }
    }

    fn unpack_layer(&mut self, path: &Path, media_type: Option<&str>, rootfs: &Path) -> Result<()> {
        let image_bytes_left = self
            .limits
            .image_unpacked_bytes
            .saturating_sub(self.unpacked_bytes);
        let (byte_limit, byte_scope) = if image_bytes_left < self.limits.layer_unpacked_bytes {
            (image_bytes_left, "image")
        } else {
            (self.limits.layer_unpacked_bytes, "layer")
        };
        let image_entries_left = self.limits.image_entries.saturating_sub(self.entries);
        let (entry_limit, entry_scope) = if image_entries_left < self.limits.layer_entries {
            (image_entries_left, "image")
        } else {
            (self.limits.layer_entries, "layer")
        };

        let reader = BoundedExpansionReader {
            inner: open_oci_layer_decoder(path, media_type)?,
            limit: byte_limit,
            consumed: 0,
            exceeded: false,
        };
        let mut archive = Archive::new(reader);
        let result = apply_oci_archive(&mut archive, rootfs, entry_limit);
        let reader = archive.into_inner();
        if reader.exceeded {
            bail!("OCI {byte_scope} exceeds its decompressed byte budget of {byte_limit} bytes");
        }
        let entries = match result {
            Ok(entries) => entries,
            Err(error) if error.is::<OciEntryBudgetExceeded>() => {
                bail!(
                    "OCI {entry_scope} exceeds its archive entry budget of {entry_limit} entries"
                );
            }
            Err(error) => return Err(error),
        };
        self.unpacked_bytes += reader.consumed;
        self.entries += entries;
        Ok(())
    }
}

#[derive(Debug)]
struct OciEntryBudgetExceeded;

impl std::fmt::Display for OciEntryBudgetExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OCI archive entry budget exceeded")
    }
}

impl std::error::Error for OciEntryBudgetExceeded {}

// Counts every decompressed byte the tar reader consumes, including headers,
// padding, PAX records and skipped entry data, and fails the read as soon as
// the budget is crossed so a bomb never expands further than one buffer.
struct BoundedExpansionReader<R> {
    inner: R,
    limit: u64,
    consumed: u64,
    exceeded: bool,
}

impl<R: Read> Read for BoundedExpansionReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.exceeded {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "OCI decompressed byte budget exceeded",
            ));
        }
        let count = self.inner.read(buffer)?;
        self.consumed = self.consumed.saturating_add(count as u64);
        if self.consumed > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "OCI decompressed byte budget exceeded",
            ));
        }
        Ok(count)
    }
}

fn open_oci_layer_decoder(path: &Path, media_type: Option<&str>) -> Result<Box<dyn Read>> {
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut magic = [0_u8; 4];
    let mut magic_length = 0;
    while magic_length < magic.len() {
        let count = file.read(&mut magic[magic_length..])?;
        if count == 0 {
            break;
        }
        magic_length += count;
    }
    file.seek(SeekFrom::Start(0))?;
    let magic = &magic[..magic_length];

    let zstd = media_type
        .map(|value| value.contains("zstd") || value.contains("+zstd"))
        .unwrap_or_else(|| magic.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]));
    if zstd {
        let decoder =
            ZstdDecoder::new(file).context("failed to decode zstd-compressed OCI layer")?;
        return Ok(Box::new(decoder));
    }

    let gzip = media_type
        .map(|value| value.contains("+gzip") || value.contains(".gzip"))
        .unwrap_or_else(|| magic.starts_with(&[0x1f, 0x8b]));
    if gzip {
        Ok(Box::new(GzDecoder::new(std::io::BufReader::new(file))))
    } else {
        Ok(Box::new(std::io::BufReader::new(file)))
    }
}

fn apply_oci_archive<R: Read>(
    archive: &mut Archive<R>,
    rootfs: &Path,
    entry_limit: u64,
) -> Result<u64> {
    let mut entries = 0_u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        entries += 1;
        if entries > entry_limit {
            return Err(OciEntryBudgetExceeded.into());
        }
        let relative = normalize_archive_entry_path(&entry.path()?)?;
        if relative.as_os_str().is_empty() {
            continue;
        }

        if let Some(action) = classify_whiteout(&relative) {
            apply_whiteout(rootfs, action)?;
            continue;
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            let destination = prepare_rootfs_destination(rootfs, &relative)?;
            match fs::symlink_metadata(&destination) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || metadata.is_dir() == false {
                        remove_existing_path(&destination)?;
                        fs::create_dir(&destination)?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&destination)?;
                }
                Err(error) => return Err(error.into()),
            }
            fs::set_permissions(
                &destination,
                fs::Permissions::from_mode(entry.header().mode().unwrap_or(0o755)),
            )?;
            continue;
        }

        let destination = prepare_rootfs_destination(rootfs, &relative)?;
        remove_existing_path(&destination)?;

        if entry_type.is_symlink() {
            let target = entry
                .link_name()?
                .context("OCI symlink entry missing target")?;
            symlink(target, &destination)?;
            continue;
        }

        if entry_type.is_hard_link() {
            let target = entry
                .link_name()?
                .context("OCI hardlink entry missing target")?;
            let target = normalize_archive_entry_path(&target)?;
            let target = resolve_existing_rootfs_path(rootfs, &target, "OCI hardlink target")?;
            fs::hard_link(&target, &destination)?;
            continue;
        }

        if entry_type.is_character_special()
            || entry_type.is_block_special()
            || entry_type.is_fifo()
        {
            bail!(
                "OCI special file entry types are not supported: {}",
                relative.display()
            );
        }

        if entry_type.is_file() == false {
            continue;
        }

        entry.unpack(&destination)?;
        fs::set_permissions(
            &destination,
            fs::Permissions::from_mode(entry.header().mode().unwrap_or(0o644)),
        )?;
    }

    Ok(entries)
}

fn prepare_rootfs_destination(rootfs: &Path, relative: &Path) -> Result<PathBuf> {
    ensure_safe_rootfs_parents(rootfs, relative)?;
    Ok(rootfs.join(relative))
}

fn ensure_safe_rootfs_parents(rootfs: &Path, relative: &Path) -> Result<()> {
    let mut current = rootfs.to_path_buf();
    let Some(parent) = relative.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    for component in parent.components() {
        let std::path::Component::Normal(part) = component else {
            bail!(
                "OCI layer entry has invalid normalized parent path: {}",
                relative.display()
            );
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!(
                        "OCI layer entry traverses a symlinked parent path: {}",
                        relative.display()
                    );
                }
                if metadata.is_dir() == false {
                    bail!(
                        "OCI layer entry parent is not a directory: {}",
                        relative.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn resolve_existing_rootfs_path(
    rootfs: &Path,
    relative: &Path,
    description: &str,
) -> Result<PathBuf> {
    let path = prepare_rootfs_destination(rootfs, relative)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{description} is missing: {}", relative.display());
        }
        Err(error) => Err(error.into()),
    }
}

fn normalize_archive_entry_path(path: &Path) -> Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::RootDir
            | std::path::Component::ParentDir
            | std::path::Component::Prefix(_) => {
                bail!("OCI layer entry escapes the rootfs: {}", path.display());
            }
        }
    }
    Ok(normalized)
}

enum WhiteoutAction {
    Remove(PathBuf),
    Opaque(PathBuf),
}

fn classify_whiteout(path: &Path) -> Option<WhiteoutAction> {
    let file_name = path.file_name()?.to_str()?;
    if file_name == ".wh..wh..opq" {
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        return Some(WhiteoutAction::Opaque(parent));
    }
    let removed = file_name.strip_prefix(".wh.")?;
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    Some(WhiteoutAction::Remove(parent.join(removed)))
}

fn apply_whiteout(rootfs: &Path, action: WhiteoutAction) -> Result<()> {
    match action {
        WhiteoutAction::Remove(path) => {
            let target = prepare_rootfs_destination(rootfs, &path)?;
            remove_existing_path(&target)
        }
        WhiteoutAction::Opaque(path) => {
            let directory = prepare_rootfs_destination(rootfs, &path)?;
            match fs::symlink_metadata(&directory) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || metadata.is_dir() == false {
                        bail!(
                            "OCI opaque whiteout target is not a directory: {}",
                            path.display()
                        );
                    }
                    for entry in fs::read_dir(&directory)? {
                        let entry = entry?;
                        remove_existing_path(&entry.path())?;
                    }
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

fn remove_existing_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_dir() && metadata.file_type().is_symlink() == false {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn apply_copy(ctx: &BuildCtx, copy: &crate::plan::ResolvedCopy) -> Result<()> {
    let (context_root, matches) =
        resolve_context_matches_for_copy(ctx.contexts, Some(&ctx.copy_match_cache), copy)?;

    let destination = ctx
        .workspace_root
        .join(copy.destination.trim_start_matches('/'));
    let destination_is_directory =
        matches.len() > 1 || destination.to_string_lossy().ends_with('/');
    if destination_is_directory {
        fs::create_dir_all(&destination)?;
    }

    for source in matches {
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_socket() {
            bail!("COPY rejects sockets: {}", source.display());
        }
        if metadata.file_type().is_block_device()
            || metadata.file_type().is_char_device()
            || metadata.file_type().is_fifo()
        {
            bail!("COPY rejects special files: {}", source.display());
        }

        let target = if destination_is_directory {
            destination.join(source.file_name().unwrap_or_else(|| OsStr::new("copy")))
        } else {
            destination.clone()
        };

        copy_context_entry(&context_root, &source, &target)?;
    }

    Ok(())
}

fn resolve_context_matches(context_root: &Path, pattern: &str) -> Result<Vec<PathBuf>> {
    if pattern.contains('*') {
        let mut matches = Vec::new();
        for entry in WalkDir::new(context_root).follow_links(false).min_depth(1) {
            let entry = entry?;
            let relative = entry.path().strip_prefix(context_root)?;
            let relative = path_to_unix(relative);
            if match_pattern(pattern, &relative)? {
                matches.push(entry.path().to_path_buf());
            }
        }
        matches.sort();
        Ok(matches)
    } else {
        let candidate = context_root.join(pattern);
        let canonical = candidate
            .canonicalize()
            .with_context(|| format!("COPY source {} does not exist", candidate.display()))?;
        let canonical_root = context_root.canonicalize()?;
        if canonical.starts_with(&canonical_root) == false {
            bail!("COPY source escapes the named context root");
        }
        Ok(vec![candidate])
    }
}

fn copy_survivors(workspace_root: &Path, final_tree: &Path, matched: &[PathBuf]) -> Result<()> {
    // A leaf-only SURVIVE still needs its parents. Creating them implicitly
    // would use the builder's umask and can make EXECUTE unreachable.
    let mut parents = BTreeSet::new();
    for source in matched {
        let relative = source.strip_prefix(workspace_root)?;
        for parent in relative
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
        {
            if !parents.insert(parent) {
                break;
            }
        }
    }
    for parent in parents {
        let source = workspace_root.join(parent);
        if !fs::symlink_metadata(&source)?.is_dir() {
            bail!("SURVIVE parent is not a directory: {}", parent.display());
        }
        copy_internal_entry(&source, &final_tree.join(parent))?;
    }
    for source in matched {
        let relative = source.strip_prefix(workspace_root)?;
        let destination = final_tree.join(relative);
        copy_internal_entry(source, &destination)?;
    }
    Ok(())
}

fn assemble_app_tree(
    workspace_root: &Path,
    final_tree: &Path,
    resolved: &ResolvedBuildSpec,
) -> Result<()> {
    fs::create_dir_all(final_tree)?;
    // rootfs is the public portion of an artifact envelope. Its descendants
    // retain their copied source modes, while the root must remain traversable.
    fs::set_permissions(final_tree, fs::Permissions::from_mode(0o755))?;
    if resolved.survives.is_empty() {
        bail!("app builds require at least one SURVIVE path");
    }

    let matched = resolve_survivors(workspace_root, &resolved.survives)?;
    if matched.is_empty() {
        bail!("SURVIVE matched nothing");
    }

    copy_survivors(workspace_root, final_tree, &matched)?;

    let execute = resolved
        .execute
        .as_ref()
        .context("app builds require EXECUTE")?;
    let execute_path = final_tree.join(execute[0].trim_start_matches('/'));
    if execute_path.exists() == false {
        bail!(
            "EXECUTE target {} is not present in the declared survivor set",
            execute[0]
        );
    }

    copy_elf_runtime_closure(
        workspace_root,
        final_tree,
        &matched,
        &resolved.env,
        resolved.from.arch,
    )?;
    Ok(())
}

fn resolve_survivors(workspace_root: &Path, patterns: &[String]) -> Result<Vec<PathBuf>> {
    let mut results = BTreeSet::new();
    for pattern in patterns {
        let relative_pattern = pattern.trim_start_matches('/');
        if relative_pattern.contains('*') {
            for entry in WalkDir::new(workspace_root)
                .follow_links(false)
                .min_depth(1)
            {
                let entry = entry?;
                let relative = entry.path().strip_prefix(workspace_root)?;
                let relative = path_to_unix(relative);
                if match_pattern(relative_pattern, &relative)? {
                    results.insert(entry.path().to_path_buf());
                }
            }
        } else {
            let source = workspace_root.join(relative_pattern);
            if source.exists() {
                results.insert(source);
            }
        }
    }

    Ok(results.into_iter().collect())
}

fn write_launch_metadata(path: &Path, resolved: &ResolvedBuildSpec) -> Result<()> {
    let execute = resolved
        .execute
        .as_ref()
        .context("app builds require EXECUTE")?;
    let payload = LaunchMetadata {
        execute_path: execute[0].clone(),
        execute_args: execute[1..].to_vec(),
        execute_env: resolved
            .env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect(),
        execute_cwd: resolved.workdir.clone(),
        execute_arch: resolved.from.arch.as_str().to_string(),
    };
    fs::write(path, serde_json::to_vec_pretty(&payload)?)?;
    Ok(())
}

fn discombobulator_blob_header() -> &'static [u8] {
    b"PRODIGY-DISCOMBOBULATOR-APP-CONTAINER\ncontract=prodigy-container-artifact\ncontract_version=1\n\n"
}

fn output_blob_header(output_kind: OutputKind) -> Option<&'static [u8]> {
    match output_kind {
        OutputKind::App => Some(discombobulator_blob_header()),
        OutputKind::Base => None,
    }
}

fn publish_cached_artifact(
    storage: &StorageRoot,
    session: &BuildSession,
    kind: &str,
    arch: Architecture,
    artifact_root: &Path,
    artifact_key_override: Option<String>,
) -> Result<(PathBuf, String, i64)> {
    let artifact_key = match artifact_key_override {
        Some(value) => value,
        None => compute_artifact_cache_key(artifact_root)?,
    };
    let cached_artifact = storage.artifact_blob_path(kind, arch.as_str(), &artifact_key);
    if cached_artifact.exists() {
        return cached_artifact_metadata(cached_artifact);
    }

    let _lock = FileLockGuard::acquire(
        storage,
        "artifact",
        &format!("{kind}:{}:{artifact_key}", arch.as_str()),
    )?;
    if cached_artifact.exists() {
        return cached_artifact_metadata(cached_artifact);
    }

    let staging = TempDir::new_in(session.tmp_root())?;
    let staged_blob = staging.path().join(format!("{artifact_key}.zst"));
    emit_btrfs_blob(session.tmp_root(), artifact_root, &staged_blob)?;
    maybe_inject_test_fault("final-blob-export");

    if let Some(parent) = cached_artifact.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(&staged_blob, &cached_artifact) {
        Ok(()) => {}
        Err(error) if cached_artifact.exists() => {
            let _ = error;
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to publish cached artifact {}",
                    cached_artifact.display()
                )
            });
        }
    }

    cached_artifact_metadata(cached_artifact)
}

fn cached_artifact_metadata(path: PathBuf) -> Result<(PathBuf, String, i64)> {
    let digest = sha256_file(&path)?;
    let size_bytes = fs::metadata(&path)?.len() as i64;
    Ok((path, digest, size_bytes))
}

fn compute_artifact_cache_key(root: &Path) -> Result<String> {
    let mut entries = WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .collect::<std::result::Result<Vec<_>, walkdir::Error>>()?;
    entries.sort_by_key(|entry| path_to_unix(entry.path().strip_prefix(root).unwrap()));

    let mut hasher = Sha256::new();
    hasher.update(ARTIFACT_CACHE_VERSION.as_bytes());
    hasher.update((fs::metadata(root)?.permissions().mode() & 0o7777).to_le_bytes());
    for entry in entries {
        let relative = entry.path().strip_prefix(root)?;
        let relative = path_to_unix(relative);
        let metadata = fs::symlink_metadata(entry.path())?;
        hasher.update(b"\npath\n");
        hasher.update(relative.as_bytes());
        hasher.update(b"\nmode\n");
        hasher.update((metadata.permissions().mode() & 0o7777).to_le_bytes());

        if metadata.file_type().is_symlink() {
            hasher.update(b"\ntype\nsymlink\n");
            hasher.update(fs::read_link(entry.path())?.as_os_str().as_bytes());
            continue;
        }

        if metadata.is_dir() {
            hasher.update(b"\ntype\ndir\n");
            continue;
        }

        hasher.update(b"\ntype\nfile\n");
        let mut file = fs::File::open(entry.path())?;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
    }

    Ok(hex::encode(hasher.finalize()))
}

fn emit_btrfs_blob(temp_root: &Path, artifact_root: &Path, output_path: &Path) -> Result<()> {
    let output_temp = output_path.with_extension("tmp");
    let mount = LoopbackBtrfs::new_in(temp_root, artifact_root)?;
    let subvolume = mount.create_subvolume("artifact")?;
    copy_tree(artifact_root, &subvolume)?;
    // copy_tree preserves children; the newly created subvolume has its own mode.
    fs::set_permissions(&subvolume, fs::metadata(artifact_root)?.permissions())?;
    mount.send_subvolume(&subvolume, &output_temp)?;
    fs::rename(&output_temp, output_path)?;
    Ok(())
}

fn materialize_output_blob(
    cached_artifact: &Path,
    output_path: &Path,
    prefix: Option<&[u8]>,
) -> Result<()> {
    if cached_artifact == output_path && prefix.is_none() {
        return Ok(());
    }

    let output_parent = output_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(std::env::current_dir()?);
    fs::create_dir_all(&output_parent)?;
    let staging = TempDir::new_in(&output_parent)?;
    let staged_output = staging.path().join(
        output_path
            .file_name()
            .unwrap_or_else(|| OsStr::new("artifact.zst")),
    );
    if let Some(prefix_bytes) = prefix {
        let mut output = fs::File::create(&staged_output)?;
        output.write_all(prefix_bytes)?;
        let mut input = fs::File::open(cached_artifact)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    } else {
        copy_blob_file(cached_artifact, &staged_output)?;
    }
    fs::rename(&staged_output, output_path)?;
    Ok(())
}

fn copy_blob_file(source: &Path, destination: &Path) -> Result<()> {
    let copy_attempt = Command::new("cp")
        .arg("--reflink=auto")
        .arg("--")
        .arg(source)
        .arg(destination)
        .output();
    match copy_attempt {
        Ok(output) if output.status.success() => Ok(()),
        Ok(_) | Err(_) => {
            fs::copy(source, destination).with_context(|| {
                format!(
                    "failed to copy cached artifact {} to {}",
                    source.display(),
                    destination.display()
                )
            })?;
            let permissions = fs::metadata(source)?.permissions();
            fs::set_permissions(destination, permissions)?;
            Ok(())
        }
    }
}

fn copy_elf_runtime_closure(
    workspace_root: &Path,
    final_tree: &Path,
    matched: &[PathBuf],
    environment: &[(String, String)],
    target_arch: Architecture,
) -> Result<()> {
    let mut copied = BTreeSet::new();
    let mut copying = BTreeSet::new();
    let mut pending = BTreeSet::new();
    let mut inspected = BTreeSet::new();
    for source in matched {
        let relative = source.strip_prefix(workspace_root)?;
        let virtual_path = Path::new("/").join(relative);
        let resolved_source = workspace_runtime_path(workspace_root, &virtual_path, true)?;
        if fs::symlink_metadata(&resolved_source)?.is_file() && is_elf(&resolved_source)? {
            pending.insert(virtual_path);
        } else if fs::symlink_metadata(&resolved_source)?.is_dir() {
            for entry in WalkDir::new(&resolved_source)
                .follow_links(false)
                .min_depth(1)
            {
                let entry = entry?;
                if entry.file_type().is_file() && is_elf(entry.path())? {
                    pending.insert(virtual_path.join(entry.path().strip_prefix(&resolved_source)?));
                }
            }
        }
    }

    // Never execute or inspect a target ELF through the builder's dynamic
    // loader.  In particular, `ldd` would both execute loader policy and turn
    // a missing target runtime into a host-runtime copy.
    while let Some(path) = pending.pop_first() {
        if !inspected.insert(path.clone()) {
            continue;
        }
        let source = workspace_runtime_path(workspace_root, &path, true)?;
        if !is_elf(&source)? || is_bpf_relocatable_object(&source)? {
            continue;
        }
        ensure_elf_matches_target_architecture(&source, target_arch)?;
        if let Some(interpreter) = read_elf_interpreter(&source)? {
            let interpreter = copy_runtime_path(
                workspace_root,
                Path::new(&interpreter),
                final_tree,
                &mut copied,
                &mut copying,
            )?;
            pending.insert(interpreter);
        }
        for dependency in
            resolve_elf_needed_libraries(workspace_root, &path, environment, target_arch)?
        {
            let dependency = copy_runtime_path(
                workspace_root,
                &dependency,
                final_tree,
                &mut copied,
                &mut copying,
            )?;
            pending.insert(dependency);
        }
    }
    Ok(())
}

fn is_elf(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut magic = [0u8; 4];
    Ok(file.read(&mut magic)? == magic.len() && magic == *b"\x7fELF")
}

fn elf_architecture(path: &Path) -> Result<Option<Architecture>> {
    let mut file = fs::File::open(path)?;
    let mut bytes = [0u8; 20];
    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    if !bytes.starts_with(b"\x7fELF") || bytes[4] != 2 || bytes[5] != 1 {
        return Ok(None);
    }
    Ok(match u16::from_le_bytes([bytes[18], bytes[19]]) {
        62 => Some(Architecture::X86_64),
        183 => Some(Architecture::Arm64),
        243 => Some(Architecture::Riscv64),
        _ => None,
    })
}

const ELF_TYPE_RELOCATABLE: u16 = 1;
const ELF_MACHINE_BPF: u16 = 247;

// An eBPF object (ET_REL, EM_BPF) is target-neutral bytecode that the kernel
// BPF loader consumes; the target ELF loader never maps it, so it has no
// interpreter or DT_NEEDED closure.  Accept only the 64-bit little-endian form
// every supported target kernel loads; anything else stays a target ELF and
// must match the target architecture.
fn is_bpf_relocatable_object(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut bytes = [0u8; 20];
    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    Ok(bytes.starts_with(b"\x7fELF")
        && bytes[4] == 2
        && bytes[5] == 1
        && u16::from_le_bytes([bytes[16], bytes[17]]) == ELF_TYPE_RELOCATABLE
        && u16::from_le_bytes([bytes[18], bytes[19]]) == ELF_MACHINE_BPF)
}

fn elf_matches_target_architecture(path: &Path, target_arch: Architecture) -> Result<bool> {
    Ok(path.is_file() && elf_architecture(path)? == Some(target_arch))
}

fn ensure_elf_matches_target_architecture(path: &Path, target_arch: Architecture) -> Result<()> {
    if !elf_matches_target_architecture(path, target_arch)? {
        bail!(
            "target ELF architecture mismatch for {}: expected {}",
            path.display(),
            target_arch.as_str()
        );
    }
    Ok(())
}

fn read_elf_interpreter(path: &Path) -> Result<Option<String>> {
    let output = Command::new("readelf").arg("-l").arg(path).output()?;
    if output.status.success() == false {
        return Ok(None);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(start) = line.find("Requesting program interpreter: ") {
            let value = &line[start + "Requesting program interpreter: ".len()..];
            let value = value.trim().trim_start_matches('[').trim_end_matches(']');
            return Ok(Some(value.to_string()));
        }
    }

    Ok(None)
}

// Flat host bundles intentionally package the current builder's tools.  App
// artifacts must not call this: their closure is target-workspace-only below.
fn read_bundle_ldd_dependencies(path: &Path) -> Result<Vec<PathBuf>> {
    let output = Command::new("ldd").arg(path).output()?;
    if output.status.success() == false {
        return Ok(Vec::new());
    }
    let mut dependencies = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let candidate = line
            .split_once("=>")
            .map(|(_, right)| right.trim())
            .unwrap_or_else(|| line.trim());
        if let Some(path) = candidate
            .split_whitespace()
            .next()
            .filter(|path| path.starts_with('/'))
        {
            dependencies.push(PathBuf::from(path));
        }
    }
    dependencies.sort();
    dependencies.dedup();
    Ok(dependencies)
}

fn read_elf_needed_libraries(path: &Path) -> Result<Vec<String>> {
    let output = Command::new("readelf").arg("-d").arg(path).output()?;
    if output.status.success() == false {
        return Ok(Vec::new());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut needed = Vec::new();
    for line in stdout.lines() {
        if line.contains("(NEEDED)") == false {
            continue;
        }
        let Some(start) = line.find('[') else {
            continue;
        };
        let Some(end) = line[start + 1..].find(']') else {
            continue;
        };
        needed.push(line[start + 1..start + 1 + end].to_string());
    }
    needed.sort();
    needed.dedup();
    Ok(needed)
}

fn read_elf_dynamic_search_paths(path: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let output = Command::new("readelf").arg("-d").arg(path).output()?;
    if !output.status.success() {
        bail!("unable to read ELF dynamic section {}", path.display());
    }
    let mut rpath = Vec::new();
    let mut runpath = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let target = if line.contains("(RUNPATH)") {
            &mut runpath
        } else if line.contains("(RPATH)") {
            &mut rpath
        } else {
            continue;
        };
        let Some(start) = line.find('[') else {
            continue;
        };
        let Some(end) = line[start + 1..].find(']') else {
            continue;
        };
        target.extend(
            line[start + 1..start + 1 + end]
                .split(':')
                .filter(|entry| !entry.is_empty())
                .map(str::to_string),
        );
    }
    Ok((rpath, runpath))
}

fn workspace_runtime_path(
    workspace_root: &Path,
    path: &Path,
    follow_leaf_symlink: bool,
) -> Result<PathBuf> {
    let normalized = PathBuf::from(normalize_absolute_path(path)?);
    let mut remaining = normalized
        .strip_prefix("/")?
        .components()
        .map(|component| match component {
            Component::Normal(value) => Ok(value.to_os_string()),
            _ => bail!("normalized runtime path has an invalid component"),
        })
        .collect::<Result<VecDeque<_>>>()?;
    let mut resolved = Vec::<OsString>::new();
    let mut links = 0usize;
    while let Some(component) = remaining.pop_front() {
        let source = workspace_root
            .join(resolved.iter().collect::<PathBuf>())
            .join(&component);
        let metadata = fs::symlink_metadata(&source).with_context(|| {
            format!(
                "target runtime path {} is absent from workspace {}",
                normalized.display(),
                workspace_root.display()
            )
        })?;
        // Preserve a leaf symlink for the artifact, but resolve every parent
        // symlink in the workspace namespace.  Absolute link targets are
        // rooted at that namespace, never at the builder host's `/`.
        if (remaining.is_empty() && !follow_leaf_symlink) || !metadata.file_type().is_symlink() {
            resolved.push(component);
            if remaining.is_empty() {
                return Ok(workspace_root.join(resolved.iter().collect::<PathBuf>()));
            }
            if !metadata.is_dir() {
                bail!(
                    "target runtime path {} has a non-directory parent inside workspace {}",
                    normalized.display(),
                    workspace_root.display()
                );
            }
            continue;
        }

        links += 1;
        if links > 64 {
            bail!(
                "target runtime path {} has too many symlink links",
                normalized.display()
            );
        }
        let target = fs::read_link(&source)?;
        let target_path = if target.is_absolute() {
            target
        } else {
            PathBuf::from("/")
                .join(resolved.iter().collect::<PathBuf>())
                .join(target)
        };
        let target_components = PathBuf::from(normalize_absolute_path(&target_path)?)
            .strip_prefix("/")?
            .components()
            .map(|component| match component {
                Component::Normal(value) => Ok(value.to_os_string()),
                _ => bail!("unsupported runtime symlink target"),
            })
            .collect::<Result<Vec<_>>>()?;
        resolved.clear();
        for target_component in target_components.into_iter().rev() {
            remaining.push_front(target_component);
        }
    }
    bail!(
        "target runtime path {} is absent from workspace",
        normalized.display()
    )
}

fn runtime_search_paths(
    elf_path: &Path,
    environment: &[(String, String)],
    rpath: &[String],
    runpath: &[String],
    target_arch: Architecture,
) -> Result<Vec<PathBuf>> {
    let origin = elf_path.parent().unwrap_or_else(|| Path::new("/"));
    let expand = |entry: &str| -> Result<PathBuf> {
        let expanded = entry
            .replace("${ORIGIN}", &origin.display().to_string())
            .replace("$ORIGIN", &origin.display().to_string());
        if !Path::new(&expanded).is_absolute() {
            bail!("relative target runtime search path {entry} is unsupported");
        }
        let value = PathBuf::from(expanded);
        Ok(PathBuf::from(normalize_absolute_path(&value)?))
    };
    let mut result = Vec::new();
    let mut append = |entries: Vec<String>| -> Result<()> {
        for entry in entries {
            let path = expand(&entry)?;
            if !result.contains(&path) {
                result.push(path);
            }
        }
        Ok(())
    };
    // DT_RPATH precedes LD_LIBRARY_PATH only when DT_RUNPATH is absent.
    if runpath.is_empty() {
        append(rpath.to_vec())?;
    }
    for (key, value) in environment {
        if key == "LD_LIBRARY_PATH" {
            append(
                value
                    .split(':')
                    .filter(|entry| !entry.is_empty())
                    .map(str::to_string)
                    .collect(),
            )?;
        }
    }
    if !runpath.is_empty() {
        append(runpath.to_vec())?;
    }
    let multiarch = target_multiarch_directory(target_arch);
    append(vec![
        format!("/lib/{multiarch}"),
        format!("/usr/lib/{multiarch}"),
        "/lib".into(),
        "/lib64".into(),
        "/usr/lib".into(),
        "/usr/lib64".into(),
    ])?;
    Ok(result)
}

fn target_multiarch_directory(target_arch: Architecture) -> &'static str {
    match target_arch {
        Architecture::X86_64 => "x86_64-linux-gnu",
        Architecture::Arm64 => "aarch64-linux-gnu",
        Architecture::Riscv64 => "riscv64-linux-gnu",
    }
}

fn resolve_elf_needed_libraries(
    workspace_root: &Path,
    elf_path: &Path,
    environment: &[(String, String)],
    target_arch: Architecture,
) -> Result<Vec<PathBuf>> {
    let source = workspace_runtime_path(workspace_root, elf_path, true)?;
    let needed = read_elf_needed_libraries(&source)?;
    let (rpath, runpath) = read_elf_dynamic_search_paths(&source)?;
    let search = runtime_search_paths(elf_path, environment, &rpath, &runpath, target_arch)?;
    let mut resolved = Vec::new();
    for library in needed {
        let direct = Path::new(&library);
        let candidate = if direct.is_absolute() {
            let path = PathBuf::from(normalize_absolute_path(direct)?);
            match workspace_runtime_path(workspace_root, &path, true) {
                Ok(source) => {
                    elf_matches_target_architecture(&source, target_arch)?.then_some(path)
                }
                Err(_) => None,
            }
        } else {
            let mut selected = None;
            for path in search.iter().map(|directory| directory.join(&library)) {
                let Ok(source) = workspace_runtime_path(workspace_root, &path, true) else {
                    continue;
                };
                if elf_matches_target_architecture(&source, target_arch)? {
                    selected = Some(path);
                    break;
                }
            }
            selected
        };
        let Some(path) = candidate else {
            bail!(
                "unable to resolve target ELF dependency {} for {} inside workspace {}",
                library,
                elf_path.display(),
                workspace_root.display()
            );
        };
        resolved.push(path);
    }
    resolved.sort();
    resolved.dedup();
    Ok(resolved)
}

fn copy_runtime_path(
    workspace_root: &Path,
    path: &Path,
    final_tree: &Path,
    copied: &mut BTreeSet<PathBuf>,
    copying: &mut BTreeSet<PathBuf>,
) -> Result<PathBuf> {
    let normalized = PathBuf::from(normalize_absolute_path(path)?);
    if copied.contains(&normalized) {
        return Ok(normalized);
    }
    if !copying.insert(normalized.clone()) {
        bail!("target runtime symlink cycle at {}", normalized.display());
    }
    let source_path = workspace_runtime_path(workspace_root, &normalized, false)?;
    let destination = runtime_destination_path(final_tree, &normalized)?;
    let canonical = Path::new("/").join(source_path.strip_prefix(workspace_root)?);
    if canonical != normalized {
        let alias = runtime_relative_link_target(
            normalized.parent().unwrap_or_else(|| Path::new("/")),
            &canonical,
        );
        symlink(&alias, &destination)?;
        copy_runtime_path(workspace_root, &canonical, final_tree, copied, copying)?;
        copying.remove(&normalized);
        copied.insert(normalized.clone());
        return Ok(normalized);
    }
    let source_metadata = fs::symlink_metadata(&source_path)?;
    if source_metadata.file_type().is_symlink() {
        let target = fs::read_link(&source_path)?;
        let target_is_absolute = target.is_absolute();
        let resolved_target = if target_is_absolute {
            target.clone()
        } else {
            Path::new("/")
                .join(
                    source_path
                        .parent()
                        .context("runtime symlink has no parent")?
                        .strip_prefix(workspace_root)?,
                )
                .join(&target)
        };
        let resolved_target = PathBuf::from(normalize_absolute_path(&resolved_target)?);
        let emitted_target = if target_is_absolute {
            target
        } else {
            runtime_relative_link_target(
                normalized.parent().unwrap_or_else(|| Path::new("/")),
                &resolved_target,
            )
        };
        symlink(&emitted_target, &destination)?;
        copy_runtime_path(
            workspace_root,
            &resolved_target,
            final_tree,
            copied,
            copying,
        )?;
        copying.remove(&normalized);
        copied.insert(normalized.clone());
        return Ok(normalized);
    }

    if source_metadata.is_dir() {
        fs::create_dir(&destination).or_else(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(error)
            }
        })?;
        copying.remove(&normalized);
        copied.insert(normalized.clone());
        return Ok(normalized);
    }

    fs::copy(&source_path, &destination)?;
    fs::set_permissions(
        &destination,
        fs::Permissions::from_mode(source_metadata.permissions().mode()),
    )?;
    copying.remove(&normalized);
    copied.insert(normalized.clone());
    Ok(normalized)
}

fn runtime_destination_path(final_tree: &Path, path: &Path) -> Result<PathBuf> {
    let normalized = PathBuf::from(normalize_absolute_path(path)?);
    let components = normalized
        .strip_prefix("/")?
        .components()
        .map(|component| match component {
            Component::Normal(value) => Ok(value.to_os_string()),
            _ => bail!("normalized runtime destination has an invalid component"),
        })
        .collect::<Result<Vec<_>>>()?;
    if components.is_empty() {
        bail!("runtime destination cannot be the artifact root");
    }
    let root = fs::symlink_metadata(final_tree)?;
    if !root.is_dir() || root.file_type().is_symlink() {
        bail!(
            "runtime artifact root {} is not a real directory",
            final_tree.display()
        );
    }
    let mut parent = final_tree.to_path_buf();
    for component in &components[..components.len() - 1] {
        parent.push(component);
        match fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => bail!(
                "runtime destination parent {} is not a real directory",
                parent.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&parent)?,
            Err(error) => return Err(error.into()),
        }
    }
    let destination = parent.join(components.last().unwrap());
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "runtime destination {} is an existing symlink",
                destination.display()
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(destination)
}

fn runtime_relative_link_target(from_parent: &Path, target: &Path) -> PathBuf {
    let from = from_parent
        .strip_prefix("/")
        .unwrap_or(from_parent)
        .components()
        .collect::<Vec<_>>();
    let to = target
        .strip_prefix("/")
        .unwrap_or(target)
        .components()
        .collect::<Vec<_>>();
    let common = from
        .iter()
        .zip(&to)
        .take_while(|(left, right)| left == right)
        .count();
    let mut result = PathBuf::new();
    for _ in common..from.len() {
        result.push("..");
    }
    for component in &to[common..] {
        result.push(component.as_os_str());
    }
    if result.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        result
    }
}

#[cfg(test)]
mod runtime_closure_tests {
    use super::*;

    #[test]
    fn survivor_projection_preserves_implicit_parent_modes_without_siblings() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let root = workspace.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o751)).unwrap();
        fs::write(root.join("renderer"), b"renderer").unwrap();
        fs::write(root.join("unused"), b"unused").unwrap();
        let matched = resolve_survivors(workspace.path(), &["/root/renderer".into()]).unwrap();
        copy_survivors(workspace.path(), output.path(), &matched).unwrap();
        let projected = output.path().join("root");
        assert_eq!(
            fs::metadata(&projected).unwrap().permissions().mode() & 0o777,
            0o751
        );
        assert_eq!(fs::read(projected.join("renderer")).unwrap(), b"renderer");
        assert!(!projected.join("unused").exists());
    }

    #[test]
    fn runtime_closure_copies_workspace_loader_through_rooted_parent_and_leaf_symlinks() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("usr/lib64")).unwrap();
        fs::create_dir_all(workspace.path().join("usr/lib")).unwrap();
        fs::write(
            workspace.path().join("usr/lib/ld-target.so"),
            b"target-v3-loader",
        )
        .unwrap();
        symlink("/usr/lib64", workspace.path().join("lib64")).unwrap();
        symlink(
            "../lib/ld-target.so",
            workspace.path().join("usr/lib64/ld-linux-x86-64.so.2"),
        )
        .unwrap();

        let mut copied = BTreeSet::new();
        let mut copying = BTreeSet::new();
        copy_runtime_path(
            workspace.path(),
            Path::new("/lib64/ld-linux-x86-64.so.2"),
            output.path(),
            &mut copied,
            &mut copying,
        )
        .unwrap();
        assert_eq!(
            fs::read(output.path().join("usr/lib/ld-target.so")).unwrap(),
            b"target-v3-loader"
        );
        assert_eq!(
            fs::read_link(output.path().join("lib64/ld-linux-x86-64.so.2")).unwrap(),
            PathBuf::from("../usr/lib64/ld-linux-x86-64.so.2")
        );
        copy_runtime_path(
            workspace.path(),
            Path::new("/usr/lib64/ld-linux-x86-64.so.2"),
            output.path(),
            &mut copied,
            &mut copying,
        )
        .unwrap();
        assert_eq!(
            fs::read_link(output.path().join("usr/lib64/ld-linux-x86-64.so.2")).unwrap(),
            PathBuf::from("../lib/ld-target.so")
        );
    }

    #[test]
    fn runtime_closure_rejects_missing_workspace_loader_or_dependency() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let mut copied = BTreeSet::new();
        let mut copying = BTreeSet::new();
        let error = copy_runtime_path(
            workspace.path(),
            Path::new("/lib64/ld-linux-x86-64.so.2"),
            output.path(),
            &mut copied,
            &mut copying,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("absent from workspace"));
    }

    #[test]
    fn runtime_closure_keeps_canonical_soname_and_requested_library_alias() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("usr/lib")).unwrap();
        fs::write(workspace.path().join("usr/lib/libneeded.so.2"), b"needed").unwrap();
        symlink(
            "libneeded.so.2",
            workspace.path().join("usr/lib/libneeded.so"),
        )
        .unwrap();
        symlink("/usr/lib", workspace.path().join("lib")).unwrap();

        copy_runtime_path(
            workspace.path(),
            Path::new("/lib/libneeded.so"),
            output.path(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(
            fs::read_link(output.path().join("lib/libneeded.so")).unwrap(),
            PathBuf::from("../usr/lib/libneeded.so")
        );
        assert_eq!(
            fs::read_link(output.path().join("usr/lib/libneeded.so")).unwrap(),
            PathBuf::from("libneeded.so.2")
        );
        assert_eq!(
            fs::read(output.path().join("usr/lib/libneeded.so.2")).unwrap(),
            b"needed"
        );
        assert_eq!(
            fs::read(output.path().join("lib/libneeded.so")).unwrap(),
            b"needed"
        );
    }

    #[test]
    fn runtime_closure_prefers_declared_custom_library_path_and_origin_runpath() {
        let workspace = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("root/database-runtime")).unwrap();
        fs::create_dir_all(workspace.path().join("app/lib")).unwrap();
        fs::write(
            workspace.path().join("root/database-runtime/libhse-3.so.0"),
            b"hse",
        )
        .unwrap();
        fs::write(workspace.path().join("app/lib/libprivate.so"), b"private").unwrap();
        let paths = runtime_search_paths(
            Path::new("/app/server"),
            &[(
                "LD_LIBRARY_PATH".to_string(),
                "/root/database-runtime".to_string(),
            )],
            &[],
            &["$ORIGIN/lib".to_string()],
            Architecture::X86_64,
        )
        .unwrap();
        assert_eq!(paths[0], PathBuf::from("/root/database-runtime"));
        assert_eq!(paths[1], PathBuf::from("/app/lib"));
        let error = runtime_search_paths(
            Path::new("/app/server"),
            &[],
            &[],
            &["relative".into()],
            Architecture::X86_64,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("relative target runtime search path"));
    }

    #[test]
    fn runtime_closure_resolves_recursive_workspace_needed_chain() {
        let workspace = tempfile::tempdir().unwrap();
        let target_arch = host_architecture().unwrap();
        let runtime = workspace.path().join("root/database-runtime");
        fs::create_dir_all(&runtime).unwrap();
        let grandchild_source = runtime.join("grandchild.c");
        let child_source = runtime.join("child.c");
        let parent_source = runtime.join("parent.c");
        fs::write(&grandchild_source, "int grandchild(void) { return 1; }\n").unwrap();
        fs::write(
            &child_source,
            "extern int grandchild(void); int child(void) { return grandchild(); }\n",
        )
        .unwrap();
        fs::write(
            &parent_source,
            "extern int child(void); int parent(void) { return child(); }\n",
        )
        .unwrap();

        let compile = |source: &Path, output: &Path, library: Option<&str>| {
            let mut command = Command::new("cc");
            command.args(["-shared", "-fPIC", "-nostdlib"]);
            command.arg(source);
            if let Some(library) = library {
                command.args(["-L"]);
                command.arg(&runtime);
                command.arg(format!("-l{library}"));
                command.args(["-Wl,-rpath,/root/database-runtime"]);
            }
            command.args(["-o"]);
            command.arg(output);
            assert!(command.status().unwrap().success());
        };
        compile(&grandchild_source, &runtime.join("libgrandchild.so"), None);
        compile(
            &child_source,
            &runtime.join("libchild.so"),
            Some("grandchild"),
        );
        compile(&parent_source, &runtime.join("libparent.so"), Some("child"));

        let environment = vec![(
            "LD_LIBRARY_PATH".to_string(),
            "/root/database-runtime".to_string(),
        )];
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(output.path().join("root/database-runtime")).unwrap();
        fs::copy(
            runtime.join("libparent.so"),
            output.path().join("root/database-runtime/libparent.so"),
        )
        .unwrap();
        copy_elf_runtime_closure(
            workspace.path(),
            output.path(),
            &[runtime.join("libparent.so")],
            &environment,
            target_arch,
        )
        .unwrap();
        assert!(output
            .path()
            .join("root/database-runtime/libchild.so")
            .is_file());
        assert!(output
            .path()
            .join("root/database-runtime/libgrandchild.so")
            .is_file());
    }

    #[test]
    fn runtime_closure_resolves_target_multiarch_library_directory() {
        let workspace = tempfile::tempdir().unwrap();
        let target_arch = host_architecture().unwrap();
        let multiarch = workspace
            .path()
            .join("usr/lib")
            .join(target_multiarch_directory(target_arch));
        fs::create_dir_all(&multiarch).unwrap();
        let library_source = multiarch.join("closure.c");
        let executable_source = workspace.path().join("app.c");
        fs::write(&library_source, "int closure(void) { return 7; }\n").unwrap();
        fs::write(
            &executable_source,
            "extern int closure(void); int app_closure(void) { return closure(); }\n",
        )
        .unwrap();
        let library = multiarch.join("libclosure.so");
        assert!(Command::new("cc")
            .args(["-shared", "-fPIC", "-nostdlib"])
            .arg(&library_source)
            .args(["-o"])
            .arg(&library)
            .status()
            .unwrap()
            .success());

        let wrong_dir = workspace.path().join("root/wrong-abi");
        fs::create_dir_all(&wrong_dir).unwrap();
        let wrong_arch = match target_arch {
            Architecture::X86_64 => Architecture::Arm64,
            Architecture::Arm64 | Architecture::Riscv64 => Architecture::X86_64,
        };
        let wrong_machine = match wrong_arch {
            Architecture::X86_64 => 62u16,
            Architecture::Arm64 => 183u16,
            Architecture::Riscv64 => 243u16,
        };
        let mut wrong_header = vec![0u8; 20];
        wrong_header[..4].copy_from_slice(b"\x7fELF");
        wrong_header[4] = 2;
        wrong_header[5] = 1;
        wrong_header[18..20].copy_from_slice(&wrong_machine.to_le_bytes());
        fs::write(wrong_dir.join("libclosure.so"), wrong_header).unwrap();
        let executable = workspace.path().join("app");
        assert!(Command::new("cc")
            .args(["-shared", "-fPIC", "-nostdlib"])
            .arg(&executable_source)
            .args(["-L"])
            .arg(&multiarch)
            .args(["-lclosure", "-o"])
            .arg(&executable)
            .status()
            .unwrap()
            .success());

        let output = tempfile::tempdir().unwrap();
        fs::copy(&executable, output.path().join("app")).unwrap();
        let environment = vec![("LD_LIBRARY_PATH".to_string(), "/root/wrong-abi".to_string())];
        copy_elf_runtime_closure(
            workspace.path(),
            output.path(),
            &[executable],
            &environment,
            target_arch,
        )
        .unwrap();
        assert!(output
            .path()
            .join("usr/lib")
            .join(target_multiarch_directory(target_arch))
            .join("libclosure.so")
            .is_file());

        fs::remove_file(&library).unwrap();
        let missing_output = tempfile::tempdir().unwrap();
        fs::copy(
            workspace.path().join("app"),
            missing_output.path().join("app"),
        )
        .unwrap();
        let error = copy_elf_runtime_closure(
            workspace.path(),
            missing_output.path(),
            &[workspace.path().join("app")],
            &environment,
            target_arch,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("unable to resolve target ELF dependency libclosure.so")
        );
    }

    #[test]
    fn runtime_closure_rejects_elf_for_the_wrong_target_architecture() {
        let executable = std::env::current_exe().unwrap();
        let target = match host_architecture().unwrap() {
            Architecture::X86_64 => Architecture::Arm64,
            Architecture::Arm64 | Architecture::Riscv64 => Architecture::X86_64,
        };
        let error = ensure_elf_matches_target_architecture(&executable, target).unwrap_err();
        assert!(format!("{error:#}").contains("target ELF architecture mismatch"));
    }

    #[test]
    fn runtime_closure_accepts_survived_bpf_objects_but_not_other_foreign_elf() {
        let header = |class: u8, data: u8, kind: u16, machine: u16| {
            let mut bytes = vec![0u8; 64];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = class;
            bytes[5] = data;
            bytes[16..18].copy_from_slice(&kind.to_le_bytes());
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            bytes
        };
        let closure = |object: Vec<u8>| {
            let workspace = tempfile::tempdir().unwrap();
            let output = tempfile::tempdir().unwrap();
            let survived = workspace.path().join("root/prodigy");
            fs::create_dir_all(&survived).unwrap();
            fs::write(survived.join("container.egress.router.ebpf.o"), object).unwrap();
            copy_elf_runtime_closure(
                workspace.path(),
                output.path(),
                &[survived],
                &[],
                host_architecture().unwrap(),
            )
        };

        // A clang `-target bpf` object, as an app SURVIVEs beside its binary.
        closure(header(2, 1, ELF_TYPE_RELOCATABLE, ELF_MACHINE_BPF)).unwrap();
        // Executable, shared, big-endian or 32-bit forms are not that object.
        for object in [
            header(2, 1, 2, ELF_MACHINE_BPF),
            header(2, 1, 3, ELF_MACHINE_BPF),
            header(2, 2, ELF_TYPE_RELOCATABLE, ELF_MACHINE_BPF),
            header(1, 1, ELF_TYPE_RELOCATABLE, ELF_MACHINE_BPF),
            header(2, 1, ELF_TYPE_RELOCATABLE, 40),
        ] {
            let error = closure(object).unwrap_err();
            assert!(format!("{error:#}").contains("target ELF architecture mismatch"));
        }
    }

    #[test]
    fn runtime_closure_rejects_workspace_symlink_cycle() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("lib")).unwrap();
        symlink("b.so", workspace.path().join("lib/a.so")).unwrap();
        symlink("a.so", workspace.path().join("lib/b.so")).unwrap();
        let error = copy_runtime_path(
            workspace.path(),
            Path::new("/lib/a.so"),
            output.path(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("symlink cycle"));
    }

    #[test]
    fn runtime_closure_rejects_inherited_destination_symlinks() {
        let workspace = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("lib")).unwrap();
        fs::write(workspace.path().join("lib/libsafe.so"), b"safe").unwrap();
        symlink("/outside", output.path().join("lib")).unwrap();
        let error = copy_runtime_path(
            workspace.path(),
            Path::new("/lib/libsafe.so"),
            output.path(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("destination parent"));

        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(output.path().join("lib")).unwrap();
        symlink("/outside", output.path().join("lib/libsafe.so")).unwrap();
        let error = copy_runtime_path(
            workspace.path(),
            Path::new("/lib/libsafe.so"),
            output.path(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("existing symlink"));
    }
}

fn copy_context_entry(context_root: &Path, source: &Path, destination: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)?;
        ensure_context_symlink_target(context_root, source, &target)?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(destination);
        symlink(target, destination)?;
        return Ok(());
    }

    if metadata.is_dir() {
        fs::create_dir_all(destination)?;
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(metadata.permissions().mode()),
        )?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_context_entry(
                context_root,
                &entry.path(),
                &destination.join(entry.file_name()),
            )?;
        }
        return Ok(());
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    fs::set_permissions(
        destination,
        fs::Permissions::from_mode(metadata.permissions().mode()),
    )?;
    Ok(())
}

fn copy_internal_entry(source: &Path, destination: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let target = fs::read_link(source)?;
        remove_existing_path(destination)?;
        symlink(target, destination)?;
        return Ok(());
    }

    if metadata.is_dir() {
        fs::create_dir_all(destination)?;
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(metadata.permissions().mode()),
        )?;
        return Ok(());
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_existing_path(destination)?;
    fs::copy(source, destination)?;
    fs::set_permissions(
        destination,
        fs::Permissions::from_mode(metadata.permissions().mode()),
    )?;
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in WalkDir::new(source).follow_links(false).min_depth(1) {
        let entry = entry?;
        let relative = entry.path().strip_prefix(source)?;
        let target = destination.join(relative);
        copy_internal_entry(entry.path(), &target)?;
    }
    Ok(())
}

fn clear_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let mut entries =
        fs::read_dir(path)?.collect::<std::result::Result<Vec<_>, std::io::Error>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        remove_existing_path(&entry.path())?;
    }
    Ok(())
}

fn path_to_unix(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(value) => Some(value.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn match_pattern(pattern: &str, candidate: &str) -> Result<bool> {
    let pattern_parts: Vec<&str> = pattern.trim_start_matches("./").split('/').collect();
    let candidate_parts: Vec<&str> = candidate.split('/').collect();
    if pattern_parts.len() != candidate_parts.len() {
        return Ok(false);
    }

    for (pattern_part, candidate_part) in pattern_parts.iter().zip(candidate_parts.iter()) {
        if candidate_part.starts_with('.') && pattern_part.starts_with('.') == false {
            return Ok(false);
        }
        if component_matches(pattern_part, candidate_part) == false {
            return Ok(false);
        }
    }

    Ok(true)
}

fn component_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == "*" {
        return true;
    }

    let mut parts = pattern.split('*').peekable();
    let mut offset = 0usize;
    let mut first = true;
    while let Some(part) = parts.next() {
        if part.is_empty() {
            first = false;
            continue;
        }

        if first {
            if candidate[offset..].starts_with(part) == false {
                return false;
            }
            offset += part.len();
            first = false;
            continue;
        }

        if let Some(index) = candidate[offset..].find(part) {
            offset += index + part.len();
        } else {
            return false;
        }
    }

    pattern.ends_with('*') || offset == candidate.len()
}

#[derive(Serialize)]
struct LaunchMetadata {
    execute_path: String,
    execute_args: Vec<String>,
    execute_env: Vec<String>,
    execute_cwd: String,
    execute_arch: String,
}

struct LoopbackBtrfs {
    image_dir: TempDir,
    mount_dir: TempDir,
}

impl LoopbackBtrfs {
    fn new_in(parent: &Path, seed_path: &Path) -> Result<Self> {
        Self::with_size_in(parent, estimate_size(seed_path)?)
    }

    fn from_blob_in(parent: &Path, blob_path: &Path) -> Result<Self> {
        let compressed_size = fs::metadata(blob_path)
            .with_context(|| format!("failed to stat {}", blob_path.display()))?
            .len();
        let estimated = (compressed_size.saturating_mul(64)).max(256 * 1024 * 1024);
        Self::with_size_in(parent, estimated.next_power_of_two())
    }

    fn with_size_in(parent: &Path, size: u64) -> Result<Self> {
        let image_dir = tempfile::tempdir_in(parent)?;
        let mount_dir = tempfile::tempdir_in(parent)?;
        Self::with_prepared_dirs(image_dir, mount_dir, size)
    }

    fn with_prepared_dirs(image_dir: TempDir, mount_dir: TempDir, size: u64) -> Result<Self> {
        let _setup_lock = FileLockGuard::acquire_path(Path::new(LOOPBACK_BTRFS_SETUP_LOCK_PATH))?;
        let image_path = image_dir.path().join("artifact.btrfs");
        run_command(
            Command::new("truncate")
                .arg("-s")
                .arg(format!("{size}"))
                .arg(&image_path),
            "truncate",
        )?;
        run_command(
            Command::new("mkfs.btrfs").arg("-q").arg(&image_path),
            "mkfs.btrfs",
        )?;
        run_command(
            Command::new("mount")
                .arg("-o")
                .arg("loop")
                .arg(&image_path)
                .arg(mount_dir.path()),
            "mount loopback btrfs",
        )?;
        Ok(Self {
            image_dir,
            mount_dir,
        })
    }

    fn create_subvolume(&self, name: &str) -> Result<PathBuf> {
        let path = self.mount_dir.path().join(name);
        run_command(
            Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(&path),
            "btrfs subvolume create",
        )?;
        Ok(path)
    }

    fn send_subvolume(&self, path: &Path, output_path: &Path) -> Result<()> {
        run_command(
            Command::new("btrfs")
                .args(["property", "set", "-ts"])
                .arg(path)
                .arg("ro")
                .arg("true"),
            "btrfs property set ro=true",
        )?;
        let command = format!(
            "set -euo pipefail; btrfs send '{}' | zstd -T0 -q -o '{}'",
            path.display(),
            output_path.display()
        );
        run_command(Command::new("bash").arg("-lc").arg(command), "btrfs send")?;
        Ok(())
    }

    fn receive_blob(&self, blob_path: &Path) -> Result<PathBuf> {
        let command = format!(
            "set -euo pipefail; zstd -d -q -c '{}' | btrfs receive '{}'",
            blob_path.display(),
            self.mount_dir.path().display()
        );
        run_command(
            Command::new("bash").arg("-lc").arg(command),
            "btrfs receive",
        )?;
        let received = self.mount_dir.path().join("artifact");
        if received.exists() == false {
            bail!(
                "received base artifact did not materialize expected subvolume {}",
                received.display()
            );
        }
        Ok(received)
    }
}

impl Drop for LoopbackBtrfs {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(self.mount_dir.path()).status();
        let _ = self.image_dir.path();
    }
}

fn estimate_size(path: &Path) -> Result<u64> {
    let mut bytes = 16u64 * 1024 * 1024;
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file() {
            bytes = bytes.saturating_add(entry.metadata()?.len());
        }
    }

    let padded = bytes.saturating_mul(4).max(256 * 1024 * 1024);
    Ok(padded.next_power_of_two())
}

fn parse_named_base_ref(raw: Option<&str>) -> Result<Option<(String, String)>> {
    match raw {
        Some(value) => {
            let (name, tag) = split_named_base_ref(value)?;
            Ok(Some((name, tag)))
        }
        None => Ok(None),
    }
}

fn split_named_base_ref(raw: &str) -> Result<(String, String)> {
    let (name, tag) = raw
        .split_once(':')
        .with_context(|| format!("base reference must use name:tag syntax: {raw}"))?;
    if name.is_empty() || tag.is_empty() {
        bail!("base reference must use name:tag syntax: {raw}");
    }
    Ok((name.to_string(), tag.to_string()))
}

fn ensure_publishable_arch_matches_source(
    _output_kind: OutputKind,
    _published_base: Option<&(String, String)>,
    _resolved: &ResolvedBuildSpec,
) -> Result<()> {
    Ok(())
}

fn run_command(command: &mut Command, description: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to spawn {description}"))?;
    if output.status.success() == false {
        bail!(
            "{} failed: {}{}",
            description,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
    }
    Ok(())
}

trait FileTypeExt {
    fn is_socket(&self) -> bool;
    fn is_block_device(&self) -> bool;
    fn is_char_device(&self) -> bool;
    fn is_fifo(&self) -> bool;
}

impl FileTypeExt for std::fs::FileType {
    fn is_socket(&self) -> bool {
        std::os::unix::fs::FileTypeExt::is_socket(self)
    }

    fn is_block_device(&self) -> bool {
        std::os::unix::fs::FileTypeExt::is_block_device(self)
    }

    fn is_char_device(&self) -> bool {
        std::os::unix::fs::FileTypeExt::is_char_device(self)
    }

    fn is_fifo(&self) -> bool {
        std::os::unix::fs::FileTypeExt::is_fifo(self)
    }
}

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

unsafe fn libc_flock(fd: i32, operation: i32) -> i32 {
    unsafe { flock(fd, operation) }
}

fn should_inject_test_fault(stage: &str) -> bool {
    let configured = match std::env::var(TEST_FAULT_ENV) {
        Ok(value) => value,
        Err(_) => return false,
    };
    configured
        .split([',', ';'])
        .map(str::trim)
        .any(|candidate| candidate == stage)
}

fn maybe_inject_test_fault(stage: &str) {
    if should_inject_test_fault(stage) {
        eprintln!("discombobulator test fault injected at {stage}");
        std::process::exit(97);
    }
}

#[cfg(test)]
mod oci_import_budget_tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    const MIB: u64 = 1024 * 1024;

    fn tar_with_files(files: &[(&str, u64)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, size) in files {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(*size);
            header.set_cksum();
            builder
                .append_data(&mut header, path, std::io::repeat(0).take(*size))
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn zstd(bytes: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(bytes, 19).unwrap()
    }

    fn limits() -> OciImportLimits {
        OciImportLimits {
            layer_unpacked_bytes: MIB,
            image_unpacked_bytes: 3 * MIB / 2,
            layer_entries: 16,
            image_entries: 24,
        }
    }

    struct Fixture {
        temp: TempDir,
        rootfs: PathBuf,
        budget: OciImportBudget,
        layers: usize,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = TempDir::new().unwrap();
            let rootfs = temp.path().join("rootfs");
            fs::create_dir(&rootfs).unwrap();
            Self {
                temp,
                rootfs,
                budget: OciImportBudget::new(limits()),
                layers: 0,
            }
        }

        fn unpack(&mut self, blob: &[u8], media_type: &str) -> Result<()> {
            self.layers += 1;
            let path = self.temp.path().join(format!("layer-{}", self.layers));
            fs::write(&path, blob).unwrap();
            self.budget
                .unpack_layer(&path, Some(media_type), &self.rootfs)
        }
    }

    fn expect_error(result: Result<()>, message: &str) {
        let error = format!("{:#}", result.expect_err("budget was not enforced"));
        assert!(error.contains(message), "{error}");
    }

    #[test]
    fn gzip_bomb_layer_is_rejected_at_the_layer_budget() {
        let bomb = gzip(&tar_with_files(&[("bomb", 64 * MIB)]));
        assert!(bomb.len() < 128 * 1024, "fixture is not a bomb");
        let mut fixture = Fixture::new();
        expect_error(
            fixture.unpack(&bomb, "application/vnd.oci.image.layer.v1.tar+gzip"),
            "OCI layer exceeds its decompressed byte budget",
        );
        let written = fs::metadata(fixture.rootfs.join("bomb"))
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        assert!(written <= MIB, "bomb expanded to {written} bytes");
    }

    #[test]
    fn zstd_bomb_layer_is_rejected_at_the_layer_budget() {
        let bomb = zstd(&tar_with_files(&[("bomb", 64 * MIB)]));
        assert!(bomb.len() < 128 * 1024, "fixture is not a bomb");
        let mut fixture = Fixture::new();
        expect_error(
            fixture.unpack(&bomb, "application/vnd.oci.image.layer.v1.tar+zstd"),
            "OCI layer exceeds its decompressed byte budget",
        );
    }

    #[test]
    fn layers_within_their_budget_are_rejected_at_the_image_budget() {
        let layer = gzip(&tar_with_files(&[("a", MIB / 2)]));
        let second = gzip(&tar_with_files(&[("b", MIB / 2)]));
        let third = zstd(&tar_with_files(&[("c", MIB / 2)]));
        let mut fixture = Fixture::new();
        fixture
            .unpack(&layer, "application/vnd.oci.image.layer.v1.tar+gzip")
            .unwrap();
        assert_eq!(
            fs::metadata(fixture.rootfs.join("a")).unwrap().len(),
            MIB / 2
        );
        fixture
            .unpack(&second, "application/vnd.oci.image.layer.v1.tar+gzip")
            .unwrap();
        expect_error(
            fixture.unpack(&third, "application/vnd.oci.image.layer.v1.tar+zstd"),
            "OCI image exceeds its decompressed byte budget",
        );
    }

    #[test]
    fn archive_entry_counts_are_budgeted_per_layer_and_per_image() {
        let names: Vec<String> = (0..17).map(|index| format!("f{index}")).collect();
        let many: Vec<(&str, u64)> = names.iter().map(|name| (name.as_str(), 0)).collect();
        let mut fixture = Fixture::new();
        expect_error(
            fixture.unpack(
                &tar_with_files(&many),
                "application/vnd.oci.image.layer.v1.tar",
            ),
            "OCI layer exceeds its archive entry budget",
        );

        let mut fixture = Fixture::new();
        fixture
            .unpack(
                &tar_with_files(&many[..12]),
                "application/vnd.oci.image.layer.v1.tar",
            )
            .unwrap();
        expect_error(
            fixture.unpack(
                &tar_with_files(&many[..13]),
                "application/vnd.oci.image.layer.v1.tar",
            ),
            "OCI image exceeds its archive entry budget",
        );
    }

    #[test]
    fn layers_detected_by_magic_are_budgeted_too() {
        let bomb = zstd(&tar_with_files(&[("bomb", 64 * MIB)]));
        let mut fixture = Fixture::new();
        fixture.layers += 1;
        let path = fixture.temp.path().join("untyped");
        fs::write(&path, &bomb).unwrap();
        expect_error(
            fixture.budget.unpack_layer(&path, None, &fixture.rootfs),
            "OCI layer exceeds its decompressed byte budget",
        );
    }
}
