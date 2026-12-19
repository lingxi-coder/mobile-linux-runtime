//! Portable Linux runtime contract shared by Android and iOS.
//!
//! The execution backend that runs a Linux userspace on mobile devices (Android
//! PRoot, iOS iSH, or a temporary unavailable stub) hangs off this trait. The
//! desktop stack does not implement it: desktop keeps using the existing
//! host process pipeline unchanged.

#![allow(missing_docs)]

use crate::execution::{NetworkPolicy, ResourceLimits, SandboxBackend};
use crate::execution::{ProcessError, ProcessOutput, ProcessStreamSink};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

/// Maximum number of events a single `read_events` call should return.
pub const MAX_MOBILE_LINUX_EVENT_BATCH: usize = 512;

/// Brand identity shared by rootfs provisioning, account storage, mounts, and
/// process environment. This identifies the product build, never its signed-in
/// Firebase or provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandRuntimeProfile {
    /// Stable lowercase brand path component.
    pub brand_id: String,
    /// Linux account and persistent-home directory name.
    pub linux_user: String,
    /// Config directory component below the Linux home.
    pub config_dir_name: String,
}

impl Default for BrandRuntimeProfile {
    fn default() -> Self {
        Self {
            brand_id: "lingxi".into(),
            linux_user: "lingxi".into(),
            config_dir_name: ".lingxi".into(),
        }
    }
}

impl BrandRuntimeProfile {
    /// Construct a profile at an FFI or configuration boundary.
    #[must_use]
    pub fn new(
        brand_id: impl Into<String>,
        linux_user: impl Into<String>,
        config_dir_name: impl Into<String>,
    ) -> Self {
        Self {
            brand_id: brand_id.into(),
            linux_user: linux_user.into(),
            config_dir_name: config_dir_name.into(),
        }
    }

    /// Validate all three values with the same component policy used by
    /// Harness branding and rootfs provisioning.
    pub fn validate(&self) -> Result<(), &'static str> {
        fn slug(value: &str, max_len: usize) -> bool {
            let bytes = value.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= max_len
                && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
                && bytes.iter().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-')
                })
        }
        fn username(value: &str) -> bool {
            let bytes = value.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 32
                && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
                && bytes.iter().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-')
                })
                && value != "root"
        }
        if !slug(&self.brand_id, 63) {
            return Err("brand id must be one lowercase path component");
        }
        if !username(&self.linux_user) {
            return Err("Linux user must be a safe non-root account name");
        }
        let config = self.config_dir_name.as_bytes();
        if config.len() < 2
            || config.len() > 64
            || config[0] != b'.'
            || !(config[1].is_ascii_lowercase() || config[1].is_ascii_digit())
            || !config[1..].iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return Err("config directory name must be one hidden path component");
        }
        Ok(())
    }

    /// Guest home for the Linux account.
    #[must_use]
    pub fn guest_home(&self) -> PathBuf {
        PathBuf::from(format!("/home/{}", self.linux_user))
    }

    /// Guest workspace container, separate from private configuration.
    #[must_use]
    pub fn workspace_container_guest_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/home/{}/{}-workspaces",
            self.linux_user, self.config_dir_name
        ))
    }

    /// Guest config directory for this product brand.
    #[must_use]
    pub fn config_guest_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/home/{}/{}",
            self.linux_user, self.config_dir_name
        ))
    }

    /// Guest projects root for this product brand.
    #[must_use]
    pub fn projects_guest_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/home/{}/{}-workspaces/projects",
            self.linux_user, self.config_dir_name
        ))
    }

    /// Guest Local Apps source root for this product brand.
    #[must_use]
    pub fn apps_guest_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/home/{}/{}-workspaces/apps",
            self.linux_user, self.config_dir_name
        ))
    }

    /// Persistent native home below the runtime managed root.
    #[must_use]
    pub fn persistent_home_host_path(&self, managed_root: &Path) -> PathBuf {
        managed_root.join("persistent").join(&self.linux_user)
    }
}

/// Parse a strictly normalized, absolute Linux guest path on any host OS.
/// Backslashes are rejected so a guest component cannot become a separator
/// when the path is mapped to a Windows host.
#[must_use]
pub fn parse_guest_path_components(path: &str) -> Option<Vec<&str>> {
    let relative = path.strip_prefix('/')?;
    if relative.is_empty() || relative.contains('\\') || relative.contains('\0') {
        return None;
    }
    let components: Vec<_> = relative.split('/').collect();
    if components
        .iter()
        .any(|component| component.is_empty() || matches!(*component, "." | ".."))
    {
        return None;
    }
    Some(components)
}

fn push_guest_component_to_host(host: &mut PathBuf, component: &str) -> Option<()> {
    use std::path::Component;
    let mut parts = Path::new(component).components();
    if !matches!(parts.next(), Some(Component::Normal(_)))
        || parts.next().is_some()
        || (cfg!(windows) && component.contains(':'))
    {
        return None;
    }
    host.push(component);
    Some(())
}

/// Default guest path conventions shared by portable backends.
pub mod guest_paths {
    use super::BrandRuntimeProfile;
    use std::path::{Path, PathBuf};
    /// Default brand path component for the LingXi runtime profile.
    pub const BRAND_ID: &str = "lingxi";
    /// Default config directory component for the LingXi runtime profile.
    pub const CONFIG_DIR_NAME: &str = ".lingxi";
    /// Default guest home directory for the LingXi profile.
    /// Keep the SDK default profile aligned with Harness `LINGXI_RUNTIME_PROFILE`.
    pub const HOME: &str = "/home/lingxi";
    /// Default guest account (virtual inside the mobile runtime).
    pub const USER: &str = "lingxi";
    /// Default numeric user and group identity.
    pub const UID: u32 = 1000;
    /// Administrator home used by elevated commands.
    pub const ADMIN_HOME: &str = "/root";
    /// Default writable scratch directories.
    pub const SCRATCH: &[&str] = &["/tmp", "/var/tmp"];
    /// Default parent of workspace mounts.
    pub const WORKSPACE_ROOT: &str = "/home/lingxi/.lingxi-workspaces";
    /// Guest workspace root for a selected profile.
    #[must_use]
    pub fn workspace_root_for_profile(profile: &BrandRuntimeProfile) -> String {
        profile
            .workspace_container_guest_path()
            .to_string_lossy()
            .into_owned()
    }

    /// Guest home for a selected profile.
    #[must_use]
    pub fn home_for_profile(profile: &BrandRuntimeProfile) -> String {
        profile.guest_home().to_string_lossy().into_owned()
    }

    /// Config directory for a selected profile.
    #[must_use]
    pub fn config_home_for_profile(profile: &BrandRuntimeProfile) -> String {
        profile.config_guest_path().to_string_lossy().into_owned()
    }
    /// Guest path of the default profile's user config directory.
    #[must_use]
    pub fn config_home() -> String {
        format!("{HOME}/{CONFIG_DIR_NAME}")
    }
    /// Guest path of the default profile's projects directory.
    #[must_use]
    pub fn projects_root() -> String {
        format!("{WORKSPACE_ROOT}/projects")
    }
    /// Guest projects root for a selected profile.
    #[must_use]
    pub fn projects_root_for_profile(profile: &BrandRuntimeProfile) -> String {
        profile.projects_guest_path().to_string_lossy().into_owned()
    }
    /// Persistent host backing of the runtime-created, unprivileged account.
    /// Keep this independent of replaceable rootfs images and workspace IDs.
    #[must_use]
    pub fn home_host_path(managed_root: &std::path::Path) -> std::path::PathBuf {
        managed_root.join("persistent").join(USER)
    }

    /// Persistent host account home for a selected brand profile.
    #[must_use]
    pub fn home_host_path_for_profile(
        managed_root: &std::path::Path,
        profile: &BrandRuntimeProfile,
    ) -> PathBuf {
        profile.persistent_home_host_path(managed_root)
    }

    /// Host twin of a workspace inside the user's persistent home. Only
    /// normalized descendants of WORKSPACE_ROOT are eligible for the managed
    /// storage exception; a caller cannot use it to expose runtime internals.
    #[must_use]
    pub fn workspace_host_path(
        managed_root: &std::path::Path,
        guest_path: &str,
    ) -> Option<std::path::PathBuf> {
        workspace_host_path_for_profile(managed_root, &BrandRuntimeProfile::default(), guest_path)
    }

    /// Host twin of a normalized workspace path for the selected brand.
    #[must_use]
    pub fn workspace_host_path_for_profile(
        managed_root: &Path,
        profile: &BrandRuntimeProfile,
        guest_path: &str,
    ) -> Option<PathBuf> {
        profile.validate().ok()?;
        let components = super::parse_guest_path_components(guest_path)?;
        if components.len() < 4
            || components[0] != "home"
            || components[1] != profile.linux_user
            || components[2] != format!("{}-workspaces", profile.config_dir_name)
        {
            return None;
        }
        let mut host = profile.persistent_home_host_path(managed_root);
        for component in &components[2..] {
            super::push_guest_component_to_host(&mut host, component)?;
        }
        Some(host)
    }
    /// Guest path for a stable workspace identifier.
    #[must_use]
    pub fn workspace(stable_workspace_id: &str) -> String {
        format!("{WORKSPACE_ROOT}/{stable_workspace_id}")
    }

    /// Guest path for a stable workspace identifier under the selected brand.
    #[must_use]
    pub fn workspace_for_profile(
        profile: &BrandRuntimeProfile,
        stable_workspace_id: &str,
    ) -> String {
        format!(
            "{}/{stable_workspace_id}",
            profile.workspace_container_guest_path().display()
        )
    }
    /// Default writable guest roots.
    #[must_use]
    pub fn writable_roots() -> [&'static str; 5] {
        [HOME, ADMIN_HOME, SCRATCH[0], SCRATCH[1], WORKSPACE_ROOT]
    }

    /// Writable guest roots for the selected profile.
    #[must_use]
    pub fn writable_roots_for_profile(profile: &BrandRuntimeProfile) -> Vec<String> {
        vec![
            profile.guest_home().to_string_lossy().into_owned(),
            ADMIN_HOME.to_string(),
            SCRATCH[0].to_string(),
            SCRATCH[1].to_string(),
            profile
                .workspace_container_guest_path()
                .to_string_lossy()
                .into_owned(),
        ]
    }

    /// Configured writable roots including the selected profile's home and
    /// workspace, plus the fixed administrator and scratch roots.
    #[must_use]
    pub fn writable_roots_owned_for_profile(profile: &BrandRuntimeProfile) -> Vec<String> {
        writable_roots_for_profile(profile)
    }
}

/// Shared mobile runtime mode switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobileLinuxRuntimeMode {
    /// Keep the legacy mobile execution path.
    Legacy,
    /// Route mobile shell/process operations through the Linux userspace runtime.
    MobileLinux,
}

/// Live capability snapshot of the mobile Linux backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileLinuxCapability {
    /// Whether the runtime can be used right now.
    pub available: bool,
    /// Backend kind to surface in telemetry / UI.
    pub backend: SandboxBackend,
    /// Runtime mode currently selected by the host.
    pub mode: MobileLinuxRuntimeMode,
    /// Human-readable reason when unavailable.
    pub reason: Option<String>,
    /// Whether stdout/stderr streaming is supported.
    pub streaming_output: bool,
    /// Whether background processes are supported.
    pub background_processes: bool,
    /// Whether PTY sessions are supported.
    pub pty: bool,
    /// Whether bind mounts are supported.
    pub bind_mounts: bool,
    /// Whether integrity verification / repair is supported.
    pub rootfs_integrity: bool,
}

/// High-level status of a mobile Linux task.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MobileLinuxTaskStatus {
    Queued,
    Running,
    Backgrounded,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

/// Detailed event payload emitted by a mobile Linux backend.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MobileLinuxEventKind {
    /// Process/task lifecycle transition.
    TaskStatusChanged {
        status: MobileLinuxTaskStatus,
        exit_code: Option<i32>,
        detail: Option<String>,
    },
    /// One stdout line.
    StdoutLine { line: String },
    /// One stderr chunk.
    StderrChunk { chunk: Vec<u8> },
    /// PTY output bytes.
    PtyOutput { session_id: String, data: Vec<u8> },
    /// PTY session closed.
    PtyClosed {
        session_id: String,
        exit_code: Option<i32>,
        detail: Option<String>,
    },
    /// Backend/runtime-level failure not tied to a single stdout/stderr frame.
    RuntimeError { detail: String },
}

/// Runtime lifecycle / IO event emitted by a mobile Linux backend.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MobileLinuxEvent {
    pub sequence: u64,
    pub task_id: Option<String>,
    pub kind: MobileLinuxEventKind,
}

/// Snapshot of one task/session managed by the runtime.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MobileLinuxTaskSnapshot {
    pub task_id: String,
    pub status: MobileLinuxTaskStatus,
    pub command: String,
    pub started_at_ms: Option<u64>,
    pub finished_at_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub detail: Option<String>,
}

/// High-level rootfs lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootfsState {
    Missing,
    Installing,
    Ready,
    Corrupt,
    Repairing,
    Resetting,
    Unsupported,
    BlockedByLicense,
}

/// Rootfs inventory + lifecycle snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootfsStatus {
    pub state: RootfsState,
    pub backend: SandboxBackend,
    pub mode: MobileLinuxRuntimeMode,
    pub platform: String,
    pub abi: String,
    pub version: Option<String>,
    pub managed_root: Option<PathBuf>,
    pub active_root: Option<PathBuf>,
    pub staged_root: Option<PathBuf>,
    pub archive_sha256: Option<String>,
    pub installed_size_bytes: Option<u64>,
    pub writable_guest_paths: Vec<String>,
    pub last_error: Option<String>,
}

/// Host→guest bind mount description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
    pub purpose: MountPurpose,
}

/// Why a mount exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountPurpose {
    Workspace,
    Memory,
    Skills,
    Shared,
    External,
    Temp,
}

/// Structured request for a Linux command run inside the mobile runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxCommandRequest {
    pub command: String,
    pub args: Vec<String>,
    /// Explicit absolute guest cwd; `None` or an empty string is invalid.
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<String>,
    pub timeout_ms: Option<u64>,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub resource_limits: ResourceLimits,
    pub mounts: Vec<MountSpec>,
}

/// Prepared sandbox plan passed from the mobile-linux sandbox adapter to the
/// process runner through a host-owned opaque plan handle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileLinuxSandboxPlan {
    pub backend: SandboxBackend,
    pub mode: MobileLinuxRuntimeMode,
    pub request: LinuxCommandRequest,
    pub mounts: Vec<MountSpec>,
    pub limits: ResourceLimits,
    pub allow_subprocess: bool,
}

/// Collected command result from the mobile runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxCommandResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub cancelled: bool,
    #[serde(default)]
    pub enforcement: LinuxEnforcementReceipt,
}

/// Proof returned by a mobile Linux backend for the isolation requested by a
/// command. Callers that require a policy must fail closed unless its bit is
/// true; a backend must never report enforcement it did not apply to the whole
/// guest process group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxEnforcementReceipt {
    pub network_policy_enforced: bool,
    pub memory_limit_enforced: bool,
}

impl LinuxEnforcementReceipt {
    /// Validate the receipt against a request whose isolation is security
    /// critical. `Allowed` needs no network isolation proof; every stricter
    /// policy and every configured memory ceiling does.
    pub fn ensure_for(
        self,
        network: NetworkPolicy,
        limits: ResourceLimits,
    ) -> Result<(), MobileLinuxError> {
        if !matches!(network, NetworkPolicy::Allowed) && !self.network_policy_enforced {
            return Err(MobileLinuxError::NetworkPolicyUnavailable(format!(
                "backend did not enforce requested {network:?} network policy"
            )));
        }
        if limits.max_memory_mb.is_some() && !self.memory_limit_enforced {
            return Err(MobileLinuxError::ResourceLimitExceeded(
                "backend did not enforce requested resident-memory limit".into(),
            ));
        }
        Ok(())
    }
}

impl From<ProcessOutput> for LinuxCommandResult {
    fn from(value: ProcessOutput) -> Self {
        Self {
            stdout: value.stdout,
            stderr: value.stderr,
            exit_code: value.exit_code,
            timed_out: value.timed_out,
            cancelled: false,
            enforcement: LinuxEnforcementReceipt::default(),
        }
    }
}

impl From<LinuxCommandResult> for ProcessOutput {
    fn from(value: LinuxCommandResult) -> Self {
        Self {
            stdout: value.stdout,
            stderr: value.stderr,
            exit_code: value.exit_code,
            timed_out: value.timed_out,
        }
    }
}

/// Opaque background process handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProcessHandle {
    pub id: String,
    #[serde(default)]
    pub enforcement: LinuxEnforcementReceipt,
}

/// Structured request for a long-lived raw stdio process inside the mobile
/// runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawStdioOpenRequest {
    pub command: String,
    pub args: Vec<String>,
    /// Explicit absolute guest cwd; `None` or an empty string is invalid.
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub resource_limits: ResourceLimits,
    pub mounts: Vec<MountSpec>,
}

/// Opaque handle for one raw-stdio mobile process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStdioSessionHandle {
    pub id: String,
    #[serde(default)]
    pub enforcement: LinuxEnforcementReceipt,
}

/// Allocate an opaque random raw session identity. Fail before spawning if the
/// operating system cannot supply cryptographically secure randomness.
pub fn allocate_raw_stdio_session_id() -> Result<String, MobileLinuxError> {
    allocate_raw_stdio_session_id_with(|bytes| {
        getrandom::getrandom(bytes).map_err(|error| error.to_string())
    })
}

fn allocate_raw_stdio_session_id_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), String>,
) -> Result<String, MobileLinuxError> {
    let mut bytes = [0_u8; 16];
    fill(&mut bytes)
        .map_err(|error| MobileLinuxError::Io(format!("allocate raw session identity: {error}")))?;
    let mut value = String::from("raw-");
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut value, "{byte:02x}").expect("format into String");
    }
    Ok(value)
}

/// One bounded poll of stdout/stderr bytes from a raw-stdio mobile process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStdioReadResult {
    #[serde(default)]
    pub stdout: Vec<u8>,
    #[serde(default)]
    pub stderr: Vec<u8>,
    pub closed: bool,
    pub exit_code: Option<i32>,
}

/// Evidence about the complete process tree belonging to one raw session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RawStdioTreeStatus {
    /// An identity-bound backend proof established that the tree has exited.
    TreeReaped,
    /// No such proof is available; a closed handle or signal is not proof.
    Unverified(String),
}

/// Final bounded output and independent cleanup evidence from stopping a
/// raw session. This result is tied to the exact session that was stopped.
#[derive(Clone, Serialize, Deserialize)]
pub struct RawStdioStopResult {
    pub session_id: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// Whether the backend observed EOF for each stream. Empty buffers alone
    /// do not establish EOF, and truncation is reported separately.
    pub stdout_eof: bool,
    pub stderr_eof: bool,
    /// An observed nonnegative process exit code. A sentinel such as -1 does
    /// not represent an observed code and must be returned as None.
    pub exit_code: Option<i32>,
    /// Whether this stop operation requested termination, if known. This
    /// does not describe earlier requests or prove delivery or tree exit.
    pub termination_requested: Option<bool>,
    pub cleanup: RawStdioTreeStatus,
    /// Preserve execution/IO failure even when output was also recovered.
    pub failure: Option<MobileLinuxError>,
}

impl std::fmt::Debug for RawStdioStopResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawStdioStopResult")
            .field("session_id", &self.session_id)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("stdout_truncated", &self.stdout_truncated)
            .field("stderr_truncated", &self.stderr_truncated)
            .field("stdout_eof", &self.stdout_eof)
            .field("stderr_eof", &self.stderr_eof)
            .field("exit_code", &self.exit_code)
            .field("termination_requested", &self.termination_requested)
            .field(
                "cleanup_verified",
                &matches!(&self.cleanup, RawStdioTreeStatus::TreeReaped),
            )
            .field("has_failure", &self.failure.is_some())
            .finish()
    }
}

/// PTY open request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtyOpenRequest {
    pub command: String,
    pub args: Vec<String>,
    /// Explicit absolute guest cwd; `None` or an empty string is invalid.
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub size: PtySize,
    pub mounts: Vec<MountSpec>,
}

/// Opaque PTY handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySessionHandle {
    pub id: String,
}

/// PTY size in terminal cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

/// Error surface shared by mobile Linux runtime implementations.
#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum MobileLinuxError {
    #[error("unsupported on this platform")]
    Unsupported,
    #[error("runtime unavailable: {0}")]
    Unavailable(String),
    /// The operation requires a fresh host process because the native kernel is already booted.
    #[error("restart_required: {0}")]
    RestartRequired(String),
    #[error("license blocked: {0}")]
    LicenseBlocked(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("network_policy_unavailable: {0}")]
    NetworkPolicyUnavailable(String),
    #[error("resource_limit_exceeded: {0}")]
    ResourceLimitExceeded(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("timeout")]
    Timeout,
}

impl From<ProcessError> for MobileLinuxError {
    fn from(value: ProcessError) -> Self {
        match value {
            ProcessError::Unsupported => Self::Unsupported,
            ProcessError::Timeout => Self::Timeout,
            ProcessError::Io(message)
            | ProcessError::PolicyUnsupported(message)
            | ProcessError::MalformedSandboxPlan(message)
            | ProcessError::SandboxEnforcementFailed(message) => Self::Io(message),
        }
    }
}

#[cfg(test)]
mod map_guest_path_tests {
    use super::*;

    fn host_path(relative: &str) -> PathBuf {
        // Native absolute paths have a drive prefix on Windows. Guest paths
        // below remain Linux paths on every host.
        let root = if cfg!(windows) { r"C:\host" } else { "/host" };
        PathBuf::from(root).join(relative)
    }

    fn mounts() -> Vec<MountSpec> {
        vec![
            MountSpec {
                host_path: host_path("ws"),
                guest_path: "/home/lingxi/.lingxi/abc".into(),
                read_only: false,
                purpose: MountPurpose::Workspace,
            },
            MountSpec {
                host_path: host_path("ext"),
                guest_path: "/home/lingxi/.lingxi/abc/ext".into(),
                read_only: false,
                purpose: MountPurpose::External,
            },
        ]
    }

    #[test]
    fn maps_longest_prefix_and_rejects_dirty_or_uncovered_paths() {
        let m = mounts();
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/src/a.rs", &m),
            Some(host_path("ws/src/a.rs"))
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc", &m),
            Some(host_path("ws"))
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/ext/d.txt", &m),
            Some(host_path("ext/d.txt"))
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/other/x", &m),
            None
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/../abc/x", &m),
            None
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/./x", &m),
            None
        );
        assert_eq!(
            map_guest_path_to_host(r"/home/lingxi/.lingxi/abc\..\x", &m),
            None
        );
        assert_eq!(map_guest_path_to_host("relative", &m), None);
        assert_eq!(map_guest_path_to_host("/tmp/x", &m), None);
    }

    #[cfg(windows)]
    #[test]
    fn guest_component_cannot_replace_the_windows_host_drive() {
        let m = mounts();
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/C:/escape", &m),
            None
        );
        assert_eq!(
            map_guest_path_to_host("/home/lingxi/.lingxi/abc/name:stream", &m),
            None
        );
    }

    #[test]
    fn maps_host_paths_back_to_the_longest_guest_mount() {
        let m = mounts();
        assert_eq!(
            map_host_path_to_guest(&host_path("ws/src/a.rs"), &m).as_deref(),
            Some("/home/lingxi/.lingxi/abc/src/a.rs")
        );
        assert_eq!(
            map_host_path_to_guest(&host_path("ext/d.txt"), &m).as_deref(),
            Some("/home/lingxi/.lingxi/abc/ext/d.txt")
        );
        assert_eq!(map_host_path_to_guest(&host_path("other"), &m), None);
        assert_eq!(map_host_path_to_guest(&host_path("ws/../escape"), &m), None);
    }
}

/// Map a guest path onto its host twin via the longest-prefix matching
/// mount. Pure and lexical: no filesystem access. Returns `None` when no
/// mount covers `path` or the path fails strict guest-path shape checks
/// (absolute, no `..`/`.` components, no `//`).
///
/// This is the shared guest→host hop for PRESENTATION consumers (the mobile
/// host's prompt-probe resolver). The file-tool translation layer
/// (a host filesystem adapter) keeps its own richer resolution
/// (fence + read-only enforcement) pinned by its own tests.
#[must_use]
pub fn map_guest_path_to_host(path: &str, mounts: &[MountSpec]) -> Option<std::path::PathBuf> {
    find_guest_mount(path, mounts).map(|(_, host)| host)
}

/// Map a native host path back to its model-visible guest coordinate via the
/// longest matching mount. Pure and lexical; dirty or relative paths fail
/// closed so prompt context never exposes a native backing path.
#[must_use]
pub fn map_host_path_to_guest(path: &std::path::Path, mounts: &[MountSpec]) -> Option<String> {
    use std::path::Component;

    if !path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
    {
        return None;
    }
    let mount = mounts
        .iter()
        .filter(|mount| {
            mount.host_path.is_absolute()
                && (path == mount.host_path || path.starts_with(&mount.host_path))
        })
        .max_by_key(|mount| mount.host_path.components().count())?;
    let relative = path.strip_prefix(&mount.host_path).ok()?;
    // A guest coordinate always uses Linux separators, including when its
    // backing host path is a Windows drive or UNC path.
    let mut guest = mount.guest_path.trim_end_matches('/').to_owned();
    for component in relative.components() {
        match component {
            Component::Normal(segment) => {
                guest.push('/');
                guest.push_str(segment.to_str()?);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    find_guest_mount(&guest, mounts)?;
    Some(guest)
}

/// Like [`map_guest_path_to_host`], but also returns WHICH mount matched —
/// the file-tool translation layer needs it to honor `read_only`. This is
/// the ONE longest-prefix guest-mount matcher; every consumer (the prompt
/// probe resolver, `GuestPathFileSystem`) resolves through it.
#[must_use]
pub fn find_guest_mount<'a>(
    path: &str,
    mounts: &'a [MountSpec],
) -> Option<(&'a MountSpec, std::path::PathBuf)> {
    let components = parse_guest_path_components(path)?;
    let mut best: Option<(&MountSpec, usize)> = None;
    for mount in mounts {
        let Some(guest) = parse_guest_path_components(&mount.guest_path) else {
            continue;
        };
        if !guest.is_empty()
            && components.len() >= guest.len()
            && components[..guest.len()] == guest[..]
            && best.is_none_or(|(_, len)| guest.len() > len)
        {
            best = Some((mount, guest.len()));
        }
    }
    let (mount, prefix_len) = best?;
    let mut host = mount.host_path.clone();
    for segment in &components[prefix_len..] {
        push_guest_component_to_host(&mut host, segment)?;
    }
    Some((mount, host))
}

/// Android/iOS Linux userspace runtime.
#[async_trait]
pub trait MobileLinuxRuntime: Send + Sync {
    /// Telemetry / policy backend identity.
    fn backend(&self) -> SandboxBackend;

    /// Runtime mode selected by the host.
    fn mode(&self) -> MobileLinuxRuntimeMode;

    /// Probe the runtime without mutating state.
    async fn probe_capability(&self) -> MobileLinuxCapability;

    /// Ensure the backend is booted and ready to accept requests.
    async fn boot(&self) -> Result<RootfsStatus, MobileLinuxError>;

    /// Stop the backend and release transient resources.
    async fn shutdown(&self) -> Result<(), MobileLinuxError>;

    /// Run a command to completion.
    async fn run(
        &self,
        request: LinuxCommandRequest,
    ) -> Result<LinuxCommandResult, MobileLinuxError>;

    /// Run a command while streaming its output.
    async fn run_streaming(
        &self,
        request: LinuxCommandRequest,
        sink: Arc<dyn ProcessStreamSink>,
    ) -> Result<LinuxCommandResult, MobileLinuxError> {
        let result = self.run(request).await?;
        for line in result.stdout.lines() {
            sink.stdout_line(line.to_string())
                .await
                .map_err(MobileLinuxError::from)?;
        }
        if !result.stderr.is_empty() {
            sink.stderr_chunk(result.stderr.as_bytes().to_vec())
                .await
                .map_err(MobileLinuxError::from)?;
        }
        Ok(result)
    }

    /// Start a background command.
    async fn spawn_background(
        &self,
        request: LinuxCommandRequest,
    ) -> Result<LinuxProcessHandle, MobileLinuxError>;

    /// Kill a background command and synchronously reap its complete guest
    /// process group/tree. Returning `Ok(())` guarantees that no descendant
    /// belonging to this task remains runnable.
    async fn kill(&self, handle: &LinuxProcessHandle) -> Result<(), MobileLinuxError>;

    /// Open a PTY session.
    async fn open_pty(&self, request: PtyOpenRequest)
        -> Result<PtySessionHandle, MobileLinuxError>;

    /// Write to a PTY session.
    async fn write_pty(
        &self,
        handle: &PtySessionHandle,
        input: Vec<u8>,
    ) -> Result<(), MobileLinuxError>;

    /// Resize a PTY session.
    async fn resize_pty(
        &self,
        handle: &PtySessionHandle,
        size: PtySize,
    ) -> Result<(), MobileLinuxError>;

    /// Close a PTY session and reap the complete guest process group/tree
    /// attached to it before returning success.
    async fn close_pty(&self, handle: &PtySessionHandle) -> Result<(), MobileLinuxError>;

    /// Open a long-lived raw stdio process whose stdin/stdout/stderr are
    /// exchanged as opaque byte streams rather than through a PTY.
    ///
    /// The default fails closed so a transport that requires raw byte fidelity
    /// (notably LSP) is never silently downgraded onto another surface.
    async fn open_raw_stdio(
        &self,
        request: RawStdioOpenRequest,
    ) -> Result<RawStdioSessionHandle, MobileLinuxError> {
        let _ = request;
        Err(MobileLinuxError::Unsupported)
    }

    /// Write raw stdin bytes into a previously opened stdio session.
    async fn write_raw_stdio(
        &self,
        handle: &RawStdioSessionHandle,
        input: Vec<u8>,
    ) -> Result<(), MobileLinuxError> {
        let _ = handle;
        let _ = input;
        Err(MobileLinuxError::Unsupported)
    }

    /// Read at most `max_bytes` of newly produced stdout/stderr.
    async fn read_raw_stdio(
        &self,
        handle: &RawStdioSessionHandle,
        max_bytes: usize,
    ) -> Result<RawStdioReadResult, MobileLinuxError> {
        let _ = handle;
        let _ = max_bytes;
        Err(MobileLinuxError::Unsupported)
    }

    /// Close one raw stdio session. A successful close alone is not evidence
    /// that every descendant exited or that unread output was preserved.
    async fn close_raw_stdio(
        &self,
        handle: &RawStdioSessionHandle,
    ) -> Result<(), MobileLinuxError> {
        let _ = handle;
        Err(MobileLinuxError::Unsupported)
    }

    /// Stop one exact session and collect its remaining bounded output, while
    /// reporting output completeness and tree-reap evidence separately.
    /// Backends that cannot provide this contract must fail closed. Dropping a
    /// caller must not discard an in-flight read or abandon the stop owner.
    async fn stop_raw_stdio(
        &self,
        handle: &RawStdioSessionHandle,
        max_bytes_per_stream: usize,
    ) -> Result<RawStdioStopResult, MobileLinuxError> {
        let _ = (handle, max_bytes_per_stream);
        Err(MobileLinuxError::Unsupported)
    }

    /// Inspect rootfs state.
    async fn rootfs_status(&self) -> Result<RootfsStatus, MobileLinuxError>;

    /// Recompute and return the current rootfs status.
    async fn verify_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError>;

    /// Attempt a non-destructive repair.
    async fn repair_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError>;

    /// Reset managed rootfs state while preserving external user data.
    async fn reset_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError>;

    /// Replace the active bind-mount set.
    async fn configure_mounts(&self, mounts: Vec<MountSpec>) -> Result<(), MobileLinuxError>;

    /// Snapshot of the live guest↔host mount table, in mount order.
    ///
    /// Every entry is a host-backed bind mount, so a guest path under an
    /// entry has a host twin reachable without entering the emulated kernel —
    /// this is the table `GuestPathFileSystem` translates file-tool paths
    /// against. Runtimes that keep no host-backed mounts (stubs, unavailable
    /// placeholders) inherit the default empty table, which reads as
    /// "nothing is host-backed".
    fn current_mounts(&self) -> Vec<MountSpec> {
        Vec::new()
    }

    /// Read runtime events after the supplied sequence number (exclusive).
    async fn read_events(
        &self,
        after_sequence: Option<u64>,
        limit: usize,
    ) -> Result<Vec<MobileLinuxEvent>, MobileLinuxError> {
        let _ = after_sequence;
        let _ = limit.min(MAX_MOBILE_LINUX_EVENT_BATCH);
        Ok(Vec::new())
    }

    /// Enumerate known tasks/sessions managed by the runtime.
    async fn list_tasks(&self) -> Result<Vec<MobileLinuxTaskSnapshot>, MobileLinuxError> {
        Ok(Vec::new())
    }

    /// Read one task/session snapshot by id.
    async fn task_status(
        &self,
        task_id: &str,
    ) -> Result<Option<MobileLinuxTaskSnapshot>, MobileLinuxError> {
        let _ = task_id;
        Ok(None)
    }
}

/// Unavailable / blocked runtime used before the real backend is linked.
#[derive(Debug, Clone)]
pub struct UnavailableMobileLinuxRuntime {
    capability: MobileLinuxCapability,
    status: RootfsStatus,
}

impl UnavailableMobileLinuxRuntime {
    #[must_use]
    pub fn blocked(
        backend: SandboxBackend,
        mode: MobileLinuxRuntimeMode,
        platform: impl Into<String>,
        abi: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let reason = reason.into();
        Self {
            capability: MobileLinuxCapability {
                available: false,
                backend,
                mode,
                reason: Some(reason.clone()),
                streaming_output: false,
                background_processes: false,
                pty: false,
                bind_mounts: false,
                rootfs_integrity: false,
            },
            status: RootfsStatus {
                state: RootfsState::BlockedByLicense,
                backend,
                mode,
                platform: platform.into(),
                abi: abi.into(),
                version: None,
                managed_root: None,
                active_root: None,
                staged_root: None,
                archive_sha256: None,
                installed_size_bytes: None,
                writable_guest_paths: vec![],
                last_error: Some(reason),
            },
        }
    }

    #[must_use]
    pub fn unavailable(
        backend: SandboxBackend,
        mode: MobileLinuxRuntimeMode,
        platform: impl Into<String>,
        abi: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let reason = reason.into();
        Self {
            capability: MobileLinuxCapability {
                available: false,
                backend,
                mode,
                reason: Some(reason.clone()),
                streaming_output: false,
                background_processes: false,
                pty: false,
                bind_mounts: false,
                rootfs_integrity: false,
            },
            status: RootfsStatus {
                state: RootfsState::Unsupported,
                backend,
                mode,
                platform: platform.into(),
                abi: abi.into(),
                version: None,
                managed_root: None,
                active_root: None,
                staged_root: None,
                archive_sha256: None,
                installed_size_bytes: None,
                writable_guest_paths: vec![],
                last_error: Some(reason),
            },
        }
    }

    fn err(&self) -> MobileLinuxError {
        match self.status.state {
            RootfsState::BlockedByLicense => MobileLinuxError::LicenseBlocked(
                self.status
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "mobile linux runtime is blocked".to_string()),
            ),
            _ => MobileLinuxError::Unavailable(
                self.status
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "mobile linux runtime is unavailable".to_string()),
            ),
        }
    }
}

#[async_trait]
impl MobileLinuxRuntime for UnavailableMobileLinuxRuntime {
    fn backend(&self) -> SandboxBackend {
        self.capability.backend
    }

    fn mode(&self) -> MobileLinuxRuntimeMode {
        self.capability.mode
    }

    async fn probe_capability(&self) -> MobileLinuxCapability {
        self.capability.clone()
    }

    async fn boot(&self) -> Result<RootfsStatus, MobileLinuxError> {
        Err(self.err())
    }

    async fn shutdown(&self) -> Result<(), MobileLinuxError> {
        Ok(())
    }

    async fn run(
        &self,
        _request: LinuxCommandRequest,
    ) -> Result<LinuxCommandResult, MobileLinuxError> {
        Err(self.err())
    }

    async fn spawn_background(
        &self,
        _request: LinuxCommandRequest,
    ) -> Result<LinuxProcessHandle, MobileLinuxError> {
        Err(self.err())
    }

    async fn kill(&self, _handle: &LinuxProcessHandle) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn open_pty(
        &self,
        _request: PtyOpenRequest,
    ) -> Result<PtySessionHandle, MobileLinuxError> {
        Err(self.err())
    }

    async fn write_pty(
        &self,
        _handle: &PtySessionHandle,
        _input: Vec<u8>,
    ) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn resize_pty(
        &self,
        _handle: &PtySessionHandle,
        _size: PtySize,
    ) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn close_pty(&self, _handle: &PtySessionHandle) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn open_raw_stdio(
        &self,
        _request: RawStdioOpenRequest,
    ) -> Result<RawStdioSessionHandle, MobileLinuxError> {
        Err(self.err())
    }

    async fn write_raw_stdio(
        &self,
        _handle: &RawStdioSessionHandle,
        _input: Vec<u8>,
    ) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn read_raw_stdio(
        &self,
        _handle: &RawStdioSessionHandle,
        _max_bytes: usize,
    ) -> Result<RawStdioReadResult, MobileLinuxError> {
        Err(self.err())
    }

    async fn close_raw_stdio(
        &self,
        _handle: &RawStdioSessionHandle,
    ) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn rootfs_status(&self) -> Result<RootfsStatus, MobileLinuxError> {
        Ok(self.status.clone())
    }

    async fn verify_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError> {
        Ok(self.status.clone())
    }

    async fn repair_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError> {
        Ok(self.status.clone())
    }

    async fn reset_rootfs(&self) -> Result<RootfsStatus, MobileLinuxError> {
        Ok(self.status.clone())
    }

    async fn configure_mounts(&self, _mounts: Vec<MountSpec>) -> Result<(), MobileLinuxError> {
        Err(self.err())
    }

    async fn read_events(
        &self,
        _after_sequence: Option<u64>,
        _limit: usize,
    ) -> Result<Vec<MobileLinuxEvent>, MobileLinuxError> {
        Err(self.err())
    }

    async fn list_tasks(&self) -> Result<Vec<MobileLinuxTaskSnapshot>, MobileLinuxError> {
        Err(self.err())
    }

    async fn task_status(
        &self,
        _task_id: &str,
    ) -> Result<Option<MobileLinuxTaskSnapshot>, MobileLinuxError> {
        Err(self.err())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branded_workspace_container_uses_config_identity_and_rejects_old_root() {
        let profile = BrandRuntimeProfile::new("atlas", "guest", ".atlas-config");
        let managed = std::env::temp_dir().join("mobile-linux-managed-root");
        let managed = managed.as_path();
        assert_eq!(guest_paths::home_for_profile(&profile), "/home/guest");
        assert_eq!(
            guest_paths::config_home_for_profile(&profile),
            "/home/guest/.atlas-config"
        );
        assert_eq!(
            guest_paths::projects_root_for_profile(&profile),
            "/home/guest/.atlas-config-workspaces/projects"
        );
        assert_eq!(
            profile.workspace_container_guest_path(),
            Path::new("/home/guest/.atlas-config-workspaces")
        );
        assert_eq!(
            guest_paths::workspace_for_profile(&profile, "projects"),
            "/home/guest/.atlas-config-workspaces/projects"
        );
        for workspace in ["chat", "code", "projects", "scheduled/job"] {
            let guest = format!("/home/guest/.atlas-config-workspaces/{workspace}");
            assert_eq!(
                guest_paths::workspace_host_path_for_profile(managed, &profile, &guest),
                Some(
                    managed
                        .join("persistent/guest/.atlas-config-workspaces")
                        .join(workspace)
                )
            );
        }
        for invalid in [
            "/home/guest/.atlas-config/projects",
            "/home/guest/.atlas-config-workspaces",
            "/home/guest/atlas/projects",
            "/home/guest/.atlas-config-other/code",
            "/home/guest/.atlas-config/projects/../settings",
            "/home/guest/.atlas-config//projects",
            "/home/guest/.atlas-config/./projects",
            "/home/guest/.atlas-config/projects/",
            r"/home/guest/.atlas-config/projects\..\settings",
            "/home/guest/.atlas-config-workspaces-other/code",
            "/home/guest/.atlas-config-workspaces/projects/../settings",
            "/home/guest/.atlas-config-workspaces//projects",
            "/home/guest/.atlas-config-workspaces/./projects",
            "/home/guest/.atlas-config-workspaces/projects/",
            r"/home/guest/.atlas-config-workspaces/projects\..\settings",
            "relative",
        ] {
            assert!(
                guest_paths::workspace_host_path_for_profile(managed, &profile, invalid).is_none()
            );
        }
        assert_eq!(
            guest_paths::WORKSPACE_ROOT,
            "/home/lingxi/.lingxi-workspaces"
        );
        assert_eq!(
            guest_paths::projects_root(),
            "/home/lingxi/.lingxi-workspaces/projects"
        );
    }

    #[cfg(unix)]
    #[test]
    fn raw_session_identifiers_do_not_reuse_runtime_counters() {
        let ids: std::collections::HashSet<_> = (0..128)
            .map(|_| allocate_raw_stdio_session_id().expect("OS randomness"))
            .collect();
        assert_eq!(ids.len(), 128);
        assert!(ids
            .iter()
            .all(|id| id.starts_with("raw-") && id.len() == 36));
    }

    #[test]
    fn raw_session_identity_fails_closed_when_random_source_fails() {
        let error = allocate_raw_stdio_session_id_with(|_| Err("random source unavailable".into()))
            .unwrap_err();
        assert!(
            matches!(error, MobileLinuxError::Io(ref detail) if detail.contains("random source unavailable"))
        );
    }

    #[tokio::test]
    async fn blocked_runtime_reports_license_error_and_status() {
        let runtime = UnavailableMobileLinuxRuntime::blocked(
            SandboxBackend::AndroidProot,
            MobileLinuxRuntimeMode::MobileLinux,
            "android",
            "arm64-v8a",
            "missing additional distribution grant",
        );

        let capability = runtime.probe_capability().await;
        assert!(!capability.available);
        assert_eq!(capability.backend, SandboxBackend::AndroidProot);

        let status = runtime.rootfs_status().await.expect("status");
        assert_eq!(status.state, RootfsState::BlockedByLicense);
        assert_eq!(status.platform, "android");

        let err = runtime.boot().await.expect_err("boot must fail");
        assert!(matches!(err, MobileLinuxError::LicenseBlocked(_)));
    }

    #[tokio::test]
    async fn unavailable_runtime_keeps_verification_non_destructive() {
        let runtime = UnavailableMobileLinuxRuntime::unavailable(
            SandboxBackend::IosIsh,
            MobileLinuxRuntimeMode::MobileLinux,
            "ios",
            "arm64",
            "runtime assets not linked",
        );

        let status = runtime.verify_rootfs().await.expect("verify should report");
        assert_eq!(status.state, RootfsState::Unsupported);
        assert_eq!(status.abi, "arm64");

        let err = runtime
            .open_pty(PtyOpenRequest {
                command: "/bin/sh".to_string(),
                args: vec![],
                cwd: None,
                env: BTreeMap::new(),
                size: PtySize { cols: 80, rows: 24 },
                mounts: vec![],
            })
            .await
            .expect_err("pty must fail");
        assert!(matches!(err, MobileLinuxError::Unavailable(_)));
        let handle = RawStdioSessionHandle {
            id: "unknown".into(),
            enforcement: LinuxEnforcementReceipt::default(),
        };
        assert!(matches!(
            runtime.stop_raw_stdio(&handle, 64).await,
            Err(MobileLinuxError::Unsupported)
        ));
    }

    #[test]
    fn stop_result_preserves_unknown_exit_output_and_separate_evidence() {
        let result = RawStdioStopResult {
            session_id: "session-1".into(),
            stdout: b"partial".to_vec(),
            stderr: b"late".to_vec(),
            stdout_truncated: false,
            stderr_truncated: true,
            stdout_eof: true,
            stderr_eof: false,
            exit_code: None,
            termination_requested: Some(true),
            cleanup: RawStdioTreeStatus::Unverified("no tree proof".into()),
            failure: Some(MobileLinuxError::Io("read failed".into())),
        };
        let json = serde_json::to_string(&result).unwrap();
        let debug = format!("{result:?}");
        assert!(debug.contains("stdout_bytes: 7"));
        assert!(!debug.contains("stdout: ["));
        assert!(!debug.contains("stderr: ["));
        assert!(!debug.contains("partial"));
        assert!(!debug.contains("late"));
        assert!(!debug.contains("read failed"));
        let decoded: RawStdioStopResult = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.session_id, "session-1");
        assert_eq!(decoded.stdout, b"partial");
        assert_eq!(decoded.stderr, b"late");
        assert!(!decoded.stdout_truncated && decoded.stderr_truncated);
        assert!(decoded.stdout_eof && !decoded.stderr_eof);
        assert_eq!(decoded.exit_code, None);
        assert_eq!(decoded.termination_requested, Some(true));
        assert!(
            matches!(decoded.cleanup, RawStdioTreeStatus::Unverified(ref detail) if detail == "no tree proof")
        );
        assert!(
            matches!(decoded.failure, Some(MobileLinuxError::Io(ref detail)) if detail == "read failed")
        );
    }

    #[tokio::test]
    async fn default_raw_stdio_fails_closed() {
        let runtime = UnavailableMobileLinuxRuntime::unavailable(
            SandboxBackend::IosIsh,
            MobileLinuxRuntimeMode::MobileLinux,
            "ios",
            "arm64",
            "runtime assets not linked",
        );

        let err = runtime
            .open_raw_stdio(RawStdioOpenRequest {
                command: "/bin/cat".to_string(),
                args: vec![],
                cwd: None,
                env: BTreeMap::new(),
                network: NetworkPolicy::Disabled,
                resource_limits: ResourceLimits::default(),
                mounts: vec![],
            })
            .await
            .expect_err("raw stdio must fail closed");
        assert!(matches!(err, MobileLinuxError::Unavailable(_)));
    }

    #[test]
    fn runtime_error_event_round_trips() {
        let event = MobileLinuxEvent {
            sequence: 9,
            task_id: Some("task-1".to_string()),
            kind: MobileLinuxEventKind::RuntimeError {
                detail: "pty backend crashed".to_string(),
            },
        };
        let json = serde_json::to_string(&event).expect("serialize");
        let parsed: MobileLinuxEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, event);
    }

    #[test]
    fn enforcement_receipt_fails_closed_for_required_policies() {
        let limits = ResourceLimits {
            max_memory_mb: Some(800),
            ..ResourceLimits::default()
        };
        let missing_network = LinuxEnforcementReceipt {
            network_policy_enforced: false,
            memory_limit_enforced: true,
        }
        .ensure_for(NetworkPolicy::Disabled, limits)
        .expect_err("disabled network needs proof");
        assert!(matches!(
            missing_network,
            MobileLinuxError::NetworkPolicyUnavailable(_)
        ));

        let missing_memory = LinuxEnforcementReceipt {
            network_policy_enforced: true,
            memory_limit_enforced: false,
        }
        .ensure_for(NetworkPolicy::LoopbackOnly, limits)
        .expect_err("memory ceiling needs proof");
        assert!(matches!(
            missing_memory,
            MobileLinuxError::ResourceLimitExceeded(_)
        ));

        LinuxEnforcementReceipt {
            network_policy_enforced: true,
            memory_limit_enforced: true,
        }
        .ensure_for(NetworkPolicy::LoopbackOnly, limits)
        .expect("complete receipt");
    }
}
