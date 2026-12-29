use super::bridge::{
    background_terminal_state, decode_base64, parse_background_events,
    parse_background_kill_response, parse_loopback_probe, parse_native_ok, parse_poll_events,
    parse_process_id_response, parse_raw_stdio_open_response, parse_raw_stdio_read_response,
    parse_run_response, raw_stdio_close_progress, NativeBackgroundEventPayload, NativeErrorPayload,
    NativeProcessStart, RawStdioNativeOperation, RunRequestPayload,
};
use super::config::IosIshRuntimeConfig;
use super::rootfs::filesystem_rootfs_state;
use super::streaming::{append_capped_bytes, append_capped_stdout, cap_capture};
use super::validation::{
    normalize_host_path, validate_authorized_project_mounts, validate_mount, validate_pty_request,
    validate_request,
};
use async_trait::async_trait;
use mobile_linux_api::LinuxEnforcementReceipt;
use mobile_linux_api::{
    LinuxCommandRequest, LinuxProcessHandle, MobileLinuxError, MobileLinuxEventKind,
    MobileLinuxRuntime, MobileLinuxTaskSnapshot, MobileLinuxTaskStatus, MountPurpose, MountSpec,
    ProcessStreamSink, PtyOpenRequest, PtySize, RawStdioOpenRequest, RawStdioSessionHandle,
    RawStdioTreeStatus, RootfsState,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use mobile_linux_api::NetworkPolicy;

/// Test-only native process transport. This exercises Rust ownership and
/// codec behavior; it does not make the host report an available iSH kernel.
#[derive(Debug, Default)]
pub(super) struct TestProcessTransport {
    spawn_entered: AtomicBool,
    block_spawn: AtomicBool,
    release_spawn: tokio::sync::Notify,
    alive: AtomicBool,
    kills: AtomicU64,
    already_stopped: AtomicBool,
    fail_next_poll: AtomicBool,
    events: Mutex<VecDeque<NativeBackgroundEventPayload>>,
    request: Mutex<Option<serde_json::Value>>,
    raw_calls: Mutex<Vec<&'static str>>,
    raw_ids: Mutex<Vec<String>>,
    raw_open_response: Mutex<Option<Result<String, MobileLinuxError>>>,
    raw_open_entered: AtomicBool,
    raw_open_blocked: AtomicBool,
    raw_open_release: tokio::sync::Notify,
    raw_close_blocked: AtomicBool,
    raw_close_entered: AtomicBool,
    raw_close_release: tokio::sync::Notify,
    raw_close_responses: Mutex<VecDeque<Result<String, MobileLinuxError>>>,
    raw_read_responses: Mutex<VecDeque<Result<String, MobileLinuxError>>>,
    raw_read_blocked: AtomicBool,
    raw_read_entered: AtomicBool,
    raw_read_release: tokio::sync::Notify,
    raw_dispose_responses: Mutex<VecDeque<Result<String, MobileLinuxError>>>,
    mount_apply_conflicts: AtomicU64,
    mount_apply_failures: AtomicU64,
    mount_apply_calls: Mutex<Vec<Vec<MountSpec>>>,
}

impl TestProcessTransport {
    pub(super) fn configure_mounts(&self, mounts: &[MountSpec]) -> Result<(), MobileLinuxError> {
        self.mount_apply_calls
            .lock()
            .expect("mount calls")
            .push(mounts.to_vec());
        if self
            .mount_apply_conflicts
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(MobileLinuxError::InvalidRequest(
                "an isolated guest process owns the mount scope; wait or cancel it before starting another session".into(),
            ));
        }
        if self
            .mount_apply_failures
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(MobileLinuxError::Unavailable(
                "test mount application failure".into(),
            ));
        }
        Ok(())
    }

    pub(super) async fn spawn(
        &self,
        request: &LinuxCommandRequest,
        mounts: &[MountSpec],
        defaults: bool,
    ) -> Result<NativeProcessStart, MobileLinuxError> {
        *self.request.lock().unwrap() = Some(
            serde_json::to_value(RunRequestPayload::from_request(request, mounts, defaults))
                .unwrap(),
        );
        self.spawn_entered.store(true, Ordering::Release);
        if self.block_spawn.load(Ordering::Acquire) {
            self.release_spawn.notified().await;
        }
        self.alive.store(true, Ordering::Release);
        Ok(NativeProcessStart {
            process_id: "test-process".into(),
            enforcement: Default::default(),
        })
    }

    pub(super) fn kill(&self, process_id: &str) -> Result<bool, MobileLinuxError> {
        assert_eq!(process_id, "test-process");
        if self.already_stopped.load(Ordering::Acquire) {
            self.alive.store(false, Ordering::Release);
            return Ok(false);
        }
        if self.kills.fetch_add(1, Ordering::AcqRel) == 0 {
            self.events.lock().unwrap().extend(Self::completion(true));
        }
        Ok(self.alive.load(Ordering::Acquire))
    }

    pub(super) fn poll(
        &self,
        process_id: &str,
        _: Option<u64>,
    ) -> Result<Vec<NativeBackgroundEventPayload>, MobileLinuxError> {
        assert_eq!(process_id, "test-process");
        if self.fail_next_poll.swap(false, Ordering::AcqRel) {
            return Err(MobileLinuxError::Io("poll interrupted".into()));
        }
        // Deliberately expose the terminal event only after a separate
        // output poll, proving that kill alone is not considered reaping.
        let result: Vec<_> = self
            .events
            .lock()
            .unwrap()
            .pop_front()
            .into_iter()
            .collect();
        if result.iter().any(|event| event.kind == "process_exited") {
            self.alive.store(false, Ordering::Release);
        }
        Ok(result)
    }

    fn completion(cancelled: bool) -> Vec<NativeBackgroundEventPayload> {
        parse_background_events(
            &serde_json::json!({
                "ok": true,
                "events": [
                    {"sequence":1,"kind":"stdout_line","line":"final tail"},
                    {"sequence":2,"kind":"stderr_chunk","data_base64":"d2FybgA="},
                    {"sequence":3,"kind":"process_exited","exit_code":0,"cancelled":cancelled,
                     "result":{"stdout":"exact\u{0000}tail","stderr":"warn\u{0000}","exit_code":0,
                       "timed_out":false,"cancelled":cancelled,"network_policy_enforced":false,
                       "memory_limit_enforced":false}}
                ]
            })
            .to_string(),
        )
        .unwrap()
    }

    pub(super) async fn raw_open(&self, payload: &str) -> Result<String, MobileLinuxError> {
        let request: serde_json::Value = serde_json::from_str(payload).unwrap();
        let id = request["session_id"].as_str().unwrap().to_owned();
        self.raw_ids.lock().unwrap().push(id.clone());
        self.raw_open_entered.store(true, Ordering::Release);
        if self.raw_open_blocked.load(Ordering::Acquire) {
            self.raw_open_release.notified().await;
        }
        let response = self.raw_open_response.lock().unwrap().take();
        response.unwrap_or_else(|| Ok(format!(
            r#"{{"ok":true,"session_id":"{id}","network_policy_enforced":true,"memory_limit_enforced":true}}"#
        ))).map(|response| response.replace("$ID", &id))
    }

    pub(super) async fn raw_call(
        &self,
        operation: RawStdioNativeOperation,
        payload: &RawStdioRequestPayload,
    ) -> Result<String, MobileLinuxError> {
        let name = match operation {
            RawStdioNativeOperation::Write => "write",
            RawStdioNativeOperation::Read => "read",
            RawStdioNativeOperation::Close => "close",
            RawStdioNativeOperation::Dispose => "dispose",
        };
        self.raw_calls.lock().unwrap().push(name);
        self.raw_ids
            .lock()
            .unwrap()
            .push(payload.session_id.clone());
        if name == "close" {
            self.raw_close_entered.store(true, Ordering::Release);
            if self.raw_close_blocked.load(Ordering::Acquire) {
                self.raw_close_release.notified().await;
            }
        }
        if name == "read" {
            self.raw_read_entered.store(true, Ordering::Release);
            if self.raw_read_blocked.load(Ordering::Acquire) {
                self.raw_read_release.notified().await;
            }
        }
        let response = match operation {
            RawStdioNativeOperation::Close => self.raw_close_responses.lock().unwrap().pop_front(),
            RawStdioNativeOperation::Read => self.raw_read_responses.lock().unwrap().pop_front(),
            RawStdioNativeOperation::Dispose => {
                self.raw_dispose_responses.lock().unwrap().pop_front()
            }
            RawStdioNativeOperation::Write => None,
        };
        response.unwrap_or_else(|| Ok(if name == "read" {
            // A failure is reported at the final empty read; disposal must
            // still happen before the typed execution error is returned.
            r#"{"ok":true,"closed":true,"exit_code":137,"error":{"code":"resource_limit_exceeded","message":"test resource limit"}}"#.into()
        } else if name == "close" {
            r#"{"ok":true,"termination_requested":true,"closed":false}"#.into()
        } else if name == "dispose" {
            r#"{"ok":true,"disposed":true}"#.into()
        } else {
            r#"{"ok":true}"#.into()
        }))
    }
}

fn process_test_runtime(temp: &tempfile::TempDir) -> (IosIshRuntime, Arc<TestProcessTransport>) {
    let mut runtime = IosIshRuntime::new_state(test_config(temp.path()));
    fs::create_dir_all(&runtime.state.config.workspace_host_path).unwrap();
    let transport = Arc::new(TestProcessTransport::default());
    let state = Arc::get_mut(&mut runtime.state).unwrap();
    state.test_transport = Some(transport.clone());
    state.booted.store(true, Ordering::Release);
    (runtime, transport)
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("bounded process lifecycle")
}

async fn wait_started(transport: &TestProcessTransport) {
    bounded(async {
        while !transport.spawn_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

async fn wait_terminal(runtime: &IosIshRuntime) -> MobileLinuxTaskSnapshot {
    bounded(async {
        loop {
            if let Some(task) = runtime
                .list_tasks()
                .await
                .unwrap()
                .into_iter()
                .find(|task| task.finished_at_ms.is_some())
            {
                return task;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

#[tokio::test]
async fn idempotent_boot_reuses_status_until_an_explicit_refresh() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, _) = process_test_runtime(&temp);
    let initial = runtime.boot().await.unwrap();
    assert_eq!(initial.installed_size_bytes, Some(0));
    let root = runtime.state.config.active_root();
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("new-rootfs-file"), b"changed").unwrap();
    // A repeated boot is the hot path before every command/raw/PTY start.
    assert_eq!(runtime.boot().await.unwrap().installed_size_bytes, Some(0));
    assert_eq!(
        runtime.rootfs_status().await.unwrap().installed_size_bytes,
        Some(7)
    );
    assert_eq!(runtime.boot().await.unwrap().installed_size_bytes, Some(7));
    runtime.invalidate_rootfs_snapshot();
    fs::write(root.join("new-rootfs-file"), b"replacement").unwrap();
    assert_eq!(runtime.boot().await.unwrap().installed_size_bytes, Some(11));
}

#[tokio::test]
async fn background_drop_during_native_startup_kills_and_drains_owned_process() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.block_spawn.store(true, Ordering::Release);
    let run_runtime = runtime.clone();
    let caller = tokio::spawn(async move { run_runtime.spawn_background(command_request()).await });
    wait_started(&transport).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(
        runtime.state.lifecycle.try_lock().is_err(),
        "startup lost its owner"
    );
    transport.release_spawn.notify_one();
    let terminal = wait_terminal(&runtime).await;
    assert_eq!(terminal.status, MobileLinuxTaskStatus::Cancelled);
    assert!(!transport.alive.load(Ordering::Acquire));
    assert_eq!(transport.kills.load(Ordering::Acquire), 1);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn background_drop_after_send_before_acceptance_drains_owned_process() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let mut caller = runtime.spawn_background(command_request());
    bounded(std::future::poll_fn(|cx| {
        assert!(caller.as_mut().poll(cx).is_pending());
        if runtime.state.tasks.lock().unwrap().is_empty() {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    }))
    .await;
    // Let the owner send the handle without polling the response.
    wait_started(&transport).await;
    assert!(transport.alive.load(Ordering::Acquire));
    assert!(runtime.state.lifecycle.try_lock().is_ok());
    drop(caller);
    let terminal = wait_terminal(&runtime).await;
    assert_eq!(terminal.status, MobileLinuxTaskStatus::Cancelled);
    assert!(!transport.alive.load(Ordering::Acquire));
    assert_eq!(transport.kills.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn background_poll_failure_terminates_and_drains_before_reporting_failure() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.fail_next_poll.store(true, Ordering::Release);
    bounded(runtime.spawn_background(command_request()))
        .await
        .unwrap();
    let terminal = wait_terminal(&runtime).await;
    assert_eq!(terminal.status, MobileLinuxTaskStatus::Failed);
    assert!(terminal.detail.unwrap().contains("poll interrupted"));
    assert_eq!(transport.kills.load(Ordering::Acquire), 1);
    assert!(!transport.alive.load(Ordering::Acquire));
    assert!(runtime.read_events(None, 100).await.unwrap().iter().any(
        |event| matches!(&event.kind, MobileLinuxEventKind::StdoutLine { line } if line == "final tail")
    ));
}

#[tokio::test]
async fn background_poll_failure_without_an_exit_event_keeps_cleanup_unverified() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.fail_next_poll.store(true, Ordering::Release);
    transport.already_stopped.store(true, Ordering::Release);
    bounded(runtime.spawn_background(command_request()))
        .await
        .unwrap();
    let terminal = wait_terminal(&runtime).await;
    assert_eq!(terminal.status, MobileLinuxTaskStatus::Failed);
    let detail = terminal.detail.unwrap();
    assert!(detail.contains("poll interrupted"));
    assert!(detail.contains("cleanup unverified"));
    assert_eq!(terminal.exit_code, None);
}

#[tokio::test]
async fn background_accepted_handle_stays_live_until_explicit_kill() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.spawn_background(command_request()))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(transport.kills.load(Ordering::Acquire), 0);
    assert!(transport.alive.load(Ordering::Acquire));
    bounded(runtime.kill(&handle)).await.unwrap();
    assert_eq!(
        wait_terminal(&runtime).await.status,
        MobileLinuxTaskStatus::Cancelled
    );
    assert!(!transport.alive.load(Ordering::Acquire));
}

#[tokio::test]
async fn foreground_drop_during_native_startup_kills_and_drains_owned_process() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.block_spawn.store(true, Ordering::Release);
    let run_runtime = runtime.clone();
    let caller = tokio::spawn(async move { run_runtime.run(command_request()).await });
    wait_started(&transport).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    transport.release_spawn.notify_one();
    let terminal = wait_terminal(&runtime).await;
    assert_eq!(terminal.status, MobileLinuxTaskStatus::Cancelled);
    assert!(!transport.alive.load(Ordering::Acquire));
    assert!(transport.kills.load(Ordering::Acquire) >= 1);
    let task = runtime.state.tasks.lock().unwrap()[&terminal.task_id].clone();
    assert_eq!(
        task.native_handle.lock().unwrap().as_deref(),
        Some("test-process")
    );
    let events = runtime.read_events(None, 100).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(
                event.kind,
                MobileLinuxEventKind::TaskStatusChanged {
                    status: MobileLinuxTaskStatus::Cancelled,
                    ..
                }
            ))
            .count(),
        1
    );
    assert!(events.iter().any(|event| matches!(&event.kind, MobileLinuxEventKind::StdoutLine {line} if line == "final tail")));
}

#[tokio::test]
async fn shutdown_waits_for_native_handle_then_reaps_foreground() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.block_spawn.store(true, Ordering::Release);
    let run_runtime = runtime.clone();
    let caller = tokio::spawn(async move { run_runtime.run(command_request()).await });
    wait_started(&transport).await;
    let close_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move { close_runtime.shutdown().await });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !shutdown.is_finished(),
        "shutdown must not overlook pending native startup"
    );
    transport.release_spawn.notify_one();
    bounded(shutdown).await.unwrap().unwrap();
    assert!(bounded(caller).await.unwrap().unwrap().cancelled);
    assert!(!transport.alive.load(Ordering::Acquire));
    assert!(runtime.ensure_session_open().is_err());
}

#[tokio::test]
async fn foreground_timeout_kills_then_drains_before_reporting_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let mut request = command_request();
    request.timeout_ms = Some(5);
    let result = bounded(runtime.run(request)).await.unwrap();
    assert!(result.timed_out);
    assert!(!result.cancelled);
    assert_eq!(result.stdout, "exact\0tail");
    assert_eq!(result.stderr, "warn\0");
    assert!(!transport.alive.load(Ordering::Acquire));
    assert_eq!(
        wait_terminal(&runtime).await.status,
        MobileLinuxTaskStatus::TimedOut
    );
}

struct BlockingSink(tokio::sync::Notify);

#[async_trait]
impl ProcessStreamSink for BlockingSink {
    async fn stdout_line(&self, _: String) -> Result<(), mobile_linux_api::ProcessError> {
        self.0.notify_one();
        std::future::pending().await
    }
    async fn stderr_chunk(&self, _: Vec<u8>) -> Result<(), mobile_linux_api::ProcessError> {
        Ok(())
    }
}

#[tokio::test]
async fn streaming_drop_cancels_a_blocked_sink_and_drains_native_process() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport
        .events
        .lock()
        .unwrap()
        .push_back(TestProcessTransport::completion(false).remove(0));
    let sink = Arc::new(BlockingSink(tokio::sync::Notify::new()));
    let run_runtime = runtime.clone();
    let run_sink = sink.clone();
    let caller =
        tokio::spawn(async move { run_runtime.run_streaming(command_request(), run_sink).await });
    bounded(sink.0.notified()).await;
    caller.abort();
    let _ = caller.await;
    assert_eq!(
        wait_terminal(&runtime).await.status,
        MobileLinuxTaskStatus::Cancelled
    );
    assert!(!transport.alive.load(Ordering::Acquire));
}

struct SlowSink;

#[async_trait]
impl ProcessStreamSink for SlowSink {
    async fn stdout_line(&self, _: String) -> Result<(), mobile_linux_api::ProcessError> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(())
    }
    async fn stderr_chunk(&self, _: Vec<u8>) -> Result<(), mobile_linux_api::ProcessError> {
        Ok(())
    }
}

#[tokio::test]
async fn completed_native_process_is_not_mislabeled_timeout_while_draining() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport
        .events
        .lock()
        .unwrap()
        .extend(TestProcessTransport::completion(false));
    transport.already_stopped.store(true, Ordering::Release);
    let mut request = command_request();
    request.timeout_ms = Some(5);
    let result = bounded(runtime.run_streaming(request, Arc::new(SlowSink)))
        .await
        .unwrap();
    assert!(!result.timed_out);
    assert!(!result.cancelled);
    assert_eq!(result.stdout, "exact\0tail");
    assert_eq!(
        wait_terminal(&runtime).await.status,
        MobileLinuxTaskStatus::Completed
    );
}

#[tokio::test]
async fn foreground_native_resource_failure_stays_typed_after_terminal_drain() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let mut events = TestProcessTransport::completion(false);
    events.last_mut().unwrap().error = Some(NativeErrorPayload {
        code: "resource_limit_exceeded".into(),
        message: "guest RSS".into(),
    });
    assert_eq!(
        background_terminal_state(false, events.last().unwrap()).0,
        MobileLinuxTaskStatus::Failed
    );
    transport.events.lock().unwrap().extend(events);
    assert!(matches!(
        bounded(runtime.run(command_request())).await,
        Err(MobileLinuxError::ResourceLimitExceeded(_))
    ));
    assert!(!transport.alive.load(Ordering::Acquire));
    assert_eq!(
        wait_terminal(&runtime).await.status,
        MobileLinuxTaskStatus::Failed
    );
}

#[test]
fn exact_streaming_capture_stays_bounded_on_utf8_boundary() {
    let captured = cap_capture("🙂".repeat(MAX_STREAM_CAPTURE_BYTES));
    assert_eq!(captured.len(), MAX_STREAM_CAPTURE_BYTES);
    assert!(!captured.ends_with('\n'));
}

#[tokio::test]
async fn raw_resource_failure_disposes_native_session_before_returning_typed_error() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = RawStdioSessionHandle {
        id: "test-raw".into(),
        enforcement: Default::default(),
    };
    runtime.state.raw_stdio.lock().unwrap().insert(
        handle.id.clone(),
        Arc::new(RawStdioControl::new(
            handle.clone(),
            super::raw_stdio::raw_stdio_stop_capacity()
                .try_acquire_owned()
                .unwrap(),
        )),
    );
    assert!(matches!(
        bounded(runtime.close_raw_stdio(&handle)).await,
        Err(MobileLinuxError::ResourceLimitExceeded(_))
    ));
    assert!(!runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

fn raw_request(network: NetworkPolicy) -> RawStdioOpenRequest {
    RawStdioOpenRequest {
        command: "/bin/sh".into(),
        args: Vec::new(),
        cwd: Some("/tmp".into()),
        env: BTreeMap::new(),
        network,
        resource_limits: Default::default(),
        mounts: Vec::new(),
    }
}

fn raw_closed_response(transport: &TestProcessTransport) {
    transport
        .raw_read_responses
        .lock()
        .unwrap()
        .push_back(Ok(r#"{"ok":true,"closed":true,"exit_code":0}"#.into()));
}

#[tokio::test]
async fn raw_cancelled_read_replays_unaccepted_output_before_a_second_read() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"YWJjZA==","stderr_base64":"ZWY=","closed":true,"exit_code":0}"#.into(),
    ));
    transport.raw_read_blocked.store(true, Ordering::Release);
    let reader_runtime = runtime.clone();
    let reader_handle = handle.clone();
    let reader =
        tokio::spawn(async move { reader_runtime.read_raw_stdio(&reader_handle, 64).await });
    bounded(async {
        while !transport.raw_read_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    reader.abort();
    let _ = reader.await;
    transport.raw_read_blocked.store(false, Ordering::Release);
    transport.raw_read_release.notify_one();
    let first = bounded(runtime.read_raw_stdio(&handle, 2)).await.unwrap();
    assert_eq!(first.stdout, b"ab");
    assert!(!first.closed);
    let second = bounded(runtime.read_raw_stdio(&handle, 4)).await.unwrap();
    assert_eq!(second.stdout, b"cd");
    assert_eq!(second.stderr, b"ef");
    assert!(second.closed);
    assert_eq!(second.exit_code, Some(0));
    assert_eq!(*transport.raw_calls.lock().unwrap(), vec!["read"]);
    raw_closed_response(&transport);
    bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
}

#[tokio::test]
async fn raw_zero_byte_read_does_not_consume_native_output() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"YQ==","closed":false}"#.into(),
    ));
    let zero = bounded(runtime.read_raw_stdio(&handle, 0)).await.unwrap();
    assert!(zero.stdout.is_empty() && zero.stderr.is_empty() && !zero.closed);
    assert!(transport.raw_calls.lock().unwrap().is_empty());
    assert_eq!(
        bounded(runtime.read_raw_stdio(&handle, 1))
            .await
            .unwrap()
            .stdout,
        b"a"
    );
    raw_closed_response(&transport);
    bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
}

#[tokio::test]
async fn raw_stop_collects_cancelled_inflight_read_and_late_output_without_false_eof() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().extend([
        Ok(r#"{"ok":true,"stdout_base64":"ZWFybHk=","closed":false}"#.into()),
        Ok(r#"{"ok":true,"stdout_base64":"bGF0ZQ==","stderr_base64":"d2Fybg==","closed":true,"exit_code":137}"#.into()),
    ]);
    transport.raw_read_blocked.store(true, Ordering::Release);
    let reader_runtime = runtime.clone();
    let reader_handle = handle.clone();
    let reader =
        tokio::spawn(async move { reader_runtime.read_raw_stdio(&reader_handle, 64).await });
    bounded(async {
        while !transport.raw_read_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    reader.abort();
    let _ = reader.await;
    let stopping_runtime = runtime.clone();
    let stopping_handle = handle.clone();
    let stop =
        tokio::spawn(async move { stopping_runtime.stop_raw_stdio(&stopping_handle, 64).await });
    transport.raw_read_blocked.store(false, Ordering::Release);
    transport.raw_read_release.notify_one();
    let result = bounded(stop).await.unwrap().unwrap();
    assert_eq!(result.session_id, handle.id);
    assert_eq!(result.stdout, b"earlylate");
    assert_eq!(result.stderr, b"warn");
    assert!(!result.stdout_truncated && !result.stderr_truncated);
    assert!(!result.stdout_eof && !result.stderr_eof);
    assert_eq!(
        result.exit_code, None,
        "137 may denote a signal rather than a real exit code"
    );
    assert_eq!(result.termination_requested, Some(true));
    assert!(matches!(result.cleanup, RawStdioTreeStatus::Unverified(_)));
    assert!(result.failure.is_none());
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["read", "close", "read"]
    );
    assert!(runtime.close_raw_stdio(&handle).await.is_err());
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
}

async fn stalled_read_does_not_block_cleanup(typed_stop: bool) {
    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().extend([
        Ok(r#"{"ok":true,"stdout_base64":"ZWFybHk=","closed":false}"#.into()),
        Ok(r#"{"ok":true,"stdout_base64":"bGF0ZQ==","closed":true,"exit_code":0}"#.into()),
    ]);
    // Complete the asynchronous rootfs status refresh before testing the handoff wake.
    runtime.boot().await.unwrap();
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = std::task::Waker::from(flag.clone());
    let mut read = Box::pin(runtime.read_raw_stdio(&handle, 64));
    {
        let mut context = std::task::Context::from_waker(&waker);
        assert!(std::future::Future::poll(read.as_mut(), &mut context).is_pending());
    }
    // The first response has been delivered to a future that remains alive,
    // but this test deliberately does not poll it again until after cleanup.
    bounded(async {
        while !flag.0.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    if typed_stop {
        let result = bounded(runtime.stop_raw_stdio(&handle, 64)).await.unwrap();
        assert_eq!(result.stdout, b"earlylate");
        assert!(matches!(result.cleanup, RawStdioTreeStatus::Unverified(_)));
    } else {
        // Legacy close has no output-returning contract; this checks its
        // progress only, not that it delivers the recovered bytes.
        bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
    }
    assert!(matches!(
        bounded(read).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn raw_stalled_read_does_not_block_typed_stop_or_duplicate_output() {
    stalled_read_does_not_block_cleanup(true).await;
}

#[tokio::test]
async fn raw_stalled_read_does_not_block_legacy_close() {
    stalled_read_does_not_block_cleanup(false).await;
}

#[tokio::test]
async fn raw_stop_preserves_output_and_error_and_never_accepts_unknown_handle() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let missing = RawStdioSessionHandle {
        id: "missing".into(),
        enforcement: Default::default(),
    };
    assert!(matches!(
        runtime.stop_raw_stdio(&missing, 64).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"cGFydGlhbA==","stderr_base64":"ZXJy","closed":true,"exit_code":0,"error":{"code":"resource_limit_exceeded","message":"native failure"}}"#.into(),
    ));
    let result = bounded(runtime.stop_raw_stdio(&handle, 64)).await.unwrap();
    assert_eq!(result.stdout, b"partial");
    assert_eq!(result.stderr, b"err");
    assert!(
        matches!(result.failure, Some(MobileLinuxError::ResourceLimitExceeded(ref detail)) if detail == "native failure")
    );
    assert!(
        matches!(result.cleanup, RawStdioTreeStatus::Unverified(ref detail) if detail.contains("native failure"))
    );
    assert!(!result.stdout_eof && !result.stderr_eof);
}

#[tokio::test]
async fn raw_stop_reports_explicit_per_stream_eof_and_reader_failure() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().extend([
        Ok(r#"{"ok":true,"stdout_base64":"YQ==","closed":false,"stdout_eof":true,"stderr_eof":false}"#.into()),
        Ok(r#"{"ok":true,"stderr_base64":"Yg==","closed":true,"stdout_eof":true,"stderr_eof":false,"stdout_truncated":true,"stderr_truncated":true,"exit_code":0,"error":{"code":"io","message":"raw reader failed"}}"#.into()),
    ]);
    let result = bounded(runtime.stop_raw_stdio(&handle, 64)).await.unwrap();
    assert_eq!(result.stdout, b"a");
    assert_eq!(result.stderr, b"b");
    assert!(result.stdout_eof);
    assert!(!result.stderr_eof);
    assert!(result.stdout_truncated && result.stderr_truncated);
    assert!(
        matches!(result.failure, Some(MobileLinuxError::Io(ref detail)) if detail == "raw reader failed")
    );
    assert!(matches!(result.cleanup, RawStdioTreeStatus::Unverified(_)));
}

#[tokio::test]
async fn raw_stop_transport_failure_leaves_termination_request_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport
        .raw_close_responses
        .lock()
        .unwrap()
        .push_back(Err(MobileLinuxError::Io(
            "close transport failed after possible request".into(),
        )));
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"dGFpbA==","closed":true,"exit_code":0}"#.into(),
    ));
    let result = bounded(runtime.stop_raw_stdio(&handle, 64)).await.unwrap();
    assert_eq!(result.stdout, b"tail");
    assert_eq!(result.termination_requested, None);
    assert!(
        matches!(result.failure, Some(MobileLinuxError::Io(ref detail)) if detail.contains("possible request"))
    );
    assert!(matches!(result.cleanup, RawStdioTreeStatus::Unverified(_)));
}

#[tokio::test]
async fn raw_read_delivers_bytes_before_the_native_error() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"YWJj","stderr_base64":"ZGU=","closed":true,"error":{"code":"resource_limit_exceeded","message":"after bytes"}}"#.into(),
    ));
    let bytes = bounded(runtime.read_raw_stdio(&handle, 64)).await.unwrap();
    assert_eq!(bytes.stdout, b"abc");
    assert_eq!(bytes.stderr, b"de");
    assert!(!bytes.closed);
    assert!(matches!(bounded(runtime.read_raw_stdio(&handle, 64)).await,
        Err(MobileLinuxError::ResourceLimitExceeded(detail)) if detail == "after bytes"));
    assert_eq!(*transport.raw_calls.lock().unwrap(), vec!["read"]);
    raw_closed_response(&transport);
    bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
}

#[tokio::test]
async fn raw_stop_survives_caller_drop_and_replays_its_result() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    transport.raw_close_blocked.store(true, Ordering::Release);
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"dGFpbA==","closed":true,"exit_code":0}"#.into(),
    ));
    let stopping_runtime = runtime.clone();
    let stopping_handle = handle.clone();
    let caller =
        tokio::spawn(async move { stopping_runtime.stop_raw_stdio(&stopping_handle, 64).await });
    bounded(async {
        while !transport.raw_close_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    caller.abort();
    let _ = caller.await;
    transport.raw_close_blocked.store(false, Ordering::Release);
    transport.raw_close_release.notify_one();
    bounded(async {
        while control.stop_result.lock().unwrap().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stopped = bounded(runtime.stop_raw_stdio(&handle, 64)).await.unwrap();
    assert_eq!(stopped.stdout, b"tail");
    assert_eq!(stopped.exit_code, Some(0));
    assert!(matches!(stopped.cleanup, RawStdioTreeStatus::Unverified(_)));
    assert_eq!(*transport.raw_calls.lock().unwrap(), vec!["close", "read"]);
}

#[tokio::test]
async fn duplicate_raw_stops_share_one_owner_and_leave_other_session_stoppable() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let first = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    let second = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&first.id].clone();
    let gate = control.read_gate.lock().await;
    let started = Arc::new(AtomicU64::new(0));
    let mut waiters = Vec::new();
    for _ in 0..40 {
        let runtime = runtime.clone();
        let handle = first.clone();
        let started = started.clone();
        waiters.push(tokio::spawn(async move {
            started.fetch_add(1, Ordering::AcqRel);
            runtime.stop_raw_stdio(&handle, 64).await
        }));
    }
    bounded(async {
        while started.load(Ordering::Acquire) != 40
            || control.stop_completion.lock().unwrap().is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"c2Vjb25k","closed":true,"exit_code":0}"#.into(),
    ));
    let other = bounded(runtime.stop_raw_stdio(&second, 64)).await.unwrap();
    assert_eq!(other.stdout, b"second");
    transport.raw_read_responses.lock().unwrap().push_back(Ok(
        r#"{"ok":true,"stdout_base64":"Zmlyc3Q=","closed":true,"exit_code":0}"#.into(),
    ));
    drop(gate);
    for waiter in waiters {
        assert_eq!(bounded(waiter).await.unwrap().unwrap().stdout, b"first");
    }
    assert_eq!(
        transport
            .raw_calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| **call == "close")
            .count(),
        2
    );
}

#[tokio::test]
async fn raw_stop_rejects_a_handle_from_another_runtime_generation() {
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let (first, first_transport) = process_test_runtime(&first_temp);
    let (second, second_transport) = process_test_runtime(&second_temp);
    let first_handle = bounded(first.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    let second_handle = bounded(second.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    assert_ne!(first_handle.id, second_handle.id);
    assert!(matches!(
        second.stop_raw_stdio(&first_handle, 64).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    assert!(second_transport.raw_calls.lock().unwrap().is_empty());
    raw_closed_response(&first_transport);
    raw_closed_response(&second_transport);
    bounded(first.close_raw_stdio(&first_handle)).await.unwrap();
    bounded(second.close_raw_stdio(&second_handle))
        .await
        .unwrap();
}

#[tokio::test]
async fn raw_open_passes_reserved_id_and_successfully_disposes() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Disabled)))
        .await
        .unwrap();
    assert!(handle.enforcement.network_policy_enforced);
    assert_eq!(transport.raw_ids.lock().unwrap()[0], handle.id);
    raw_closed_response(&transport);
    bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
    assert!(!runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[tokio::test]
async fn raw_open_rejected_policy_disposes_before_returning_original_error() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() = Some(Ok(
        r#"{"ok":true,"session_id":"$ID","network_policy_enforced":false}"#.into(),
    ));
    raw_closed_response(&transport);
    let error = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Disabled)))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MobileLinuxError::NetworkPolicyUnavailable(_)
    ));
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
    let ids = transport.raw_ids.lock().unwrap();
    assert!(ids.iter().all(|id| id == &ids[0]));
}

#[tokio::test]
async fn raw_open_policy_failure_with_failed_close_keeps_id_and_both_errors() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() = Some(Ok(
        r#"{"ok":true,"session_id":"$ID","network_policy_enforced":false}"#.into(),
    ));
    transport
        .raw_close_responses
        .lock()
        .unwrap()
        .push_back(Err(MobileLinuxError::Io("close failed".into())));
    let error = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Disabled)))
        .await
        .unwrap_err();
    let MobileLinuxError::NetworkPolicyUnavailable(detail) = error else {
        panic!("policy error must remain typed")
    };
    assert!(detail.contains("cleanup unconfirmed") && detail.contains("close failed"));
    let id = transport.raw_ids.lock().unwrap()[0].clone();
    assert!(runtime.state.raw_stdio.lock().unwrap().contains_key(&id));
    raw_closed_response(&transport);
    bounded(runtime.shutdown()).await.unwrap();
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
}

#[tokio::test]
async fn raw_open_malformed_receipt_still_closes_reserved_id() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() = Some(Ok(
        r#"{"ok":true,"session_id":"$ID","network_policy_enforced":"invalid"}"#.into(),
    ));
    raw_closed_response(&transport);
    assert!(matches!(
        bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed))).await,
        Err(MobileLinuxError::Io(_))
    ));
    let ids = transport.raw_ids.lock().unwrap();
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
    assert!(ids.iter().all(|id| id == &ids[0]));
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
}

#[tokio::test]
async fn raw_open_unknown_absent_session_is_not_claimed_reaped() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() =
        Some(Err(MobileLinuxError::Io("null response".into())));
    transport
        .raw_close_responses
        .lock()
        .unwrap()
        .push_back(Ok(r#"{"ok":true,"already_closed":true}"#.into()));
    let error = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cleanup unconfirmed"));
    let id = transport.raw_ids.lock().unwrap()[0].clone();
    assert!(runtime.state.raw_stdio.lock().unwrap().contains_key(&id));
    assert_eq!(*transport.raw_calls.lock().unwrap(), vec!["close"]);
    let next = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap_err();
    assert!(next
        .to_string()
        .contains("previous raw stdio cleanup remains unconfirmed"));
    let weak = Arc::downgrade(&runtime.state);
    drop(runtime);
    assert!(
        weak.upgrade().is_some(),
        "an unknown native owner must survive the last runtime handle"
    );
}

#[tokio::test]
async fn raw_open_mismatched_id_is_retained_without_terminating_an_unverified_session() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() = Some(Ok(
        r#"{"ok":true,"session_id":"unexpected-native-id","network_policy_enforced":true}"#.into(),
    ));
    let error = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unexpected-native-id"));
    let id = transport.raw_ids.lock().unwrap()[0].clone();
    let control = runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap();
    assert_eq!(
        control.unexpected_id.lock().unwrap().as_deref(),
        Some("unexpected-native-id")
    );
    assert!(control.uncertain.load(Ordering::Acquire));
    assert!(transport.raw_calls.lock().unwrap().is_empty());
    assert!(bounded(runtime.shutdown()).await.is_err());
    assert!(transport.raw_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn concurrent_raw_opens_get_distinct_process_unique_ids() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let (first, second) = tokio::join!(
        runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)),
        runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)),
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert_ne!(first.id, second.id);
    raw_closed_response(&transport);
    raw_closed_response(&transport);
    let (first_closed, second_closed) = tokio::join!(
        runtime.close_raw_stdio(&first),
        runtime.close_raw_stdio(&second)
    );
    first_closed.unwrap();
    second_closed.unwrap();
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
}

#[tokio::test]
async fn raw_open_explicit_not_started_error_does_not_claim_a_session() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    *transport.raw_open_response.lock().unwrap() = Some(Ok(
        r#"{"ok":false,"not_started":true,"error":{"code":"invalid_request","message":"bad request"}}"#.into(),
    ));
    assert!(matches!(
        bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed))).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
    assert!(transport.raw_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn raw_dispose_requires_positive_receipt_and_retains_session_for_retry() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    raw_closed_response(&transport);
    transport
        .raw_dispose_responses
        .lock()
        .unwrap()
        .push_back(Ok(r#"{"ok":true}"#.into()));
    assert!(bounded(runtime.close_raw_stdio(&handle)).await.is_err());
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    raw_closed_response(&transport);
    bounded(runtime.close_raw_stdio(&handle)).await.unwrap();
    assert!(!runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
}

#[tokio::test]
async fn raw_open_caller_drop_during_native_start_waits_and_cleans_up() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.raw_open_blocked.store(true, Ordering::Release);
    raw_closed_response(&transport);
    let open_runtime = runtime.clone();
    let caller = tokio::spawn(async move {
        open_runtime
            .open_raw_stdio(raw_request(NetworkPolicy::Allowed))
            .await
    });
    bounded(async {
        while !transport.raw_open_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    caller.abort();
    let _ = caller.await;
    let shutdown_runtime = runtime.clone();
    let mut shutdown = tokio::spawn(async move { shutdown_runtime.shutdown().await });
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut shutdown)
            .await
            .is_err()
    );
    transport.raw_open_release.notify_one();
    bounded(shutdown).await.unwrap().unwrap();
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[tokio::test]
async fn shutdown_can_close_a_delivered_but_unaccepted_raw_open() {
    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    raw_closed_response(&transport);
    transport.raw_close_blocked.store(true, Ordering::Release);
    // Complete the asynchronous rootfs status refresh before testing the handoff wake.
    runtime.boot().await.unwrap();
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = std::task::Waker::from(flag.clone());
    let mut open = Box::pin(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)));
    {
        let mut context = std::task::Context::from_waker(&waker);
        assert!(std::future::Future::poll(open.as_mut(), &mut context).is_pending());
    }
    bounded(async {
        while !flag.0.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // Keep the delivered response alive without accepting it until shutdown.
    let shutdown_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move { shutdown_runtime.shutdown().await });
    bounded(async {
        while !transport.raw_close_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    {
        let mut context = std::task::Context::from_waker(&waker);
        assert!(std::future::Future::poll(open.as_mut(), &mut context).is_pending());
    }
    transport.raw_close_blocked.store(false, Ordering::Release);
    transport.raw_close_release.notify_one();
    bounded(shutdown).await.unwrap().unwrap();
    assert!(bounded(open).await.is_err());
    assert!(runtime.state.raw_stdio.lock().unwrap().is_empty());
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[tokio::test]
async fn shutdown_reports_a_lifecycle_owner_that_does_not_release() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, _) = process_test_runtime(&temp);
    let guard = runtime.state.lifecycle.lock().await;
    let error = bounded(runtime.shutdown()).await.unwrap_err();
    assert!(
        matches!(error, MobileLinuxError::Io(ref detail) if detail.contains("could not acquire lifecycle"))
    );
    drop(guard);
}

#[tokio::test]
async fn dropped_shutdown_still_revokes_an_unaccepted_raw_open() {
    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    raw_closed_response(&transport);
    transport.raw_close_blocked.store(true, Ordering::Release);
    // Complete the asynchronous rootfs status refresh before testing the handoff wake.
    runtime.boot().await.unwrap();
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = std::task::Waker::from(flag.clone());
    let mut open = Box::pin(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)));
    {
        let mut context = std::task::Context::from_waker(&waker);
        assert!(std::future::Future::poll(open.as_mut(), &mut context).is_pending());
    }
    bounded(async {
        while !flag.0.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let shutdown_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move { shutdown_runtime.shutdown().await });
    bounded(async {
        while !transport.raw_close_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    shutdown.abort();
    let _ = shutdown.await;
    assert!(bounded(open).await.is_err());
    transport.raw_close_blocked.store(false, Ordering::Release);
    transport.raw_close_release.notify_one();
    bounded(async {
        while !runtime.state.raw_stdio.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[tokio::test]
async fn shutdown_reports_stalled_raw_close_and_retains_its_owner() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    raw_closed_response(&transport);
    transport.raw_close_blocked.store(true, Ordering::Release);
    let error = bounded(runtime.shutdown()).await.unwrap_err();
    assert!(
        matches!(error, MobileLinuxError::Io(ref detail) if detail.contains("close is still pending"))
    );
    assert!(transport.raw_close_entered.load(Ordering::Acquire));
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    let ids_before = transport.raw_ids.lock().unwrap().len();
    assert!(
        bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
            .await
            .is_err()
    );
    assert_eq!(transport.raw_ids.lock().unwrap().len(), ids_before);
    transport.raw_close_blocked.store(false, Ordering::Release);
    transport.raw_close_release.notify_one();
    bounded(async {
        while runtime
            .state
            .raw_stdio
            .lock()
            .unwrap()
            .contains_key(&handle.id)
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[test]
fn raw_open_caller_runtime_shutdown_keeps_owner_until_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    transport.raw_open_blocked.store(true, Ordering::Release);
    raw_closed_response(&transport);

    let caller_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    caller_runtime.block_on(async {
        let open_runtime = runtime.clone();
        tokio::spawn(async move {
            open_runtime
                .open_raw_stdio(raw_request(NetworkPolicy::Allowed))
                .await
        });
        bounded(async {
            while !transport.raw_open_entered.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await;
    });
    // This really destroys the caller runtime, not merely its open future.
    drop(caller_runtime);
    assert!(!runtime.state.raw_stdio.lock().unwrap().is_empty());
    transport.raw_open_release.notify_one();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !runtime.state.raw_stdio.lock().unwrap().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "detached owner did not finish cleanup"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[test]
fn raw_close_caller_runtime_shutdown_keeps_owner_until_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let caller_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = caller_runtime
        .block_on(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .unwrap();
    raw_closed_response(&transport);
    transport.raw_close_blocked.store(true, Ordering::Release);
    caller_runtime.block_on(async {
        let close_runtime = runtime.clone();
        let close_handle = handle.clone();
        tokio::spawn(async move { close_runtime.close_raw_stdio(&close_handle).await });
        bounded(async {
            while !transport.raw_close_entered.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await;
    });
    drop(caller_runtime);
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    transport.raw_close_release.notify_one();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "detached owner did not finish cleanup"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

#[tokio::test]
async fn raw_close_caller_drop_does_not_abandon_native_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, transport) = process_test_runtime(&temp);
    let handle = bounded(runtime.open_raw_stdio(raw_request(NetworkPolicy::Allowed)))
        .await
        .unwrap();
    transport.raw_close_blocked.store(true, Ordering::Release);
    raw_closed_response(&transport);
    let close_runtime = runtime.clone();
    let close_handle = handle.clone();
    let caller = tokio::spawn(async move { close_runtime.close_raw_stdio(&close_handle).await });
    bounded(async {
        while !transport.raw_close_entered.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    caller.abort();
    let _ = caller.await;
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
    transport.raw_close_release.notify_one();
    bounded(async {
        while runtime
            .state
            .raw_stdio
            .lock()
            .unwrap()
            .contains_key(&handle.id)
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        *transport.raw_calls.lock().unwrap(),
        vec!["close", "read", "dispose"]
    );
}

fn test_config(root: &Path) -> IosIshRuntimeConfig {
    IosIshRuntimeConfig {
        managed_root: root.join("mobile-linux"),
        brand_profile: mobile_linux_api::BrandRuntimeProfile::default(),
        app_sandbox_root: root.to_path_buf(),
        workspace_host_path: root.join("workspaces/default"),
        stable_workspace_id: "default".to_string(),
        abi: "arm64".to_string(),
        rootfs_version: "v1".to_string(),
        archive_sha256: None,
        authorization_file: None,
        rootfs_archive_path: None,
        default_mount_path: None,
        rootfs_patch_path: None,
        protected_host_roots: vec![
            root.join(".lingxi"),
            root.join("mobile-linux/persistent/lingxi/.lingxi"),
        ],
        allowed_mount_roots: vec![root.join("exports")],
        allowed_guest_roots: vec!["/exports".into()],
        authorized_project_mounts: Vec::new(),
    }
}

#[tokio::test]
async fn direct_install_requires_matching_bounded_bundle_identity_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let bundle = temp.path().join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    let archive = bundle.join("alpine-rootfs.zip");
    let bytes = b"rootfs archive fixture";
    fs::write(&archive, bytes).unwrap();
    let digest = format!("{:x}", Sha256::digest(bytes));
    let mut config = test_config(&temp.path().join("app"));
    config.rootfs_archive_path = Some(archive.clone());
    config.archive_sha256 = Some(digest.clone());
    let runtime = IosIshRuntime::new_state(config.clone());
    let sidecar = bundle.join("linux-runtime-manifest.json");
    let good = serde_json::json!({
        "schema_version": 1, "platform": "ios", "guest_abi": "aarch64",
        "rootfs_version": config.rootfs_version, "rootfs_zip_sha256": digest,
        "brand_profile": {"brand_id": "lingxi", "linux_user": "lingxi", "config_dir_name": ".lingxi"}
    });
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Integrity(_))
    ));
    for field in ["brand_id", "linux_user", "config_dir_name"] {
        let mut wrong = good.clone();
        wrong["brand_profile"][field] = "wrong".into();
        fs::write(&sidecar, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert!(
            matches!(
                runtime.install_rootfs(false).await,
                Err(MobileLinuxError::Integrity(_))
            ),
            "{field}"
        );
    }
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("brand_profile");
    fs::write(&sidecar, serde_json::to_vec(&missing).unwrap()).unwrap();
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Integrity(_))
    ));
    let mut wrong_version = good.clone();
    wrong_version["rootfs_version"] = "other".into();
    fs::write(&sidecar, serde_json::to_vec(&wrong_version).unwrap()).unwrap();
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Integrity(_))
    ));
    fs::write(&sidecar, vec![b' '; 64 * 1024 + 1]).unwrap();
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Integrity(_))
    ));
    #[cfg(unix)]
    {
        fs::remove_file(&sidecar).unwrap();
        std::os::unix::fs::symlink(&archive, &sidecar).unwrap();
        assert!(matches!(
            runtime.install_rootfs(false).await,
            Err(MobileLinuxError::Integrity(_))
        ));
        fs::remove_file(&sidecar).unwrap();
        let archive_alias = bundle.join("archive-alias.zip");
        std::os::unix::fs::symlink(&archive, &archive_alias).unwrap();
        let mut aliased = config.clone();
        aliased.rootfs_archive_path = Some(archive_alias);
        assert!(matches!(
            IosIshRuntime::new(aliased),
            Err(MobileLinuxError::Integrity(_))
        ));
    }
    fs::write(&sidecar, serde_json::to_vec(&good).unwrap()).unwrap();
    fs::write(&archive, b"changed archive").unwrap();
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Integrity(_))
    ));
    assert!(!config.managed_root.exists());
    fs::write(&archive, bytes).unwrap();
    assert!(super::rootfs::validate_bundle_rootfs_identity(&config).is_ok());
    assert!(matches!(
        runtime.install_rootfs(false).await,
        Err(MobileLinuxError::Unavailable(_))
    ));
}

#[test]
fn installed_rootfs_identity_must_match_all_brand_fields() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = test_config(&temp.path().join("app"));
    config.archive_sha256 = Some("a".repeat(64));
    let root = config.active_root();
    fs::create_dir_all(&root).unwrap();
    let state = root.join("bridge-state.json");
    let good = serde_json::json!({
        "abi": config.abi, "arch": "aarch64", "rootfs_version": config.rootfs_version,
        "archive_sha256": config.archive_sha256, "brand_id": "lingxi",
        "linux_user": "lingxi", "config_dir_name": ".lingxi"
    });
    fs::write(&state, serde_json::to_vec(&good).unwrap()).unwrap();
    assert!(super::rootfs::validate_installed_rootfs_identity(&config).is_ok());
    let runtime = IosIshRuntime::new_state(config.clone());
    assert_eq!(
        runtime
            .rootfs_snapshot_with_error(Some(RootfsState::Ready), None)
            .state,
        RootfsState::Ready
    );
    for field in ["brand_id", "linux_user", "config_dir_name"] {
        let mut wrong = good.clone();
        wrong[field] = "other".into();
        fs::write(&state, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert!(
            super::rootfs::validate_installed_rootfs_identity(&config).is_err(),
            "{field}"
        );
        assert_eq!(
            runtime
                .rootfs_snapshot_with_error(Some(RootfsState::Ready), None)
                .state,
            RootfsState::Corrupt
        );
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        fs::write(&state, serde_json::to_vec(&missing).unwrap()).unwrap();
        assert!(
            super::rootfs::validate_installed_rootfs_identity(&config).is_err(),
            "{field}"
        );
    }
}

fn project_mount(config: &IosIshRuntimeConfig, relative: &str) -> MountSpec {
    let managed_root =
        normalize_host_path(&config.managed_root, "managed_root").expect("canonical managed root");
    let host_home = config
        .brand_profile
        .persistent_home_host_path(&managed_root);
    let host_path = host_home.join(relative);
    fs::create_dir_all(&host_path).expect("create Project source directory");
    let host_path = fs::canonicalize(host_path).expect("canonical Project source directory");
    let guest_path = config
        .brand_profile
        .guest_home()
        .join(relative)
        .to_string_lossy()
        .into_owned();
    MountSpec {
        host_path,
        guest_path,
        read_only: false,
        purpose: MountPurpose::External,
    }
}

fn config_with_project_mounts(
    mut config: IosIshRuntimeConfig,
    mounts: Vec<MountSpec>,
) -> Result<IosIshRuntimeConfig, MobileLinuxError> {
    config.authorized_project_mounts = mounts;
    config.authorized_project_mounts = validate_authorized_project_mounts(&config)?;
    Ok(config)
}

#[test]
fn runtime_rejects_an_unsafe_brand_profile_before_registry_or_path_setup() {
    let root = tempfile::tempdir().unwrap();
    let mut config = test_config(root.path());
    config.brand_profile =
        mobile_linux_api::BrandRuntimeProfile::new("../outside", "lingxi", ".lingxi");

    assert!(matches!(
        IosIshRuntime::new(config),
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    assert!(!root.path().join("mobile-linux").exists());
}

fn command_request() -> LinuxCommandRequest {
    LinuxCommandRequest {
        command: "/bin/sh".to_string(),
        args: vec!["-lc".to_string(), "echo hi".to_string()],
        cwd: Some("/home/lingxi/.lingxi-workspaces/default".to_string()),
        env: BTreeMap::from([(String::from("TERM"), String::from("xterm-256color"))]),
        stdin: None,
        timeout_ms: Some(1000),
        network: NetworkPolicy::Allowed,
        resource_limits: Default::default(),
        mounts: Vec::new(),
    }
}

#[test]
fn streaming_capture_is_bounded_without_truncating_utf8() {
    let mut stdout = String::new();
    append_capped_stdout(&mut stdout, &"🙂".repeat(MAX_STREAM_CAPTURE_BYTES));
    assert!(stdout.len() <= MAX_STREAM_CAPTURE_BYTES);
    assert!(std::str::from_utf8(stdout.as_bytes()).is_ok());

    let mut stderr = Vec::new();
    append_capped_bytes(&mut stderr, &vec![b'x'; MAX_STREAM_CAPTURE_BYTES * 2]);
    assert_eq!(stderr.len(), MAX_STREAM_CAPTURE_BYTES);
}

#[test]
fn run_request_payload_can_exclude_default_mounts() {
    let request = command_request();
    let payload = RunRequestPayload::from_request(&request, &[], false);
    let json = serde_json::to_value(&payload).expect("serialize payload");

    assert_eq!(
        json.get("include_default_mounts")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
}

#[test]
fn workspace_mount_accepts_the_managed_workspace_path() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    fs::create_dir_all(config.workspace_host_path.clone()).expect("create workspace");
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::create_dir_all(config.app_sandbox_root.join(".lingxi")).expect("create .lingxi");

    let mount = validate_mount(&config.default_workspace_mount(), &config).expect("mount");
    assert_eq!(
        mount.host_path,
        normalize_host_path(&config.workspace_host_path, "workspace_host_path")
            .expect("normalized workspace path")
    );
    assert_eq!(mount.guest_path, "/home/lingxi/.lingxi-workspaces/default");
}

#[test]
fn branded_projects_mount_is_exact_without_exposing_other_config() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = test_config(&temp.path().join("app"));
    config.stable_workspace_id = "projects".into();
    config.workspace_host_path = config
        .brand_profile
        .persistent_home_host_path(&config.managed_root)
        .join(".lingxi-workspaces/projects");
    fs::create_dir_all(&config.workspace_host_path).unwrap();
    let projects = validate_mount(&config.default_workspace_mount(), &config).unwrap();
    assert_eq!(
        projects.guest_path,
        "/home/lingxi/.lingxi-workspaces/projects"
    );
    assert_eq!(
        projects.host_path,
        fs::canonicalize(&config.workspace_host_path).unwrap()
    );

    let grant = project_mount(&config, ".lingxi-workspaces/projects/project/source");
    let config = config_with_project_mounts(config, vec![grant.clone()]).unwrap();
    assert!(validate_mount(&grant, &config).is_ok());
    let mut sensitive = config.clone();
    sensitive.stable_workspace_id = "settings".into();
    sensitive.workspace_host_path = sensitive
        .brand_profile
        .persistent_home_host_path(&sensitive.managed_root)
        .join(".lingxi/settings");
    fs::create_dir_all(&sensitive.workspace_host_path).unwrap();
    assert!(validate_mount(&sensitive.default_workspace_mount(), &sensitive).is_err());
    let invalid_grant = project_mount(&config, ".lingxi/settings/secrets");
    assert!(config_with_project_mounts(config, vec![invalid_grant]).is_err());
}

#[test]
fn managed_workspace_mounts_require_the_exact_profile_mapping() {
    let temp = tempfile::tempdir().unwrap();
    for name in ["chat", "code", "projects", "scheduled"] {
        let mut config = test_config(&temp.path().join("app"));
        config.stable_workspace_id = name.into();
        config.workspace_host_path = config
            .brand_profile
            .persistent_home_host_path(&config.managed_root)
            .join(".lingxi-workspaces")
            .join(name);
        fs::create_dir_all(&config.workspace_host_path).unwrap();
        assert!(
            validate_mount(&config.default_workspace_mount(), &config).is_ok(),
            "{name}"
        );
        let mut wrong_host = config.default_workspace_mount();
        wrong_host.host_path = config
            .workspace_host_path
            .parent()
            .unwrap()
            .join("settings");
        fs::create_dir_all(&wrong_host.host_path).unwrap();
        assert!(validate_mount(&wrong_host, &config).is_err(), "{name}");
    }
}

#[test]
fn explicit_project_grants_cover_managed_roots_without_granting_siblings() {
    let temp = tempfile::tempdir().unwrap();
    for name in ["chat", "code", "projects"] {
        for suffix in ["", "/selected/source"] {
            let config = test_config(&temp.path().join("app"));
            let grant = project_mount(&config, &format!(".lingxi-workspaces/{name}{suffix}"));
            let config = config_with_project_mounts(config, vec![grant.clone()]).unwrap();
            assert!(validate_mount(&grant, &config).is_ok(), "{name}{suffix}");
            let sibling = project_mount(&config, &format!(".lingxi-workspaces/{name}/unselected"));
            assert!(validate_mount(&sibling, &config).is_err(), "{name}{suffix}");
        }
    }
    let config = test_config(&temp.path().join("app"));
    let allowed = project_mount(&config, ".lingxi-workspaces/scheduled/selected/source");
    let granted = config_with_project_mounts(config.clone(), vec![allowed.clone()]).unwrap();
    assert!(validate_mount(&allowed, &granted).is_ok());
    for denied in [
        ".lingxi-workspaces/scheduled",
        ".lingxi-workspaces/scheduled/.lingxi/private",
        ".lingxi-workspaces/scheduled/provider",
        ".lingxi-workspaces/scheduled/selected/PROVIDERS",
        ".lingxi-workspaces/scheduled/selected/Library/Preferences",
    ] {
        let grant = project_mount(&config, denied);
        assert!(
            config_with_project_mounts(config.clone(), vec![grant]).is_err(),
            "{denied}"
        );
    }
}

#[test]
fn project_mount_grants_are_exact_profile_mapped_and_config_scoped() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = test_config(&temp.path().join("app"));
    let grant = project_mount(
        &config,
        ".lingxi-workspaces/apps/agent-wake-acceptance-abc-123",
    );
    let config = config_with_project_mounts(config, vec![grant.clone()]).expect("valid grant");

    assert!(validate_mount(&grant, &config).is_ok());
    assert_eq!(config.authorized_project_mounts, vec![grant.clone()]);
    let changed_capability = MountSpec {
        read_only: true,
        ..grant.clone()
    };
    assert!(validate_mount(&changed_capability, &config).is_err());
    let changed_purpose = MountSpec {
        purpose: MountPurpose::Shared,
        ..grant.clone()
    };
    assert!(validate_mount(&changed_purpose, &config).is_err());

    let sibling = project_mount(&config, ".lingxi-workspaces/apps/another-app");
    assert!(validate_mount(&sibling, &config).is_err());

    for relative in [
        ".lingxi",
        ".lingxi/settings",
        ".lingxi-workspaces/apps",
        ".lingxi-workspaces/apps/app/../nested",
    ] {
        let invalid = project_mount(&config, relative);
        let rejected = config_with_project_mounts(config.clone(), vec![invalid]);
        assert!(
            rejected.is_err(),
            "unexpectedly allowed config path {relative}"
        );
    }

    let wrong_profile = MountSpec {
        host_path: grant.host_path.clone(),
        guest_path: "/home/another-user/.lingxi-workspaces/apps/agent-wake-acceptance-abc-123"
            .into(),
        ..grant.clone()
    };
    assert!(config_with_project_mounts(config.clone(), vec![wrong_profile]).is_err());

    let nested_source = project_mount(&config, ".lingxi-workspaces/apps/agent app/source");
    let nested_config = config_with_project_mounts(config.clone(), vec![nested_source.clone()])
        .expect("nested source is an exact .apps descendant");
    assert!(validate_mount(&nested_source, &nested_config).is_ok());

    let unsafe_leaf = project_mount(&config, ".lingxi-workspaces/apps/agent\\app");
    assert!(config_with_project_mounts(config, vec![unsafe_leaf]).is_err());
}

#[test]
fn project_grants_follow_the_selected_nondefault_brand_profile() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut config = test_config(&temp.path().join("app"));
    config.brand_profile = mobile_linux_api::BrandRuntimeProfile::new("atlas", "atlas", ".atlas");
    config.protected_host_roots.push(
        normalize_host_path(&config.managed_root, "managed_root")
            .unwrap()
            .join("persistent/atlas/.atlas"),
    );
    let grant = project_mount(&config, ".atlas-workspaces/apps/project/source");
    let config = config_with_project_mounts(config, vec![grant.clone()]).expect("valid grant");

    assert_eq!(
        grant.guest_path,
        "/home/atlas/.atlas-workspaces/apps/project/source"
    );
    assert_eq!(
        grant.host_path,
        normalize_host_path(&config.managed_root, "managed_root")
            .unwrap()
            .join("persistent/atlas/.atlas-workspaces/apps/project/source")
    );
    assert!(validate_mount(&grant, &config).is_ok());
}

#[test]
fn project_additional_directories_must_be_exact_and_non_overlapping() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = test_config(&temp.path().join("app"));
    let grant = project_mount(&config, "Documents/selected-source");
    let config = config_with_project_mounts(config, vec![grant.clone()]).expect("valid grant");
    assert!(validate_mount(&grant, &config).is_ok());

    let child = project_mount(&config, "Documents/selected-source/child");
    let overlapping = config_with_project_mounts(config.clone(), vec![grant.clone(), child]);
    assert!(overlapping.is_err());

    let duplicate = config_with_project_mounts(config, vec![grant.clone(), grant]);
    assert!(duplicate.is_err());
}

#[test]
fn project_mount_grant_list_is_bounded() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = test_config(&temp.path().join("app"));
    let grant = project_mount(&config, "Documents/source");
    let too_many = vec![grant; 65];

    assert!(config_with_project_mounts(config, too_many).is_err());
}

#[cfg(unix)]
#[test]
fn project_mount_grants_reject_symlink_sources_and_alias_requests() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = test_config(&temp.path().join("app"));
    let grant = project_mount(
        &config,
        ".lingxi-workspaces/apps/agent-wake-acceptance-symlink",
    );
    let app_root = grant.host_path.parent().expect(".apps parent");
    let alias = app_root.join("symlink-alias");
    std::os::unix::fs::symlink(&grant.host_path, &alias).expect("create source symlink");

    let symlink_grant = MountSpec {
        host_path: alias.clone(),
        guest_path: "/home/lingxi/.lingxi-workspaces/apps/symlink-alias".into(),
        ..grant.clone()
    };
    assert!(config_with_project_mounts(config.clone(), vec![symlink_grant]).is_err());

    let config = config_with_project_mounts(config, vec![grant.clone()]).expect("valid grant");
    let alias_request = MountSpec {
        host_path: alias,
        guest_path: grant.guest_path.clone(),
        ..grant
    };
    assert!(validate_mount(&alias_request, &config).is_err());
}

#[tokio::test]
async fn project_grants_are_seeded_configurable_and_required_before_per_run_use() {
    use mobile_linux_api::MobileLinuxRuntime as _;

    let temp = tempfile::tempdir().expect("tempdir");
    let base = test_config(&temp.path().join("app"));
    let grant = project_mount(
        &base,
        ".lingxi-workspaces/apps/agent-wake-acceptance-runtime",
    );
    let second = project_mount(&base, ".lingxi-workspaces/apps/another-acceptance-app");
    let config = config_with_project_mounts(base, vec![grant.clone(), second.clone()])
        .expect("valid grants");
    let mut runtime = IosIshRuntime::new_state(config);
    Arc::get_mut(&mut runtime.state)
        .expect("exclusive runtime state")
        .test_transport = Some(Arc::new(TestProcessTransport::default()));

    assert!(runtime.current_mounts().contains(&grant));
    assert!(runtime.current_mounts().contains(&second));
    runtime
        .configure_mounts(vec![grant.clone()])
        .await
        .expect("replace Project mount table");
    assert!(runtime.current_mounts().contains(&grant));
    assert!(!runtime.current_mounts().contains(&second));
    assert!(runtime
        .merged_mounts(std::slice::from_ref(&second))
        .is_err());

    runtime
        .configure_mounts(Vec::new())
        .await
        .expect("remove Project mount from configured table");
    assert!(!runtime.current_mounts().contains(&grant));
    assert!(runtime.merged_mounts(&[grant]).is_err());
}

#[tokio::test]
async fn failed_project_mount_reconfiguration_hides_uncertain_table_until_repaired() {
    use mobile_linux_api::MobileLinuxRuntime as _;

    let temp = tempfile::tempdir().expect("tempdir");
    let base = test_config(&temp.path().join("app"));
    let grant = project_mount(
        &base,
        ".lingxi-workspaces/apps/agent-wake-acceptance-failure",
    );
    let config = config_with_project_mounts(base, vec![grant.clone()]).expect("valid grant");
    let mut runtime = IosIshRuntime::new_state(config);
    let transport = Arc::new(TestProcessTransport::default());
    transport.mount_apply_failures.store(2, Ordering::Release);
    Arc::get_mut(&mut runtime.state)
        .expect("exclusive runtime state")
        .test_transport = Some(transport.clone());

    let error = runtime
        .configure_mounts(vec![grant.clone()])
        .await
        .expect_err("native setup failure must propagate");
    assert!(matches!(error, MobileLinuxError::Unavailable(_)));
    assert!(runtime.current_mounts().is_empty());
    assert!(runtime.merged_mounts(std::slice::from_ref(&grant)).is_err());
    assert!(transport
        .mount_apply_calls
        .lock()
        .expect("mount calls")
        .last()
        .is_some_and(Vec::is_empty));

    runtime
        .configure_mounts(vec![grant.clone()])
        .await
        .expect("explicit reconfiguration restores a known mount table");
    assert!(runtime.current_mounts().contains(&grant));
    assert!(runtime.merged_mounts(&[grant]).is_ok());
}

#[tokio::test]
async fn mount_reconfiguration_preserves_live_scope_when_native_rejects_active_process() {
    use mobile_linux_api::MobileLinuxRuntime as _;

    let temp = tempfile::tempdir().expect("tempdir");
    let base = test_config(&temp.path().join("app"));
    let grant = project_mount(
        &base,
        ".lingxi-workspaces/apps/agent-wake-acceptance-running",
    );
    let config = config_with_project_mounts(base, vec![grant.clone()]).expect("valid grant");
    let mut runtime = IosIshRuntime::new_state(config);
    let transport = Arc::new(TestProcessTransport::default());
    transport.mount_apply_conflicts.store(1, Ordering::Release);
    Arc::get_mut(&mut runtime.state)
        .expect("exclusive runtime state")
        .test_transport = Some(transport.clone());

    let error = runtime
        .configure_mounts(vec![grant.clone()])
        .await
        .expect_err("active native process owns its mount scope");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
    assert!(runtime.current_mounts().contains(&grant));
    assert!(runtime.merged_mounts(&[grant]).is_ok());
    assert_eq!(
        transport
            .mount_apply_calls
            .lock()
            .expect("mount calls")
            .len(),
        1,
        "preflight rejection must not trigger rollback or clear calls"
    );
}

#[test]
fn runtime_keeps_root_on_a_protected_persistent_host_mount() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    let runtime = IosIshRuntime::new_state(config.clone());
    let mounts = runtime.state.mounts.read().expect("mounts");
    let home = mounts
        .iter()
        .find(|mount| mount.guest_path == "/home/lingxi")
        .expect("persistent home mount");
    assert_eq!(
        home.host_path,
        config.managed_root.join("persistent/lingxi")
    );
    assert!(!home.read_only);
}

/// `current_mounts` is the table `GuestPathFileSystem` translates against;
/// it must expose the same live state the runtime actually mounts —
/// including the persistent `/root` bind the runtime adds on its own.
#[test]
fn current_mounts_exposes_the_live_workspace_and_home_table() {
    use mobile_linux_api::MobileLinuxRuntime as _;
    let temp = tempfile::tempdir().expect("tempdir");
    let config = test_config(&temp.path().join("app"));
    let runtime = IosIshRuntime::new_state(config.clone());
    let mounts = runtime.current_mounts();
    assert_eq!(mounts.len(), 3);
    for (guest, host) in [
        (
            mobile_linux_api::guest_paths::HOME.to_string(),
            config.managed_root.join("persistent/lingxi"),
        ),
        (
            mobile_linux_api::guest_paths::ADMIN_HOME.to_string(),
            config.managed_root.join("persistent/root"),
        ),
        (
            mobile_linux_api::guest_paths::workspace(&config.stable_workspace_id),
            config.workspace_host_path,
        ),
    ] {
        assert!(mounts
            .iter()
            .any(|mount| mount.guest_path == guest && mount.host_path == host));
    }
}

#[test]
fn merged_mounts_keep_default_workspace_and_home_binds() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    let runtime = IosIshRuntime::new_state(config.clone());
    let host_path = root.join("exports").join("data");
    fs::create_dir_all(config.workspace_host_path.clone()).expect("create workspace");
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::create_dir_all(config.app_sandbox_root.join(".lingxi")).expect("create .lingxi");
    fs::create_dir_all(&host_path).expect("create build root");

    let mounts = runtime
        .merged_mounts(&[MountSpec {
            host_path,
            guest_path: "/exports/data".to_string(),
            read_only: false,
            purpose: MountPurpose::Shared,
        }])
        .expect("merged mounts");
    assert_eq!(mounts.len(), 4);
    assert!(mounts
        .iter()
        .any(|mount| mount.guest_path == "/home/lingxi/.lingxi-workspaces/default"));
    assert!(mounts
        .iter()
        .any(|mount| mount.guest_path == "/home/lingxi"));
    assert!(mounts.iter().any(|mount| {
        mount.guest_path == "/exports/data" && matches!(mount.purpose, MountPurpose::Shared)
    }));
}

#[test]
fn workspace_mount_rejects_guest_path_escape() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    fs::create_dir_all(config.workspace_host_path.clone()).expect("create workspace");
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::create_dir_all(config.app_sandbox_root.join(".lingxi")).expect("create .lingxi");

    let error = validate_mount(
        &MountSpec {
            host_path: config.workspace_host_path.clone(),
            guest_path: "/home/lingxi/.lingxi/../etc".to_string(),
            read_only: false,
            purpose: MountPurpose::Workspace,
        },
        &config,
    )
    .expect_err("mount should fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn request_mount_cannot_replace_persistent_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    let host = root.join("external");
    fs::create_dir_all(config.workspace_host_path.clone()).expect("create workspace");
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::create_dir_all(config.app_sandbox_root.join(".lingxi")).expect("create .lingxi");
    fs::create_dir_all(&host).expect("create external");

    let error = validate_mount(
        &MountSpec {
            host_path: host,
            guest_path: "/root".to_string(),
            read_only: false,
            purpose: MountPurpose::External,
        },
        &config,
    )
    .expect_err("persistent root override must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn validate_request_accepts_guest_group_memory_limit() {
    let mut request = command_request();
    request.resource_limits.max_memory_mb = Some(800);
    validate_request(&request).expect("memory watchdog is supported");

    request.resource_limits.max_memory_mb = Some(0);
    assert!(matches!(
        validate_request(&request),
        Err(MobileLinuxError::InvalidRequest(_))
    ));
}

#[cfg(unix)]
#[test]
fn mount_rejects_symlink_alias_into_protected_roots() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    let alias_root = root.join("aliases");
    fs::create_dir_all(config.workspace_host_path.clone()).expect("create workspace");
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::create_dir_all(config.app_sandbox_root.join(".lingxi")).expect("create .lingxi");
    fs::create_dir_all(&alias_root).expect("create aliases");

    let alias = alias_root.join("managed-link");
    std::os::unix::fs::symlink(config.managed_root.clone(), &alias).expect("create symlink");

    let error = validate_mount(
        &MountSpec {
            host_path: alias.join("rootfs"),
            guest_path: "/tmp/managed".to_string(),
            read_only: true,
            purpose: MountPurpose::Temp,
        },
        &config,
    )
    .expect_err("mount should fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn filesystem_rootfs_state_marks_invalid_active_root_as_corrupt() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let config = test_config(&root);
    fs::create_dir_all(config.managed_root.clone()).expect("create managed root");
    fs::write(config.active_root(), b"not-a-directory").expect("write active root file");

    assert_eq!(
        filesystem_rootfs_state(&config.active_root(), &config.managed_root),
        RootfsState::Corrupt
    );
}

#[test]
fn native_run_envelope_maps_to_command_result() {
    let result = parse_run_response(
        r#"{"ok":true,"result":{"stdout":"Linux\n","stderr":"","exit_code":0,"timed_out":false,"cancelled":false,"network_policy_enforced":true,"memory_limit_enforced":true}}"#,
    )
    .expect("parse native result");

    assert_eq!(result.stdout, "Linux\n");
    assert_eq!(result.exit_code, 0);
    assert!(!result.timed_out);
    assert_eq!(
        result.enforcement,
        LinuxEnforcementReceipt {
            network_policy_enforced: true,
            memory_limit_enforced: true,
        }
    );
}

#[test]
fn pty_closed_event_carries_and_defaults_the_guest_exit_code() {
    // Shell SELF-exit (bridge's ISHProcessExited observer): the real
    // wait-status-decoded code rides in `exit_code`.
    let events = parse_poll_events(
        r#"{"ok":true,"events":[{"sequence":7,"session_id":"s1","kind":"pty_closed","data_base64":null,"detail":null,"exit_code":3}]}"#,
    )
    .expect("parse pty_closed with exit_code");
    assert_eq!(events[0].kind, "pty_closed");
    assert_eq!(events[0].exit_code, Some(3));

    // Bridge-initiated close omits the field entirely — must default to
    // None (the reader then reports the historical code 0), not fail.
    let events = parse_poll_events(
        r#"{"ok":true,"events":[{"sequence":8,"session_id":"s1","kind":"pty_closed","data_base64":null,"detail":null}]}"#,
    )
    .expect("parse pty_closed without exit_code");
    assert_eq!(events[0].exit_code, None);
}

#[test]
fn native_error_envelope_is_not_treated_as_success() {
    let error =
        parse_native_ok(r#"{"ok":false,"error":{"code":"unavailable","message":"device only"}}"#)
            .expect_err("native error must propagate");

    assert!(matches!(error, MobileLinuxError::Unavailable(_)));
}

#[test]
fn validate_request_accepts_enforceable_network_policies() {
    let mut request = command_request();
    request.network = NetworkPolicy::Disabled;
    validate_request(&request).expect("Disabled is supported");

    request.network = NetworkPolicy::LoopbackOnly;
    validate_request(&request).expect("LoopbackOnly is supported");
}

#[tokio::test]
async fn execution_rejects_missing_or_empty_cwd_before_boot() {
    let temp = tempfile::tempdir().unwrap();
    let runtime = IosIshRuntime::new_state(test_config(&temp.path().join("app")));
    for cwd in [None, Some(String::new())] {
        let mut command = command_request();
        command.cwd = cwd.clone();
        assert!(matches!(
            runtime.run(command.clone()).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        assert!(matches!(
            runtime.spawn_background(command).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        let pty = PtyOpenRequest {
            command: "/bin/sh".into(),
            args: vec![],
            cwd: cwd.clone(),
            env: BTreeMap::new(),
            size: PtySize { cols: 80, rows: 24 },
            mounts: vec![],
        };
        assert!(matches!(
            runtime.open_pty(pty).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        let raw = RawStdioOpenRequest {
            command: "/bin/cat".into(),
            args: vec![],
            cwd,
            env: BTreeMap::new(),
            network: NetworkPolicy::Allowed,
            resource_limits: Default::default(),
            mounts: vec![],
        };
        assert!(matches!(
            runtime.open_raw_stdio(raw).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
    }
}

#[test]
fn validate_request_rejects_zero_timeout_and_invalid_env_keys() {
    let mut request = command_request();
    request.timeout_ms = Some(0);
    let error = validate_request(&request).expect_err("zero timeout must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));

    request = command_request();
    request.env.insert(String::new(), String::from("value"));
    let error = validate_request(&request).expect_err("empty env key must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));

    request = command_request();
    request
        .env
        .insert(String::from("BAD=KEY"), String::from("value"));
    let error = validate_request(&request).expect_err("env key with '=' must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn validate_request_rejects_nul_bytes() {
    let mut request = command_request();
    request.command = "/bin/\0sh".to_string();
    let error = validate_request(&request).expect_err("NUL command must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));

    request = command_request();
    request.args.push("bad\0arg".to_string());
    let error = validate_request(&request).expect_err("NUL arg must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));

    request = command_request();
    request
        .env
        .insert(String::from("TERM"), String::from("x\0term"));
    let error = validate_request(&request).expect_err("NUL env value must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn validate_pty_request_rejects_invalid_env_and_nul() {
    let mut request = PtyOpenRequest {
        command: "/bin/sh".to_string(),
        args: vec!["-i".to_string()],
        cwd: Some("/home/lingxi/.lingxi-workspaces/default".to_string()),
        env: BTreeMap::from([(String::from("TERM"), String::from("xterm"))]),
        size: PtySize { cols: 80, rows: 24 },
        mounts: Vec::new(),
    };
    request.env.insert(String::new(), String::from("value"));
    let error = validate_pty_request(&request).expect_err("empty env key must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));

    request = PtyOpenRequest {
        command: "/bin/\0sh".to_string(),
        args: vec!["-i".to_string()],
        cwd: Some("/home/lingxi/.lingxi-workspaces/default".to_string()),
        env: BTreeMap::new(),
        size: PtySize { cols: 80, rows: 24 },
        mounts: Vec::new(),
    };
    let error = validate_pty_request(&request).expect_err("NUL command must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn capability_reports_background_contract_even_when_native_bridge_is_unavailable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let runtime = IosIshRuntime::new_state(test_config(&root));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let capability = rt.block_on(runtime.probe_capability());
    assert!(capability.background_processes);
    assert!(capability.streaming_output);
    assert!(!capability.available);

    let error = rt
        .block_on(runtime.spawn_background(command_request()))
        .expect_err("background spawn requires the device bridge");
    assert!(matches!(error, MobileLinuxError::Unavailable(_)));

    let error = rt
        .block_on(runtime.kill(&LinuxProcessHandle {
            id: String::from("bg-1"),
            enforcement: LinuxEnforcementReceipt::default(),
        }))
        .expect_err("unknown background handle must fail");
    assert!(matches!(error, MobileLinuxError::InvalidRequest(_)));
}

#[test]
fn native_background_envelopes_preserve_stream_and_terminal_state() {
    let process = parse_process_id_response(
        r#"{"ok":true,"process_id":"process-42","guest_pid":42,"network_policy_enforced":true,"memory_limit_enforced":true}"#,
    )
    .expect("parse process id");
    assert_eq!(process.process_id, "process-42");
    assert_eq!(
        process.enforcement,
        LinuxEnforcementReceipt {
            network_policy_enforced: true,
            memory_limit_enforced: true,
        }
    );
    assert!(parse_background_kill_response(
        r#"{"ok":true,"process_id":"process-42","termination_requested":true}"#
    )
    .expect("parse requested termination"));
    assert!(!parse_background_kill_response(
        r#"{"ok":true,"process_id":"process-42","already_stopped":true}"#
    )
    .expect("parse idempotent termination"));

    let events = parse_background_events(
        r#"{"ok":true,"events":[{"sequence":7,"kind":"stdout_line","line":"ready","data_base64":null,"exit_code":null,"cancelled":null,"detail":null},{"sequence":8,"kind":"stderr_chunk","line":null,"data_base64":"d2Fybg==","exit_code":null,"cancelled":null,"detail":null},{"sequence":9,"kind":"process_exited","line":null,"data_base64":null,"exit_code":143,"cancelled":true,"detail":"terminated"}]}"#,
    )
    .expect("parse background events");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].line.as_deref(), Some("ready"));
    assert_eq!(
        decode_base64(events[1].data_base64.as_deref().unwrap()).unwrap(),
        b"warn"
    );
    assert_eq!(events[2].exit_code, Some(143));
    assert_eq!(events[2].cancelled, Some(true));

    let (status, exit_code, detail) = background_terminal_state(false, &events[2]);
    assert_eq!(status, MobileLinuxTaskStatus::Cancelled);
    assert_eq!(exit_code, Some(143));
    assert_eq!(detail.as_deref(), Some("terminated"));

    let completed = NativeBackgroundEventPayload {
        sequence: 10,
        kind: "process_exited".to_string(),
        line: None,
        data_base64: None,
        exit_code: Some(0),
        cancelled: Some(false),
        detail: None,
        result: None,
        error: None,
    };
    assert_eq!(
        background_terminal_state(false, &completed).0,
        MobileLinuxTaskStatus::Completed
    );
    assert_eq!(
        background_terminal_state(true, &completed).0,
        MobileLinuxTaskStatus::Cancelled
    );
}

#[test]
fn native_raw_stdio_envelopes_preserve_bytes_and_enforcement() {
    let (session, enforcement) = parse_raw_stdio_open_response(
        r#"{"ok":true,"session_id":"raw-1","network_policy_enforced":true,"memory_limit_enforced":true}"#,
    )
    .expect("parse raw stdio open");
    assert_eq!(session, "raw-1");
    assert_eq!(
        enforcement,
        LinuxEnforcementReceipt {
            network_policy_enforced: true,
            memory_limit_enforced: true,
        }
    );

    let chunk = parse_raw_stdio_read_response(
        r#"{"ok":true,"stdout_base64":"Q29udGVudC1MZW5ndGg6IDINCg0Ke30=","stderr_base64":"d2Fybg==","closed":true,"exit_code":0,"error":null}"#,
    )
    .expect("parse raw stdio read");
    assert_eq!(chunk.stdout, b"Content-Length: 2\r\n\r\n{}");
    assert_eq!(chunk.stderr, b"warn");
    assert!(chunk.closed);
    assert_eq!(chunk.exit_code, Some(0));
}

#[test]
fn raw_stdio_resource_failure_keeps_reap_progress_and_typed_error() {
    let json = r#"{"ok":true,"stdout_base64":"","stderr_base64":"","closed":true,"exit_code":137,"error":{"code":"resource_limit_exceeded","message":"raw output limit"}}"#;
    assert!(matches!(
        parse_raw_stdio_read_response(json),
        Err(MobileLinuxError::ResourceLimitExceeded(_))
    ));
    let (closed, failure) = raw_stdio_close_progress(json).unwrap();
    assert!(closed);
    assert!(matches!(
        failure,
        Some(MobileLinuxError::ResourceLimitExceeded(_))
    ));
}

#[test]
fn simulator_raw_stdio_fails_closed_without_using_pty() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("app");
    let runtime = IosIshRuntime::new_state(test_config(&root));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let error = rt
        .block_on(runtime.open_raw_stdio(RawStdioOpenRequest {
            command: "/opt/lingxi/toolchains/typescript/7.0.2/tsc".to_string(),
            args: vec!["--lsp".to_string(), "--stdio".to_string()],
            cwd: Some("/home/lingxi/.lingxi-workspaces/code".into()),
            env: BTreeMap::new(),
            network: NetworkPolicy::Disabled,
            resource_limits: mobile_linux_api::ResourceLimits {
                max_memory_mb: Some(384),
                ..mobile_linux_api::ResourceLimits::default()
            },
            mounts: Vec::new(),
        }))
        .expect_err("non-device builds must reject raw stdio");
    assert!(matches!(error, MobileLinuxError::Unavailable(_)));
    assert!(runtime.state.pty.lock().expect("pty mutex").is_none());
}

#[test]
fn loopback_probe_requires_reachable_field() {
    assert!(parse_loopback_probe(r#"{"ok":true,"reachable":true}"#).unwrap());
    let error = parse_loopback_probe(r#"{"ok":true}"#).expect_err("reachable is required");
    assert!(matches!(error, MobileLinuxError::Io(_)));
}
#[test]
fn process_registry_reuses_identical_configuration_and_rejects_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    let mut slot = ProcessRegistry::default();
    let a = IosIshRuntime::from_registry(&mut slot, config.clone()).unwrap();
    let b = IosIshRuntime::from_registry(&mut slot, config.clone()).unwrap();
    assert!(Arc::ptr_eq(&a.state, &b.state));
    let mut different = config;
    different.rootfs_version = "different".into();
    assert!(IosIshRuntime::from_registry(&mut slot, different).is_err());
}

#[tokio::test]
async fn logical_close_does_not_claim_kernel_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = IosIshRuntime::new_state(test_config(dir.path()));
    runtime.state.kernel_started.store(true, Ordering::Release);
    runtime.shutdown().await.unwrap();
    assert!(runtime.ensure_session_open().is_err());
    assert!(matches!(
        runtime.repair_rootfs().await,
        Err(MobileLinuxError::RestartRequired(_))
    ));
    assert!(matches!(
        runtime.reset_rootfs().await,
        Err(MobileLinuxError::RestartRequired(_))
    ));
}

#[test]
fn additional_mounts_need_explicit_host_and_guest_policy() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    let mut mount = MountSpec {
        host_path: dir.path().join("exports/data"),
        guest_path: "/exports/data".into(),
        read_only: true,
        purpose: MountPurpose::Shared,
    };
    assert!(validate_mount(&mount, &config).is_ok());
    mount.guest_path = "/outside".into();
    assert!(validate_mount(&mount, &config).is_err());
    mount.guest_path = "/exports/data".into();
    mount.host_path = dir.path().join("secrets");
    assert!(validate_mount(&mount, &config).is_err());
}

#[test]
fn native_restart_required_remains_structured() {
    assert!(matches!(
        parse_native_ok(
            r#"{"ok":false,"error":{"code":"restart_required","message":"restart process"}}"#
        ),
        Err(MobileLinuxError::RestartRequired(_))
    ));
}
#[test]
fn different_workspaces_share_one_kernel_but_distinct_session_state() {
    let dir = tempfile::tempdir().unwrap();
    let a = test_config(dir.path());
    let mut b = a.clone();
    b.workspace_host_path = dir.path().join("workspaces/second");
    b.stable_workspace_id = "second".into();
    let mut registry = ProcessRegistry::default();
    let first = IosIshRuntime::from_registry(&mut registry, a.clone()).unwrap();
    let second = IosIshRuntime::from_registry(&mut registry, b).unwrap();
    assert!(!Arc::ptr_eq(&first.state, &second.state));
    assert!(Arc::ptr_eq(
        &first.state.native_lock,
        &second.state.native_lock
    ));
    assert!(Arc::ptr_eq(
        &first.state.kernel_started,
        &second.state.kernel_started
    ));
    let mut other_root = a;
    other_root.managed_root = dir.path().join("other-root");
    assert!(IosIshRuntime::from_registry(&mut registry, other_root).is_err());
}

#[test]
fn project_grant_changes_create_a_new_session_without_changing_kernel_identity() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_config(dir.path());
    let grant = project_mount(
        &base,
        ".lingxi-workspaces/apps/agent-wake-acceptance-session",
    );
    let with_grant =
        config_with_project_mounts(base.clone(), vec![grant.clone()]).expect("valid Project grant");
    let without_grant = base;
    let mut registry = ProcessRegistry::default();

    let first = IosIshRuntime::from_registry(&mut registry, with_grant).unwrap();
    let second = IosIshRuntime::from_registry(&mut registry, without_grant).unwrap();

    assert!(!Arc::ptr_eq(&first.state, &second.state));
    assert!(first.current_mounts().contains(&grant));
    assert!(!second.current_mounts().contains(&grant));
    assert!(Arc::ptr_eq(
        &first.state.native_lock,
        &second.state.native_lock
    ));
}

#[test]
fn public_runtime_constructor_seeds_only_validated_project_grants() {
    use mobile_linux_api::MobileLinuxRuntime as _;

    let temp = tempfile::tempdir().unwrap();
    let base = test_config(temp.path());
    let grant = project_mount(
        &base,
        ".lingxi-workspaces/apps/agent-wake-acceptance-constructor/source",
    );
    let config = config_with_project_mounts(base, vec![grant.clone()]).expect("valid grant");
    let runtime = IosIshRuntime::new(config).expect("validated runtime configuration");

    assert!(runtime.current_mounts().contains(&grant));
    assert_eq!(
        runtime
            .current_mounts()
            .iter()
            .filter(|mount| matches!(mount.purpose, MountPurpose::Workspace))
            .count(),
        1,
        "Project grants must not replace the primary workspace"
    );
}
