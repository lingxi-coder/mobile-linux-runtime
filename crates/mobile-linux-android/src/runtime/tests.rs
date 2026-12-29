use super::mounts::{snapshot_read_only_mounts, validate_mount, validate_request};
use super::process::{enforced_network_policy_name, requested_memory_limit_bytes};
use async_trait::async_trait;
use mobile_linux_api::LinuxEnforcementReceipt;
use mobile_linux_api::{
    LinuxCommandRequest, MobileLinuxError, MobileLinuxEventKind, MobileLinuxRuntime,
    MobileLinuxTaskStatus, MountPurpose, MountSpec, NetworkPolicy, ProcessStreamSink,
    RawStdioOpenRequest, RawStdioSessionHandle, RawStdioTreeStatus, SandboxBackend,
};
use nix::sys::signal::kill;
use nix::unistd::Pid;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use tempfile::TempDir;

#[test]
fn native_library_directory_is_explicit_and_not_host_library_named() {
    let (temp, mut runtime) = runtime();
    let native = temp.path().join("generic-native-libraries");
    fs::create_dir_all(&native).unwrap();
    let executable = native.join("libproot.so");
    fs::write(&executable, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    Arc::get_mut(&mut runtime.state)
        .unwrap()
        .config
        .native_library_dir = Some(native);
    assert_eq!(runtime.proot_binary().unwrap(), executable);
}

fn runtime() -> (TempDir, AndroidProotRuntime) {
    runtime_for_profile(mobile_linux_api::BrandRuntimeProfile::default())
}

fn runtime_for_profile(
    brand_profile: mobile_linux_api::BrandRuntimeProfile,
) -> (TempDir, AndroidProotRuntime) {
    let temp = tempfile::tempdir().expect("temp");
    let managed = temp.path().join("runtime");
    fs::create_dir_all(managed.join("active/bin")).expect("active");
    fs::create_dir_all(managed.join("bin")).expect("bin");
    fs::write(managed.join("active/bin/sh"), b"#!/bin/sh\n").expect("shell");
    fs::write(
        managed.join("bin/libproot.so"),
        b"#!/bin/sh\n\
              while [ \"$#\" -gt 0 ]; do\n\
                case \"$1\" in\n\
                  --link2symlink) shift ;;\n\
                  -i|-r|-b|-w) shift 2 ;;\n\
                  *) break ;;\n\
                esac\n\
              done\n\
              exec \"$@\"\n",
    )
    .expect("proot");
    for path in [
        managed.join("active/bin/sh"),
        managed.join("bin/libproot.so"),
    ] {
        let mut permissions = fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("permissions");
    }
    let runtime = AndroidProotRuntime::new(AndroidProotRuntimeConfig {
        native_library_dir: None,
        brand_profile,
        managed_root: managed,
        app_sandbox_root: temp.path().join("sandbox"),
        abi: "x86_64".to_string(),
        rootfs_version: "test".to_string(),
        archive_sha256: None,
    });
    (temp, runtime)
}

fn request() -> LinuxCommandRequest {
    LinuxCommandRequest {
        command: "/bin/true".to_string(),
        args: vec![],
        cwd: Some("/root".to_string()),
        env: BTreeMap::new(),
        stdin: None,
        // Generous on purpose. These commands are `printf`/`true`, so the
        // only thing this bound can catch is the machine being busy -- and
        // at 1000ms it did: under a full `--workspace` run the spawn alone
        // could exceed it, the runtime SIGKILLed the group as instructed,
        // and the test failed with an empty stdout that looked like a drain
        // race rather than a timeout. The one test that actually exercises
        // the timeout sets its own `timeout_ms` (50ms), so raising this
        // weakens no assertion.
        timeout_ms: Some(30_000),
        network: NetworkPolicy::Allowed,
        resource_limits: Default::default(),
        mounts: vec![],
    }
}

fn raw_request(script: &str) -> RawStdioOpenRequest {
    RawStdioOpenRequest {
        command: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        cwd: Some("/root".into()),
        env: BTreeMap::new(),
        network: NetworkPolicy::Allowed,
        resource_limits: Default::default(),
        mounts: vec![],
    }
}

async fn io_test_timeout<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(8), future)
        .await
        .expect("I/O lifecycle must complete within eight seconds")
}

#[tokio::test(flavor = "current_thread")]
async fn rootfs_work_keeps_executor_progress_and_bounded_ownership_after_cancellation() {
    let (_temp, runtime) = runtime();
    let (release, wait) = std::sync::mpsc::channel();
    let (started, ready) = tokio::sync::oneshot::channel();
    let execution_runtime = runtime.clone();
    let caller = tokio::spawn(async move {
        execution_runtime
            .rootfs_work("blocked verification", move |_| {
                let _ = started.send(());
                let _ = wait.recv_timeout(Duration::from_secs(5));
                Ok(())
            })
            .await
    });
    io_test_timeout(ready).await.unwrap();
    let (next_started, mut next_ready) = tokio::sync::oneshot::channel();
    let next_runtime = runtime.clone();
    let next = tokio::spawn(async move {
        next_runtime
            .rootfs_work("next verification", move |_| {
                let _ = next_started.send(());
                Ok(())
            })
            .await
    });
    // These turns execute on the only async worker while verification blocks.
    tokio::task::yield_now().await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert_eq!(runtime.state.rootfs_work.available_permits(), 0);
    assert!(matches!(
        next_ready.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    release.send(()).unwrap();
    io_test_timeout(next).await.unwrap().unwrap();
    next_ready.await.unwrap();
    assert_eq!(runtime.state.rootfs_work.available_permits(), 1);
}

async fn launch_mode(runtime: &AndroidProotRuntime, mode: u8) -> Result<(), MobileLinuxError> {
    match mode {
        0 => runtime.run(request()).await.map(|_| ()),
        1 => runtime.spawn_background(request()).await.map(|_| ()),
        2 => runtime
            .open_pty(mobile_linux_api::PtyOpenRequest {
                command: "/bin/true".into(),
                args: vec![],
                cwd: Some("/root".into()),
                env: BTreeMap::new(),
                size: mobile_linux_api::PtySize { cols: 80, rows: 24 },
                mounts: vec![],
            })
            .await
            .map(|_| ()),
        3 => runtime
            .open_raw_stdio(raw_request("true"))
            .await
            .map(|_| ()),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn every_launch_waits_for_rootfs_work_before_creating_a_task() {
    let (_temp, runtime) = runtime();
    let permit = runtime
        .state
        .rootfs_work
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let mut callers = Vec::new();
    for mode in 0..4 {
        let execution_runtime = runtime.clone();
        callers.push(tokio::spawn(async move {
            launch_mode(&execution_runtime, mode).await
        }));
    }
    tokio::task::yield_now().await;
    assert!(runtime.list_tasks().await.unwrap().is_empty());
    assert!(callers.iter().all(|caller| !caller.is_finished()));
    fs::remove_file(runtime.state.config.active_root().join("bin/sh")).unwrap();
    drop(permit);
    for caller in callers {
        assert!(matches!(
            io_test_timeout(caller).await.unwrap(),
            Err(MobileLinuxError::Integrity(_))
        ));
    }
    assert!(runtime.list_tasks().await.unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_launch_waiting_for_verification_never_admits_a_child() {
    let (_temp, runtime) = runtime();
    let permit = runtime
        .state
        .rootfs_work
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let mut callers = Vec::new();
    for mode in 0..4 {
        let execution_runtime = runtime.clone();
        callers.push(tokio::spawn(async move {
            launch_mode(&execution_runtime, mode).await
        }));
    }
    tokio::task::yield_now().await;
    for caller in callers {
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
    }
    drop(permit);
    runtime.prepare_execution_async().await.unwrap();
    assert!(runtime.list_tasks().await.unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_revokes_every_queued_launch_and_later_execution_can_restart() {
    let (_temp, runtime) = runtime();
    let permit = runtime
        .state
        .rootfs_work
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let mut callers = Vec::new();
    for mode in 0..4 {
        let execution_runtime = runtime.clone();
        callers.push(tokio::spawn(async move {
            launch_mode(&execution_runtime, mode).await
        }));
    }
    tokio::task::yield_now().await;
    assert!(callers.iter().all(|caller| !caller.is_finished()));
    // Shutdown must revoke admission without waiting for the saturated blocking
    // lane. None of these requests has registered a process or PTY task yet.
    io_test_timeout(runtime.shutdown()).await.unwrap();
    for caller in callers {
        assert!(matches!(
            io_test_timeout(caller).await.unwrap(),
            Err(MobileLinuxError::InvalidRequest(detail)) if detail.contains("shutdown")
        ));
    }
    assert!(runtime.list_tasks().await.unwrap().is_empty());
    assert!(!runtime.state.booted.load(Ordering::Acquire));
    drop(permit);
    // Existing callers stay revoked when the lane becomes available. A new
    // request after completed shutdown intentionally starts a fresh generation.
    let mut restart = request();
    restart.command = "/bin/sh".into();
    restart.args = vec!["-c".into(), "printf restarted".into()];
    let restarted = io_test_timeout(runtime.run(restart)).await.unwrap();
    assert_eq!(restarted.exit_code, 0, "{}", restarted.stderr);
    assert_eq!(restarted.stdout, "restarted");
    assert_eq!(runtime.list_tasks().await.unwrap().len(), 1);
    assert!(runtime.state.booted.load(Ordering::Acquire));
    io_test_timeout(runtime.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn completed_verification_token_cannot_register_after_shutdown() {
    let (_temp, runtime) = runtime();
    let admission = runtime.prepare_execution_async().await.unwrap();
    runtime.shutdown().await.unwrap();
    assert!(matches!(
        admission.create_task("late", "true".into(), MobileLinuxTaskStatus::Running),
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    assert!(runtime.list_tasks().await.unwrap().is_empty());
    assert!(!runtime.state.booted.load(Ordering::Acquire));
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_revokes_running_verification_and_its_blocking_owner_settles() {
    let (_temp, runtime) = runtime();
    let admission = runtime.execution_admission().unwrap();
    let (release, wait) = std::sync::mpsc::channel();
    let (started, ready) = tokio::sync::oneshot::channel();
    let caller = tokio::spawn(async move {
        admission
            .rootfs_work("running admission verification", move |runtime| {
                let _ = started.send(());
                let _ = wait.recv_timeout(Duration::from_secs(5));
                runtime.prepare_execution()
            })
            .await?;
        admission
            .create_task("late", "true".into(), MobileLinuxTaskStatus::Running)
            .map(|_| ())
    });
    io_test_timeout(ready).await.unwrap();
    io_test_timeout(runtime.shutdown()).await.unwrap();
    assert!(matches!(
        io_test_timeout(caller).await.unwrap(),
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    assert_eq!(runtime.state.rootfs_work.available_permits(), 0);
    release.send(()).unwrap();
    io_test_timeout(runtime.rootfs_work("settle stale verification", |_| Ok(())))
        .await
        .unwrap();
    assert!(runtime.list_tasks().await.unwrap().is_empty());
    assert!(!runtime.state.booted.load(Ordering::Acquire));
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_shutdown_keeps_old_admissions_revoked_and_runtime_reusable() {
    let (_temp, runtime) = runtime();
    let permit = runtime
        .state
        .rootfs_work
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let execution_runtime = runtime.clone();
    let caller = tokio::spawn(async move { execution_runtime.run(request()).await });
    tokio::task::yield_now().await;
    let (ready, release) = runtime.state.snapshot_cleanups.pause_for_test();
    io_test_timeout(ready).await.unwrap();
    let shutdown_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move { shutdown_runtime.shutdown().await });
    tokio::task::yield_now().await;
    assert!(!shutdown.is_finished());
    assert!(matches!(
        runtime.prepare_execution_async().await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    shutdown.abort();
    assert!(shutdown.await.unwrap_err().is_cancelled());
    assert!(matches!(
        io_test_timeout(caller).await.unwrap(),
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    release.send(()).unwrap();
    runtime.state.snapshot_cleanups.settle().await.unwrap();
    drop(permit);
    let mut restart = request();
    restart.command = "/bin/sh".into();
    restart.args = vec!["-c".into(), "printf restarted".into()];
    let restarted = io_test_timeout(runtime.run(restart)).await.unwrap();
    assert_eq!(restarted.exit_code, 0, "{}", restarted.stderr);
    assert_eq!(restarted.stdout, "restarted");
    assert_eq!(runtime.list_tasks().await.unwrap().len(), 1);
    runtime.shutdown().await.unwrap();
}

fn install_integrity_manifest(runtime: &AndroidProotRuntime) {
    let files = [
        (
            "/bin/sh",
            "#!/bin/sh\n",
            "a8076d3d28d21e02012b20eaf7dbf75409a6277134439025f282e368e3305abf",
        ),
        (
            "/etc/doas.conf",
            "permit nopass lingxi as root\n",
            "9d5d2f1cc5142cc7d39ed323895022dda68efccc17f8d3594ee8f1223826890f",
        ),
        (
            "/etc/group",
            "root:x:0:\nlingxi:x:1000:\n",
            "14bd4cfee82ded74e8bec88e0cfd8a3017bcf435114d2215e5d752400663c156",
        ),
        (
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\nlingxi:x:1000:1000:LingXi:/home/lingxi:/bin/sh\n",
            "939c197a1e54cc84214411350a4463e2f2ef70fb3f4308123e7e50c100417d53",
        ),
        (
            "/etc/shadow",
            "root:!:0:0:99999:7:::\nlingxi:!:0:0:99999:7:::\n",
            "fe902633a143dd6632c3b7e7fc6dcc0850d73bff76749f18c2b834e935aa2933",
        ),
    ];
    let active = runtime.state.config.active_root();
    let immutable_files: Vec<_> = files
        .iter()
        .map(|(path, contents, sha256)| {
            let host = active.join(path.trim_start_matches('/'));
            fs::create_dir_all(host.parent().unwrap()).unwrap();
            fs::write(host, contents).unwrap();
            serde_json::json!({
                "path": path, "kind": "regular-file", "size_bytes": contents.len(), "sha256": sha256
            })
        })
        .collect();
    let writable_paths = mobile_linux_api::guest_paths::writable_roots_for_profile(
        &runtime.state.config.brand_profile,
    );
    for path in &writable_paths {
        fs::create_dir_all(active.join(path.trim_start_matches('/'))).unwrap();
    }
    let packages: Vec<_> = [
        "busybox",
        "git",
        "openssh-client",
        "python3",
        "ca-certificates",
    ]
    .iter()
    .map(|name| {
        serde_json::json!({
            "name": name, "version": "1", "license": "MIT", "architecture": "x86_64", "origin": name
        })
    })
    .collect();
    let manifest = serde_json::json!({
        "schema_version": 2, "runtime": "android-proot", "platform": "android",
        "abi": "x86_64", "rootfs_version": "test",
        "brand_profile": runtime.state.config.brand_profile,
        "archive": {"filename": "rootfs.tar", "size_bytes": 1, "sha256": "0".repeat(64)},
        "packages": packages, "immutable_files": immutable_files, "writable_paths": writable_paths,
        "executable_allowlist": [{"path": files[0].0, "sha256": files[0].2,
            "size_bytes": files[0].1.len(), "kind": "interpreter"}]
    });
    fs::write(
        runtime
            .state
            .config
            .managed_root
            .join("rootfs-manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn successful_verification_never_skips_later_immutable_hash_checks() {
    let (_temp, runtime) = runtime();
    install_integrity_manifest(&runtime);
    assert_eq!(
        runtime.boot().await.unwrap().state,
        mobile_linux_api::RootfsState::Ready
    );
    assert_eq!(
        runtime.verify_rootfs().await.unwrap().state,
        mobile_linux_api::RootfsState::Ready
    );
    fs::write(
        runtime.state.config.active_root().join("bin/sh"),
        b"#!/bin/xx\n",
    )
    .unwrap();
    for mode in 0..4 {
        let error = launch_mode(&runtime, mode).await.unwrap_err();
        assert!(
            matches!(error, MobileLinuxError::Integrity(detail) if detail.contains("hash mismatch"))
        );
    }
    assert_eq!(
        runtime.rootfs_status().await.unwrap().state,
        mobile_linux_api::RootfsState::Corrupt
    );
    assert_eq!(
        runtime.verify_rootfs().await.unwrap().state,
        mobile_linux_api::RootfsState::Corrupt
    );
    assert!(runtime.list_tasks().await.unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_raw_close_retains_cleanup_until_shutdown_settles_it() {
    let (temp, runtime) = runtime();
    let source = temp.path().join("workspace");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file"), b"source data").unwrap();
    let mut request = raw_request("printf ready; sleep 30");
    request.mounts.push(MountSpec {
        host_path: source.clone(),
        guest_path: "/home/lingxi/.lingxi/source".into(),
        read_only: true,
        purpose: MountPurpose::External,
    });
    let handle = runtime.open_raw_stdio(request).await.unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    let snapshot = runtime
        .state
        .config
        .app_sandbox_root
        .join("cache/raw-stdio-snapshots")
        .join(&handle.id);
    let (ready, release) = runtime.state.snapshot_cleanups.pause_for_test();
    io_test_timeout(ready).await.unwrap();
    let closing_runtime = runtime.clone();
    let close = tokio::spawn(async move { closing_runtime.close_raw_stdio(&handle).await });
    io_test_timeout(async {
        while !control.buffers.lock().unwrap().closed {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(kill(
        Pid::from_raw(control.task.pid.load(Ordering::Acquire) as i32),
        None
    )
    .is_err());
    assert!(
        snapshot.is_dir(),
        "cleanup is still blocked after child and readers stop"
    );
    assert!(!close.is_finished());
    close.abort();
    assert!(close.await.unwrap_err().is_cancelled());
    let shutdown_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move { shutdown_runtime.shutdown().await });
    tokio::task::yield_now().await;
    assert!(
        !shutdown.is_finished(),
        "shutdown must retain the cancelled close's cleanup"
    );
    release.send(()).unwrap();
    io_test_timeout(shutdown).await.unwrap().unwrap();
    assert!(!snapshot.exists());
    assert_eq!(fs::read(source.join("file")).unwrap(), b"source data");
}

#[tokio::test]
async fn run_drains_output_while_writing_large_stdin() {
    let (_temp, runtime) = runtime();
    let input = "abc0123456789".repeat(15_000);
    let mut request = request();
    request.command = "/bin/cat".into();
    request.stdin = Some(input.clone());
    let result = io_test_timeout(runtime.run(request)).await.expect("cat");
    assert_eq!(result.stdout, input);
    assert_eq!(result.exit_code, 0);
    assert!(!result.timed_out);
}

#[tokio::test]
async fn run_timeout_covers_a_child_that_never_reads_stdin() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec!["-c".into(), "sleep 30".into()];
    request.stdin = Some("x".repeat(2 * 1024 * 1024));
    request.timeout_ms = Some(50);
    let result = io_test_timeout(runtime.run(request))
        .await
        .expect("timeout result");
    assert!(result.timed_out);
    assert_eq!(
        runtime.list_tasks().await.unwrap()[0].status,
        MobileLinuxTaskStatus::TimedOut
    );
}

#[tokio::test]
async fn background_spawn_does_not_block_on_large_stdin() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.command = "/bin/cat".into();
    request.stdin = Some("x".repeat(2 * 1024 * 1024));
    let handle = io_test_timeout(runtime.spawn_background(request))
        .await
        .expect("background cat");
    io_test_timeout(async {
        loop {
            let tasks = runtime.list_tasks().await.unwrap();
            let task = tasks.iter().find(|task| task.task_id == handle.id).unwrap();
            if task.finished_at_ms.is_some() {
                assert_eq!(task.status, MobileLinuxTaskStatus::Completed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn foreground_caller_cancellation_reaps_blocked_stdin_and_finishes_task() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec![
        "-c".into(),
        "sh -c 'trap \"\" TERM; printf \"ready\\n\"; sleep 30' & wait".into(),
    ];
    request.stdin = Some("x".repeat(2 * 1024 * 1024));
    let execution_runtime = runtime.clone();
    let caller = tokio::spawn(async move { execution_runtime.run(request).await });
    let (task_id, pid) = io_test_timeout(async {
            loop {
                let tasks = runtime.state.tasks.lock().unwrap();
                let task = tasks.iter().next().map(|(id, task)| {
                    (id.clone(), task.pid.load(Ordering::Acquire) as u32)
                });
                drop(tasks);
                if let Some((id, pid)) = task {
                    let ready = runtime.state.events.lock().unwrap().iter().any(|event| {
                        matches!(&event.kind, MobileLinuxEventKind::StdoutLine { line } if line == "ready")
                    });
                    if pid != 0 && ready {
                        break (id, pid);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await;
    assert!(!caller.is_finished(), "fixture must still be blocked");
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    io_test_timeout(async {
        loop {
            let tasks = runtime.list_tasks().await.unwrap();
            let task = tasks.iter().find(|task| task.task_id == task_id).unwrap();
            if task.finished_at_ms.is_some() {
                assert_eq!(task.status, MobileLinuxTaskStatus::Cancelled);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        kill(Pid::from_raw(pid as i32), None).is_err(),
        "cancelled child must be reaped"
    );
    io_test_timeout(runtime.shutdown())
        .await
        .expect("shutdown after cancelled caller");
}

fn install_receipt_startup_barrier(runtime: &AndroidProotRuntime) -> Arc<tokio::sync::Barrier> {
    let launcher = runtime
        .state
        .config
        .managed_root
        .join("bin/libmobile_linux_policy_launcher.so");
    fs::write(&launcher, b"#!/bin/sh\nprintf '%s\\n' \"$1\" > \"$LINGXI_ENFORCEMENT_RECEIPT_PATH\"\nshift\nexec \"$@\"\n").unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *runtime.state.receipt_start_barrier.lock().unwrap() = Some(barrier.clone());
    barrier
}

async fn wait_for_pending_receipt(runtime: &AndroidProotRuntime) -> Arc<TaskControl> {
    io_test_timeout(async {
        loop {
            let task = runtime.state.tasks.lock().unwrap().values().next().cloned();
            let receipt_ready = fs::read_dir(runtime.state.config.managed_root.join("tmp"))
                .is_ok_and(|entries| {
                    entries.flatten().any(|entry| {
                        fs::read(entry.path()).is_ok_and(|bytes| bytes == b"disabled\n")
                    })
                });
            if let Some(task) = task.filter(|_| receipt_ready) {
                assert_eq!(
                    task.pid.load(Ordering::Acquire),
                    0,
                    "owner must be paused before receipt acceptance"
                );
                return task;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

async fn shutdown_through_receipt_barrier(
    runtime: &AndroidProotRuntime,
    task: &TaskControl,
    barrier: &tokio::sync::Barrier,
) {
    let stopping = runtime.clone();
    let shutdown = tokio::spawn(async move { stopping.shutdown().await });
    io_test_timeout(async {
        while !task.cancel_requested.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    barrier.wait().await;
    io_test_timeout(shutdown)
        .await
        .unwrap()
        .expect("shutdown must own pending startup");
}

async fn cancel_pending_foreground_startup(shutdown: bool) {
    let (temp, runtime) = runtime();
    let barrier = install_receipt_startup_barrier(&runtime);
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec!["-c".into(), "sleep 30".into()];
    request.network = NetworkPolicy::Disabled;
    request.stdin = Some("x".repeat(2 * 1024 * 1024));
    let execution_runtime = runtime.clone();
    let caller = tokio::spawn(async move { execution_runtime.run(request).await });
    let task = wait_for_pending_receipt(&runtime).await;
    if shutdown {
        shutdown_through_receipt_barrier(&runtime, &task, &barrier).await;
        assert!(io_test_timeout(caller).await.unwrap().unwrap().cancelled);
    } else {
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        barrier.wait().await;
    }
    io_test_timeout(async {
        while !task.terminal_emitted.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(
        task.snapshot.lock().unwrap().status,
        MobileLinuxTaskStatus::Cancelled
    );
    let pid = task.pid.load(Ordering::Acquire) as i32;
    assert!(
        pid > 0,
        "owner must observe and reap the launcher it created"
    );
    assert!(kill(Pid::from_raw(pid), None).is_err());
    assert_eq!(
        fs::read_dir(temp.path().join("runtime/tmp"))
            .unwrap()
            .count(),
        0,
        "receipt cleanup"
    );
    io_test_timeout(runtime.shutdown()).await.unwrap();
}

#[tokio::test]
async fn caller_cancellation_during_receipt_startup_still_reaps() {
    cancel_pending_foreground_startup(false).await;
}

#[tokio::test]
async fn shutdown_during_receipt_startup_waits_for_owned_child() {
    cancel_pending_foreground_startup(true).await;
}

async fn wait_cancelled_startup(runtime: &AndroidProotRuntime, task: &TaskControl) {
    io_test_timeout(async {
        while !task.terminal_emitted.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(
        task.snapshot.lock().unwrap().status,
        MobileLinuxTaskStatus::Cancelled
    );
    let pid = task.pid.load(Ordering::Acquire) as i32;
    if pid > 0 {
        assert!(
            kill(Pid::from_raw(pid), None).is_err(),
            "startup child must be reaped"
        );
    }
    io_test_timeout(async {
        while !runtime.state.raw_stdio.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let snapshots = runtime
        .state
        .config
        .app_sandbox_root
        .join("cache/raw-stdio-snapshots");
    io_test_timeout(runtime.state.snapshot_cleanups.settle())
        .await
        .expect("cancelled startup cleanup settlement");
    assert!(!snapshots.exists() || fs::read_dir(snapshots).unwrap().next().is_none());
    io_test_timeout(runtime.shutdown())
        .await
        .expect("shutdown after cancelled startup");
}

async fn cancel_pending_handle_startup(raw: bool, shutdown: bool) {
    let (temp, runtime) = runtime();
    let barrier = install_receipt_startup_barrier(&runtime);
    let source = temp.path().join("workspace");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("sample"), b"private snapshot").unwrap();
    let execution_runtime = runtime.clone();
    let caller = tokio::spawn(async move {
        if raw {
            let mut request = raw_request("sleep 30");
            request.network = NetworkPolicy::Disabled;
            request.mounts.push(MountSpec {
                host_path: source,
                guest_path: "/home/lingxi/.lingxi/source".into(),
                read_only: true,
                purpose: MountPurpose::External,
            });
            execution_runtime.open_raw_stdio(request).await.map(|_| ())
        } else {
            let mut request = request();
            request.command = "/bin/sh".into();
            request.args = vec!["-c".into(), "sleep 30".into()];
            request.network = NetworkPolicy::Disabled;
            request.stdin = Some("x".repeat(2 * 1024 * 1024));
            execution_runtime
                .spawn_background(request)
                .await
                .map(|_| ())
        }
    });
    let task = wait_for_pending_receipt(&runtime).await;
    if raw {
        assert!(temp
            .path()
            .join("sandbox/cache/raw-stdio-snapshots")
            .join(&task.snapshot.lock().unwrap().task_id)
            .join("0/sample")
            .is_file());
    }
    if shutdown {
        shutdown_through_receipt_barrier(&runtime, &task, &barrier).await;
        assert!(io_test_timeout(caller).await.unwrap().is_err());
    } else {
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        barrier.wait().await;
    }
    wait_cancelled_startup(&runtime, &task).await;
    assert_eq!(
        fs::read_dir(temp.path().join("runtime/tmp"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn background_caller_abort_during_receipt_reaps_owned_startup() {
    cancel_pending_handle_startup(false, false).await;
}

#[tokio::test]
async fn background_shutdown_during_receipt_reaps_owned_startup() {
    cancel_pending_handle_startup(false, true).await;
}

#[tokio::test]
async fn raw_caller_abort_during_receipt_reaps_and_removes_snapshot() {
    cancel_pending_handle_startup(true, false).await;
}

#[tokio::test]
async fn raw_shutdown_during_receipt_reaps_and_removes_snapshot() {
    cancel_pending_handle_startup(true, true).await;
}

fn cancel_queued_raw_snapshot(shutdown: bool) {
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    executor.block_on(async {
        let (temp, runtime) = runtime();
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file"), b"snapshot input").unwrap();
        let execution_runtime = runtime.clone();
        let mut request = raw_request("sleep 30");
        request.mounts.push(MountSpec {
            host_path: source,
            guest_path: "/home/lingxi/.lingxi/source".into(),
            read_only: true,
            purpose: MountPurpose::External,
        });
        let snapshot_barrier = Arc::new(tokio::sync::Barrier::new(2));
        // Queue the copy on the test pool without exhausting the shared stop executor.
        *runtime.state.snapshot_start_barrier.lock().unwrap() =
            Some((snapshot_barrier.clone(), tokio::runtime::Handle::current()));
        let caller = tokio::spawn(async move { execution_runtime.open_raw_stdio(request).await });
        // Verification now uses blocking work too. Saturate the pool only after
        // verification and task registration, immediately before snapshot copy.
        snapshot_barrier.wait().await;
        let (release, wait) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = wait.recv();
        });
        ready.await.unwrap();
        snapshot_barrier.wait().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let pending = !caller.is_finished();
        let task = runtime.state.tasks.lock().unwrap().values().next().cloned();
        let (aborted, shutdown_result) = if shutdown {
            let result = tokio::time::timeout(Duration::from_secs(8), runtime.shutdown()).await;
            (false, Some(result))
        } else {
            caller.abort();
            (true, None)
        };
        release.send(()).unwrap();
        blocker.await.unwrap();
        if let Some(result) = shutdown_result {
            result
                .unwrap()
                .expect("queued copy must not block shutdown");
        }
        if aborted {
            assert!(caller.await.unwrap_err().is_cancelled());
        } else {
            assert!(caller.await.unwrap().is_err());
        }
        assert!(
            pending,
            "caller must be pending while snapshot copy awaits its worker"
        );
        let task = task.expect("startup registered before queued snapshot");
        wait_cancelled_startup(&runtime, &task).await;
        assert_eq!(
            task.pid.load(Ordering::Acquire),
            0,
            "cancelled snapshot must not start a guest"
        );
    });
}

#[test]
fn raw_caller_abort_while_snapshot_is_queued_has_no_late_leak() {
    cancel_queued_raw_snapshot(false);
}

#[test]
fn raw_shutdown_while_snapshot_is_queued_is_bounded() {
    cancel_queued_raw_snapshot(true);
}

async fn cancel_unaccepted_handle(raw: bool) {
    let (_temp, runtime) = runtime();
    let mut caller: std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), MobileLinuxError>> + Send>,
    > = if raw {
        Box::pin(async {
            runtime
                .open_raw_stdio(raw_request("sleep 30"))
                .await
                .map(|_| ())
        })
    } else {
        let mut request = request();
        request.command = "/bin/sh".into();
        request.args = vec!["-c".into(), "sleep 30".into()];
        Box::pin(async { runtime.spawn_background(request).await.map(|_| ()) })
    };
    std::future::poll_fn(|cx| {
        assert!(caller.as_mut().poll(cx).is_pending());
        // Poll preparation to completion, then stop before accepting the handle.
        if runtime.state.tasks.lock().unwrap().is_empty() {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    let task = io_test_timeout(async {
        loop {
            let task = runtime.state.tasks.lock().unwrap().values().next().cloned();
            if let Some(task) = task {
                if task.pid.load(Ordering::Acquire) > 0 {
                    break task;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    // The owner has created a handle and sent the result. This caller has
    // never polled the response, so dropping it must still dispose the child.
    drop(caller);
    wait_cancelled_startup(&runtime, &task).await;
}

#[tokio::test]
async fn background_unaccepted_handle_is_cancelled_and_reaped() {
    cancel_unaccepted_handle(false).await;
}

#[tokio::test]
async fn raw_unaccepted_handle_is_cancelled_and_reaped() {
    cancel_unaccepted_handle(true).await;
}

struct PendingStreamSink {
    entered: tokio::sync::Notify,
    block_stdout: bool,
}

#[async_trait]
impl ProcessStreamSink for PendingStreamSink {
    async fn stdout_line(&self, _: String) -> Result<(), mobile_linux_api::ProcessError> {
        if self.block_stdout {
            self.entered.notify_one();
            std::future::pending().await
        } else {
            Ok(())
        }
    }
    async fn stderr_chunk(&self, _: Vec<u8>) -> Result<(), mobile_linux_api::ProcessError> {
        if !self.block_stdout {
            self.entered.notify_one();
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

async fn interrupt_pending_stream_sink(mode: &str) {
    let (temp, runtime) = runtime();
    let barrier = install_receipt_startup_barrier(&runtime);
    let ready = temp.path().join("stream-fixture-ready");
    let sink = Arc::new(PendingStreamSink {
        entered: tokio::sync::Notify::new(),
        block_stdout: mode != "shutdown",
    });
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec!["-c".into(), format!(
            "printf 'first\\nsecond\\n'; printf 'err\\000\\377' >&2; : > \"$SDK_TEST_STREAM_READY\"; {}",
            if mode == "shutdown" { "exit 0" } else { "sleep 30" }
        )];
    request.network = NetworkPolicy::Disabled;
    request.env.insert(
        "SDK_TEST_STREAM_READY".into(),
        ready.to_string_lossy().into_owned(),
    );
    if mode == "timeout" {
        request.timeout_ms = Some(2000);
    }
    let running = runtime.clone();
    let stream = sink.clone();
    let caller = tokio::spawn(async move { running.run_streaming(request, stream).await });
    // The owner pauses before its real execution deadline. Prepare both
    // pipe payloads first, so this is a callback-timeout test rather than a
    // race against process scheduling under a busy parallel test suite.
    io_test_timeout(async {
        while !ready.is_file() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    barrier.wait().await;
    io_test_timeout(sink.entered.notified()).await;
    // Both writes must have happened before cancellation, so tail retention
    // is tested independently of how quickly the shell gets scheduled.
    io_test_timeout(async {
        loop {
            if runtime
                .state
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event.kind, MobileLinuxEventKind::StderrChunk { .. }))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    let task = runtime
        .state
        .tasks
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let pid = task.pid.load(Ordering::Acquire) as i32;
    let result = match mode {
        "caller" => {
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            io_test_timeout(runtime.shutdown())
                .await
                .expect("cancelled sink cannot block shutdown");
            None
        }
        "shutdown" => {
            // Also cover cancellation after child.wait completed, while the
            // only thing keeping the owner alive is a pending foreign sink.
            io_test_timeout(async {
                while kill(Pid::from_raw(pid), None).is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            io_test_timeout(runtime.shutdown())
                .await
                .expect("shutdown interrupts pending sink");
            Some(io_test_timeout(caller).await.unwrap().unwrap())
        }
        "timeout" => Some(io_test_timeout(caller).await.unwrap().unwrap()),
        _ => unreachable!(),
    };
    if let Some(result) = result {
        assert_eq!(result.stdout, "first\nsecond\n");
        assert_eq!(result.stderr, String::from_utf8_lossy(b"err\x00\xff"));
        assert_eq!(result.cancelled, mode == "shutdown");
        assert_eq!(result.timed_out, mode == "timeout");
    }
    assert_eq!(
        task.snapshot.lock().unwrap().status,
        if mode == "timeout" {
            MobileLinuxTaskStatus::TimedOut
        } else {
            MobileLinuxTaskStatus::Cancelled
        }
    );
    assert!(
        kill(Pid::from_raw(pid), None).is_err(),
        "child must be reaped before terminal state"
    );
    let events = runtime.state.events.lock().unwrap();
    let lines: Vec<_> = events
        .iter()
        .filter_map(|event| match &event.kind {
            MobileLinuxEventKind::StdoutLine { line } => Some(line.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        lines,
        ["first", "second"],
        "cancelled delivery must still drain stdout in order"
    );
    let stderr: Vec<_> = events
        .iter()
        .flat_map(|event| match &event.kind {
            MobileLinuxEventKind::StderrChunk { chunk } => chunk.as_slice(),
            _ => &[],
        })
        .copied()
        .collect();
    assert_eq!(stderr, b"err\x00\xff", "stderr events retain exact bytes");
}

#[tokio::test]
async fn streaming_caller_abort_interrupts_pending_sink_and_drains() {
    interrupt_pending_stream_sink("caller").await;
}

#[tokio::test]
async fn streaming_shutdown_after_child_exit_interrupts_pending_sink() {
    interrupt_pending_stream_sink("shutdown").await;
}

#[tokio::test]
async fn streaming_timeout_interrupts_pending_sink_and_retains_capture() {
    interrupt_pending_stream_sink("timeout").await;
}

struct SlowStreamSink {
    lines: Mutex<Vec<String>>,
    fail: bool,
}

#[async_trait]
impl ProcessStreamSink for SlowStreamSink {
    async fn stdout_line(&self, line: String) -> Result<(), mobile_linux_api::ProcessError> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if self.fail {
            return Err(mobile_linux_api::ProcessError::Io(
                "typed sink failure".into(),
            ));
        }
        self.lines.lock().unwrap().push(line);
        Ok(())
    }
    async fn stderr_chunk(&self, _: Vec<u8>) -> Result<(), mobile_linux_api::ProcessError> {
        Ok(())
    }
}

#[tokio::test]
async fn normal_child_exit_preserves_slow_sink_order_and_delivery() {
    let (_temp, runtime) = runtime();
    let sink = Arc::new(SlowStreamSink {
        lines: Mutex::new(Vec::new()),
        fail: false,
    });
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec!["-c".into(), "printf 'first\\nsecond\\n'".into()];
    let result = io_test_timeout(runtime.run_streaming(request, sink.clone()))
        .await
        .unwrap();
    assert_eq!(result.stdout, "first\nsecond\n");
    assert_eq!(*sink.lines.lock().unwrap(), ["first", "second"]);
    assert!(!result.timed_out && !result.cancelled);
}

#[tokio::test]
async fn streaming_preserves_utf8_across_stdout_fragment_boundaries() {
    for prefix in [1, 2, 3] {
        let input = format!("{}🌍结束\n", "x".repeat(MAX_STDOUT_FRAGMENT_BYTES - prefix));
        let mut pieces = Vec::new();
        let captured = read_stdout(input.as_bytes(), |line| {
            pieces.push(line);
            async { Ok(()) }
        })
        .await
        .unwrap();
        assert_eq!(captured, input.as_bytes());
        assert!(pieces.iter().all(|piece| !piece.contains('\u{fffd}')));
        assert_eq!(pieces.concat(), input.trim_end());
    }
}

struct FailingStreamSink {
    entered: tokio::sync::Notify,
    fail_stdout: bool,
}

impl FailingStreamSink {
    async fn deliver(&self, stdout: bool) -> Result<(), mobile_linux_api::ProcessError> {
        if stdout == self.fail_stdout {
            self.entered.notified().await;
            Err(mobile_linux_api::ProcessError::Io("sink failed".into()))
        } else {
            self.entered.notify_one();
            std::future::pending().await
        }
    }
}

#[async_trait]
impl ProcessStreamSink for FailingStreamSink {
    async fn stdout_line(&self, _: String) -> Result<(), mobile_linux_api::ProcessError> {
        self.deliver(true).await
    }

    async fn stderr_chunk(&self, _: Vec<u8>) -> Result<(), mobile_linux_api::ProcessError> {
        self.deliver(false).await
    }
}

#[tokio::test]
async fn streaming_error_joins_both_readers_before_publishing_failure() {
    for fail_stdout in [true, false] {
        let (_temp, runtime) = runtime();
        let sink = Arc::new(FailingStreamSink {
            entered: tokio::sync::Notify::new(),
            fail_stdout,
        });
        let mut request = request();
        request.command = "/bin/sh".into();
        request.args = vec!["-c".into(), "printf 'out\\n'; printf 'err' >&2".into()];
        let error = io_test_timeout(runtime.run_streaming(request, sink.clone()))
            .await
            .unwrap_err();
        assert!(matches!(error, MobileLinuxError::Io(detail) if detail.contains("sink failed")));
        assert_eq!(Arc::strong_count(&sink), 1, "foreign callback still owned");
        assert_eq!(
            runtime.list_tasks().await.unwrap()[0].status,
            MobileLinuxTaskStatus::Failed
        );
    }
}

#[tokio::test]
async fn normal_stream_sink_failure_remains_a_typed_error() {
    let (_temp, runtime) = runtime();
    let sink = Arc::new(SlowStreamSink {
        lines: Mutex::new(Vec::new()),
        fail: true,
    });
    let mut request = request();
    request.command = "/bin/sh".into();
    request.args = vec!["-c".into(), "printf 'first\\n'".into()];
    let error = io_test_timeout(runtime.run_streaming(request, sink))
        .await
        .unwrap_err();
    assert!(matches!(error, MobileLinuxError::Io(detail) if detail.contains("typed sink failure")));
    assert_eq!(
        runtime.list_tasks().await.unwrap()[0].status,
        MobileLinuxTaskStatus::Failed
    );
}

async fn close_blocked_raw_writer(shutdown: bool) {
    let (_temp, runtime) = runtime();
    let handle = runtime
        .open_raw_stdio(raw_request("trap '' TERM; printf ready; sleep 30"))
        .await
        .expect("open raw");
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    let pid = control.task.pid.load(Ordering::Acquire) as u32;
    io_test_timeout(async {
        loop {
            if !runtime
                .read_raw_stdio(&handle, 32)
                .await
                .unwrap()
                .stdout
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let write_runtime = runtime.clone();
    let write_handle = handle.clone();
    let writer = tokio::spawn(async move {
        write_runtime
            .write_raw_stdio(&write_handle, vec![42; 2 * 1024 * 1024])
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !writer.is_finished(),
        "test must exercise pipe backpressure"
    );
    if shutdown {
        io_test_timeout(runtime.shutdown())
            .await
            .expect("shutdown blocked session");
    } else {
        io_test_timeout(runtime.close_raw_stdio(&handle))
            .await
            .expect("close blocked session");
    }
    assert!(io_test_timeout(writer).await.unwrap().is_err());
    assert!(control.worker.lock().unwrap().is_none());
    assert!(control.buffers.lock().unwrap().closed);
    assert!(
        kill(Pid::from_raw(pid as i32), None).is_err(),
        "child must be reaped"
    );
}

#[tokio::test]
async fn raw_close_cancels_blocked_writer_and_reaps_child() {
    close_blocked_raw_writer(false).await;
}

#[tokio::test]
async fn shutdown_cancels_blocked_raw_writer_and_reaps_child() {
    close_blocked_raw_writer(true).await;
}

#[tokio::test]
async fn raw_exit_preserves_both_binary_tails_before_closed() {
    let (temp, runtime) = runtime();
    let input: Vec<u8> = (0..(96 * 1024)).map(|index| (index % 256) as u8).collect();
    let source = temp.path().join("binary-tail");
    fs::write(&source, &input).unwrap();
    let mut request = raw_request("cat \"$1\"; cat \"$1\" >&2");
    request
        .args
        .extend(["tail-test".into(), source.to_string_lossy().into_owned()]);
    let handle = runtime.open_raw_stdio(request).await.unwrap();
    let pid = runtime.state.raw_stdio.lock().unwrap()[&handle.id]
        .task
        .pid
        .load(Ordering::Acquire) as u32;
    let (stdout, stderr) = io_test_timeout(async {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            let result = runtime.read_raw_stdio(&handle, 317).await.unwrap();
            stdout.extend(result.stdout);
            stderr.extend(result.stderr);
            if result.closed {
                assert_eq!(result.exit_code, Some(0));
                break (stdout, stderr);
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(stdout, input);
    assert_eq!(stderr, input);
    assert!(
        kill(Pid::from_raw(pid as i32), None).is_err(),
        "exit must reap without an explicit close"
    );
    io_test_timeout(runtime.close_raw_stdio(&handle))
        .await
        .expect("close reaped child");
}

#[tokio::test]
async fn raw_stop_collects_both_terminal_streams_without_claiming_tree_exit() {
    let (_temp, runtime) = runtime();
    let handle = runtime
        .open_raw_stdio(raw_request("printf abcdef; printf ghijkl >&2; exit 7"))
        .await
        .unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    io_test_timeout(async {
        while !control.buffers.lock().unwrap().closed {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let limited = io_test_timeout(runtime.stop_raw_stdio(&handle, 3))
        .await
        .unwrap();
    assert_eq!(limited.session_id, handle.id);
    assert_eq!(limited.stdout, b"abc");
    assert_eq!(limited.stderr, b"ghi");
    assert!(limited.stdout_truncated && limited.stderr_truncated);
    assert!(limited.stdout_eof && limited.stderr_eof);
    assert_eq!(limited.exit_code, Some(7));
    assert_eq!(limited.termination_requested, Some(false));
    assert!(matches!(limited.cleanup, RawStdioTreeStatus::Unverified(_)));
    assert!(limited.failure.is_none());
    let all = runtime.stop_raw_stdio(&handle, 64).await.unwrap();
    assert_eq!(all.stdout, b"abcdef");
    assert_eq!(all.stderr, b"ghijkl");
    assert!(!all.stdout_truncated && !all.stderr_truncated);
    assert!(runtime.close_raw_stdio(&handle).await.is_err());
    assert!(runtime
        .state
        .raw_stdio
        .lock()
        .unwrap()
        .contains_key(&handle.id));
}

#[tokio::test]
async fn raw_stop_after_real_deadline_keeps_output_from_termination() {
    let (_temp, runtime) = runtime();
    let handle = runtime.open_raw_stdio(raw_request(
        "trap 'printf late; printf lateerr >&2; exit 42' TERM; printf ready; printf err >&2; while :; do :; done",
    )).await.unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    io_test_timeout(async {
        while stdout.len() < 5 || stderr.len() < 3 {
            let result = runtime.read_raw_stdio(&handle, 64).await.unwrap();
            stdout.extend(result.stdout);
            stderr.extend(result.stderr);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), std::future::pending::<()>())
            .await
            .is_err()
    );
    let stopped = io_test_timeout(runtime.stop_raw_stdio(&handle, 64))
        .await
        .unwrap();
    stdout.extend(&stopped.stdout);
    stderr.extend(&stopped.stderr);
    assert_eq!(stdout, b"readylate");
    assert_eq!(stderr, b"errlateerr");
    assert_eq!(stopped.termination_requested, Some(true));
    assert!(stopped.stdout_eof && stopped.stderr_eof);
    assert_eq!(stopped.exit_code, Some(42));
    assert!(matches!(stopped.cleanup, RawStdioTreeStatus::Unverified(_)));
    assert!(stopped.failure.is_none());
}

#[tokio::test]
async fn raw_stop_rejects_unknown_handle_and_survives_caller_drop() {
    let (_temp, runtime) = runtime();
    let missing = RawStdioSessionHandle {
        id: "missing".into(),
        enforcement: LinuxEnforcementReceipt::default(),
    };
    assert!(matches!(
        runtime.stop_raw_stdio(&missing, 64).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    let handle = runtime
        .open_raw_stdio(raw_request("printf captured; sleep 30"))
        .await
        .unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    io_test_timeout(async {
        while control.buffers.lock().unwrap().stdout.len() < 8 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    let gate = control.stop_gate.lock().await;
    let mut operation = Box::pin(runtime.stop_raw_stdio(&handle, 64));
    let pending =
        std::future::poll_fn(
            |cx| match std::future::Future::poll(operation.as_mut(), cx) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            },
        )
        .await;
    assert!(pending.is_none());
    drop(operation);
    drop(gate);
    io_test_timeout(async {
        while control.stop_result.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    let stopped = runtime.stop_raw_stdio(&handle, 64).await.unwrap();
    assert!(stopped.stdout.starts_with(b"captured"));
    assert_eq!(stopped.termination_requested, Some(true));
    assert_eq!(
        stopped.exit_code, None,
        "a signal sentinel is not an observed exit code"
    );
    assert!(matches!(stopped.cleanup, RawStdioTreeStatus::Unverified(_)));
}

#[test]
fn raw_bounded_reads_alternate_between_both_nonempty_streams() {
    let mut buffers = RawStdioBuffers::default();
    buffers.stdout.extend(b"aaaa".iter().copied());
    buffers.stderr.extend(b"bbbb".iter().copied());
    let reads: Vec<_> = (0..8)
        .map(|_| AndroidProotRuntime::drain_raw_stdio_fair(&mut buffers, 1))
        .collect();
    for (index, (stdout, stderr)) in reads.iter().enumerate() {
        if index % 2 == 0 {
            assert_eq!(stdout.as_slice(), b"a");
            assert!(stderr.is_empty());
        } else {
            assert!(stdout.is_empty());
            assert_eq!(stderr.as_slice(), b"b");
        }
    }
}

#[tokio::test]
async fn duplicate_raw_stops_share_one_owner_and_leave_other_session_stoppable() {
    let (_temp, runtime) = runtime();
    let first = runtime
        .open_raw_stdio(raw_request("printf first; while :; do :; done"))
        .await
        .unwrap();
    let second = runtime
        .open_raw_stdio(raw_request("printf second; while :; do :; done"))
        .await
        .unwrap();
    let first_control = runtime.state.raw_stdio.lock().unwrap()[&first.id].clone();
    let second_control = runtime.state.raw_stdio.lock().unwrap()[&second.id].clone();
    io_test_timeout(async {
        while first_control.buffers.lock().unwrap().stdout.len() < 5
            || second_control.buffers.lock().unwrap().stdout.len() < 6
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let gate = first_control.stop_gate.lock().await;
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
    io_test_timeout(async {
        while started.load(Ordering::Acquire) != 40
            || first_control.stop_completion.lock().unwrap().is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let other = io_test_timeout(runtime.stop_raw_stdio(&second, 64))
        .await
        .unwrap();
    assert_eq!(other.stdout, b"second");
    drop(gate);
    for waiter in waiters {
        assert_eq!(
            io_test_timeout(waiter).await.unwrap().unwrap().stdout,
            b"first"
        );
    }
}

#[tokio::test]
async fn raw_stop_retains_partial_output_when_worker_fails() {
    let (_temp, runtime) = runtime();
    let handle = runtime
        .open_raw_stdio(raw_request("printf captured; while :; do :; done"))
        .await
        .unwrap();
    let control = runtime.state.raw_stdio.lock().unwrap()[&handle.id].clone();
    io_test_timeout(async {
        while control.buffers.lock().unwrap().stdout.len() < 8 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    control.worker.lock().unwrap().as_ref().unwrap().abort();
    io_test_timeout(async {
        while !control
            .worker
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .is_finished()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stopped = io_test_timeout(runtime.stop_raw_stdio(&handle, 64))
        .await
        .unwrap();
    assert!(stopped.stdout.starts_with(b"captured"));
    assert_eq!(stopped.exit_code, None);
    assert_eq!(stopped.termination_requested, Some(false));
    assert!(!stopped.stdout_eof && !stopped.stderr_eof);
    assert!(
        matches!(stopped.failure, Some(MobileLinuxError::Io(ref detail)) if detail.contains("owner failed"))
    );
    assert!(matches!(stopped.cleanup, RawStdioTreeStatus::Unverified(_)));
}

#[tokio::test]
async fn raw_stop_rejects_a_handle_from_another_runtime_generation() {
    let (_first_temp, first) = runtime();
    let (_second_temp, second) = runtime();
    let first_handle = first.open_raw_stdio(raw_request("sleep 30")).await.unwrap();
    let second_handle = second
        .open_raw_stdio(raw_request("sleep 30"))
        .await
        .unwrap();
    assert_ne!(first_handle.id, second_handle.id);
    assert!(matches!(
        second.stop_raw_stdio(&first_handle, 64).await,
        Err(MobileLinuxError::InvalidRequest(_))
    ));
    let second_control = second.state.raw_stdio.lock().unwrap()[&second_handle.id].clone();
    assert!(!second_control.task.cancel_requested.load(Ordering::Acquire));
    io_test_timeout(first.close_raw_stdio(&first_handle))
        .await
        .unwrap();
    io_test_timeout(second.close_raw_stdio(&second_handle))
        .await
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn raw_memory_watchdog_enforces_the_advertised_limit() {
    let (_temp, runtime) = runtime();
    let mut request = raw_request("sleep 30");
    request.resource_limits.max_memory_mb = Some(1);
    let handle = runtime
        .open_raw_stdio(request)
        .await
        .expect("open with watchdog");
    assert!(handle.enforcement.memory_limit_enforced);
    io_test_timeout(async {
        loop {
            match runtime.read_raw_stdio(&handle, 4096).await {
                Err(MobileLinuxError::ResourceLimitExceeded(message)) => {
                    assert!(message.contains("resident-memory limit"));
                    break;
                }
                Ok(result) => assert!(!result.closed, "limited process must fail"),
                Err(error) => panic!("unexpected raw read error: {error}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(matches!(
        runtime.close_raw_stdio(&handle).await,
        Err(MobileLinuxError::ResourceLimitExceeded(_))
    ));
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[tokio::test]
async fn raw_memory_limit_without_rss_support_never_returns_an_enforced_receipt() {
    let (_temp, runtime) = runtime();
    let mut request = raw_request("sleep 30");
    request.resource_limits.max_memory_mb = Some(1);
    assert!(matches!(
        runtime.open_raw_stdio(request).await,
        Err(MobileLinuxError::ResourceLimitExceeded(_))
    ));
}

fn request_mount_host(temp: &TempDir) -> PathBuf {
    let path = temp.path().join("sandbox").join("extra");
    fs::create_dir_all(&path).expect("request mount host");
    path
}

#[test]
fn memory_watchdog_reports_trigger_sample_peak_and_limit() {
    assert_eq!(MEMORY_POLL_INTERVAL, Duration::from_millis(250));
    let mut watchdog = MemoryWatchdog::new(10 * 1024 * 1024);
    assert!(watchdog.observe(4 * 1024 * 1024).is_none());
    assert!(watchdog.observe(9 * 1024 * 1024).is_none());
    assert_eq!(watchdog.peak_rss, 9 * 1024 * 1024);

    let exceeded = watchdog
        .observe(11 * 1024 * 1024)
        .expect("triggering sample exceeds the limit");
    assert_eq!(exceeded.observed_rss, 11 * 1024 * 1024);
    assert_eq!(exceeded.peak_rss, 11 * 1024 * 1024);
    assert_eq!(exceeded.limit, 10 * 1024 * 1024);
    let detail = exceeded.detail();
    assert!(detail.starts_with("resource_limit_exceeded:"));
    assert!(detail.contains("observed_rss_bytes=11534336"));
    assert!(detail.contains("peak_rss_bytes=11534336"));
    assert!(detail.contains("limit_bytes=10485760"));
    let error = MobileLinuxError::ResourceLimitExceeded(exceeded.summary()).to_string();
    assert_eq!(error.matches("resource_limit_exceeded:").count(), 1);
    assert!(error.contains("observed_rss_bytes=11534336"));
    assert!(error.contains("peak_rss_bytes=11534336"));
    assert!(error.contains("limit_bytes=10485760"));
}

#[test]
fn every_positive_max_memory_mb_value_is_supported() {
    let mut request = request();
    for megabytes in [1_u32, 17, u32::MAX] {
        request.resource_limits.max_memory_mb = Some(megabytes);
        assert_eq!(
            requested_memory_limit_bytes(&request).expect("positive memory limit"),
            Some(u64::from(megabytes) * 1024 * 1024),
        );
    }
}

#[tokio::test]
async fn missing_payload_fails_closed_without_legacy_fallback() {
    let temp = tempfile::tempdir().expect("temp");
    let runtime = AndroidProotRuntime::new(AndroidProotRuntimeConfig {
        native_library_dir: None,
        brand_profile: mobile_linux_api::BrandRuntimeProfile::default(),
        managed_root: temp.path().join("missing"),
        app_sandbox_root: temp.path().join("sandbox"),
        abi: "x86_64".to_string(),
        rootfs_version: "test".to_string(),
        archive_sha256: None,
    });
    let capability = runtime.probe_capability().await;
    assert!(!capability.available);
    assert_eq!(capability.backend, SandboxBackend::AndroidProot);
    assert!(matches!(
        runtime.run(request()).await,
        Err(MobileLinuxError::Unavailable(_))
    ));
}

#[tokio::test]
async fn mount_validation_rejects_managed_root_and_traversal() {
    let (_temp, runtime) = runtime();
    let result = runtime
        .configure_mounts(vec![MountSpec {
            host_path: runtime.state.config.managed_root.clone(),
            guest_path: "/home/lingxi/.lingxi/../root".to_string(),
            read_only: false,
            purpose: MountPurpose::Workspace,
        }])
        .await;
    assert!(matches!(result, Err(MobileLinuxError::InvalidRequest(_))));
}

#[test]
fn merged_execution_mounts_keep_configured_binds() {
    let (temp, runtime) = runtime();
    let workspace_host = temp.path().join("workspace");
    let build_host = request_mount_host(&temp);
    fs::create_dir_all(&workspace_host).expect("workspace host");
    runtime
        .state
        .mounts
        .write()
        .expect("mounts rwlock")
        .push(MountSpec {
            host_path: workspace_host,
            guest_path: "/home/lingxi/.lingxi/default".to_string(),
            read_only: false,
            purpose: MountPurpose::Workspace,
        });
    let mounts = runtime
        .execution_mounts(
            &[MountSpec {
                host_path: build_host,
                guest_path: "/home/lingxi/.lingxi/extra".to_string(),
                read_only: false,
                purpose: MountPurpose::External,
            }],
            ForegroundMountMode::Merged,
        )
        .expect("merged mounts");
    assert_eq!(mounts.len(), 4);
    assert!(mounts
        .iter()
        .any(|mount| mount.guest_path == "/home/lingxi/.lingxi/default"));
    assert!(mounts.iter().any(|mount| {
        mount.guest_path == "/home/lingxi/.lingxi/extra"
            && matches!(mount.purpose, MountPurpose::External)
    }));
}

#[test]
fn raw_stdio_read_only_mounts_use_isolated_snapshots() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("workspace");
    let snapshot = temp.path().join("snapshots/raw-1");
    fs::create_dir_all(source.join("src")).expect("source");
    fs::create_dir_all(source.join("node_modules/react")).expect("node_modules");
    fs::write(
        source.join("src/app.jsx"),
        b"// @ts-check\nconst value = 1;\n",
    )
    .expect("source file");
    fs::write(source.join("node_modules/react/package.json"), b"{}").expect("dependency file");
    let (mounts, roots) = snapshot_read_only_mounts(
        vec![MountSpec {
            host_path: source.clone(),
            guest_path: "/home/lingxi/.lingxi/lingxi-lsp-test".to_string(),
            read_only: true,
            purpose: MountPurpose::External,
        }],
        &snapshot,
        &AtomicBool::new(false),
    )
    .expect("snapshot mount");

    assert!(!mounts[0].read_only);
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[1].host_path, source.join("node_modules"));
    assert_eq!(
        mounts[1].guest_path,
        "/home/lingxi/.lingxi/lingxi-lsp-test/node_modules"
    );
    assert_eq!(roots, vec![snapshot.clone()]);
    fs::write(mounts[0].host_path.join("src/app.jsx"), b"changed in guest")
        .expect("mutate snapshot");
    assert_eq!(
        fs::read(source.join("src/app.jsx")).expect("read source"),
        b"// @ts-check\nconst value = 1;\n"
    );
}

#[tokio::test]
async fn event_reads_are_ordered_and_exclusive() {
    let (_temp, runtime) = runtime();
    runtime.emit(
        None,
        MobileLinuxEventKind::RuntimeError { detail: "a".into() },
    );
    runtime.emit(
        None,
        MobileLinuxEventKind::RuntimeError { detail: "b".into() },
    );
    let first = runtime.read_events(None, 1).await.expect("events");
    let rest = runtime
        .read_events(Some(first[0].sequence), 10)
        .await
        .expect("events");
    assert_eq!(first.len(), 1);
    assert_eq!(rest.len(), 1);
}

#[tokio::test]
async fn run_keeps_stdout_and_stderr_separate_and_emits_one_terminal_state() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.command = "/bin/sh".to_string();
    request.args = vec![
        "-c".to_string(),
        "printf out; printf err >&2; exit 7".to_string(),
    ];
    let result = runtime.run(request).await.expect("run");
    assert_eq!(result.stdout, "out");
    assert_eq!(result.stderr, "err");
    assert_eq!(result.exit_code, 7);
    assert_eq!(result.enforcement, LinuxEnforcementReceipt::default());
    let tasks = runtime.list_tasks().await.expect("tasks");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].status, MobileLinuxTaskStatus::Failed);
    let terminal_events = runtime
        .read_events(None, 100)
        .await
        .expect("events")
        .into_iter()
        .filter(|event| {
            matches!(
                event.kind,
                MobileLinuxEventKind::TaskStatusChanged {
                    status: MobileLinuxTaskStatus::Completed
                        | MobileLinuxTaskStatus::Failed
                        | MobileLinuxTaskStatus::Cancelled
                        | MobileLinuxTaskStatus::TimedOut,
                    ..
                }
            )
        })
        .count();
    assert_eq!(terminal_events, 1);
}

#[tokio::test]
async fn disabled_network_fails_before_guest_spawn_without_policy_launcher() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.network = NetworkPolicy::Disabled;
    let error = runtime
        .run(request)
        .await
        .expect_err("launcher is required");
    assert!(matches!(
        error,
        MobileLinuxError::NetworkPolicyUnavailable(_)
    ));
    let tasks = runtime.list_tasks().await.expect("tasks");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].status, MobileLinuxTaskStatus::Failed);
}

#[tokio::test]
async fn loopback_network_fails_before_guest_spawn_without_policy_launcher() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.network = NetworkPolicy::LoopbackOnly;
    let error = runtime
        .run(request)
        .await
        .expect_err("launcher and PRoot extension are required");
    assert!(matches!(
        error,
        MobileLinuxError::NetworkPolicyUnavailable(_)
    ));
    let tasks = runtime.list_tasks().await.expect("tasks");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].status, MobileLinuxTaskStatus::Failed);
}

#[test]
fn loopback_only_is_admitted_for_sockaddr_aware_proot_enforcement() {
    let mut request = request();
    request.network = NetworkPolicy::LoopbackOnly;
    validate_request(&request, &mobile_linux_api::BrandRuntimeProfile::default())
        .expect("LoopbackOnly is supported");
    assert_eq!(
        enforced_network_policy_name(request.network),
        Some("loopback_only")
    );
}

#[tokio::test]
async fn execution_rejects_missing_or_empty_cwd_before_creating_a_task() {
    let (_temp, runtime) = runtime();
    for cwd in [None, Some(String::new())] {
        let command = LinuxCommandRequest {
            cwd: cwd.clone(),
            ..request()
        };
        assert!(matches!(
            runtime.run(command.clone()).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        assert!(matches!(
            runtime.spawn_background(command).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        let pty = mobile_linux_api::PtyOpenRequest {
            command: "/bin/sh".into(),
            args: vec![],
            cwd: cwd.clone(),
            env: BTreeMap::new(),
            size: mobile_linux_api::PtySize { cols: 80, rows: 24 },
            mounts: vec![],
        };
        assert!(matches!(
            runtime.open_pty(pty).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
        let mut raw = raw_request("true");
        raw.cwd = cwd;
        assert!(matches!(
            runtime.open_raw_stdio(raw).await,
            Err(MobileLinuxError::InvalidRequest(_))
        ));
    }
    assert!(runtime.list_tasks().await.unwrap().is_empty());
}

#[test]
fn ordinary_requests_reject_build_state_env_overrides() {
    let mut request = request();
    request
        .env
        .insert("HOME".into(), "/home/lingxi/.lingxi/extra/home".into());
    let error = validate_request(&request, &mobile_linux_api::BrandRuntimeProfile::default())
        .expect_err("ordinary requests must reject HOME");
    assert!(error
        .to_string()
        .contains("host-reserved environment variable"));
}

#[tokio::test]
async fn timeout_reaps_group_and_next_command_runs() {
    let (_temp, runtime) = runtime();
    let mut slow = request();
    slow.command = "/bin/sh".to_string();
    slow.args = vec!["-c".to_string(), "sleep 30".to_string()];
    slow.timeout_ms = Some(50);
    let timed_out = runtime.run(slow).await.expect("timeout result");
    assert!(timed_out.timed_out);

    let mut next = request();
    next.command = "/bin/sh".to_string();
    next.args = vec!["-c".to_string(), "printf ready".to_string()];
    let next = runtime.run(next).await.expect("next run");
    assert_eq!(next.stdout, "ready");
    assert_eq!(next.exit_code, 0);
}

#[tokio::test]
async fn background_kill_is_cancelled_and_idempotent() {
    let (_temp, runtime) = runtime();
    let mut request = request();
    request.command = "/bin/sh".to_string();
    request.args = vec!["-c".to_string(), "sleep 30".to_string()];
    let handle = runtime.spawn_background(request).await.expect("background");
    runtime.kill(&handle).await.expect("kill");
    runtime.kill(&handle).await.expect("idempotent kill");
    let task = runtime
        .task_status(&handle.id)
        .await
        .expect("status")
        .expect("task");
    assert_eq!(task.status, MobileLinuxTaskStatus::Cancelled);
}

#[test]
fn terminal_transition_is_emitted_once() {
    let (_temp, runtime) = runtime();
    let (id, task) = runtime.create_task("task", "true".into(), MobileLinuxTaskStatus::Running);
    runtime.finish_task(&id, &task, MobileLinuxTaskStatus::Completed, Some(0), None);
    runtime.finish_task(&id, &task, MobileLinuxTaskStatus::Cancelled, None, None);
    let terminal = runtime
        .state
        .events
        .lock()
        .expect("events")
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                MobileLinuxEventKind::TaskStatusChanged {
                    status: MobileLinuxTaskStatus::Completed
                        | MobileLinuxTaskStatus::Failed
                        | MobileLinuxTaskStatus::Cancelled
                        | MobileLinuxTaskStatus::TimedOut,
                    ..
                }
            )
        })
        .count();
    assert_eq!(terminal, 1);
}

#[test]
fn normal_and_pty_launches_use_the_same_nonroot_identity_and_explicit_cwd() {
    let (_temp, runtime) = runtime();
    let request = LinuxCommandRequest {
        cwd: Some("/home/lingxi/.lingxi-workspaces/code".into()),
        ..request()
    };
    let command = runtime
        .build_command(
            &request,
            request.cwd.as_deref(),
            &BTreeMap::new(),
            &[],
            None,
        )
        .unwrap();
    let args: Vec<_> = command
        .as_std()
        .get_args()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(&args[..2], ["-i", "1000:1000"]);
    assert!(args
        .windows(2)
        .any(|pair| pair == ["-w", "/home/lingxi/.lingxi-workspaces/code"]));
    let (_, pty_args, env) = runtime
        .build_pty_invocation(
            "/bin/sh",
            &[],
            Some("/home/lingxi/.lingxi-workspaces/chat"),
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
    assert_eq!(&pty_args[..2], ["-i", "1000:1000"]);
    assert!(pty_args
        .windows(2)
        .any(|pair| pair == ["-w", "/home/lingxi/.lingxi-workspaces/chat"]));
    assert_eq!(env.get("HOME").unwrap(), "/home/lingxi");
    assert_eq!(env.get("USER").unwrap(), "lingxi");
}

#[test]
fn second_brand_profile_controls_runtime_mounts_environment_and_guest_mapping() {
    let profile = mobile_linux_api::BrandRuntimeProfile::new("atlas", "atlas_guest", ".atlas");
    let (_temp, runtime) = runtime_for_profile(profile.clone());
    let home = profile.persistent_home_host_path(&runtime.state.config.managed_root);
    let projects = home.join(".atlas-workspaces/projects");
    runtime.prepare_execution().unwrap();
    assert!(projects.is_dir());
    assert!(home.join(".atlas").is_dir());
    assert!(!home.join(".atlas/projects").exists());
    fs::create_dir_all(projects.join("app/src")).unwrap();
    let workspace = MountSpec {
        host_path: projects.clone(),
        guest_path: mobile_linux_api::guest_paths::projects_root_for_profile(&profile),
        read_only: false,
        purpose: MountPurpose::Workspace,
    };
    validate_mount(&workspace, &runtime.state.config.managed_root, &profile)
        .expect("profile-backed projects mount is accepted");
    let mut mounts = runtime.home_mounts();
    mounts.push(workspace);
    assert_eq!(
        mobile_linux_api::map_guest_path_to_host(
            "/home/atlas_guest/.atlas-workspaces/projects/app/src/main.rs",
            &mounts,
        ),
        Some(projects.join("app/src/main.rs"))
    );

    let request = LinuxCommandRequest {
        cwd: Some("/home/atlas_guest/.atlas-workspaces/code".into()),
        ..request()
    };
    let command = runtime
        .build_command(
            &request,
            request.cwd.as_deref(),
            &BTreeMap::new(),
            &[],
            None,
        )
        .unwrap();
    let args = command
        .as_std()
        .get_args()
        .map(|value| value.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(args
        .windows(2)
        .any(|pair| pair == ["-w", "/home/atlas_guest/.atlas-workspaces/code"]));
    let (_, pty_args, env) = runtime
        .build_pty_invocation(
            "/bin/sh",
            &[],
            Some("/home/atlas_guest/.atlas-workspaces/chat"),
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
    assert!(pty_args
        .windows(2)
        .any(|pair| pair == ["-w", "/home/atlas_guest/.atlas-workspaces/chat"]));
    assert_eq!(
        env.get("HOME").map(String::as_str),
        Some("/home/atlas_guest")
    );
    assert_eq!(env.get("USER").map(String::as_str), Some("atlas_guest"));
}

#[test]
fn command_and_pty_owner_identity_cannot_be_overridden_by_guest_env() {
    let (_temp, runtime) = runtime();
    let env = BTreeMap::from([("LINGXI_RUNTIME_OWNER_PID".to_string(), "1".to_string())]);
    let request = request();
    let command = runtime
        .build_command(&request, request.cwd.as_deref(), &env, &[], None)
        .unwrap();
    let owner = command
        .as_std()
        .get_envs()
        .find(|(name, _)| *name == "LINGXI_RUNTIME_OWNER_PID")
        .unwrap()
        .1
        .unwrap();
    assert_eq!(owner, std::process::id().to_string().as_str());
    let (_, _, child_env) = runtime
        .build_pty_invocation("/bin/sh", &[], Some("/root"), &env, &[])
        .unwrap();
    assert_eq!(
        child_env["LINGXI_RUNTIME_OWNER_PID"],
        std::process::id().to_string()
    );
}
