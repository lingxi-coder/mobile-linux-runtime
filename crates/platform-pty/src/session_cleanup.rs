//! Interactive job control creates groups outside the shell's own group.
//! Use kernel session membership even after a job has been reparented.

use crate::process::{ChildTerminator, ProcessSignal};
use crate::process_group::process_session_id;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
fn process_ids() -> io::Result<Vec<i32>> {
    // proc_listallpids takes bytes but returns a count of pid_t entries.
    let mut pids = vec![0_i32; 4096];
    loop {
        let bytes = i32::try_from(std::mem::size_of_val(pids.as_slice()))
            .map_err(|_| io::Error::other("process list too large"))?;
        // SAFETY: the buffer is writable and its exact byte length is supplied.
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count < pids.len() {
            pids.truncate(count);
            return Ok(pids);
        }
        // Darwin PIDs are limited to fewer than 2^17 values.
        if pids.len() >= 131_072 {
            return Err(io::Error::other("incomplete process list"));
        }
        pids.resize(pids.len() * 2, 0);
    }
}

#[cfg(target_os = "linux")]
fn process_ids() -> io::Result<Vec<i32>> {
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        if let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

type Child = Box<dyn portable_pty::Child + Send + Sync>;

/// The waiter and the controller share the only authority to reap the
/// session leader. Keeping it waitable reserves its PID even after exit.
pub(crate) struct Session {
    sid: u32,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    closed: bool,
    exited: Option<Child>,
}

impl State {
    fn finish(&mut self) -> io::Result<()> {
        // Invalidate signaling authority *before* releasing the PID.
        self.closed = true;
        if let Some(mut child) = self.exited.take() {
            child.wait()?;
        }
        Ok(())
    }
}

impl Drop for State {
    fn drop(&mut self) {
        // Even an unrecoverable cleanup error must not leave a zombie.
        let _ = self.finish();
    }
}

impl Session {
    pub(crate) fn new(sid: u32) -> Self {
        Self {
            sid,
            state: Mutex::new(State::default()),
        }
    }

    pub(crate) fn wait_and_publish(&self, mut child: Child, publish: impl FnOnce(i32)) {
        let status = observe_exit(self.sid, true);
        let Ok(Some(code)) = status else {
            // Never use an unverified numeric identifier after losing the child.
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .closed = true;
            publish(child.wait().map_or(-1, |status| status.exit_code() as i32));
            return;
        };
        // Keep the child waitable until observers can see the exit. A
        // concurrent close can mark the session closed, but cannot reap
        // between waitid and publication. Wake observers outside the lock.
        publish(code);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.exited = Some(child);
        // Preserve shell exit semantics for jobs such as nohup. If any
        // survive, keep the SID reserved until the broker closes the PTY.
        if state.closed {
            let _ = state.finish();
        }
    }

    /// After publishing a natural exit we may still own live jobs. Keep
    /// the leader waitable while needed, but reap it even if the UI never
    /// issues close after the last job disappears. No worker owns the handle.
    pub(crate) fn reap_when_idle(self: &Arc<Self>) {
        let mut empty = false;
        loop {
            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.closed || Arc::strong_count(self) == 1 {
                    return;
                }
                let clear = matches!(visit_jobs(self.sid, false), Ok(false));
                if clear && empty {
                    let _ = state.finish();
                    return;
                }
                empty = clear;
            }
            std::thread::sleep(Duration::from_millis(if empty { 5 } else { 250 }));
        }
    }

    fn send(&self, signal: ProcessSignal) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("PTY owner poisoned"))?;
        if state.closed {
            return Ok(());
        }
        let sid = self.sid;
        if sid <= 1 || process_session_id(std::process::id())?.is_none_or(|own| own == sid) {
            return Err(io::Error::other("unsafe PTY session identifier"));
        }
        // WNOWAIT verifies that the unreaped child is still ours. Darwin
        // may stop reporting its session just before exit becomes observable.
        if observe_exit(sid, false)?.is_none() {
            match process_session_id(sid)? {
                Some(current) if current == sid => match signal {
                    ProcessSignal::Interrupt => {
                        return crate::process_group::interrupt_process_group(sid)
                    }
                    ProcessSignal::Terminate => {
                        return crate::process_group::terminate_process_group(sid).map(|_| ())
                    }
                    ProcessSignal::Kill => {
                        // The leader is a direct, unreaped child, so its PID is
                        // reserved. Never use killpg on a dead group; enumerate
                        // every remaining job through an identity-bound handle.
                        // SAFETY: the positive child PID cannot be reaped under this lock.
                        if unsafe { libc::kill(sid as i32, libc::SIGKILL) } == -1 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() != Some(libc::ESRCH)
                                && process_session_id(sid)?.is_some()
                            {
                                return Err(err);
                            }
                        }
                    }
                },
                Some(_) => return Err(io::Error::other("unowned PTY session")),
                None => {}
            }
        }
        if signal != ProcessSignal::Kill {
            return Ok(());
        }
        // An already-forking job can publish another process outside the
        // first snapshot. Do not report success until the leader has stopped
        // and two subsequent snapshots agree. Errors leave the anchor intact.
        let deadline = Instant::now() + Duration::from_millis(750);
        let mut empty = false;
        loop {
            let stopped = observe_exit(sid, false)?.is_some();
            let sweep = visit_jobs(sid, true);
            let clear = stopped && matches!(sweep, Ok(false));
            if clear && empty {
                return state.finish();
            }
            if Instant::now() >= deadline {
                sweep?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PTY jobs still active",
                ));
            }
            empty = clear;
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl ChildTerminator for Arc<Session> {
    fn signal(&mut self, signal: ProcessSignal) -> io::Result<()> {
        self.send(signal)
    }

    fn kill(&mut self) -> io::Result<()> {
        self.send(ProcessSignal::Kill)
    }

    fn terminate_session(&mut self) -> io::Result<()> {
        self.kill()
    }
}

fn observe_exit(sid: u32, blocking: bool) -> io::Result<Option<i32>> {
    loop {
        // SAFETY: waitid writes to a valid siginfo. WNOWAIT leaves reaping
        // solely to the owner under its mutex. WNOHANG leaves si_pid zero.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOWAIT | if blocking { 0 } else { libc::WNOHANG };
        if unsafe { libc::waitid(libc::P_PID, sid, &mut info, flags) } == 0 {
            // SAFETY: only child events are requested.
            let pid = unsafe { info.si_pid() };
            if pid == 0 && !blocking {
                return Ok(None);
            }
            if pid as u32 != sid {
                return Err(io::Error::other("unexpected PTY wait result"));
            }
            // Match portable-pty's exit code for a signaled child.
            return Ok(Some(if info.si_code == libc::CLD_EXITED {
                // SAFETY: CLD_EXITED supplies a valid child status.
                unsafe { info.si_status() }
            } else {
                1
            }));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn visit_jobs(sid: u32, terminate: bool) -> io::Result<bool> {
    let mut found = false;
    let mut failure = None;
    for pid in process_ids()? {
        if pid <= 1 || pid as u32 == sid {
            continue;
        }
        match process_session_id(pid as u32) {
            Ok(Some(session)) if session == sid => {}
            Ok(_) => continue,
            Err(error) => {
                failure = Some(error);
                continue;
            }
        }
        match visit_job(pid, sid, terminate) {
            Ok(true) => found = true,
            Ok(false) => {}
            Err(error) => failure = Some(error),
        }
    }
    failure.map_or(Ok(found), Err)
}

#[cfg(target_os = "macos")]
mod darwin {
    type Port = libc::mach_port_t;
    pub(super) type Token = [u32; 8];
    extern "C" {
        fn task_name_for_pid(task: Port, pid: i32, name: *mut Port) -> i32;
        fn mach_port_deallocate(task: Port, name: Port) -> i32;
        fn proc_signal_with_audittoken(token: *mut Token, signal: i32) -> i32;
    }

    #[allow(deprecated)]
    pub(super) fn token(pid: i32) -> Option<Token> {
        const TASK_AUDIT_TOKEN: u32 = 15;
        let mut token = [0u32; 8];
        let mut count = token.len() as u32;
        let mut port = 0;
        // SAFETY: use a task name right, not a task control port. task_info
        // takes a count of 32-bit words. Release the right on every path.
        unsafe {
            let task = libc::mach_task_self();
            if task_name_for_pid(task, pid, &mut port) != 0 {
                return None;
            }
            let result = libc::task_info(
                port,
                TASK_AUDIT_TOKEN,
                token.as_mut_ptr().cast(),
                &mut count,
            );
            mach_port_deallocate(task, port);
            (result == 0 && count == token.len() as u32).then_some(token)
        }
    }

    pub(super) fn kill(mut token: Token) -> std::io::Result<()> {
        // SAFETY: libproc takes an audit_token_t with the kernel-provided
        // PID version and returns the error number directly.
        match unsafe { proc_signal_with_audittoken(&mut token, libc::SIGKILL) } {
            0 | libc::ESRCH => Ok(()),
            code => Err(std::io::Error::from_raw_os_error(code)),
        }
    }
}

#[cfg(target_os = "macos")]
fn visit_job(pid: i32, sid: u32, terminate: bool) -> io::Result<bool> {
    if !terminate {
        return Ok(true);
    }
    let token = darwin::token(pid);
    if process_session_id(pid as u32)? != Some(sid) {
        return Ok(false);
    }
    let token = token.ok_or_else(|| io::Error::other("cannot verify PTY job identity"))?;
    darwin::kill(token)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn visit_job(pid: i32, sid: u32, terminate: bool) -> io::Result<bool> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: pidfd_open receives a positive pid and flags zero.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // SAFETY: pidfd_open returned a new descriptor owned by this scope.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if process_session_id(pid as u32)? != Some(sid) {
        return Ok(false);
    }
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid descriptor. An exited job can still be a zombie.
    if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if poll.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
        return Ok(false);
    }
    if terminate {
        // SAFETY: signal the pinned process, never the numeric PID.
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{spawn_session_pty_process, TerminalSize};
    use std::process::Command;

    // Test only children created here. Never manufacture a candidate PID
    // by picking an unrelated live process from the process table.
    #[test]
    fn a_non_child_cannot_be_used_as_a_leader() {
        assert!(Session::new(1).send(ProcessSignal::Kill).is_err());
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let sid = child.id();
        child.wait().unwrap();
        assert!(Session::new(sid).send(ProcessSignal::Kill).is_err());
    }

    #[test]
    fn close_before_waiter_still_publishes_before_reaping() {
        use std::os::unix::process::CommandExt as _;
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 37"]);
        // SAFETY: setsid is async-signal-safe and takes no arguments.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        let pid = child.id();
        let session = Session::new(pid);
        assert_eq!(observe_exit(pid, true).unwrap(), Some(37));
        session.send(ProcessSignal::Kill).unwrap();
        session.wait_and_publish(Box::new(child), |code| {
            assert_eq!(code, 37);
            assert_eq!(observe_exit(pid, false).unwrap(), Some(37));
        });
        assert_eq!(
            observe_exit(pid, false).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn a_candidate_outside_the_session_is_not_signaled() {
        let mut child = Command::new("/bin/sleep").arg("15").spawn().unwrap();
        let pid = child.id();
        let result = visit_job(pid as i32, pid, true);
        let survived = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        child.wait().unwrap();
        assert!(!result.unwrap());
        assert!(survived);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn stale_audit_token_cannot_signal_a_new_image_at_the_same_pid() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::Stdio;
        let mut child = Command::new("/bin/sh")
            .args(["-c", "echo ready; read go; exec /bin/sleep 15"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let pid = child.id() as i32;
        let old = darwin::token(pid).unwrap();
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let changed = loop {
            if darwin::token(pid).is_some_and(|token| token != old) {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let result = darwin::kill(old);
        std::thread::sleep(Duration::from_millis(30));
        let survived = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        child.wait().unwrap();
        assert!(changed);
        result.unwrap();
        assert!(survived, "an old token killed the replacement image");
    }

    async fn spawn(script: &str) -> crate::SpawnedProcess {
        spawn_session_pty_process(
            "/bin/sh",
            &["-c".to_owned(), script.to_owned()],
            std::env::temp_dir().as_path(),
            &std::collections::HashMap::new(),
            &None,
            TerminalSize::default(),
            &[],
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn concurrent_termination_and_drop_are_scoped_to_the_owned_session() {
        let other = spawn("exec /bin/sleep 20").await;
        let mut process = spawn("echo ready; exec /bin/sleep 20").await;
        assert!(process.stdout_rx.recv().await.is_some());
        let handle = Arc::new(process.session);
        let barrier = Arc::new(std::sync::Barrier::new(6));
        let mut callers = Vec::new();
        for index in 0..6 {
            let handle = handle.clone();
            let barrier = barrier.clone();
            callers.push(std::thread::spawn(move || {
                barrier.wait();
                if index == 0 {
                    handle.request_terminate();
                }
                handle.terminate_session().unwrap();
                // Returning success means no live leader, including when
                // another caller initiated closure.
                assert!(
                    observe_exit(handle.process_id().unwrap(), false).is_ok_and(|v| v.is_some())
                        || handle.has_exited()
                        || process_session_id(handle.process_id().unwrap())
                            .unwrap()
                            .is_none()
                );
            }));
        }
        for call in callers {
            call.join().unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), handle.wait())
            .await
            .unwrap();
        handle.terminate_session().unwrap();
        drop(handle);
        assert!(!other.session.has_exited());
        other.session.terminate_session().unwrap();
    }

    #[tokio::test]
    async fn exit_code_precedes_reaping_when_an_independent_job_survives() {
        let process =
            spawn("trap '' HUP; /bin/sleep 15 </dev/null >/dev/null 2>&1 & exit 37").await;
        let pid = process.session.process_id().unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), process.session.wait())
            .await
            .unwrap();
        assert_eq!(code, 37);
        // Wait beyond the two empty snapshots used for idle reaping.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(observe_exit(pid, false).unwrap(), Some(37));
        process.session.terminate_session().unwrap();
        assert_eq!(
            observe_exit(pid, false).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[tokio::test]
    async fn natural_exit_is_published_and_reaped_without_explicit_close() {
        let process = spawn("exit 37").await;
        let pid = process.session.process_id().unwrap();
        assert_eq!(process.session.wait().await, 37);
        tokio::time::timeout(Duration::from_secs(5), async {
            while observe_exit(pid, false).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            observe_exit(pid, false).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        process.session.terminate_session().unwrap();
    }
}
