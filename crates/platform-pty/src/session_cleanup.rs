//! Interactive job control creates groups outside the shell's own group.
//! Use kernel session membership even after a job has been reparented.

use crate::process_group::{kill_process_group, process_session_id};
use std::io;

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
    Ok(std::fs::read_dir("/proc")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect())
}

fn owns_session(sid: u32, own: Option<u32>, leader: Option<u32>, reaped: bool) -> bool {
    sid > 1
        && own.is_some_and(|id| id != sid)
        && leader.is_none_or(|current| !reaped && current == sid)
}

pub(super) fn terminate(sid: u32, reaped: bool) -> io::Result<()> {
    if !owns_session(
        sid,
        process_session_id(std::process::id())?,
        process_session_id(sid)?,
        reaped,
    ) {
        return Err(io::Error::other(
            "refusing to signal an unowned PTY session",
        ));
    }

    // Stop the shell before scanning. A failed scan must never prevent the
    // direct child from exiting. Never invoke a helper process to do either.
    kill_process_group(sid)?;
    let mut failure = None;
    for pid in process_ids()? {
        if pid <= 1 || pid as u32 == sid {
            continue;
        }
        // Check immediately before signaling rather than retaining a stale
        // list of targets across a fork/exec or await.
        if process_session_id(pid as u32).ok().flatten() != Some(sid) {
            continue;
        }
        // SAFETY: pid is positive and was just verified as a member of this PTY.
        if unsafe { libc::kill(pid, libc::SIGKILL) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                failure.get_or_insert(error);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_sweep_rejects_unsafe_and_recycled_leaders() {
        assert!(!owns_session(0, Some(12), None, false));
        assert!(!owns_session(1, Some(12), None, false));
        assert!(!owns_session(12, Some(12), Some(12), false));
        assert!(!owns_session(42, None, Some(42), false));
        assert!(!owns_session(42, Some(12), Some(33), false));
        assert!(!owns_session(42, Some(12), Some(42), true));
        assert!(owns_session(42, Some(12), None, true));
        assert!(owns_session(42, Some(12), Some(42), false));
    }

    #[test]
    fn native_snapshot_includes_current_process() {
        assert!(process_ids()
            .unwrap()
            .contains(&(std::process::id() as i32)));
    }
}
