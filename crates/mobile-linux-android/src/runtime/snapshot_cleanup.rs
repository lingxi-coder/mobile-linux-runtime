use mobile_linux_api::MobileLinuxError;
use std::fs;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use tokio::sync::oneshot;

/// A single, lazily started blocking owner drains all task-owned snapshot roots.
/// Its queue and worker outlive cancelled async callers and Tokio shutdown.
#[derive(Default)]
pub(super) struct SnapshotCleanups {
    worker: Mutex<Option<CleanupWorker>>,
}

struct CleanupWorker {
    sender: mpsc::Sender<CleanupJob>,
    // Retain the worker while the runtime is live. On drop, disconnecting its
    // senders lets it finish the queued roots without blocking an async worker.
    _thread: thread::JoinHandle<()>,
}

enum CleanupJob {
    Remove(PathBuf),
    Settle(oneshot::Sender<()>),
    #[cfg(test)]
    Pause(oneshot::Sender<()>, mpsc::Receiver<()>),
}

pub(super) struct SnapshotCleanup {
    root: Option<PathBuf>,
    sender: mpsc::Sender<CleanupJob>,
}

impl SnapshotCleanups {
    fn sender(&self) -> Result<mpsc::Sender<CleanupJob>, MobileLinuxError> {
        let mut worker = self.worker.lock().expect("snapshot cleanup worker mutex");
        if let Some(worker) = &*worker {
            return Ok(worker.sender.clone());
        }
        let (sender, receiver) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("mobile-linux-snapshot-cleanup".into())
            .spawn(move || {
                for job in receiver {
                    match job {
                        CleanupJob::Remove(root) => {
                            let _ = fs::remove_dir_all(root);
                        }
                        CleanupJob::Settle(reply) => {
                            let _ = reply.send(());
                        }
                        #[cfg(test)]
                        CleanupJob::Pause(started, release) => {
                            let _ = started.send(());
                            let _ = release.recv();
                        }
                    }
                }
            })
            .map_err(|error| {
                MobileLinuxError::Io(format!("start snapshot cleanup worker: {error}"))
            })?;
        *worker = Some(CleanupWorker {
            sender: sender.clone(),
            _thread: thread,
        });
        Ok(sender)
    }

    pub(super) fn owner(&self, root: PathBuf) -> Result<Arc<SnapshotCleanup>, MobileLinuxError> {
        Ok(Arc::new(SnapshotCleanup {
            root: Some(root),
            sender: self.sender()?,
        }))
    }

    /// A cancelled waiter leaves the FIFO barrier and every preceding deletion
    /// owned by the worker. Shutdown also waits here after process owners stop.
    pub(super) async fn settle(&self) -> Result<(), MobileLinuxError> {
        let sender = self
            .worker
            .lock()
            .expect("snapshot cleanup worker mutex")
            .as_ref()
            .map(|worker| worker.sender.clone());
        let Some(sender) = sender else {
            return Ok(());
        };
        let (reply, response) = oneshot::channel();
        sender.send(CleanupJob::Settle(reply)).map_err(|_| {
            MobileLinuxError::Io("snapshot cleanup worker stopped before settlement".into())
        })?;
        response.await.map_err(|_| {
            MobileLinuxError::Io("snapshot cleanup worker failed before settlement".into())
        })
    }

    #[cfg(test)]
    pub(super) fn pause_for_test(&self) -> (oneshot::Receiver<()>, mpsc::Sender<()>) {
        let (started, ready) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        self.sender()
            .expect("cleanup worker")
            .send(CleanupJob::Pause(started, wait))
            .expect("pause cleanup worker");
        (ready, release)
    }
}

impl Drop for SnapshotCleanup {
    fn drop(&mut self) {
        // The final lease is released only after a copy, child, and its readers
        // stop using the root. Sending transfers deletion ownership immediately;
        // no recursive I/O or per-snapshot async task runs on this drop path.
        if let Some(root) = self.root.take() {
            let _ = self.sender.send(CleanupJob::Remove(root));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn dropped_cleanup_waiter_keeps_deletion_owned_and_executor_responsive() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("snapshot");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/file"), b"snapshot").unwrap();
        let cleanups = Arc::new(SnapshotCleanups::default());
        let owner = cleanups.owner(root.clone()).unwrap();
        let (ready, release) = cleanups.pause_for_test();
        ready.await.unwrap();
        drop(owner);
        let waiting_cleanups = cleanups.clone();
        let waiter = tokio::spawn(async move { waiting_cleanups.settle().await });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        assert!(root.is_dir(), "deletion must wait for its blocking worker");
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        cleanups.settle().await.unwrap();
        assert!(
            !root.exists(),
            "cancelling the waiter must not lose its root"
        );
    }

    #[test]
    fn drop_outside_tokio_keeps_copy_lease_until_last_owner_releases_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("snapshot");
        fs::create_dir_all(&root).unwrap();
        let cleanups = SnapshotCleanups::default();
        let startup = cleanups.owner(root.clone()).unwrap();
        let copy = startup.clone();
        drop(startup);
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        executor.block_on(cleanups.settle()).unwrap();
        assert!(root.is_dir(), "an active copy still owns the snapshot");
        drop(copy);
        executor.block_on(cleanups.settle()).unwrap();
        assert!(!root.exists());
    }
}
