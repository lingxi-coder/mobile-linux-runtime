use mobile_linux_api::{MobileLinuxError, MobileLinuxTaskStatus};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{wait_raw_stop, AndroidProotRuntime, TaskControl};

pub(super) struct ExecutionLifecycle {
    epoch: Arc<AdmissionEpoch>,
    shutdowns: usize,
}

struct AdmissionEpoch {
    stopped: tokio::sync::watch::Sender<bool>,
}

impl AdmissionEpoch {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: tokio::sync::watch::channel(false).0,
        })
    }
}

impl Default for ExecutionLifecycle {
    fn default() -> Self {
        Self {
            epoch: AdmissionEpoch::new(),
            shutdowns: 0,
        }
    }
}

/// Own a pending admission without registering an executable task before its
/// integrity checks finish. A shutdown revokes every token in this generation.
pub(super) struct ExecutionAdmission {
    runtime: AndroidProotRuntime,
    epoch: Arc<AdmissionEpoch>,
}

/// Keep admission closed through shutdown settlement. Releasing the last guard
/// opens a fresh generation, including when a shutdown caller is cancelled.
pub(super) struct ShutdownAdmission {
    runtime: AndroidProotRuntime,
}

fn cancelled_admission() -> MobileLinuxError {
    MobileLinuxError::InvalidRequest("execution admission cancelled by runtime shutdown".into())
}

impl AndroidProotRuntime {
    pub(super) fn execution_admission(&self) -> Result<ExecutionAdmission, MobileLinuxError> {
        let lifecycle = self
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        if lifecycle.shutdowns != 0 {
            return Err(cancelled_admission());
        }
        Ok(ExecutionAdmission {
            runtime: self.clone(),
            epoch: lifecycle.epoch.clone(),
        })
    }

    pub(super) fn begin_shutdown(&self) -> ShutdownAdmission {
        let mut lifecycle = self
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        // This lock also guards the final task-registration step: a task is
        // either visible to the ensuing shutdown scan or permanently revoked.
        lifecycle.epoch.stopped.send_replace(true);
        lifecycle.shutdowns += 1;
        self.state.booted.store(false, Ordering::Release);
        ShutdownAdmission {
            runtime: self.clone(),
        }
    }
}

impl ExecutionAdmission {
    pub(super) async fn rootfs_work<T, F>(
        &self,
        operation: &'static str,
        work: F,
    ) -> Result<T, MobileLinuxError>
    where
        T: Send + 'static,
        F: FnOnce(AndroidProotRuntime) -> Result<T, MobileLinuxError> + Send + 'static,
    {
        let mut stopped = self.epoch.stopped.subscribe();
        tokio::select! {
            biased;
            _ = wait_raw_stop(&mut stopped) => Err(cancelled_admission()),
            result = self.runtime.rootfs_work(operation, work) => result,
        }
    }

    fn is_current(&self, lifecycle: &ExecutionLifecycle) -> bool {
        lifecycle.shutdowns == 0 && Arc::ptr_eq(&self.epoch, &lifecycle.epoch)
    }

    pub(super) fn create_task(
        self,
        prefix: &str,
        command: String,
        status: MobileLinuxTaskStatus,
    ) -> Result<(String, Arc<TaskControl>), MobileLinuxError> {
        let lifecycle = self
            .runtime
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        if !self.is_current(&lifecycle) {
            return Err(cancelled_admission());
        }
        self.runtime.state.booted.store(true, Ordering::Release);
        Ok(self.runtime.create_task(prefix, command, status))
    }

    pub(super) fn create_raw_stdio_task(
        self,
        command: String,
    ) -> Result<(String, Arc<TaskControl>), MobileLinuxError> {
        let lifecycle = self
            .runtime
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        if !self.is_current(&lifecycle) {
            return Err(cancelled_admission());
        }
        self.runtime.state.booted.store(true, Ordering::Release);
        self.runtime.create_raw_stdio_task(command)
    }

    pub(super) fn complete_boot(self) -> Result<(), MobileLinuxError> {
        let lifecycle = self
            .runtime
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        if !self.is_current(&lifecycle) {
            return Err(cancelled_admission());
        }
        self.runtime.state.booted.store(true, Ordering::Release);
        Ok(())
    }
}

impl Drop for ShutdownAdmission {
    fn drop(&mut self) {
        let mut lifecycle = self
            .runtime
            .state
            .lifecycle
            .lock()
            .expect("execution lifecycle mutex");
        lifecycle.shutdowns -= 1;
        if lifecycle.shutdowns == 0 {
            lifecycle.epoch = AdmissionEpoch::new();
        }
    }
}
