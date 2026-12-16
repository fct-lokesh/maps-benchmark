use std::{error::Error, fmt, io};

pub fn validate_fifo_priority(priority: i32) -> Result<(), ProcessorStartPriorityError> {
    let min = unsafe { libc::sched_get_priority_min(libc::SCHED_FIFO) };
    let max = unsafe { libc::sched_get_priority_max(libc::SCHED_FIFO) };

    if min == -1 || max == -1 {
        return Err(ProcessorStartPriorityError::OsQueryFailed(io::Error::last_os_error()));
    }

    if priority < min || priority > max {
        return Err(ProcessorStartPriorityError::OutOfRange { priority, min, max });
    }

    Ok(())
}

pub fn set_current_thread_fifo(priority: i32) -> Result<(), SchedulerError> {
    let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
    param.sched_priority = priority;

    let ret = unsafe {
        libc::pthread_setschedparam(
            libc::pthread_self(),
            libc::SCHED_FIFO,
            &param as *const libc::sched_param,
        )
    };

    if ret != 0 {
        return Err(SchedulerError::SetSchedulerFailed(io::Error::from_raw_os_error(ret)));
    }

    Ok(())
}

pub fn set_current_thread_affinity(cpu_no: i32) -> Result<(), AffinityError> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(cpu_no as usize, &mut set);

        let ret = libc::pthread_setaffinity_np(
            libc::pthread_self(),
            std::mem::size_of::<libc::cpu_set_t>(),
            &set,
        );

        if ret != 0 {
            return Err(AffinityError::SetAffinityFailed(io::Error::from_raw_os_error(ret)));
        }
    }

    Ok(())
}

#[derive(Debug)]
pub enum ProcessorStartError {
    InvalidPriority(ProcessorStartPriorityError),
    InvalidCpu(usize),
    SpawnFailed(io::Error),
}

impl fmt::Display for ProcessorStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessorStartError::InvalidPriority(e) => {
                write!(f, "invalid FIFO priority: {e}")
            },
            ProcessorStartError::InvalidCpu(cpu) => {
                write!(f, "invalid CPU index: {cpu}")
            },
            ProcessorStartError::SpawnFailed(e) => {
                write!(f, "failed to spawn thread: {e}")
            },
        }
    }
}

impl Error for ProcessorStartError {}

#[derive(Debug)]
pub enum ProcessorStartPriorityError {
    OsQueryFailed(io::Error),
    OutOfRange { priority: i32, min: i32, max: i32 },
}

impl fmt::Display for ProcessorStartPriorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessorStartPriorityError::OsQueryFailed(e) => {
                write!(f, "failed to query SCHED_FIFO priority range: {e}")
            },
            ProcessorStartPriorityError::OutOfRange { priority, min, max } => {
                write!(f, "priority {priority} is out of range [{min}, {max}]")
            },
        }
    }
}

impl Error for ProcessorStartPriorityError {}

#[derive(Debug)]
pub enum ProcessorRunError {
    Affinity(AffinityError),
    Scheduler(SchedulerError),
    SendFailed,
}

impl fmt::Display for ProcessorRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessorRunError::Affinity(e) => {
                write!(f, "thread affinity setup failed: {e}")
            },
            ProcessorRunError::Scheduler(e) => {
                write!(f, "scheduler setup failed: {e}")
            },
            ProcessorRunError::SendFailed => {
                write!(f, "failed to send output batch")
            },
        }
    }
}

impl Error for ProcessorRunError {}

#[derive(Debug)]
pub enum AffinityError {
    SetAffinityFailed(io::Error),
}

impl fmt::Display for AffinityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AffinityError::SetAffinityFailed(e) => {
                write!(f, "pthread_setaffinity_np failed: {e}")
            },
        }
    }
}

impl Error for AffinityError {}

#[derive(Debug)]
pub enum SchedulerError {
    SetSchedulerFailed(io::Error),
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchedulerError::SetSchedulerFailed(e) => {
                write!(f, "pthread_setschedparam failed: {e}")
            },
        }
    }
}

impl Error for SchedulerError {}
