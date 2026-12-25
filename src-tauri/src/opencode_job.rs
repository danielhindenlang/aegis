//! Windows sidecar lifetime containment. This is NOT a restricted-token sandbox.
//! Spawn suspended, assign a non-inheritable kill-on-close job, then resume.
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command};

type Handle = *mut c_void;

#[repr(C)]
struct BasicLimits {
    per_process_time: i64,
    per_job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct ExtendedLimits {
    basic: BasicLimits,
    io_counters: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[repr(C)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    thread_id: u32,
    process_id: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, size: u32) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry) -> i32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> Handle;
    fn ResumeThread(thread: Handle) -> u32;
}

struct OwnedHandle(Handle);

// SAFETY: this uniquely owned kernel handle is closed exactly once. Moving the
// owner across threads does not change Windows handle validity or ownership.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: constructed only from a valid, uniquely owned handle.
        unsafe { CloseHandle(self.0); }
    }
}

pub(crate) struct Job(OwnedHandle);

impl Job {
    fn new() -> io::Result<Self> {
        // SAFETY: null attributes create a non-inheritable, unnamed job.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() { return Err(io::Error::last_os_error()); }
        let job = Self(OwnedHandle(handle));
        // SAFETY: all fields of these C integer-only structures permit zero.
        let mut limits: ExtendedLimits = unsafe { zeroed() };
        // Match the existing process policy ceiling for this sidecar tree.
        limits.basic.active_process_limit = 32;
        limits.basic.flags = 0x0000_2000 | 0x0000_0008; // KILL_ON_JOB_CLOSE | ACTIVE_PROCESS
        // No breakaway flags: descendants must remain members of this job.
        // SAFETY: correct class and C-layout buffer, live for this call.
        let configured = unsafe {
            SetInformationJobObject(job.0.0, 9, &limits as *const _ as *const c_void,
                size_of::<ExtendedLimits>() as u32)
        };
        if configured == 0 { return Err(io::Error::last_os_error()); }
        Ok(job)
    }

    pub(crate) fn terminate(&self) -> io::Result<()> {
        // SAFETY: the job handle is valid for the lifetime of self.
        if unsafe { TerminateJobObject(self.0.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub(crate) fn spawn(command: &mut Command) -> io::Result<(Child, Job)> {
    use std::os::windows::process::CommandExt;
    // Enforce suspended launch here, even if the caller forgot the flags.
    command.creation_flags(0x0800_0000 | 0x0000_0004);
    let job = Job::new()?;
    let mut child = command.spawn()?;
    // SAFETY: both handles are live; child has not run any user code yet.
    let assigned = unsafe { AssignProcessToJobObject(job.0.0, child.as_raw_handle()) };
    let result = if assigned == 0 {
        Err(io::Error::last_os_error())
    } else {
        resume_primary_thread(child.id())
    };
    if let Err(error) = result {
        // Fail closed, including nested-job policies rejecting assignment.
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, job))
}

fn resume_primary_thread(pid: u32) -> io::Result<()> {
    // SAFETY: documented TH32CS_SNAPTHREAD flag; no pointer arguments.
    let raw = unsafe { CreateToolhelp32Snapshot(0x0000_0004, 0) };
    if raw == -1isize as Handle { return Err(io::Error::last_os_error()); }
    let snapshot = OwnedHandle(raw);
    // SAFETY: C structure consists only of integers.
    let mut entry: ThreadEntry = unsafe { zeroed() };
    entry.size = size_of::<ThreadEntry>() as u32;
    // SAFETY: snapshot and entry buffer remain valid during enumeration.
    let mut found = unsafe { Thread32First(snapshot.0, &mut entry) };
    while found != 0 {
        if entry.process_id == pid {
            // Before initial resume the suspended child has one primary thread.
            // SAFETY: request only THREAD_SUSPEND_RESUME; no handle inheritance.
            let raw_thread = unsafe { OpenThread(0x0002, 0, entry.thread_id) };
            if raw_thread.is_null() { return Err(io::Error::last_os_error()); }
            let thread = OwnedHandle(raw_thread);
            // SAFETY: valid thread handle with the required access right.
            let previous_count = unsafe { ResumeThread(thread.0) };
            if previous_count == u32::MAX { return Err(io::Error::last_os_error()); }
            if previous_count != 1 {
                return Err(io::Error::other("unexpected sidecar thread suspension state"));
            }
            return Ok(());
        }
        entry.size = size_of::<ThreadEntry>() as u32;
        // SAFETY: same live snapshot and correctly sized writable entry buffer.
        found = unsafe { Thread32Next(snapshot.0, &mut entry) };
    }
    Err(io::Error::other("suspended sidecar primary thread not found"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    }

    // A test-binary subprocess supplies a real descendant without relying on
    // PowerShell, shell quoting, external executables or production OpenCode.
    #[test]
    fn job_process_helper() {
        let Some(mode) = std::env::var_os("DAW_JOB_TEST_MODE") else { return; };
        if mode == "leaf" {
            std::thread::sleep(Duration::from_secs(30));
        } else {
            let marker = PathBuf::from(std::env::var_os("DAW_JOB_TEST_MARKER").unwrap());
            let mut child = helper_command("leaf").spawn().unwrap();
            std::fs::write(marker, child.id().to_string()).unwrap();
            let _ = child.wait();
        }
    }

    fn helper_command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "opencode_supervisor::opencode_job::tests::job_process_helper", "--nocapture"])
            .env("DAW_JOB_TEST_MODE", mode)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        command
    }

    #[test]
    fn closing_job_terminates_sidecar_and_its_descendant() {
        let marker = std::env::temp_dir().join(format!("daw-job-test-{}-{}.pid",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mut command = helper_command("parent");
        command.env("DAW_JOB_TEST_MARKER", &marker);
        let (mut child, job) = spawn(&mut command).expect("suspended spawn and job assignment");
        let deadline = Instant::now() + Duration::from_secs(10);
        let pid = loop {
            if let Ok(contents) = std::fs::read_to_string(&marker) {
                if let Ok(pid) = contents.parse::<u32>() { break pid; }
            }
            if Instant::now() >= deadline {
                drop(job);
                let _ = child.wait();
                panic!("sidecar did not resume and create its descendant");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        // SYNCHRONIZE only. Keep the handle before termination to avoid PID reuse.
        let raw = unsafe { OpenProcess(0x0010_0000, 0, pid) };
        assert!(!raw.is_null(), "descendant should still be alive");
        let descendant = OwnedHandle(raw);
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT: u32 = 258;
        // Both processes must be live before closing the job; a helper that
        // exited on its own must not make this containment test pass.
        assert_eq!(unsafe { WaitForSingleObject(child.as_raw_handle(), 0) }, WAIT_TIMEOUT,
            "sidecar must be alive before job closure");
        assert_eq!(unsafe { WaitForSingleObject(descendant.0, 0) }, WAIT_TIMEOUT,
            "descendant must be alive before job closure");
        drop(job);
        // Kill-on-close guarantees termination, not a particular exit code.
        // Use the process handles to verify both lifetimes within a deadline.
        assert_eq!(unsafe { WaitForSingleObject(child.as_raw_handle(), 5_000) }, WAIT_OBJECT_0,
            "closing job must terminate the sidecar");
        assert_eq!(unsafe { WaitForSingleObject(descendant.0, 5_000) }, WAIT_OBJECT_0,
            "closing job must terminate the descendant too");
        child.wait().expect("reap terminated sidecar");
        let _ = std::fs::remove_file(marker);
    }
}
