//! Before mkfs resumes from its exclusive open, verify its actual block descriptor.

use super::sha256;
use std::{
    fs::File,
    io::{self, ErrorKind, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const APPROVED_MKFS_SHA256: &str =
    "d9bb1a7c94ec07bc815f25c535d061fbecfb32c05b46dceaab303bf72435659e";
const BLKGETDISKSEQ: libc::Ioctl = 0x8008_1280_u32 as libc::Ioctl;
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272_u32 as libc::Ioctl;
const BLKSSZGET: libc::Ioctl = 0x1268_u32 as libc::Ioctl;
// The C libraries disagree on the type of these, so name the kernel values.
const PTRACE_SYSCALL: libc::c_uint = 24;
const PTRACE_DETACH: libc::c_uint = 17;
const PTRACE_SETOPTIONS: libc::c_uint = 0x4200;
const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
const BLKPBSZGET: libc::Ioctl = 0x127b_u32 as libc::Ioctl;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const TRACED_SYSCALL: libc::c_int = libc::SIGTRAP | 0x80;

#[derive(Debug, Eq, PartialEq)]
struct Device {
    rdev: u64,
    sequence: u64,
    size: u64,
    logical_sector: u32,
    physical_sector: u32,
}

impl Device {
    fn read(file: &File) -> io::Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        let info = file.metadata()?;
        if !info.file_type().is_block_device() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Self {
            rdev: info.rdev(),
            sequence: ioctl(file, BLKGETDISKSEQ)?,
            size: ioctl(file, BLKGETSIZE64)?,
            logical_sector: ioctl(file, BLKSSZGET)?,
            physical_sector: ioctl(file, BLKPBSZGET)?,
        })
    }
}

fn ioctl<T: Default>(file: &File, request: libc::Ioctl) -> io::Result<T> {
    let mut output = T::default();
    // Each of the fixed block read ioctls writes its known unsigned integer type.
    if unsafe { libc::ioctl(file.as_raw_fd(), request, &mut output) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(output)
}

#[repr(C)]
#[derive(Default)]
struct SyscallInfo {
    op: u8,
    pad: [u8; 3],
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    data: [u64; 8],
}

struct Traced {
    pid: libc::pid_t,
    reaped: bool,
}

impl Traced {
    fn wait(&mut self, deadline: Instant) -> io::Result<libc::c_int> {
        loop {
            let mut status = 0;
            // The PID is our own unreaped child. The output points to one initialized c_int.
            match unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) } {
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                0 => {
                    if Instant::now() >= deadline {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                _ => {
                    self.reaped = libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
                    return Ok(status);
                }
            }
        }
    }

    fn control(
        &self,
        request: libc::c_uint,
        address: usize,
        data: usize,
    ) -> io::Result<libc::c_long> {
        // Only requests against our own tracee are issued. GET_SYSCALL_INFO receives
        // the length of and a pointer to a live SyscallInfo initialized by the caller.
        let value = unsafe { libc::syscall(libc::SYS_ptrace, request, self.pid, address, data) };
        if value < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(value)
        }
    }
}

impl Drop for Traced {
    fn drop(&mut self) {
        if !self.reaped {
            // An unreaped child retains its PID. EXITKILL also makes parent death fail closed.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG);
            }
        }
    }
}

/// The exact formatter whose exclusive open was proven on real hardware.
pub(super) fn qualified() -> io::Result<File> {
    qualified_at(Path::new("/usr/sbin/mkfs.xfs"))
}

pub(super) fn qualified_at(path: &Path) -> io::Result<File> {
    let executable = File::open(path)?;
    let mut bytes = Vec::new();
    (&executable)
        .take(4 * 1024 * 1024)
        .read_to_end(&mut bytes)?;
    if !executable.metadata()?.is_file() || sha256(bytes) != APPROVED_MKFS_SHA256 {
        return Err(io::Error::other("Unqualified XFS formatter"));
    }
    Ok(executable)
}

pub(super) fn make_xfs(pinned: &File, uuid: Uuid) -> io::Result<()> {
    let target = Device::read(pinned)?;
    let executable = qualified()?;
    let descriptor = pinned.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
    command
        .env_clear()
        .env("LC_ALL", "C")
        .arg("-K")
        .arg("-L")
        .arg(super::disk::LABEL)
        .arg("-m")
        .arg(format!("reflink=1,uuid={uuid}"))
        .arg(format!("/proc/self/fd/{descriptor}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // The approved disk fd is valid across fork. Retain it only in this child
    // across exec and ask the kernel to stop the exact process at exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(descriptor, libc::F_SETFD, 0) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = command.spawn()?;
    let mut child = Traced {
        pid: process.id() as libc::pid_t,
        reaped: false,
    };
    let deadline = Instant::now() + Duration::from_secs(90);
    let status = child.wait(deadline)?;
    if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
        return Err(io::Error::other("Formatter did not stop at exec"));
    }
    child.control(
        PTRACE_SETOPTIONS,
        0,
        (libc::PTRACE_O_EXITKILL
            | libc::PTRACE_O_TRACESYSGOOD
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEEXEC) as usize,
    )?;
    let process_fd = pidfd(child.pid)?;
    verify_open(&mut child, &process_fd, &target, deadline)?;
    // The qualified formatter uses this acquired descriptor for internal XFS
    // writes. Detach after proof so its normal worker threads can run.
    child.control(PTRACE_DETACH, 0, 0)?;
    let status = child.wait(deadline)?;
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 || Device::read(pinned)? != target
    {
        return Err(io::Error::other(
            "XFS formatter did not finish on the verified disk",
        ));
    }
    Ok(())
}

fn pidfd(pid: libc::pid_t) -> io::Result<File> {
    // pidfd_open returns a new descriptor owned by this process.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as libc::c_int;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // The successful kernel return transferred exclusive ownership of the fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn verify_open(
    child: &mut Traced,
    process_fd: &File,
    expected: &Device,
    deadline: Instant,
) -> io::Result<()> {
    let mut active_flags = 0;
    loop {
        child.control(PTRACE_SYSCALL, 0, 0)?;
        let status = child.wait(deadline)?;
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != TRACED_SYSCALL {
            return Err(io::Error::other(
                "Formatter changed process state before exclusive proof",
            ));
        }
        let mut info = SyscallInfo::default();
        let size = child.control(
            PTRACE_GET_SYSCALL_INFO,
            std::mem::size_of::<SyscallInfo>(),
            &mut info as *mut SyscallInfo as usize,
        )?;
        if size < 24 || info.arch != AUDIT_ARCH_X86_64 {
            return Err(io::Error::other(
                "Formatter syscall evidence is unavailable",
            ));
        }
        match info.op {
            1 if size >= 80 => active_flags = open_flags(info.data)?,
            2 if size >= 33 => {
                if active_flags & libc::O_ACCMODE != 0 && info.data[1] & 0xff == 0 {
                    let file = opened_file(process_fd, info.data[0] as libc::c_int)?;
                    if active_flags & libc::O_EXCL == 0 || Device::read(&file)? != *expected {
                        return Err(io::Error::other(
                            "Formatter opened a different or non-exclusive device",
                        ));
                    }
                    return Ok(());
                }
                active_flags = 0;
            }
            _ => return Err(io::Error::other("Formatter syscall evidence is incomplete")),
        }
    }
}

fn opened_file(process_fd: &File, descriptor: libc::c_int) -> io::Result<File> {
    // The tracee is stopped at syscall exit and pidfd_getfd duplicates that
    // open file description, independent of any pathname or device alias.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, process_fd.as_raw_fd(), descriptor, 0) }
        as libc::c_int;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // The successful kernel return transferred exclusive ownership of the fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_flags(syscall: [u64; 8]) -> io::Result<libc::c_int> {
    let flags = match syscall[0] as libc::c_long {
        libc::SYS_open => syscall[2] as libc::c_int,
        libc::SYS_openat => syscall[3] as libc::c_int,
        libc::SYS_creat
        | libc::SYS_openat2
        | libc::SYS_open_by_handle_at
        | libc::SYS_io_uring_setup
        | libc::SYS_recvmsg => {
            return Err(io::Error::other("Unexpected formatter open mechanism"));
        }
        _ => 0,
    };
    if flags & (libc::O_CREAT | libc::O_TRUNC) != 0 {
        return Err(io::Error::other(
            "Unexpected formatter creation or truncation",
        ));
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognized_open_arguments_and_disallowed_create_flags() {
        let mut syscall = [0; 8];
        syscall[0] = libc::SYS_openat as u64;
        syscall[3] = (libc::O_RDWR | libc::O_EXCL) as u64;
        assert_eq!(open_flags(syscall).unwrap(), libc::O_RDWR | libc::O_EXCL);
        syscall[3] |= libc::O_TRUNC as u64;
        assert!(open_flags(syscall).is_err());
        syscall[0] = libc::SYS_openat2 as u64;
        assert!(open_flags(syscall).is_err());
    }
}
