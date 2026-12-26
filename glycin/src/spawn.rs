//! Starts bwrap without a fork.
//!
//! A `Command` with a `pre_exec` closure forks. A fork is slow for a large
//! program: its page tables are copied, and on a machine without them all of
//! its memory. bwrap only needs a few descriptors and a memory limit, and
//! `posix_spawn` can start it with these.

use std::ffi::{CString, OsStr};
use std::io::{self, PipeWriter, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStderr, ChildStdout, Command, ExitStatus};

use nix::fcntl::{FcntlArg, fcntl};
use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawnp};
use nix::sys::resource::rlim_t;
use nix::sys::signal::{SigSet, Signal, kill};
use nix::unistd::Pid;

/// The descriptors' numbers in the new process
pub const DBUS_FD: RawFd = 3;
pub const SECCOMP_FD: RawFd = 4;
const ARGS_FD: RawFd = 5;

/// What bwrap needs besides its command line
pub struct Bwrap {
    dbus_socket: OwnedFd,
    seccomp: OwnedFd,
    /// How many of the command's arguments are options for bwrap itself
    n_options: usize,
    memory_limit: rlim_t,
}

/// A running bwrap, with the methods of [`std::process::Child`]
pub struct Child {
    pid: Pid,
    // Closed when we wait for the process, as `std::process::Child` does
    stdin: Option<PipeWriter>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

impl Bwrap {
    pub fn new(
        dbus_socket: impl AsFd,
        seccomp: impl AsFd,
        n_options: usize,
        memory_limit: rlim_t,
    ) -> io::Result<Self> {
        Ok(Self {
            dbus_socket: dbus_socket.as_fd().try_clone_to_owned()?,
            seccomp: seccomp.as_fd().try_clone_to_owned()?,
            n_options,
            memory_limit,
        })
    }

    /// Starts the command, which is bwrap with its options, the loader and the
    /// loader's arguments. Of the `Command` only the program and the arguments
    /// count.
    pub fn spawn(self, command: &Command) -> io::Result<Child> {
        let (stdin_child, stdin) = io::pipe()?;
        let (stdout, stdout_child) = io::pipe()?;
        let (stderr, stderr_child) = io::pipe()?;
        let (args_child, args) = UnixStream::pair()?;

        let mut actions = PosixSpawnFileActions::init()?;
        let mut fds = Vec::new();
        for (fd, number) in [
            (OwnedFd::from(stdin_child), libc::STDIN_FILENO),
            (OwnedFd::from(stdout_child), libc::STDOUT_FILENO),
            (OwnedFd::from(stderr_child.try_clone()?), libc::STDERR_FILENO),
            (self.dbus_socket, DBUS_FD),
            (self.seccomp, SECCOMP_FD),
            (OwnedFd::from(args_child), ARGS_FD),
        ] {
            // First out of the way of the numbers that they are going to get
            let fd = fcntl(fd, FcntlArg::F_DUPFD_CLOEXEC(ARGS_FD + 1))?;
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            actions.add_dup2(fd.as_raw_fd(), number)?;
            fds.push(fd);
        }
        // Nothing else that this program has open goes along
        let err = unsafe {
            // `PosixSpawnFileActions` is nothing but this type
            let actions: *mut PosixSpawnFileActions = &mut actions;
            libc::posix_spawn_file_actions_addclosefrom_np(actions.cast(), ARGS_FD + 1)
        };
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }

        // As `Command` does it
        let mut attr = PosixSpawnAttr::init()?;
        attr.set_flags(
            PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF | PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK,
        )?;
        attr.set_sigdefault(&SigSet::from(Signal::SIGPIPE))?;
        attr.set_sigmask(&SigSet::empty())?;

        // bwrap reads its options from a socket. Until it has them all it does
        // nothing, and so gets its memory limit before it starts anything.
        let program = c_string(command.get_program())?;
        let mut argv = vec![program.clone(), c"--args".into()];
        argv.push(c_string(OsStr::new(&ARGS_FD.to_string()))?);
        for arg in command.get_args().skip(self.n_options) {
            argv.push(c_string(arg)?);
        }
        let mut options = Vec::new();
        for option in command.get_args().take(self.n_options) {
            options.extend_from_slice(c_string(option)?.as_bytes_with_nul());
        }
        let mut envp = Vec::new();
        for (key, value) in std::env::vars_os() {
            envp.push(CString::new(
                [key.as_bytes(), b"=", value.as_bytes()].concat(),
            )?);
        }

        let pid = posix_spawnp(&program, &actions, &attr, &argv, &envp)?;
        drop(fds);

        set_memory_limit(pid, self.memory_limit, &stderr_child);
        if send_all(&args, &options).is_err() {
            // It must not go on with half of its options. Mostly it has ended
            // already. Either way who waits for it hears about it.
            let _ = kill(pid, Signal::SIGKILL);
        }

        Ok(Child {
            pid,
            stdin: Some(stdin),
            stdout: Some(OwnedFd::from(stdout).into()),
            stderr: Some(OwnedFd::from(stderr).into()),
        })
    }
}

impl Child {
    pub fn id(&self) -> u32 {
        self.pid.as_raw().unsigned_abs()
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());

        let mut status = 0;
        while unsafe { libc::waitpid(self.pid.as_raw(), &mut status, 0) } == -1 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }

        Ok(ExitStatus::from_raw(status))
    }
}

/// Set memory limit for bwrap, and say so where bwrap's own messages go
fn set_memory_limit(pid: Pid, limit: rlim_t, mut stderr: &PipeWriter) {
    let _ = stderr.write_all(b"Setting process memory limit\n");

    let limit = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    if unsafe { libc::prlimit(pid.as_raw(), libc::RLIMIT_AS, &limit, std::ptr::null_mut()) } != 0 {
        let _ = stderr.write_all(b"Error setrlimit(RLIMIT_AS)\n");
    }
}

/// Write to a socket whose other end may be gone, without a SIGPIPE, which the
/// program that uses us may not expect
fn send_all(socket: &UnixStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let sent = unsafe {
            libc::send(
                socket.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        match usize::try_from(sent) {
            Ok(sent) => data = data.get(sent..).unwrap_or_default(),
            Err(_) => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }

    Ok(())
}

fn c_string(s: &OsStr) -> io::Result<CString> {
    Ok(CString::new(s.as_bytes())?)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Starts a shell script in bwrap's place, with two options of which the
    /// second one has this length
    fn run(script: &str, length: usize) -> (Option<i32>, String, String) {
        let path = std::env::temp_dir().join(format!("glycin-bwrap-{}", std::process::id()));
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();

        let (mut bus, dbus_socket) = UnixStream::pair().unwrap();
        bus.write_all(b"bus\n").unwrap();
        drop(bus);
        let (seccomp, mut filter) = io::pipe().unwrap();
        filter.write_all(b"filter\n").unwrap();
        drop(filter);
        // Without O_CLOEXEC, as a program that uses us may have it
        let inheritable = unsafe { OwnedFd::from_raw_fd(libc::dup(libc::STDERR_FILENO)) };

        let mut command = Command::new(&path);
        command.args(["--first".into(), "x".repeat(length)]);
        command.args(["loader", "--dbus-fd", "3"]);
        let bwrap = Bwrap::new(&dbus_socket, &seccomp, 2, 1 << 30).unwrap();
        let mut child = bwrap.spawn(&command).unwrap();
        drop(inheritable);

        let (mut stdout, mut stderr) = (String::new(), String::new());
        let mut pipe = child.stdout.take().unwrap();
        pipe.read_to_string(&mut stdout).unwrap();
        let mut pipe = child.stderr.take().unwrap();
        pipe.read_to_string(&mut stderr).unwrap();
        let code = child.wait().unwrap().code();
        fs::remove_file(path).unwrap();

        (code, stdout, stderr)
    }

    // One test and not three at the same time: a script can't be started as long as
    // a process that another thread has just started has it open for writing
    #[test]
    fn spawn_bwrap() {
        let (code, stdout, stderr) = run(
            "echo $@; tr '\\0' ' ' <&5; echo; cat <&3; cat <&4; ulimit -v
             # The last one is the directory itself
             echo $(ls /proc/self/fd); echo message >&2; exit 7",
            3,
        );
        assert_eq!(
            stdout,
            "--args 5 loader --dbus-fd 3\n--first xxx \nbus\nfilter\n1048576\n0 1 2 3 4 5 6\n"
        );
        assert_eq!(stderr, "Setting process memory limit\nmessage\n");
        assert_eq!(code, Some(7));

        // It ends without reading its options, which are more than a socket holds
        let (code, ..) = run("exit 3", 10_000_000);
        assert_eq!(code, Some(3));

        // There is none
        let (dbus_socket, seccomp) = UnixStream::pair().unwrap();
        let bwrap = Bwrap::new(&dbus_socket, &seccomp, 0, 1 << 30).unwrap();
        let err = bwrap.spawn(&Command::new("/no/bwrap")).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
