// SPDX-License-Identifier: GPL-3.0-or-later
//! init: process 1.
//!
//! Deliberately small. It:
//! - mounts /proc, /sys, /dev, /run and the cgroup filesystem if needed
//! - sets the clock forward if it is behind the last shutdown (boards
//!   without a clock battery start in 1970)
//! - starts `supervisor`, which runs every service
//! - reaps orphaned processes so they don't pile up as zombies
//! - restarts the supervisor if it ever dies, and opens a rescue shell on
//!   the console if it keeps dying
//! - on reboot/poweroff/halt: asks the supervisor to stop all services,
//!   then kills what's left, unmounts filesystems and powers off
//!
//! Signals it understands (the busybox convention):
//!   SIGTERM  reboot        SIGUSR2  power off
//!   SIGUSR1  halt          SIGINT   Ctrl-Alt-Del, reboot
//!
//! Kernel command line options:
//!   rescue (or single)       open a rescue shell before starting services
//!   supervisor=/path         use a different supervisor program

use std::ffi::CString;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use common::sys::write_fd;

/// Settings from /etc/supervisor/system.toml (shutdown-timeout,
/// kill-timeout, disk-timeout), read once at start.
static SETTINGS: std::sync::OnceLock<common::system_config::SystemConfig> = std::sync::OnceLock::new();

fn settings() -> &'static common::system_config::SystemConfig {
    SETTINGS.get_or_init(|| {
        let (cfg, problem) = common::system_config::load();
        if let Some(p) = problem {
            say(&format!("{p}; using the defaults"));
        }
        cfg
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Reboot,
    Poweroff,
    Halt,
}

impl Action {
    /// How it's passed on the command line when init re-runs itself.
    fn arg(self) -> &'static str {
        match self {
            Action::Reboot => "reboot",
            Action::Poweroff => "poweroff",
            Action::Halt => "halt",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Action::Reboot => "reboot",
            Action::Poweroff => "power off",
            Action::Halt => "halt",
        }
    }
}

fn say(msg: &str) {
    write_fd(2, format!("init: {msg}\n").as_bytes());
}

/// Routine progress, hidden by `quiet` like the supervisor's lines.
fn note(msg: &str) {
    if settings().messages == common::system_config::Messages::All {
        say(msg);
    }
}

fn main() {
    if std::process::id() != 1 {
        not_pid1();
    }
    install_panic_handler();

    // `init --finish <action>`: an updated init taking over at the end of
    // shutdown (see reexec_if_replaced).
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--finish") {
        let action = [Action::Reboot, Action::Poweroff, Action::Halt]
            .into_iter()
            .find(|a| args.get(2).map(String::as_str) == Some(a.arg()))
            .unwrap_or(Action::Reboot);
        finish(action, false);
    }

    unsafe { libc::umask(0o022) };
    // Block signals first, so an early reboot request waits instead of
    // getting lost.
    let signals = block_signals();
    mount_basics();
    // The supervisor inherits this; it resets it for each service.
    common::sys::protect_from_oom_killer();
    ensure_console();
    clock_forward();
    unsafe {
        // Ctrl-Alt-Del sends us SIGINT instead of rebooting instantly.
        libc::reboot(libc::RB_DISABLE_CAD);
        libc::setsid();
    }
    std::env::set_var("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");

    settings();
    let watchdog = settings().hardware_watchdog.filter(|t| watchdog::open(*t));
    SIGNAL_FD.store(signals, std::sync::atomic::Ordering::Relaxed);
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let supervisor = words
        .iter()
        .find_map(|w| w.strip_prefix("supervisor="))
        .map(String::from)
        .unwrap_or_else(default_supervisor);

    let mut init = Init {
        signals,
        supervisor,
        sup_pid: None,
        rescue_pid: None,
        rescue_started: None,
        restart_at: None,
        crashes: Vec::new(),
        shutdown: None,
        deadline: None,
        watchdog_every: watchdog.map(|t| t / 2),
        watchdog_next: watchdog.map(|t| Instant::now() + t / 2),
    };

    if words.iter().any(|w| *w == "rescue" || *w == "single" || *w == "emergency") {
        say("rescue mode: starting a shell. Exit it to continue booting.");
        init.start_rescue();
    } else {
        init.start_supervisor();
    }
    init.run();
}

struct Init {
    signals: i32,
    supervisor: String,
    sup_pid: Option<i32>,
    rescue_pid: Option<i32>,
    rescue_started: Option<Instant>,
    restart_at: Option<Instant>,
    crashes: Vec<Instant>,
    shutdown: Option<Action>,
    deadline: Option<Instant>,
    /// Hardware watchdog: how often to ping it, and when next.
    watchdog_every: Option<Duration>,
    watchdog_next: Option<Instant>,
}

impl Init {
    fn run(&mut self) -> ! {
        loop {
            let timeout = [self.restart_at, self.deadline, self.watchdog_next]
                .into_iter()
                .flatten()
                .min()
                .map(|t| t.saturating_duration_since(Instant::now()).as_millis() as i32 + 1)
                .unwrap_or(-1);
            let mut pfd = libc::pollfd { fd: self.signals, events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut pfd, 1, timeout) };

            for sig in read_signals(self.signals) {
                match sig {
                    libc::SIGCHLD => self.reap(),
                    libc::SIGTERM => self.request(Action::Reboot),
                    libc::SIGINT => self.request(Action::Reboot),
                    libc::SIGUSR1 => self.request(Action::Halt),
                    libc::SIGUSR2 => self.request(Action::Poweroff),
                    _ => {}
                }
            }

            let now = Instant::now();
            if let (Some(next), Some(every)) = (self.watchdog_next, self.watchdog_every) {
                if next <= now {
                    watchdog::ping();
                    self.watchdog_next = Some(now + every);
                }
            }
            if self.restart_at.is_some_and(|t| t <= now) {
                self.restart_at = None;
                if self.shutdown.is_none() {
                    self.start_supervisor();
                }
            }
            if let Some(action) = self.shutdown {
                if self.deadline.is_some_and(|t| t <= now) {
                    say("services took too long to stop; going ahead anyway");
                    finish(action, true);
                }
                if self.sup_pid.is_none() {
                    finish(action, true);
                }
            }
        }
    }

    fn request(&mut self, action: Action) {
        if self.shutdown.is_some() {
            // Asked twice (say, Ctrl-Alt-Del pressed again): stop waiting.
            say("asked again; not waiting for services any longer");
            finish(action, true);
        }
        note(&format!("{} requested; stopping services", action.word()));
        self.shutdown = Some(action);
        self.deadline = Some(Instant::now() + settings().shutdown_timeout);
        self.restart_at = None;
        if let Some(pid) = self.sup_pid {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        if let Some(pid) = self.rescue_pid {
            unsafe { libc::kill(pid, libc::SIGHUP) };
        }
    }

    fn reap(&mut self) {
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                return;
            }
            if Some(pid) == self.sup_pid {
                self.sup_pid = None;
                if self.shutdown.is_none() {
                    let (_, how) = common::sys::describe_exit(status);
                    say(&format!("the supervisor {how}"));
                    self.supervisor_died();
                }
            } else if Some(pid) == self.rescue_pid {
                self.rescue_pid = None;
                let quick = self.rescue_started.is_some_and(|t| t.elapsed() < Duration::from_secs(5));
                if self.shutdown.is_none() && self.sup_pid.is_none() {
                    self.crashes.clear();
                    if quick {
                        // No usable console (the shell ended at once). Don't loop fast.
                        say("the rescue shell ended right away; trying the supervisor again in 30s");
                        self.restart_at = Some(Instant::now() + Duration::from_secs(30));
                    } else {
                        say("rescue shell closed; starting the supervisor");
                        self.start_supervisor();
                    }
                }
            }
            // Anything else was an orphan; reaping it is all we need to do.
        }
    }

    fn supervisor_died(&mut self) {
        let now = Instant::now();
        self.crashes.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        self.crashes.push(now);
        if self.crashes.len() >= 5 {
            say("the supervisor keeps dying; opening a rescue shell on the console.");
            say("fix the problem, then exit the shell to try again.");
            self.start_rescue();
        } else {
            self.restart_at = Some(now + Duration::from_secs(1));
        }
    }

    fn start_supervisor(&mut self) {
        let result = unsafe {
            Command::new(&self.supervisor)
                .args(["--system", "--from-init"])
                .pre_exec(|| {
                    unblock_all();
                    Ok(())
                })
                .spawn()
        };
        match result {
            Ok(child) => self.sup_pid = Some(child.id() as i32),
            Err(e) => {
                say(&format!("can't start {}: {e}", self.supervisor));
                self.supervisor_died();
            }
        }
    }

    fn start_rescue(&mut self) {
        let result = unsafe {
            Command::new("/bin/sh")
                .env("TERM", std::env::var("TERM").unwrap_or_else(|_| "linux".into()))
                .env("HOME", "/root")
                .env("PS1", "(rescue) # ")
                .pre_exec(|| {
                    unblock_all();
                    common::sys::reset_oom_score();
                    // Own session with the console as controlling terminal,
                    // so Ctrl-C and job control work.
                    libc::setsid();
                    let path = b"/dev/console\0";
                    let fd = libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDWR);
                    if fd >= 0 {
                        libc::dup2(fd, 0);
                        libc::dup2(fd, 1);
                        libc::dup2(fd, 2);
                        if fd > 2 {
                            libc::close(fd);
                        }
                        libc::ioctl(0, libc::TIOCSCTTY, 1);
                    }
                    Ok(())
                })
                .spawn()
        };
        match result {
            Ok(child) => {
                self.rescue_pid = Some(child.id() as i32);
                self.rescue_started = Some(Instant::now());
            }
            Err(e) => {
                say(&format!("can't start /bin/sh: {e}; retrying the supervisor in 10s"));
                self.crashes.clear();
                self.restart_at = Some(Instant::now() + Duration::from_secs(10));
            }
        }
    }
}

/// The last steps: kill everything, unmount, power off. Never returns.
/// `may_reexec` is false when this is already the re-run updated init.
fn finish(action: Action, may_reexec: bool) -> ! {
    if settings().hardware_watchdog.is_some() {
        // If the rest of shutdown hangs anyway, the hardware reboots.
        watchdog::open(Duration::from_secs(600));
    }
    with_time_limit("saving the time", settings().disk_timeout, save_clock);
    note("sending all processes SIGTERM");
    unsafe {
        libc::kill(-1, libc::SIGTERM);
        libc::kill(-1, libc::SIGCONT);
    }
    if !wait_all_gone(settings().kill_timeout) {
        say("sending all processes SIGKILL");
        unsafe { libc::kill(-1, libc::SIGKILL) };
        wait_all_gone(Duration::from_secs(2));
    }
    if may_reexec {
        reexec_if_replaced(action);
    }
    // sync, swapoff and umount can hang forever (a dead network share, a
    // failing disk). Each runs in a child with a time limit so that process 1
    // itself never hangs and the machine still powers off.
    with_time_limit("writing data to disk", settings().disk_timeout, || unsafe { libc::sync() });
    with_time_limit("turning off swap", settings().disk_timeout * 2, swap_off);
    unmount_all();
    close_mapped_devices();
    with_time_limit("making / read-only", settings().disk_timeout, remount_root_read_only);
    with_time_limit("writing data to disk", settings().disk_timeout, || unsafe { libc::sync() });
    match action {
        Action::Reboot => note("rebooting."),
        Action::Poweroff => note("powering off."),
        Action::Halt => say("halted."),
    }
    if action != Action::Reboot {
        // Don't let the watchdog turn a halt into a reboot.
        watchdog::disarm();
    }
    let cmd = match action {
        Action::Reboot => libc::RB_AUTOBOOT,
        Action::Poweroff => libc::RB_POWER_OFF,
        Action::Halt => libc::RB_HALT_SYSTEM,
    };
    unsafe { libc::reboot(cmd) };
    // reboot() failed (in a container, for example). Nothing left to do.
    say(&format!("reboot() failed: {}", std::io::Error::last_os_error()));
    loop {
        unsafe { libc::pause() };
    }
}

/// Run `f` in a child process and wait at most `limit` for it to finish.
/// Returns false if it didn't (the child is left behind, stuck in the kernel).
fn with_time_limit(what: &str, limit: Duration, f: impl FnOnce()) -> bool {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        f();
        unsafe { libc::_exit(0) };
    }
    if pid < 0 {
        f();
        return true;
    }
    let end = Instant::now() + limit;
    loop {
        let r = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        if r == pid || r == -1 {
            return true;
        }
        if Instant::now() >= end {
            say(&format!("{what} is taking too long; going on without it"));
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// If this init's program file (or a library it uses) was replaced by an
/// update while it ran, the old deleted file is still in use, and the kernel
/// then refuses to make / read-only. The filesystem would be left unclean.
/// Running the new init for the last steps releases the old file.
fn reexec_if_replaced(action: Action) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let replaced = maps.lines().any(|l| {
        l.ends_with(" (deleted)") && l.split_whitespace().nth(5).is_some_and(|p| p.starts_with('/') && !p.starts_with("/dev/"))
    });
    if !replaced {
        return;
    }
    let exe = std::fs::read_link("/proc/self/exe").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let exe = exe.trim_end_matches(" (deleted)").to_string();
    if !std::path::Path::new(&exe).exists() {
        return;
    }
    say("init was updated while running; handing over to the new one");
    let c = |s: &str| CString::new(s).unwrap();
    let argv = [c("init"), c("--finish"), c(action.arg())];
    let ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).chain([std::ptr::null()]).collect();
    let path = c(&exe);
    unsafe { libc::execv(path.as_ptr(), ptrs.as_ptr()) };
    say(&format!("couldn't run the new init: {}", std::io::Error::last_os_error()));
}

/// The hardware watchdog (/dev/watchdog): a timer in the chipset that resets
/// the machine unless it's pinged in time. If init hangs or the kernel
/// locks up, the machine reboots by itself. For servers and boards nobody
/// can walk up to.
mod watchdog {
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::Duration;

    static FD: AtomicI32 = AtomicI32::new(-1);
    const WDIOC_KEEPALIVE: libc::c_ulong = 0x8004_5705;
    const WDIOC_SETTIMEOUT: libc::c_ulong = 0xC004_5706;

    /// Open it (if not yet) and set its timeout. False if there is none.
    pub fn open(timeout: Duration) -> bool {
        let mut fd = FD.load(Ordering::Relaxed);
        if fd < 0 {
            for path in [&b"/dev/watchdog0\0"[..], &b"/dev/watchdog\0"[..]] {
                fd = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_WRONLY | libc::O_CLOEXEC) };
                if fd >= 0 {
                    break;
                }
            }
            if fd < 0 {
                super::say("hardware-watchdog is set, but there's no /dev/watchdog");
                return false;
            }
            FD.store(fd, Ordering::Relaxed);
        }
        let mut secs = timeout.as_secs().clamp(1, i32::MAX as u64) as libc::c_int;
        unsafe { libc::ioctl(fd, WDIOC_SETTIMEOUT as _, &mut secs) };
        ping();
        true
    }

    pub fn ping() {
        let fd = FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let mut dummy: libc::c_int = 0;
            unsafe { libc::ioctl(fd, WDIOC_KEEPALIVE as _, &mut dummy) };
        }
    }

    /// Stop it: write the "magic close" character, then close.
    pub fn disarm() {
        let fd = FD.swap(-1, Ordering::Relaxed);
        if fd >= 0 {
            unsafe {
                libc::write(fd, b"V".as_ptr() as *const libc::c_void, 1);
                libc::close(fd);
            }
        }
    }
}

static SIGNAL_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// A bug in init must never crash the kernel (process 1 exiting does that).
/// Instead: say so, keep reaping, and still obey reboot and power off. The
/// services keep running, because they belong to the supervisor.
fn install_panic_handler() {
    static IN_PANIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    std::panic::set_hook(Box::new(|info| {
        if std::process::id() != 1 {
            // A child forked by with_time_limit.
            unsafe { libc::_exit(1) };
        }
        if IN_PANIC.swap(true, std::sync::atomic::Ordering::SeqCst) {
            loop {
                wait_all_gone(Duration::from_secs(3600));
            }
        }
        say(&format!("internal error: {info}"));
        say("init keeps the system running; reboot or power off still work.");
        let fd = SIGNAL_FD.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            if fd < 0 {
                wait_all_gone(Duration::from_secs(3600));
                continue;
            }
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut pfd, 1, -1) };
            for sig in read_signals(fd) {
                let action = match sig {
                    libc::SIGTERM | libc::SIGINT => Action::Reboot,
                    libc::SIGUSR1 => Action::Halt,
                    libc::SIGUSR2 => Action::Poweroff,
                    _ => {
                        wait_all_gone(Duration::ZERO);
                        continue;
                    }
                };
                IN_PANIC.store(false, std::sync::atomic::Ordering::SeqCst);
                finish(action, true);
            }
        }
    }));
}

/// Reap until no children are left or the time runs out.
fn wait_all_gone(limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        loop {
            let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            if pid == -1 {
                return true; // ECHILD: nobody left
            }
            if pid == 0 {
                break;
            }
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn swap_off() {
    let text = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    for line in text.lines().skip(1) {
        if let Some(dev) = line.split_whitespace().next() {
            if let Ok(c) = CString::new(unescape(dev)) {
                unsafe { libc::swapoff(c.as_ptr()) };
            }
        }
    }
}

/// Mount points to unmount at shutdown, newest first. Leaves / and the
/// kernel's own filesystems.
fn mount_points() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut points: Vec<String> = text
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(unescape)
        .filter(|mp| mp != "/" && !["/proc", "/sys", "/dev"].iter().any(|k| mp == k || mp.starts_with(&format!("{k}/"))))
        .collect();
    points.reverse();
    points
}

/// Unmount everything, in passes: one mount can keep another busy (a disk
/// image on /home mounted at /mnt), so keep going while each pass helps.
/// Whatever is still busy at the end is made read-only and detached.
fn unmount_all() {
    for _ in 0..6 {
        let before = mount_points();
        if before.is_empty() {
            return;
        }
        with_time_limit("unmounting filesystems", settings().disk_timeout, || {
            for mp in mount_points() {
                if let Ok(c) = CString::new(mp) {
                    unsafe { libc::umount2(c.as_ptr(), 0) };
                }
            }
        });
        detach_loop_devices();
        if mount_points() == before {
            break;
        }
    }
    with_time_limit("unmounting filesystems", settings().disk_timeout, || {
        for mp in mount_points() {
            say(&format!("{mp} is still busy; making it read-only"));
            if let Ok(c) = CString::new(mp) {
                unsafe {
                    libc::mount(std::ptr::null(), c.as_ptr(), std::ptr::null(), libc::MS_REMOUNT | libc::MS_RDONLY, std::ptr::null());
                    libc::umount2(c.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
    });
}

/// Loop devices (disk images attached with losetup or mount -o loop) keep
/// the filesystem their image lives on busy. Detach the unused ones.
fn detach_loop_devices() {
    const LOOP_CLR_FD: libc::c_ulong = 0x4C01;
    for e in std::fs::read_dir("/sys/block").into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("loop") || !e.path().join("loop/backing_file").exists() {
            continue;
        }
        let Ok(dev) = CString::new(format!("/dev/{name}")) else { continue };
        let fd = unsafe { libc::open(dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd >= 0 {
            unsafe {
                libc::ioctl(fd, LOOP_CLR_FD as _, 0);
                libc::close(fd);
            }
        }
    }
}

fn remount_root_read_only() {
    let root = CString::new("/").unwrap();
    let rc = unsafe {
        libc::mount(std::ptr::null(), root.as_ptr(), std::ptr::null(), libc::MS_REMOUNT | libc::MS_RDONLY, std::ptr::null())
    };
    if rc != 0 {
        say(&format!("couldn't make / read-only: {}", std::io::Error::last_os_error()));
    }
}

/// Close device-mapper devices: encrypted (LUKS) volumes and LVM volumes
/// that are no longer in use, so their keys are wiped from memory and the
/// disks are left clean. The one holding the root filesystem is still busy
/// and stays open; that's normal and safe once it's read-only.
fn close_mapped_devices() {
    #[repr(C)]
    struct DmIoctl {
        version: [u32; 3],
        data_size: u32,
        data_start: u32,
        target_count: u32,
        open_count: i32,
        flags: u32,
        event_nr: u32,
        padding: u32,
        dev: u64,
        name: [u8; 128],
        uuid: [u8; 129],
        data: [u8; 7],
    }
    const SIZE: usize = std::mem::size_of::<DmIoctl>();
    // _IOWR(0xfd, DM_DEV_REMOVE_CMD = 4, struct dm_ioctl)
    const DM_DEV_REMOVE: libc::c_ulong = (3 << 30) | ((SIZE as libc::c_ulong) << 16) | (0xfd << 8) | 4;

    let names = || -> Vec<String> {
        std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("dm-"))
            .filter_map(|e| std::fs::read_to_string(e.path().join("dm/name")).ok())
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect()
    };
    if names().is_empty() {
        return;
    }
    let path = b"/dev/mapper/control\0";
    let fd = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    // Stacked devices (LVM on LUKS) need several passes: top layer first.
    for _ in 0..5 {
        let mut closed_any = false;
        for name in names() {
            let mut io: DmIoctl = unsafe { std::mem::zeroed() };
            io.version = [4, 0, 0];
            io.data_size = SIZE as u32;
            io.data_start = SIZE as u32;
            for (d, b) in io.name.iter_mut().zip(name.bytes().take(127)) {
                *d = b;
            }
            if unsafe { libc::ioctl(fd, DM_DEV_REMOVE as _, &mut io) } == 0 {
                note(&format!("closed {name}"));
                closed_any = true;
            }
        }
        if !closed_any {
            break;
        }
    }
    unsafe { libc::close(fd) };
}

/// Where the time is saved at shutdown, for `clock_forward`.
const CLOCK_FILE: &str = "/var/lib/init-sv/clock";

/// The clock is never set earlier than this (this release's date).
const CLOCK_FLOOR: i64 = 1_795_737_600;

/// A machine without a clock battery (or with a dead one) starts in 1970,
/// which breaks certificates and makes fsck complain. Move the clock up to
/// the last shutdown; the network time service corrects it from there.
fn clock_forward() {
    let saved = std::fs::read_to_string(CLOCK_FILE).ok().and_then(|t| t.trim().parse::<i64>().ok());
    let target = saved.unwrap_or(0).max(CLOCK_FLOOR);
    if common::sys::unix_now() >= target {
        return;
    }
    let ts = libc::timespec { tv_sec: target as libc::time_t, tv_nsec: 0 };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } == 0 {
        say(&format!("the clock was behind; set it to {}", common::sys::date_time(target)));
    }
}

fn save_clock() {
    let now = common::sys::unix_now();
    if now < CLOCK_FLOOR {
        return;
    }
    let _ = std::fs::create_dir_all("/var/lib/init-sv");
    let _ = std::fs::write(CLOCK_FILE, format!("{now}\n"));
}

/// /proc mount and swap tables escape spaces and such as \040.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mount_basics() {
    // (what, where, type, flags, options)
    let nosuid = libc::MS_NOSUID;
    let nodev = libc::MS_NODEV;
    let noexec = libc::MS_NOEXEC;
    let list: &[(&str, &str, &str, libc::c_ulong, &str)] = &[
        ("proc", "/proc", "proc", nosuid | nodev | noexec, ""),
        ("sysfs", "/sys", "sysfs", nosuid | nodev | noexec, ""),
        ("devtmpfs", "/dev", "devtmpfs", nosuid, "mode=0755"),
        ("devpts", "/dev/pts", "devpts", nosuid | noexec, "gid=5,mode=0620,ptmxmode=0666"),
        ("shm", "/dev/shm", "tmpfs", nosuid | nodev, "mode=1777"),
        ("run", "/run", "tmpfs", nosuid | nodev, "mode=0755"),
        ("cgroup2", "/sys/fs/cgroup", "cgroup2", nosuid | nodev | noexec, "nsdelegate"),
    ];
    for &(what, at, fstype, flags, opts) in list {
        if is_mounted(at) {
            continue;
        }
        let _ = std::fs::create_dir_all(at);
        let c = |s: &str| CString::new(s).unwrap();
        let (w, a, t, o) = (c(what), c(at), c(fstype), c(opts));
        let rc = unsafe { libc::mount(w.as_ptr(), a.as_ptr(), t.as_ptr(), flags, o.as_ptr() as *const libc::c_void) };
        if rc != 0 {
            say(&format!("couldn't mount {at}: {}", std::io::Error::last_os_error()));
        }
    }
    // Mounts propagate between namespaces, as under systemd: container
    // runtimes and kubelet rely on it. (The kernel's default is private.)
    // Mounts made later under / inherit it.
    let root = CString::new("/").unwrap();
    let rc = unsafe { libc::mount(std::ptr::null(), root.as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_SHARED, std::ptr::null()) };
    if rc != 0 {
        say(&format!("couldn't make / shared: {}", std::io::Error::last_os_error()));
    }
}

fn is_mounted(path: &str) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| t.lines().any(|l| l.split(' ').nth(4).map(unescape).as_deref() == Some(path)))
        .unwrap_or(false)
}

/// Make sure stdin/stdout/stderr exist, pointing at the console.
fn ensure_console() {
    let open = unsafe { libc::fcntl(0, libc::F_GETFD) } != -1
        && unsafe { libc::fcntl(1, libc::F_GETFD) } != -1
        && unsafe { libc::fcntl(2, libc::F_GETFD) } != -1;
    if open {
        return;
    }
    let path = b"/dev/console\0";
    let fd = unsafe { libc::open(path.as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_NOCTTY) };
    if fd >= 0 {
        for target in 0..3 {
            if unsafe { libc::fcntl(target, libc::F_GETFD) } == -1 {
                unsafe { libc::dup2(fd, target) };
            }
        }
        if fd > 2 {
            unsafe { libc::close(fd) };
        }
    }
}

fn block_signals() -> i32 {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGCHLD, libc::SIGTERM, libc::SIGINT, libc::SIGUSR1, libc::SIGUSR2, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK)
    }
}

fn read_signals(fd: i32) -> Vec<i32> {
    let mut out = Vec::new();
    loop {
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::signalfd_siginfo>();
        let n = unsafe { libc::read(fd, &mut info as *mut _ as *mut libc::c_void, size) };
        if n != size as isize {
            return out;
        }
        out.push(info.ssi_signo as i32);
    }
}

fn unblock_all() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    }
}

/// `supervisor` next to this init binary, or in the usual places.
fn default_supervisor() -> String {
    if let Ok(me) = std::fs::read_link("/proc/self/exe") {
        if let Some(dir) = me.parent() {
            let p = dir.join("supervisor");
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    for p in ["/usr/bin/supervisor", "/usr/local/bin/supervisor", "/sbin/supervisor", "/bin/supervisor"] {
        if std::path::Path::new(p).exists() {
            return p.into();
        }
    }
    "supervisor".into()
}

/// Run as a normal command: support the classic `init 0` / `init 6`.
fn not_pid1() -> ! {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let sig = match arg.as_str() {
        "0" => Some(libc::SIGUSR2),
        "6" => Some(libc::SIGTERM),
        _ => None,
    };
    match sig {
        Some(sig) if common::sys::euid() == 0 => {
            let comm = std::fs::read_to_string("/proc/1/comm").unwrap_or_default();
            if comm.trim() != "init" {
                eprintln!("init: PID 1 isn't this init, so it can't be asked to do that.");
                std::process::exit(1);
            }
            unsafe { libc::kill(1, sig) };
            std::process::exit(0);
        }
        Some(_) => {
            eprintln!("init: that needs root.");
            std::process::exit(1);
        }
        None => {
            eprintln!(
                "init is process 1 and starts at boot; it isn't run by hand.\n\
                 To control services use svctrl (see `svctrl help`).\n\
                 `init 0` powers off and `init 6` reboots (as root)."
            );
            std::process::exit(1);
        }
    }
}
