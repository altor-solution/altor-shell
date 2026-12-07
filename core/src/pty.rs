//! Local shell on a pseudo-terminal (ConPTY on Windows, openpty on macOS) via `portable-pty`. Output is read on a
//! thread and the exit is waited for on another; both arrive as `PtyEvent`s on the channel `Terminal` drains.

use std::io::{self, Read, Write};
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, SyncSender, channel};
use std::time::Duration;

use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::term::{PtyEvent, Transport};

/// The user's interactive shell, started in the home directory.
///
/// Windows: `pwsh.exe`, then `powershell.exe` (both searched on `PATH`), then `%ComSpec%`, then `cmd.exe`.
/// macOS: `$SHELL` as a login shell, or `/bin/zsh -l` when `$SHELL` is unset.
pub fn default_shell() -> CommandBuilder {
    let mut cmd = shell_command();
    if let Some(home) = std::env::home_dir() {
        cmd.cwd(home);
    }
    cmd
}

#[cfg(windows)]
fn shell_command() -> CommandBuilder {
    let program = ["pwsh.exe", "powershell.exe"]
        .into_iter()
        .find_map(find_in_path)
        .or_else(|| std::env::var_os("ComSpec").map(PathBuf::from).filter(|p| p.is_file()))
        .unwrap_or_else(|| PathBuf::from("cmd.exe"));
    CommandBuilder::new(program)
}

#[cfg(not(windows))]
fn shell_command() -> CommandBuilder {
    if std::env::var_os("SHELL").is_some_and(|s| !s.is_empty()) {
        // portable-pty starts `$SHELL` as a login shell (argv0 `-zsh`) for a default-program builder.
        CommandBuilder::new_default_prog()
    } else {
        let mut cmd = CommandBuilder::new("/bin/zsh");
        cmd.arg("-l");
        cmd
    }
}

#[cfg(windows)]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(name)).find(|p| p.is_file())
}

/// A program running on a local pseudo-terminal; the first `Transport`. It never reports `PtyEvent::Lost`.
pub struct LocalPty {
    /// Always set; taken only when the session is dropped, to be closed on another thread.
    master: Option<Box<dyn MasterPty + Send>>,
    /// Input for the `pty-write` thread.
    writer: Sender<Vec<u8>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    /// Set once the program has been reaped: its Unix pid may then belong to another process, never to be signalled.
    reaped: Arc<AtomicBool>,
}

impl LocalPty {
    /// Starts `cmd` on a `cols` x `rows` pseudo-terminal; its output and exit are sent to `events`. While `events` is
    /// full the output is not read, so the program waits on its pseudo-terminal.
    pub fn spawn(mut cmd: CommandBuilder, cols: u16, rows: u16, events: SyncSender<PtyEvent>) -> io::Result<LocalPty> {
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        let pair = native_pty_system().openpty(pty_size(cols, rows)).map_err(io::Error::other)?;
        let mut child = pair.slave.spawn_command(cmd).map_err(io::Error::other)?;
        // Our copy of the slave side must close, or the reader never sees end-of-file once the program exits.
        drop(pair.slave);
        let killer = child.clone_killer();
        let mut reader = pair.master.try_clone_reader().map_err(io::Error::other)?;
        let mut writer = pair.master.take_writer().map_err(io::Error::other)?;

        let data_events = events.clone();
        std::thread::Builder::new().name("pty-read".into()).spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            let mut forwarding = true;
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) if forwarding => forwarding = data_events.send(PtyEvent::Data(buffer[..read].to_vec())).is_ok(),
                    // Nobody listens any more, but the output is still read to the end: before Windows 11 24H2
                    // closing a pseudoconsole waits until its output has been read.
                    Ok(_) => {}
                }
            }
        })?;
        // Disconnects once the program has exited and been reaped.
        let (reaped_signal, wait_reaped) = channel::<()>();
        let reaped = Arc::new(AtomicBool::new(false));
        let mark_reaped = reaped.clone();
        let (input, queued) = channel::<Vec<u8>>();
        std::thread::Builder::new().name("pty-write".into()).spawn(move || {
            // Writes block once the terminal's input buffer is full and the program is not reading, so they happen
            // here and never on the caller's thread.
            for bytes in queued {
                if writer.write_all(&bytes).and_then(|()| writer.flush()).is_err() {
                    break;
                }
            }
            // Dropping a Unix pty writer types a newline and end-of-file into the terminal; only once the program
            // has exited can that no longer reach it.
            let _ = wait_reaped.recv();
            drop(writer);
        })?;
        std::thread::Builder::new().name("pty-wait".into()).spawn(move || {
            let code = child.wait().ok().map(|status| status.exit_code() as i32);
            mark_reaped.store(true, Ordering::SeqCst);
            drop(reaped_signal);
            // The pseudo-terminal still delivers the program's last output for a moment after it exits.
            std::thread::sleep(Duration::from_millis(300));
            let _ = events.send(PtyEvent::Exit(code));
        })?;

        Ok(LocalPty { master: Some(pair.master), writer: input, killer, reaped })
    }
}

impl Transport for LocalPty {
    /// Queues `bytes` for the program; fails once the terminal no longer accepts input.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.send(bytes.to_vec()).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        match &self.master {
            Some(master) => master.resize(pty_size(cols, rows)).map_err(io::Error::other),
            None => Ok(()),
        }
    }

    fn close(&mut self) -> io::Result<()> {
        self.killer.kill()
    }
}

impl Drop for LocalPty {
    /// Closing the session ends its program; the threads end once the program has exited and its output is read.
    fn drop(&mut self) {
        if !self.reaped.load(Ordering::SeqCst) {
            let _ = self.killer.kill();
        }
        if let Some(master) = self.master.take() {
            // Before Windows 11 24H2 closing a pseudoconsole waits until its output has been read, so it must not
            // block the caller (the UI thread). Should the thread fail to start, it is closed here instead.
            let _ = std::thread::Builder::new().name("pty-close".into()).spawn(move || drop(master));
        }
    }
}

fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term::OUTPUT_QUEUE;
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::Instant;

    /// Longer than any UI frame, far shorter than a hung call.
    const PROMPT: Duration = Duration::from_secs(2);

    /// A program that runs for many minutes and never reads its input.
    fn long_running() -> CommandBuilder {
        #[cfg(windows)]
        let cmd = {
            let mut cmd = CommandBuilder::new("ping.exe");
            cmd.args(["-n", "1000", "127.0.0.1"]);
            cmd
        };
        #[cfg(not(windows))]
        let cmd = {
            let mut cmd = CommandBuilder::new("sleep");
            cmd.arg("1000");
            cmd
        };
        cmd
    }

    #[test]
    fn closing_a_session_ends_its_program_without_blocking_the_caller() {
        let (tx, rx) = sync_channel(OUTPUT_QUEUE);
        let pty = LocalPty::spawn(long_running(), 80, 24, tx).expect("spawn on a local pty");

        let started = Instant::now();
        drop(pty);
        assert!(started.elapsed() < PROMPT, "closing blocked the caller for {:?}", started.elapsed());

        // The exit is reported, then every thread holding the channel ends.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut exited = false;
        loop {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(PtyEvent::Exit(_)) => exited = true,
                Ok(_) => {}
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("session still running after close (exit reported: {exited})"),
            }
        }
        assert!(exited, "the program's exit was never reported");
    }

    #[test]
    fn a_large_paste_into_a_program_that_never_reads_input_does_not_block_the_caller() {
        let (tx, _rx) = sync_channel(OUTPUT_QUEUE);
        let mut pty = LocalPty::spawn(long_running(), 80, 24, tx).expect("spawn on a local pty");

        let started = Instant::now();
        pty.write(&vec![b'a'; 1024 * 1024]).expect("input accepted");
        pty.write(b"more").expect("input accepted");
        assert!(started.elapsed() < PROMPT, "writing blocked the caller for {:?}", started.elapsed());

        let started = Instant::now();
        drop(pty);
        assert!(started.elapsed() < PROMPT, "closing blocked the caller for {:?}", started.elapsed());
    }
}
