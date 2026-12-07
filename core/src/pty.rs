//! Local shell on a pseudo-terminal (ConPTY on Windows, openpty on macOS) via `portable-pty`. Output is read on a
//! thread and the exit is waited for on another; both arrive as `PtyEvent`s on the channel `Terminal` drains.

use std::io::{self, Read, Write};
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::mpsc::Sender;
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
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    killer: Box<dyn ChildKiller + Send + Sync>,
}

impl LocalPty {
    /// Starts `cmd` on a `cols` x `rows` pseudo-terminal; its output and exit are sent to `events`.
    pub fn spawn(mut cmd: CommandBuilder, cols: u16, rows: u16, events: Sender<PtyEvent>) -> io::Result<LocalPty> {
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        let pair = native_pty_system().openpty(pty_size(cols, rows)).map_err(io::Error::other)?;
        let mut child = pair.slave.spawn_command(cmd).map_err(io::Error::other)?;
        // Our copy of the slave side must close, or the reader never sees end-of-file once the program exits.
        drop(pair.slave);
        let killer = child.clone_killer();
        let mut reader = pair.master.try_clone_reader().map_err(io::Error::other)?;
        let writer = pair.master.take_writer().map_err(io::Error::other)?;

        let data_events = events.clone();
        std::thread::Builder::new().name("pty-read".into()).spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if data_events.send(PtyEvent::Data(buffer[..read].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        })?;
        std::thread::Builder::new().name("pty-wait".into()).spawn(move || {
            let code = child.wait().ok().map(|status| status.exit_code() as i32);
            // The pseudo-terminal still delivers the program's last output for a moment after it exits.
            std::thread::sleep(Duration::from_millis(300));
            let _ = events.send(PtyEvent::Exit(code));
        })?;

        Ok(LocalPty { master: pair.master, writer, killer })
    }
}

impl Transport for LocalPty {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.write_all(bytes)?;
        self.writer.flush()
    }

    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        self.master.resize(pty_size(cols, rows)).map_err(io::Error::other)
    }

    fn close(&mut self) -> io::Result<()> {
        self.killer.kill()
    }
}

fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }
}
