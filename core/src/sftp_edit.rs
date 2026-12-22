//! Editing a server file with the local app that opens it: the file is downloaded into a cache folder, watched, and
//! every save is uploaded back — never over a server copy that changed meanwhile, and never at the cost of an edit
//! that has not reached the server yet.
//!
//! One manager task owns every session. The cache entry of a session holds the file, in a folder of its own so no
//! server name can collide with the rest, plus two small files that outlive the program: `.synced` (what the local file and the server copy looked like at the last sync, so an edit that never
//! got uploaded can be told from a copy that matches the server) and `.origin` (where the file came from).

use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use directories::ProjectDirs;
use russh::keys::ssh_key::Algorithm;
use sha1::{Digest, Sha1};
use tokio::sync::mpsc;

use crate::sftp::{FsError, FsErrorKind, SftpChannels, SftpEvent, local_child, remote_name, remote_parent};
use crate::sftp_transfer::{
    Choice, Connect, Direction, EditJob, EditOutcome, JobSpec, Sig, Transfers, mtime_nanos,
};
use crate::ssh::{Auth, ConnKey, Target};

pub type SessionId = u64;

/// Extensions that run code when opened. Whatever a server names a file, the system is never asked to open one of these;
/// a program the user picked may read it.
const EXECUTABLE: &[&str] = &[
    "exe", "com", "scr", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp",
    "lnk", "url", "reg", "cpl", "jar", "appref-ms", "application", "inf", "scf",
];
const MARKER: &str = ".synced";
const ORIGIN: &str = ".origin";
/// The folder of a cache entry that holds the edited file.
const FILE_DIR: &str = "f";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditChoice {
    /// Replace the server copy with the local file.
    Overwrite,
    /// Bring the server copy back over the local file.
    Discard,
    /// Keep the server copy and put the local file next to it under a new name.
    SaveAsCopy,
}

/// Requests to the edit sessions.
pub enum EditCmd {
    /// Downloads `remote_path` and starts watching it; `target`, `auth` and `known_key_algs` are as for
    /// `Cmd::Connect`. `program` is what the user picked to open it with, `None` for the system's choice; it comes back in
    /// `Ready`. Opening a file that is already open answers `Ready` again with the same local path.
    Open {
        key: ConnKey,
        target: Target,
        auth: Auth,
        known_key_algs: Vec<Algorithm>,
        remote_path: String,
        program: Option<PathBuf>,
    },
    /// Answers a `Conflict`.
    Resolve { session: SessionId, choice: EditChoice },
    /// Stops watching. The local copy stays until it is synced and old enough to be cleaned up.
    Close { session: SessionId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditState {
    Downloading,
    /// The local copy is in place: the app opens it, with `program` or the system's choice.
    Ready { local_path: PathBuf, program: Option<PathBuf> },
    Uploading,
    Synced,
    /// The server copy changed since it was downloaded; nothing is uploaded until `Resolve`.
    Conflict,
    Failed(FsError),
    /// Found at start-up: edits from an earlier run that never reached the server.
    Unsynced { local_path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditUpdate {
    /// 0 for what belongs to no open session: a refused file and the edits found at start-up.
    pub session: SessionId,
    pub key: ConnKey,
    pub remote_path: String,
    pub state: EditState,
}

/// Timing and place; the app uses `standard()`.
#[derive(Debug, Clone)]
pub struct EditOptions {
    /// The folder the cache entries live under (in a folder `edit` of its own).
    pub cache_dir: PathBuf,
    /// How often each open file is looked at.
    pub poll: Duration,
    /// How long a file must stay unchanged after a save before it is uploaded.
    pub settle: Duration,
    /// A synced cache entry untouched for this long is deleted at start-up.
    pub stale_after: Duration,
}

impl EditOptions {
    pub fn standard() -> EditOptions {
        let cache_dir = ProjectDirs::from("dev", "altor", "altor-shell")
            .map(|d| d.cache_dir().to_owned())
            .unwrap_or_else(|| std::env::temp_dir().join("altor-shell"));
        EditOptions {
            cache_dir,
            poll: Duration::from_secs(1),
            settle: Duration::from_secs(1),
            stale_after: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// The handle to the manager task.
#[derive(Clone)]
pub struct Edits {
    tx: mpsc::UnboundedSender<EditCmd>,
    unsynced: Arc<AtomicUsize>,
}

impl Edits {
    /// Starts the manager. Must run inside a tokio runtime. `unsynced` is kept at the number of files the user must
    /// not lose track of: edited and not yet on the server, being uploaded, or waiting on a conflict.
    pub(crate) fn spawn(
        transfers: Transfers,
        sftp: SftpChannels,
        options: EditOptions,
        unsynced: Arc<AtomicUsize>,
    ) -> Edits {
        let (tx, mut cmds) = mpsc::unbounded_channel();
        let (reply, mut done) = mpsc::unbounded_channel();
        let mut manager = Manager {
            root: options.cache_dir.join("edit"),
            transfers,
            sftp,
            options,
            reply,
            sessions: HashMap::new(),
            next: 0,
            unsynced: unsynced.clone(),
        };
        tokio::spawn(async move {
            manager.sweep();
            let mut ticker = tokio::time::interval(manager.options.poll.max(Duration::from_millis(1)));
            loop {
                tokio::select! {
                    cmd = cmds.recv() => match cmd {
                        Some(cmd) => manager.command(cmd),
                        None => break,
                    },
                    Some((session, outcome)) = done.recv() => manager.finished(session, outcome),
                    _ = ticker.tick() => manager.tick(),
                }
                manager.count();
            }
        });
        Edits { tx, unsynced }
    }

    pub fn command(&self, cmd: EditCmd) {
        let _ = self.tx.send(cmd);
    }

    /// Files edited here that the server does not have yet, for the quit guard.
    pub fn unsynced_count(&self) -> usize {
        self.unsynced.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Manager

#[derive(Clone, Copy)]
enum After {
    /// The first download: the app is told to open the file.
    Ready,
    /// A discarded edit: the file is already open in the app.
    Synced,
}

enum Phase {
    Downloading(After),
    Idle,
    /// A change was seen; the file must stay as it is for `settle` before it is uploaded.
    Settling { seen: Sig, since: Instant },
    /// The file as it looked at `seen` is on its way to the server.
    Uploading { seen: Sig, copy: bool },
    Conflict,
}

struct Session {
    key: ConnKey,
    connect: Connect,
    remote_path: String,
    dir: PathBuf,
    path: PathBuf,
    /// What the last request asked to open the file with.
    program: Option<PathBuf>,
    /// The server copy as of the last sync; `None` until the first download lands.
    baseline: Option<Sig>,
    /// The local file as of the last sync.
    synced: Option<Sig>,
    /// A save whose upload failed: not tried again until the file changes once more.
    gave_up: Option<Sig>,
    phase: Phase,
}

struct Manager {
    root: PathBuf,
    transfers: Transfers,
    sftp: SftpChannels,
    options: EditOptions,
    reply: mpsc::UnboundedSender<(u64, EditOutcome)>,
    sessions: HashMap<SessionId, Session>,
    next: SessionId,
    unsynced: Arc<AtomicUsize>,
}

impl Manager {
    fn command(&mut self, cmd: EditCmd) {
        match cmd {
            EditCmd::Open { key, target, auth, known_key_algs, remote_path, program } => {
                self.open(key, Connect { target, auth, known_key_algs }, remote_path, program);
            }
            EditCmd::Resolve { session, choice } => self.resolve(session, choice),
            EditCmd::Close { session } => {
                if let Some(s) = self.sessions.remove(&session) {
                    self.sftp.unmark_busy(&s.key, &s.remote_path);
                }
            }
        }
    }

    fn announce(&self, session: SessionId, key: &ConnKey, remote_path: &str, state: EditState) {
        let update = EditUpdate { session, key: key.clone(), remote_path: remote_path.to_owned(), state };
        self.sftp.emit(SftpEvent::Edit(update));
    }

    fn say(&self, id: SessionId, state: EditState) {
        if let Some(s) = self.sessions.get(&id) {
            self.announce(id, &s.key, &s.remote_path, state);
        }
    }

    fn say_ready(&self, id: SessionId) {
        if let Some(s) = self.sessions.get(&id) {
            self.say(id, EditState::Ready { local_path: s.path.clone(), program: s.program.clone() });
        }
    }

    fn open(&mut self, key: ConnKey, connect: Connect, remote_path: String, program: Option<PathBuf>) {
        let name = remote_name(&remote_path).to_owned();
        // Asked on every request: a script open in an editor must not run when it is opened again without one.
        let runs = program.is_none() && refused(&name);
        let found = self.sessions.iter_mut().find(|(_, s)| s.key == key && s.remote_path == remote_path);
        if let (false, Some((&id, s))) = (runs, found) {
            s.program = program;
            if !matches!(s.phase, Phase::Downloading(_)) {
                self.say_ready(id);
            }
            return;
        }
        let dir = self.root.join(digest(&key_text(&key))).join(digest(&remote_path));
        let path = match local_child(&dir.join(FILE_DIR), &name) {
            Ok(path) if !runs => path,
            _ => {
                let error = FsError::new(FsErrorKind::UnsafeName, format!("{name:?} is not opened from a server: download it instead"));
                return self.announce(0, &key, &remote_path, EditState::Failed(error));
            }
        };
        if let Err(e) = std::fs::create_dir_all(dir.join(FILE_DIR)).and_then(|()| std::fs::write(dir.join(ORIGIN), origin_text(&key, &remote_path))) {
            return self.announce(0, &key, &remote_path, EditState::Failed(FsError::new(FsErrorKind::Other, e.to_string())));
        }
        self.next += 1;
        let id = self.next;
        // Edits an earlier run left unsynced are what the user sees, not the server's copy: they are uploaded (or
        // meet a conflict) like any other save.
        let left = std::fs::metadata(&path).ok().map(|m| local_sig(&m)).zip(read_marker(&dir));
        let kept = left.filter(|(local, marker)| *local != marker.local);
        let mut session = Session {
            key: key.clone(),
            connect,
            remote_path: remote_path.clone(),
            dir,
            path,
            program,
            baseline: kept.map(|(_, marker)| marker.remote),
            synced: kept.map(|(_, marker)| marker.local),
            gave_up: None,
            phase: Phase::Idle,
        };
        self.sftp.mark_busy(&key, &remote_path);
        if kept.is_some() {
            self.sessions.insert(id, session);
            return self.say_ready(id);
        }
        session.phase = Phase::Downloading(After::Ready);
        self.sessions.insert(id, session);
        self.say(id, EditState::Downloading);
        self.download(id);
    }

    /// Fetches the server copy over whatever is in the cache entry.
    fn download(&self, id: SessionId) {
        let Some(s) = self.sessions.get(&id) else { return };
        let spec = JobSpec {
            direction: Direction::Download,
            source: s.remote_path.clone(),
            dest_dir: s.dir.join(FILE_DIR).to_string_lossy().into_owned(),
            priority: true,
        };
        self.send(id, spec, Choice::Overwrite, None);
    }

    fn send(&self, id: SessionId, spec: JobSpec, choice: Choice, expect: Option<Sig>) {
        let Some(s) = self.sessions.get(&id) else { return };
        let (key, connect, reply) = (s.key.clone(), s.connect.clone(), self.reply.clone());
        self.transfers.edit(EditJob { key, connect, spec, choice, expect, session: id, reply });
    }

    fn upload(&mut self, id: SessionId, seen: Sig, choice: Choice, expect: Option<Sig>) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        s.phase = Phase::Uploading { seen, copy: choice == Choice::KeepBoth };
        let spec = JobSpec {
            direction: Direction::Upload,
            source: s.path.to_string_lossy().into_owned(),
            dest_dir: remote_parent(&s.remote_path),
            priority: true,
        };
        self.say(id, EditState::Uploading);
        self.send(id, spec, choice, expect);
    }

    fn resolve(&mut self, id: SessionId, choice: EditChoice) {
        let Some(s) = self.sessions.get_mut(&id).filter(|s| matches!(s.phase, Phase::Conflict)) else { return };
        let seen = std::fs::metadata(&s.path).map(|m| local_sig(&m)).unwrap_or(Sig { size: 0, mtime: 0 });
        match choice {
            EditChoice::Overwrite => self.upload(id, seen, Choice::Overwrite, None),
            EditChoice::SaveAsCopy => self.upload(id, seen, Choice::KeepBoth, None),
            EditChoice::Discard => {
                s.phase = Phase::Downloading(After::Synced);
                self.say(id, EditState::Downloading);
                self.download(id);
            }
        }
    }

    /// A copy made for a session ended.
    fn finished(&mut self, id: SessionId, outcome: EditOutcome) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        match (&s.phase, outcome) {
            (&Phase::Downloading(after), EditOutcome::Downloaded { remote }) => {
                let Some(local) = std::fs::metadata(&s.path).ok().filter(Metadata::is_file).map(|m| local_sig(&m)) else {
                    let error = FsError::new(FsErrorKind::Other, "that is not a file");
                    return self.fail(id, error);
                };
                s.phase = Phase::Idle;
                s.baseline = Some(remote);
                s.synced = Some(local);
                write_marker(&s.dir, Marker { local, remote });
                match after {
                    After::Ready => self.say_ready(id),
                    After::Synced => self.say(id, EditState::Synced),
                }
            }
            (Phase::Downloading(_), EditOutcome::Failed(error)) => self.fail(id, error),
            (Phase::Uploading { copy, .. }, EditOutcome::Uploaded { local, remote }) => {
                // A copy leaves the server's file as it was: the next save is still checked against it.
                let baseline = if *copy { s.baseline } else { Some(remote) };
                self.synced(id, local, baseline);
            }
            // The upload failed after all, but a retry the transfer queue made on its own got through.
            (Phase::Idle, EditOutcome::Uploaded { local, remote }) => self.synced(id, local, Some(remote)),
            (Phase::Uploading { .. }, EditOutcome::Changed) => {
                s.phase = Phase::Conflict;
                self.say(id, EditState::Conflict);
            }
            (&Phase::Uploading { seen, .. }, EditOutcome::Failed(error)) => {
                s.gave_up = Some(seen);
                s.phase = Phase::Idle;
                self.say(id, EditState::Failed(error));
            }
            _ => {}
        }
    }

    fn synced(&mut self, id: SessionId, local: Sig, baseline: Option<Sig>) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        s.phase = Phase::Idle;
        s.synced = Some(local);
        s.baseline = baseline;
        if let Some(remote) = baseline {
            write_marker(&s.dir, Marker { local, remote });
        }
        self.say(id, EditState::Synced);
    }

    /// A session that cannot go on: its busy mark and its place in the map go.
    fn fail(&mut self, id: SessionId, error: FsError) {
        self.say(id, EditState::Failed(error));
        if let Some(s) = self.sessions.remove(&id) {
            self.sftp.unmark_busy(&s.key, &s.remote_path);
        }
    }

    /// Looks at every open file once: a change starts a wait, a file that stayed unchanged for the wait is uploaded.
    fn tick(&mut self) {
        let now = Instant::now();
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for id in ids {
            let Some(s) = self.sessions.get_mut(&id) else { continue };
            if !matches!(s.phase, Phase::Idle | Phase::Settling { .. }) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&s.path) else { continue };
            let local = local_sig(&meta);
            if s.synced == Some(local) {
                s.phase = Phase::Idle;
                continue;
            }
            match s.phase {
                Phase::Settling { seen, since } if seen == local => {
                    // An editor that keeps the file locked is asked again next time round, without an error.
                    if now.duration_since(since) >= self.options.settle && File::open(&s.path).is_ok() {
                        let expect = s.baseline;
                        self.upload(id, local, Choice::Overwrite, expect);
                    }
                }
                _ if s.gave_up == Some(local) => {}
                _ => s.phase = Phase::Settling { seen: local, since: now },
            }
        }
    }

    /// Publishes how many files hold edits the server does not have.
    fn count(&self) {
        let open = self.sessions.values().filter(|s| match s.phase {
            Phase::Downloading(_) => false,
            Phase::Uploading { .. } | Phase::Conflict => true,
            Phase::Idle | Phase::Settling { .. } => {
                std::fs::metadata(&s.path).is_ok_and(|m| Some(local_sig(&m)) != s.synced)
            }
        });
        self.unsynced.store(open.count(), Ordering::SeqCst);
    }

    /// Start-up cleanup: synced entries gone stale are deleted, entries holding edits the server never got are kept and
    /// reported once.
    fn sweep(&self) {
        let Ok(keys) = std::fs::read_dir(&self.root) else { return };
        for key_dir in keys.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            let Ok(entries) = std::fs::read_dir(&key_dir) else { continue };
            for dir in entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
                let Some((key, remote_path)) = read_origin(&dir) else { continue };
                let Ok(file) = local_child(&dir.join(FILE_DIR), remote_name(&remote_path)) else { continue };
                let meta = std::fs::metadata(&file).ok();
                let dirty = match (&meta, read_marker(&dir)) {
                    (Some(meta), Some(marker)) => local_sig(meta) != marker.local,
                    _ => false,
                };
                if dirty {
                    self.announce(0, &key, &remote_path, EditState::Unsynced { local_path: file });
                    continue;
                }
                let touched = meta.or_else(|| std::fs::metadata(&dir).ok()).and_then(|m| m.modified().ok());
                let age = touched.and_then(|t| SystemTime::now().duration_since(t).ok());
                if age.is_some_and(|age| age > self.options.stale_after) {
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
            // Only succeeds once empty.
            let _ = std::fs::remove_dir(&key_dir);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The cache entry

/// What the local file and the server copy looked like at the last sync.
#[derive(Clone, Copy)]
struct Marker {
    local: Sig,
    remote: Sig,
}

fn local_sig(meta: &Metadata) -> Sig {
    Sig { size: meta.len(), mtime: mtime_nanos(meta) }
}

fn write_marker(dir: &Path, marker: Marker) {
    let Marker { local, remote } = marker;
    let _ = std::fs::write(dir.join(MARKER), format!("{} {} {} {}", local.size, local.mtime, remote.size, remote.mtime));
}

fn read_marker(dir: &Path) -> Option<Marker> {
    let text = std::fs::read_to_string(dir.join(MARKER)).ok()?;
    let mut n = text.split_whitespace().map(str::parse::<u64>);
    let mut next = || n.next()?.ok();
    let local = Sig { size: next()?, mtime: next()? };
    let remote = Sig { size: next()?, mtime: next()? };
    Some(Marker { local, remote })
}

fn origin_text(key: &ConnKey, remote_path: &str) -> String {
    format!("{}\n{remote_path}", key_text(key))
}

fn read_origin(dir: &Path) -> Option<(ConnKey, String)> {
    let text = std::fs::read_to_string(dir.join(ORIGIN)).ok()?;
    let (key, remote_path) = text.split_once('\n')?;
    let mut parts = key.splitn(4, '\t');
    let key = match parts.next()? {
        "h" => ConnKey::Host(parts.next()?.to_owned()),
        "a" => ConnKey::Adhoc {
            user: parts.next()?.to_owned(),
            host: parts.next()?.to_owned(),
            port: parts.next()?.parse().ok()?,
        },
        _ => return None,
    };
    Some((key, remote_path.to_owned()))
}

fn key_text(key: &ConnKey) -> String {
    match key {
        ConnKey::Host(id) => format!("h\t{id}"),
        ConnKey::Adhoc { user, host, port } => format!("a\t{user}\t{host}\t{port}"),
    }
}

/// A folder name built from text the server or the user chose, so none of it reaches the file system.
fn digest(text: &str) -> String {
    Sha1::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A name that is opened by running it.
fn refused(name: &str) -> bool {
    let extension = name.rsplit_once('.').map(|(_, ext)| ext.to_lowercase());
    extension.is_some_and(|ext| EXECUTABLE.contains(&ext.as_str()))
}

#[cfg(test)]
mod tests;
