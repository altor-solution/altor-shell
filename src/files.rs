//! The Files view of an SSH tab: two panes, this device on the left and the server on the right, kept per tab.
//!
//! `Hub` holds every tab's panes and decides what to ask the SFTP side for. It does no I/O and knows nothing of Slint,
//! so the rules that matter (when a channel opens, which views reload, what may be typed into a shell, how a name is
//! shown) are tested directly. The glue below it puts the shown tab's panes on the window and turns clicks into `Hub`
//! calls.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use altor_shell_core::sftp::{
    self, EntryKind, FilesView, FsEntry, FsError, FsErrorKind, FsOp, FsReply, MAX_LISTING, SftpEvent, SftpUser, TargetKind,
    remote_join, remote_name, remote_parent,
};
use altor_shell_core::sftp_edit::{EditChoice, EditCmd, EditState, EditUpdate, SessionId};
use altor_shell_core::sftp_transfer::{
    BatchId, Choice, Direction, JobId, JobSpec, SkipReason, TransferCmd, TransferState, TransferUpdate,
};
use altor_shell_core::ssh::{Cmd, ConnKey, Lease};
use slint::{ComponentHandle, Model, ModelRc, VecModel};

use crate::app_ctx::AppCtx;
use crate::files_address::{FolderRow, LOADING, NEW_FOLDER, NO_FOLDERS, cant_find, folder_rows, foot_text, unique_folder_name};
use crate::files_editor;
use crate::overlay::{self, Anchor, Item};
use crate::tabs::{Status, TabId, TabView, Tabs};
use crate::{App, DropGeo, FileRow, FilesBridge, Icons, Ov, TermLink, XferRow};

/// What a pane shows instead of rows while its tab has no live connection.
const DISCONNECTED: &str = "Disconnected — reconnecting…";
const CONNECTING: &str = "Connecting…";

/// `FileRow.kind`: the row that goes to the parent folder, a folder (or a link to one), anything else.
const ROW_UP: i32 = 0;
const ROW_DIR: i32 = 1;
const ROW_FILE: i32 = 2;
/// `FileRow.kind` of the "New folder" row whose name is being typed.
const ROW_NAMING: i32 = 3;

/// The modal id of the Files dialogs in `ui/files.slint`.
const MODAL: &str = "files";

/// `FilesBridge.dlg-kind` of the dialog that picks a program for a server file.
const EDIT_WITH: &str = "edit-with";

/// What a server folder being made is called in its notices.
const MKDIR: &str = "Create folder";

// ---------------------------------------------------------------------------------------------------------------
// Names, sizes, times

/// A name as the window shows it: control characters (C0, DEL, C1) and the bidirectional overrides, isolates and marks
/// become U+FFFD, so a file cannot dress up as another type or reorder the text around it. Operations keep using the
/// real name.
pub fn display_name(name: &str) -> String {
    name.chars().map(|c| if c.is_control() || is_bidi(c) { '\u{fffd}' } else { c }).collect()
}

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

/// The one line "Open in terminal here" types into the shell: `cd`, with the whole path as a single quoted argument.
/// `None` when the path holds a control character, which could end the line early or run something else.
pub fn cd_command(path: &str) -> Option<String> {
    if path.chars().any(char::is_control) {
        return None;
    }
    Some(format!("cd '{}'\r", path.replace('\'', "'\\''")))
}

/// `612 B`, `2.4 KB`, `48.2 MB`, `212 KB` (no tenths from 100 up).
pub fn format_size(bytes: u64) -> String {
    let (value, unit) = scaled(bytes);
    match unit {
        "B" => format!("{bytes} B"),
        _ if value >= 100.0 => format!("{value:.0} {unit}"),
        _ => format!("{value:.1} {unit}"),
    }
}

/// `41 GB`: free space, in whole units.
fn format_free(bytes: u64) -> String {
    let (value, unit) = scaled(bytes);
    format!("{value:.0} {unit}")
}

/// `bytes` in the largest unit (B, KB, MB, GB, TB) that keeps it at 1 or more.
fn scaled(bytes: u64) -> (f64, &'static str) {
    if bytes < 1024 {
        return (bytes as f64, "B");
    }
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    (value, UNITS[unit])
}

/// A proleptic Gregorian date from days since 1970-01-01.
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `Today 19:40`, `Dec 2`, or `Nov 30 2025` for another year; a dash when the server gave no time. `mtime` and `now` are
/// Unix seconds, `offset` the seconds the shown clock is ahead of UTC.
pub fn format_modified(mtime: u64, now: u64, offset: i64) -> String {
    if mtime == 0 {
        return "—".to_owned();
    }
    let at = i64::try_from(mtime).unwrap_or(i64::MAX).saturating_add(offset);
    let today = i64::try_from(now).unwrap_or(i64::MAX).saturating_add(offset);
    let (year, month, day) = civil(at.div_euclid(86_400));
    let (this_year, this_month, this_day) = civil(today.div_euclid(86_400));
    if (year, month, day) == (this_year, this_month, this_day) {
        let secs = at.rem_euclid(86_400);
        return format!("Today {:02}:{:02}", secs / 3_600, secs % 3_600 / 60);
    }
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS[(month - 1) as usize];
    if year == this_year { format!("{month} {day}") } else { format!("{month} {day} {year}") }
}

/// `drwxr-xr-x`: the kind and the nine permission bits.
fn mode_string(entry: &FsEntry) -> String {
    let kind = match entry.kind {
        EntryKind::Dir => 'd',
        EntryKind::Symlink { .. } => 'l',
        EntryKind::File => '-',
    };
    let mut out = String::from(kind);
    for shift in [6, 3, 0] {
        let bits = (entry.mode >> shift) & 0o7;
        out.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        out.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        out.push(if bits & 0o1 != 0 { 'x' } else { '-' });
    }
    out
}

fn octal(mode: u32) -> String {
    format!("{:o}", mode & 0o777)
}

/// Why `kind` stopped an operation, in the words the window uses.
fn error_text(error: &FsError) -> String {
    match error.kind {
        FsErrorKind::PermissionDenied => "Permission denied".to_owned(),
        FsErrorKind::NotFound => "Not found".to_owned(),
        FsErrorKind::Exists => "Already exists".to_owned(),
        FsErrorKind::NotEmpty => "The folder is not empty".to_owned(),
        FsErrorKind::Busy => "In use by a transfer or an open edit".to_owned(),
        FsErrorKind::Disconnected => "Disconnected from the server".to_owned(),
        FsErrorKind::TooLarge => "Too many entries to list".to_owned(),
        FsErrorKind::UnsafeName | FsErrorKind::Other => error.message.clone(),
    }
}

/// Folders (and links to them) first, each group by name without regard to case.
pub(crate) fn sort_entries(entries: &mut [FsEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir_like()
            .cmp(&a.is_dir_like())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Why `name` cannot be the name of a new or renamed server entry.
fn check_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        Err("Enter a name.".to_owned())
    } else if name == "." || name == ".." {
        Err("That name is reserved.".to_owned())
    } else if name.contains(['/', '\0']) {
        Err("A name cannot contain a slash.".to_owned())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A pane

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Loading,
    Ready,
    /// Shown instead of rows: an error, or the connection being gone.
    Message(String),
}

#[derive(Debug)]
struct Pane {
    entries: Vec<FsEntry>,
    /// Selected names; they outlive a reload of the same folder.
    selected: HashSet<String>,
    anchor: Option<String>,
    filter: String,
    content: Content,
    /// The "New folder" row is shown, its name being typed.
    naming: bool,
    /// Counts the listings shown anew (another folder, or the user's Refresh): each one plays the rows in.
    listing: u64,
    /// The next listing answers the user's Refresh.
    replay: bool,
}

impl Pane {
    fn new() -> Pane {
        Pane {
            entries: Vec::new(),
            selected: HashSet::new(),
            anchor: None,
            filter: String::new(),
            content: Content::Loading,
            naming: false,
            listing: 0,
            replay: false,
        }
    }

    /// The entries the filter lets through, in listing order.
    fn visible(&self) -> Vec<&FsEntry> {
        let wanted = self.filter.to_lowercase();
        self.entries.iter().filter(|e| wanted.is_empty() || e.name.to_lowercase().contains(&wanted)).collect()
    }

    fn set_entries(&mut self, mut entries: Vec<FsEntry>) {
        sort_entries(&mut entries);
        let names: HashSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        self.selected.retain(|n| names.contains(n.as_str()));
        if self.anchor.as_ref().is_some_and(|a| !names.contains(a.as_str())) {
            self.anchor = None;
        }
        self.entries = entries;
        if self.content == Content::Loading || std::mem::take(&mut self.replay) {
            self.listing += 1;
        }
        self.content = Content::Ready;
    }

    /// A different folder: nothing carries over.
    fn clear(&mut self) {
        self.entries.clear();
        self.selected.clear();
        self.anchor = None;
        self.filter.clear();
        self.content = Content::Loading;
        self.naming = false;
        self.replay = false;
    }

    /// A click on the `idx`th visible entry: alone, added or removed with Ctrl, or the range from the last click with
    /// Shift.
    fn select(&mut self, idx: usize, ctrl: bool, shift: bool) {
        let names: Vec<String> = self.visible().iter().map(|e| e.name.clone()).collect();
        let Some(name) = names.get(idx).cloned() else { return };
        let from = self.anchor.as_ref().and_then(|a| names.iter().position(|n| n == a));
        match (shift, from) {
            (true, Some(from)) => {
                if !ctrl {
                    self.selected.clear();
                }
                self.selected.extend(names[from.min(idx)..=from.max(idx)].iter().cloned());
            }
            _ if ctrl => {
                if !self.selected.remove(&name) {
                    self.selected.insert(name.clone());
                }
                self.anchor = Some(name);
            }
            _ => {
                self.selected.clear();
                self.selected.insert(name.clone());
                self.anchor = Some(name);
            }
        }
    }

    fn select_only(&mut self, name: &str) {
        self.selected.clear();
        self.selected.insert(name.to_owned());
        self.anchor = Some(name.to_owned());
    }

    /// The selected entries the filter lets through, in listing order: what is not on screen is never acted on. Hidden
    /// ones stay selected and count again once the filter shows them.
    fn selection(&self) -> Vec<FsEntry> {
        self.visible().into_iter().filter(|e| self.selected.contains(&e.name)).cloned().collect()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The panes' state

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Local,
    Server,
}

impl Side {
    pub fn from_index(index: i32) -> Side {
        if index == 0 { Side::Local } else { Side::Server }
    }
}

/// Where the local pane is: a folder, or on Windows the list of drives above every drive root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalLoc {
    Drives,
    Dir(PathBuf),
}

impl LocalLoc {
    fn parent(&self) -> Option<LocalLoc> {
        match self {
            LocalLoc::Drives => None,
            LocalLoc::Dir(path) => match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => Some(LocalLoc::Dir(parent.to_path_buf())),
                _ if cfg!(windows) => Some(LocalLoc::Drives),
                _ => None,
            },
        }
    }

    /// `(label, place)` of every step from the top down to here.
    fn trail(&self) -> Vec<(String, LocalLoc)> {
        match self {
            LocalLoc::Drives => vec![("This PC".to_owned(), LocalLoc::Drives)],
            LocalLoc::Dir(path) => {
                let mut steps: Vec<(String, LocalLoc)> = path
                    .ancestors()
                    .map(|a| {
                        let label = match a.file_name() {
                            Some(name) => name.to_string_lossy().into_owned(),
                            None => a.to_string_lossy().trim_end_matches(['\\', '/']).to_owned(),
                        };
                        (if label.is_empty() { "/".to_owned() } else { label }, LocalLoc::Dir(a.to_path_buf()))
                    })
                    .collect();
                steps.reverse();
                steps
            }
        }
    }

    /// Where activating the folder `name` of this place leads.
    fn child(&self, name: &str) -> LocalLoc {
        match self {
            LocalLoc::Drives => LocalLoc::Dir(PathBuf::from(format!("{name}\\"))),
            LocalLoc::Dir(path) => LocalLoc::Dir(path.join(name)),
        }
    }
}

/// The folder the local pane starts in: the user's home, else the drives (Windows) or the root.
fn local_home() -> LocalLoc {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    match std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_dir()) {
        Some(home) => LocalLoc::Dir(home),
        None if cfg!(windows) => LocalLoc::Drives,
        None => LocalLoc::Dir(PathBuf::from("/")),
    }
}

#[derive(Debug)]
struct Local {
    loc: LocalLoc,
    /// Tells the listing asked for last from an older one that answers late.
    seq: u64,
    pane: Pane,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channel {
    Closed,
    /// An open in flight for this connection generation.
    Opening(u64),
    Open(u64),
    /// Opening or using generation `n` failed; not retried until the user asks or a new generation comes.
    Failed(u64),
}

#[derive(Debug)]
struct Server {
    key: ConnKey,
    channel: Channel,
    /// Created by the first `Opened`, with the server's starting folder.
    view: Option<FilesView>,
    /// The server's starting folder as the latest `Opened` reported it: what `~` means in a typed address.
    home: String,
    pane: Pane,
    /// Bytes free on the server's root file system, once the server said.
    free: Option<u64>,
    /// The tab shows this view now.
    shown: bool,
}

#[derive(Debug)]
struct FilesTab {
    server: Server,
    local: Local,
}

/// What the Hub learned about the tab's connection.
#[derive(Clone, Debug)]
pub struct Conn {
    /// The lease on a live connection; `None` while the tab is connecting, lost or reconnecting.
    pub lease: Option<Lease>,
    /// What the server pane says while there is no lease.
    pub down: String,
}

impl Conn {
    pub fn of(link: &crate::tabs::FilesLink) -> Conn {
        let down = match link.status {
            Status::Connecting => CONNECTING,
            Status::Reconnecting => DISCONNECTED,
            _ => "Disconnected",
        };
        Conn { lease: link.lease.clone(), down: down.to_owned() }
    }
}

/// A listing the local pane needs, to be run off the UI thread.
#[derive(Clone, Debug)]
pub struct LocalRequest {
    pub tab: TabId,
    pub seq: u64,
    pub loc: LocalLoc,
    /// For the folder menu of a crumb (`seq` is its request), not the pane.
    pub menu: bool,
}

#[derive(Debug)]
enum Pending {
    List { seq: u64 },
    Space,
    /// A change the user asked for; `select` is the name to leave selected afterwards.
    Change { what: &'static str, select: Option<String> },
    /// A typed address (`typed` as typed): the folder is entered only once the server says `path` is one.
    Goto { path: String, typed: String },
    /// The folders of a crumb's folder, for the menu under its › (`req` tells it from a menu asked for later).
    Folders { req: u64 },
}

/// The rows of a crumb's folder menu, or why its folder could not be read.
type MenuRows = Result<Vec<FolderRow>, String>;

/// The menu of a crumb's ›: which crumb, the folder of the step after it (ticked), and its rows once known.
struct FolderMenu {
    tab: TabId,
    side: Side,
    index: usize,
    req: u64,
    next: Option<String>,
    rows: Option<MenuRows>,
}

/// What the address bar of a pane learned about the path typed into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typed {
    /// The pane went there: the bar shows crumbs again.
    Taken,
    /// It was refused, with a notice: the bar stays a field and shakes.
    Refused,
}

/// Something to tell the user.
pub struct Notice {
    pub text: String,
    pub error: bool,
    pub action: Option<NoticeAction>,
}

impl Notice {
    fn new(text: String, error: bool) -> Notice {
        Notice { text, error, action: None }
    }
}

/// One row of a pane as the window shows it.
pub struct RowView {
    pub name: String,
    pub kind: i32,
    pub link: bool,
    pub size: String,
    pub modified: String,
    pub perms: String,
    pub selected: bool,
}

/// A pane as the window shows it.
pub struct PaneView {
    pub trail: Vec<String>,
    /// The whole path as typed into the address bar: the real one, not the sanitised crumbs.
    pub path: String,
    pub rows: Vec<RowView>,
    pub up_enabled: bool,
    pub foot: String,
    pub note: String,
    pub filter: String,
    /// The pane's listing count (`Pane::listing`).
    pub listing: u64,
    /// The "New folder" row is shown.
    pub naming: bool,
}

fn user_of(tab: TabId) -> SftpUser {
    SftpUser::View(u64::from(tab.unsigned_abs()))
}

fn tab_of(user: &SftpUser) -> Option<TabId> {
    match user {
        SftpUser::View(n) => TabId::try_from(*n).ok(),
        SftpUser::Transfers | SftpUser::Edit => None,
    }
}

enum Step {
    /// The channel is open for this connection.
    Usable,
    /// Nothing to do yet: opening, failed, or no connection.
    Wait,
    Open(Cmd),
}

/// What a drop copies, ready for the queue.
pub struct Plan {
    pub key: ConnKey,
    pub direction: Direction,
    /// The folder the files go into, as a path of the receiving side.
    pub dest: String,
    pub specs: Vec<JobSpec>,
    /// `(name, size, mtime)` of what was dropped.
    pub items: Vec<(String, u64, u64)>,
}

/// A file of this device to open, with `program` or the system's choice.
pub struct OpenFile {
    path: PathBuf,
    program: Option<PathBuf>,
    /// The server file it is the local copy of.
    origin: Option<(ConnKey, String)>,
}

/// Every tab's Files state.
pub struct Hub {
    tabs: HashMap<TabId, FilesTab>,
    next_op: u64,
    ops: HashMap<u64, Pending>,
    notices: Vec<Notice>,
    local_requests: Vec<LocalRequest>,
    dirty: bool,
    pub xfers: Xfers,
    /// Server files the user opened, by path, for the edit sessions.
    edit_requests: Vec<String>,
    /// Files of this device ready to be opened.
    opens: Vec<OpenFile>,
    edit_asks: VecDeque<EditAsk>,
    /// Edits found at start-up that never reached the server.
    unsynced: Vec<PathBuf>,
    /// What became of the paths typed into the address bars, by tab and pane.
    typed: Vec<(TabId, Side, Typed)>,
    /// The open folder menu of a crumb, while its rows are read or until they are shown.
    folder_menu: Option<FolderMenu>,
    /// Folders just made, by tab and pane: their rows flash.
    made: Vec<(TabId, Side, String)>,
}

impl Hub {
    pub fn new() -> Hub {
        Hub {
            tabs: HashMap::new(),
            next_op: 1,
            ops: HashMap::new(),
            notices: Vec::new(),
            local_requests: Vec::new(),
            dirty: true,
            xfers: Xfers::default(),
            edit_requests: Vec::new(),
            opens: Vec::new(),
            edit_asks: VecDeque::new(),
            unsynced: Vec::new(),
            typed: Vec::new(),
            folder_menu: None,
            made: Vec::new(),
        }
    }

    pub fn take_typed(&mut self) -> Vec<(TabId, Side, Typed)> {
        std::mem::take(&mut self.typed)
    }

    pub fn take_made(&mut self) -> Vec<(TabId, Side, String)> {
        std::mem::take(&mut self.made)
    }

    /// The folder menu of crumb `index` of a pane. The folder shown answers at once; another one is read (off the UI
    /// thread here, by the server there) and its rows come later from `take_folder_menu`. Returns the rows when known.
    pub fn crumb_folders(&mut self, tab: TabId, side: Side, index: usize) -> (Option<MenuRows>, Vec<Cmd>) {
        let req = self.next_op;
        self.next_op += 1;
        self.folder_menu = None;
        let Some(t) = self.tabs.get(&tab) else { return (None, Vec::new()) };
        match side {
            Side::Local => {
                let trail = t.local.loc.trail();
                let Some((_, loc)) = trail.get(index).cloned() else { return (None, Vec::new()) };
                let next = self.crumb_next(tab, side, index);
                if index + 1 == trail.len() && t.local.pane.content == Content::Ready {
                    return (Some(Ok(folder_rows(&t.local.pane.entries, None))), Vec::new());
                }
                self.local_requests.push(LocalRequest { tab, seq: req, loc, menu: true });
                self.folder_menu = Some(FolderMenu { tab, side, index, req, next, rows: None });
                (None, Vec::new())
            }
            Side::Server => {
                let Some(dir) = self.server_dir(tab) else { return (None, Vec::new()) };
                let trail = remote_trail(&dir);
                let Some((_, path)) = trail.get(index).cloned() else { return (None, Vec::new()) };
                let next = self.crumb_next(tab, side, index);
                if index + 1 == trail.len() && t.server.pane.content == Content::Ready {
                    return (Some(Ok(folder_rows(&t.server.pane.entries, None))), Vec::new());
                }
                let cmds = self.send(tab, FsOp::List { dir: path, seq: 0 }, Pending::Folders { req });
                if cmds.is_empty() {
                    return (Some(Err("Not connected.".to_owned())), Vec::new());
                }
                self.folder_menu = Some(FolderMenu { tab, side, index, req, next, rows: None });
                (None, cmds)
            }
        }
    }

    /// The name of the step after crumb `index` of a pane: the folder its menu ticks.
    fn crumb_next(&self, tab: TabId, side: Side, index: usize) -> Option<String> {
        match side {
            Side::Local => self.local_loc(tab)?.trail().get(index + 1).map(|(label, _)| label.clone()),
            Side::Server => remote_trail(&self.server_dir(tab)?).get(index + 1).map(|(_, p)| remote_name(p).to_owned()),
        }
    }

    /// The listing of the folder menu asked for with `req` arrived.
    fn folders_listed(&mut self, req: u64, result: Result<Vec<FsEntry>, String>) {
        if let Some(menu) = self.folder_menu.as_mut().filter(|m| m.req == req) {
            menu.rows = Some(result.map(|entries| folder_rows(&entries, menu.next.as_deref())));
            self.dirty = true;
        }
    }

    /// The folder menu whose rows arrived: `(tab, side, crumb index, rows)`.
    pub fn take_folder_menu(&mut self) -> Option<(TabId, Side, usize, MenuRows)> {
        if self.folder_menu.as_ref().is_some_and(|m| m.rows.is_some()) {
            let m = self.folder_menu.take()?;
            return Some((m.tab, m.side, m.index, m.rows?));
        }
        None
    }

    /// Where folder `name` of crumb `index` of a pane leads.
    pub fn crumb_child(&self, tab: TabId, side: Side, index: usize, name: &str) -> Option<TrailStep> {
        match self.trail_target(tab, side, index)? {
            TrailStep::Local(loc) => Some(TrailStep::Local(loc.child(name))),
            TrailStep::Server(path) => Some(TrailStep::Server(remote_join(&path, name))),
        }
    }

    /// Shows the "New folder" row of a pane, when its folder is listed and can take one.
    pub fn start_naming(&mut self, tab: TabId, side: Side) -> bool {
        let Some(t) = self.tabs.get_mut(&tab) else { return false };
        let (pane, usable) = match side {
            Side::Local => (&mut t.local.pane, matches!(t.local.loc, LocalLoc::Dir(_))),
            Side::Server => (&mut t.server.pane, t.server.view.is_some()),
        };
        if !usable || pane.content != Content::Ready {
            return false;
        }
        pane.naming = true;
        self.dirty = true;
        true
    }

    /// The "New folder" row of a pane got its name, or was given up: it goes.
    pub fn stop_naming(&mut self, tab: TabId, side: Side) {
        if let Some(pane) = self.pane_mut(tab, side) {
            pane.naming = false;
            self.dirty = true;
        }
    }

    /// The name a folder made as `typed` in a pane gets: the first of `typed`, `typed (2)`… not taken there (without
    /// regard to case on this device).
    pub fn new_folder_name(&self, tab: TabId, side: Side, typed: &str) -> String {
        let names = self.pane(tab, side).map(|p| p.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>()).unwrap_or_default();
        unique_folder_name(typed.trim(), names, side == Side::Local)
    }

    /// The user's Refresh of a pane: its next listing plays the rows in again.
    pub fn replay_rows(&mut self, tab: TabId, side: Side) {
        if let Some(pane) = self.pane_mut(tab, side) {
            pane.replay = true;
        }
    }

    pub fn take_notices(&mut self) -> Vec<Notice> {
        let failed = std::mem::take(&mut self.xfers.new_failures);
        if failed > 0 {
            self.notices.push(Notice::new(format!("{} — Show transfers to retry", transfers_failed(failed)), true));
        }
        if let Some(first) = self.unsynced.first().cloned() {
            let names: Vec<String> = self.unsynced.iter().filter_map(|p| p.file_name()).map(|n| display_name(&n.to_string_lossy())).collect();
            let text = format!("Edits from an earlier session never reached the server: {}", names.join(", "));
            let folder = first.parent().map(Path::to_path_buf);
            self.unsynced.clear();
            self.notices.push(Notice { text, error: true, action: folder.map(NoticeAction::OpenFolder) });
        }
        std::mem::take(&mut self.notices)
    }

    /// The server files to start edit sessions for.
    pub fn take_edit_requests(&mut self) -> Vec<String> {
        std::mem::take(&mut self.edit_requests)
    }

    /// The files of this device to open now.
    pub fn take_opens(&mut self) -> Vec<OpenFile> {
        std::mem::take(&mut self.opens)
    }

    pub fn take_edit_ask(&mut self) -> Option<(SessionId, String)> {
        self.edit_asks.pop_front().map(|a| (a.session, a.name))
    }

    /// Whether the transfer bar or list has to be redrawn.
    pub fn take_xfer_dirty(&mut self, may_progress: bool) -> bool {
        self.xfers.take_dirty(may_progress)
    }

    /// Whether closing the window would cut off a transfer or an edit the server has not got yet.
    pub fn quit_blocked(&self, unsynced_edits: usize) -> bool {
        unsynced_edits > 0 || self.xfers.live_count() > 0
    }

    /// The connection of the tab's server pane.
    pub fn server_key(&self, tab: TabId) -> Option<ConnKey> {
        self.tabs.get(&tab).map(|t| t.server.key.clone())
    }

    /// What an edit session reported.
    fn edit_update(&mut self, update: EditUpdate) {
        let EditUpdate { session, key, remote_path, state } = update;
        let name = display_name(remote_name(&remote_path));
        match state {
            EditState::Ready { local_path, program } => {
                self.opens.push(OpenFile { path: local_path, program, origin: Some((key, remote_path)) });
            }
            EditState::Synced => self.notices.push(Notice::new(format!("Saved {name} to the server"), false)),
            EditState::Conflict => self.edit_asks.push_back(EditAsk { session, name }),
            EditState::Failed(error) if error.kind == FsErrorKind::UnsafeName => self.notices.push(Notice {
                text: format!("{name} could run a program, so it only opens in an editor you pick with Edit with…, or once downloaded"),
                error: false,
                action: Some(NoticeAction::Download { key, remote_path }),
            }),
            EditState::Failed(error) => self.notices.push(Notice::new(format!("{name}: {}", error_text(&error)), true)),
            EditState::Unsynced { local_path } => self.unsynced.push(local_path),
            EditState::Downloading | EditState::Uploading => {}
        }
    }

    /// What dropping the selection of `from` on the other pane would copy. `row` is the row of that pane the drop
    /// landed on (as a click reports it), `-1` for none: a folder row takes the files into it, anything else puts them
    /// in the pane's own folder. `Err("")` when there is nothing to do.
    pub fn plan_drop(&self, tab: TabId, from: Side, row: i32) -> Result<Plan, String> {
        let t = self.tabs.get(&tab).ok_or_else(String::new)?;
        let to = if from == Side::Local { Side::Server } else { Side::Local };
        let selection = self.selection(tab, from);
        if selection.is_empty() {
            return Err(String::new());
        }
        let target = self.folder_at(tab, to, row);
        let items: Vec<(String, u64, u64)> = selection.iter().map(|e| (e.name.clone(), e.size, e.mtime)).collect();
        let path_of = |dir: &LocalLoc, name: &str| match dir {
            LocalLoc::Dir(path) => Ok(path.join(name).to_string_lossy().into_owned()),
            LocalLoc::Drives => Err("Open a drive first.".to_owned()),
        };
        let (direction, dest, specs) = match from {
            Side::Local => {
                let server = self.server_dir(tab).ok_or("The server folder is not open yet.")?;
                let dest = match &target {
                    Some(folder) => remote_join(&server, &folder.name),
                    None => server,
                };
                let specs = selection
                    .iter()
                    .map(|e| {
                        path_of(&t.local.loc, &e.name).map(|source| JobSpec {
                            direction: Direction::Upload,
                            source,
                            dest_dir: dest.clone(),
                            priority: false,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                (Direction::Upload, dest, specs)
            }
            Side::Server => {
                let server = self.server_dir(tab).ok_or("The server folder is not open yet.")?;
                let place = match &target {
                    Some(folder) => t.local.loc.child(&folder.name),
                    None => t.local.loc.clone(),
                };
                let LocalLoc::Dir(place) = place else { return Err("Open a drive first.".to_owned()) };
                let dest = place.to_string_lossy().into_owned();
                let specs = selection
                    .iter()
                    .map(|e| JobSpec {
                        direction: Direction::Download,
                        source: remote_join(&server, &e.name),
                        dest_dir: dest.clone(),
                        priority: false,
                    })
                    .collect();
                (Direction::Download, dest, specs)
            }
        };
        Ok(Plan { key: t.server.key.clone(), direction, dest, specs, items })
    }

    /// The folder on row `row` of a pane (as a click reports it), `None` for a file, the `..` row, or no row.
    fn folder_at(&self, tab: TabId, side: Side, row: i32) -> Option<FsEntry> {
        usize::try_from(row)
            .ok()
            .and_then(|r| r.checked_sub(self.lead_rows(tab, side)))
            .and_then(|i| self.entry_at(tab, side, i))
            .filter(FsEntry::is_dir_like)
    }

    /// What dropping `paths` (files and folders of this device, from the system) on the server pane would upload; `row`
    /// is the server row they landed on, `-1` for none. A folder row takes them into it, anything else into the pane's
    /// own folder. `Err("")` when there is nothing to do.
    pub fn plan_upload(&self, tab: TabId, paths: &[PathBuf], row: i32) -> Result<Plan, String> {
        let t = self.tabs.get(&tab).ok_or_else(String::new)?;
        let server = self.server_dir(tab).ok_or("The server folder is not open yet.")?;
        let dest = match self.folder_at(tab, Side::Server, row) {
            Some(folder) => remote_join(&server, &folder.name),
            None => server,
        };
        let mut specs = Vec::new();
        let mut items = Vec::new();
        for path in paths {
            let Some(name) = path.file_name() else { continue };
            let meta = std::fs::metadata(path).ok();
            let mtime = meta.as_ref().map_or(0, mtime_secs);
            items.push((name.to_string_lossy().into_owned(), meta.map_or(0, |m| m.len()), mtime));
            specs.push(JobSpec {
                direction: Direction::Upload,
                source: path.to_string_lossy().into_owned(),
                dest_dir: dest.clone(),
                priority: false,
            });
        }
        if specs.is_empty() {
            return Err(String::new());
        }
        Ok(Plan { key: t.server.key.clone(), direction: Direction::Upload, dest, specs, items })
    }

    pub fn take_local_requests(&mut self) -> Vec<LocalRequest> {
        std::mem::take(&mut self.local_requests)
    }

    /// Whether anything a pane shows changed since the last call.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.dirty, false)
    }

    /// The tabs whose Files view is shown.
    pub fn shown(&self) -> Vec<TabId> {
        self.tabs.iter().filter(|(_, t)| t.server.shown).map(|(id, _)| *id).collect()
    }

    /// The tab's Files view is shown now. The channel opens the first time only; later the folders just reload, because
    /// the other side may have changed them.
    pub fn show(&mut self, tab: TabId, key: &ConnKey, conn: &Conn) -> Vec<Cmd> {
        if !self.tabs.contains_key(&tab) {
            let local = Local { loc: local_home(), seq: 0, pane: Pane::new() };
            let server = Server { key: key.clone(), channel: Channel::Closed, view: None, home: String::new(), pane: Pane::new(), free: None, shown: false };
            self.tabs.insert(tab, FilesTab { server, local });
            self.local_load(tab, true);
        } else {
            self.local_load(tab, false);
        }
        if let Some(t) = self.tabs.get_mut(&tab) {
            t.server.shown = true;
        }
        self.dirty = true;
        self.reconnect_or_reload(tab, conn)
    }

    /// The tab's Files view is not shown any more; its state and its channel stay.
    pub fn hide(&mut self, tab: TabId) {
        if let Some(t) = self.tabs.get_mut(&tab) {
            t.server.shown = false;
        }
    }

    /// The tab is closed: its channel is given up, if it ever opened one.
    pub fn remove(&mut self, tab: TabId) -> Vec<Cmd> {
        let Some(t) = self.tabs.remove(&tab) else { return Vec::new() };
        match t.server.channel {
            Channel::Opening(_) | Channel::Open(_) => vec![Cmd::CloseSftp { key: t.server.key, user: user_of(tab) }],
            Channel::Closed | Channel::Failed(_) => Vec::new(),
        }
    }

    /// Once per frame for a shown tab: follows the tab's connection, reopening the channel on a new one.
    pub fn sync(&mut self, tab: TabId, conn: &Conn) -> Vec<Cmd> {
        if !self.tabs.get(&tab).is_some_and(|t| t.server.shown) {
            return Vec::new();
        }
        match self.connect(tab, conn, false) {
            Step::Open(cmd) => vec![cmd],
            Step::Usable | Step::Wait => Vec::new(),
        }
    }

    /// The Refresh button, or the window coming back to the front: both panes read their folder again.
    pub fn refresh(&mut self, tab: TabId, side: Side, conn: &Conn) -> Vec<Cmd> {
        match side {
            Side::Local => {
                self.local_load(tab, false);
                Vec::new()
            }
            Side::Server => self.reconnect_or_reload(tab, conn),
        }
    }

    fn reconnect_or_reload(&mut self, tab: TabId, conn: &Conn) -> Vec<Cmd> {
        match self.connect(tab, conn, true) {
            Step::Usable => self.list(tab, None),
            Step::Open(cmd) => vec![cmd],
            Step::Wait => Vec::new(),
        }
    }

    /// Brings the channel in line with the tab's connection: opens it when it is not open for the live generation.
    fn connect(&mut self, tab: TabId, conn: &Conn, retry_failed: bool) -> Step {
        let Some(t) = self.tabs.get_mut(&tab) else { return Step::Wait };
        let s = &mut t.server;
        let Some(lease) = conn.lease.clone() else {
            s.channel = Channel::Closed;
            let down = Content::Message(conn.down.clone());
            if s.pane.content != down {
                s.pane.content = down;
                self.dirty = true;
            }
            return Step::Wait;
        };
        let generation = lease.generation;
        let reopen = match s.channel {
            Channel::Closed => true,
            Channel::Opening(g) => g != generation,
            Channel::Open(g) if g == generation => return Step::Usable,
            Channel::Open(_) => true,
            Channel::Failed(g) => retry_failed || g != generation,
        };
        if !reopen {
            return Step::Wait;
        }
        s.channel = Channel::Opening(generation);
        if s.pane.entries.is_empty() {
            s.pane.content = Content::Loading;
        }
        self.dirty = true;
        Step::Open(Cmd::OpenSftp { lease, user: user_of(tab) })
    }

    fn next_op(&mut self, pending: Pending) -> u64 {
        let id = self.next_op;
        self.next_op += 1;
        self.ops.insert(id, pending);
        id
    }

    /// Sends `op` on the tab's open channel.
    fn send(&mut self, tab: TabId, op: FsOp, pending: Pending) -> Vec<Cmd> {
        let Some(t) = self.tabs.get(&tab) else { return Vec::new() };
        let Channel::Open(generation) = t.server.channel else { return Vec::new() };
        let key = t.server.key.clone();
        let op_id = self.next_op(pending);
        vec![Cmd::Sftp { key, generation, user: user_of(tab), op_id, op }]
    }

    /// Reads a server folder: `dir`, or the one already shown. A different folder starts from an empty pane.
    fn list(&mut self, tab: TabId, dir: Option<String>) -> Vec<Cmd> {
        let Some(t) = self.tabs.get_mut(&tab) else { return Vec::new() };
        let Some(view) = t.server.view.as_mut() else { return Vec::new() };
        let target = match dir {
            Some(dir) => {
                t.server.pane.clear();
                t.server.free = None;
                dir
            }
            None => view.dir().to_owned(),
        };
        let seq = view.navigate(target.clone());
        self.dirty = true;
        self.send(tab, FsOp::List { dir: target, seq }, Pending::List { seq })
    }

    /// Opens the server folder `dir` in the tab.
    pub fn go_server(&mut self, tab: TabId, dir: &str) -> Vec<Cmd> {
        self.list(tab, Some(dir.to_owned()))
    }

    /// The address bar of the server pane: asks the server whether the typed path is a folder; `done` enters it, or says
    /// why not and stays where it is.
    pub fn go_server_path(&mut self, tab: TabId, input: &str) -> Vec<Cmd> {
        let input = input.trim();
        if input.is_empty() {
            return Vec::new();
        }
        let path = self.tabs.get(&tab).and_then(|t| t.server.view.as_ref().map(|v| resolve_remote(input, v.dir(), &t.server.home)));
        let cmds = match path {
            Some(path) => self.send(tab, FsOp::Stat { path: path.clone() }, Pending::Goto { path, typed: input.to_owned() }),
            None => Vec::new(),
        };
        if cmds.is_empty() {
            self.notices.push(Notice::new("Not connected.".to_owned(), true));
            self.typed.push((tab, Side::Server, Typed::Refused));
        }
        cmds
    }

    /// The address bar of the local pane: enters the typed folder, or says why not and stays where it is.
    pub fn go_local_path(&mut self, tab: TabId, input: &str) {
        if input.trim().is_empty() {
            return;
        }
        let Some(t) = self.tabs.get(&tab) else { return };
        let outcome = resolve_local(input, &t.local.loc, &local_home()).and_then(|loc| match &loc {
            LocalLoc::Dir(path) => check_local_dir(path, input).map(|()| loc),
            LocalLoc::Drives => Ok(loc),
        });
        match outcome {
            Ok(loc) => {
                self.go_local(tab, loc);
                self.typed.push((tab, Side::Local, Typed::Taken));
            }
            Err(why) => {
                self.notices.push(Notice::new(why, true));
                self.typed.push((tab, Side::Local, Typed::Refused));
            }
        }
    }

    /// Opens the folder above the server folder shown.
    pub fn up_server(&mut self, tab: TabId) -> Vec<Cmd> {
        let Some(dir) = self.server_dir(tab) else { return Vec::new() };
        if dir.trim_end_matches('/').is_empty() {
            return Vec::new();
        }
        self.go_server(tab, &remote_parent(&dir))
    }

    /// Shows `loc` in the local pane.
    pub fn go_local(&mut self, tab: TabId, loc: LocalLoc) {
        if let Some(t) = self.tabs.get_mut(&tab) {
            t.local.loc = loc;
            t.local.pane.clear();
        }
        self.local_load(tab, true);
    }

    pub fn up_local(&mut self, tab: TabId) {
        if let Some(parent) = self.tabs.get(&tab).and_then(|t| t.local.loc.parent()) {
            self.go_local(tab, parent);
        }
    }

    /// Asks for the local listing; `fresh` says the folder is a different one, so the old rows are gone already.
    fn local_load(&mut self, tab: TabId, fresh: bool) {
        let Some(t) = self.tabs.get_mut(&tab) else { return };
        t.local.seq += 1;
        if fresh {
            t.local.pane.content = Content::Loading;
        }
        self.local_requests.push(LocalRequest { tab, seq: t.local.seq, loc: t.local.loc.clone(), menu: false });
        self.dirty = true;
    }

    /// The local listing asked for with `seq` arrived.
    pub fn local_listed(&mut self, tab: TabId, seq: u64, result: Result<Vec<FsEntry>, String>) {
        let Some(t) = self.tabs.get_mut(&tab) else { return };
        if t.local.seq != seq {
            return;
        }
        match result {
            Ok(entries) => t.local.pane.set_entries(entries),
            Err(reason) => {
                t.local.pane.entries.clear();
                t.local.pane.content = Content::Message(reason);
            }
        }
        self.dirty = true;
    }

    pub fn set_filter(&mut self, tab: TabId, side: Side, text: &str) {
        if let Some(pane) = self.pane_mut(tab, side) {
            pane.filter = text.to_owned();
            self.dirty = true;
        }
    }

    pub fn select(&mut self, tab: TabId, side: Side, idx: usize, ctrl: bool, shift: bool) {
        if let Some(pane) = self.pane_mut(tab, side) {
            pane.select(idx, ctrl, shift);
            self.dirty = true;
        }
    }

    /// A press on the `..` row, or on empty space.
    pub fn deselect(&mut self, tab: TabId, side: Side) {
        if let Some(pane) = self.pane_mut(tab, side) {
            pane.selected.clear();
            pane.anchor = None;
            self.dirty = true;
        }
    }

    fn pane_mut(&mut self, tab: TabId, side: Side) -> Option<&mut Pane> {
        let t = self.tabs.get_mut(&tab)?;
        Some(match side {
            Side::Local => &mut t.local.pane,
            Side::Server => &mut t.server.pane,
        })
    }

    fn pane(&self, tab: TabId, side: Side) -> Option<&Pane> {
        let t = self.tabs.get(&tab)?;
        Some(match side {
            Side::Local => &t.local.pane,
            Side::Server => &t.server.pane,
        })
    }

    pub fn selection(&self, tab: TabId, side: Side) -> Vec<FsEntry> {
        self.pane(tab, side).map(Pane::selection).unwrap_or_default()
    }

    /// Whether the visible entry `idx` is selected.
    pub fn is_selected(&self, tab: TabId, side: Side, idx: usize) -> bool {
        self.pane(tab, side).is_some_and(|p| p.visible().get(idx).is_some_and(|e| p.selected.contains(&e.name)))
    }

    /// The visible entry `idx`.
    pub fn entry_at(&self, tab: TabId, side: Side, idx: usize) -> Option<FsEntry> {
        self.pane(tab, side)?.visible().get(idx).map(|e| (*e).clone())
    }

    /// Rows a pane shows before its entries: `..` (not while a filter is typed) and the "New folder" row.
    pub fn lead_rows(&self, tab: TabId, side: Side) -> usize {
        let Some(pane) = self.pane(tab, side) else { return 0 };
        usize::from(self.has_up(tab, side) && pane.filter.is_empty()) + usize::from(pane.naming)
    }

    /// Whether a pane has a folder above the one it shows.
    pub fn has_up(&self, tab: TabId, side: Side) -> bool {
        let Some(t) = self.tabs.get(&tab) else { return false };
        match side {
            Side::Local => t.local.loc.parent().is_some(),
            Side::Server => t.server.view.as_ref().is_some_and(|v| !v.dir().trim_end_matches('/').is_empty()),
        }
    }

    /// The server folder shown.
    pub fn server_dir(&self, tab: TabId) -> Option<String> {
        self.tabs.get(&tab)?.server.view.as_ref().map(|v| v.dir().to_owned())
    }

    pub fn local_loc(&self, tab: TabId) -> Option<LocalLoc> {
        self.tabs.get(&tab).map(|t| t.local.loc.clone())
    }

    /// Where trail step `index` of a pane leads.
    pub fn trail_target(&self, tab: TabId, side: Side, index: usize) -> Option<TrailStep> {
        match side {
            Side::Local => self.local_loc(tab)?.trail().into_iter().nth(index).map(|(_, loc)| TrailStep::Local(loc)),
            Side::Server => remote_trail(&self.server_dir(tab)?).into_iter().nth(index).map(|(_, path)| TrailStep::Server(path)),
        }
    }

    // --- changes the user asks for -------------------------------------------------------------------------------

    pub fn mkdir_server(&mut self, tab: TabId, name: &str) -> Result<Vec<Cmd>, String> {
        check_name(name)?;
        let dir = self.server_dir(tab).ok_or("Not connected.")?;
        if self.pane(tab, Side::Server).is_some_and(|p| p.entries.iter().any(|e| e.name == name)) {
            return Err("Something with that name is already here.".to_owned());
        }
        let pending = Pending::Change { what: MKDIR, select: Some(name.to_owned()) };
        Ok(self.send(tab, FsOp::Mkdir { path: remote_join(&dir, name) }, pending))
    }

    pub fn rename_server(&mut self, tab: TabId, from: &str, to: &str) -> Result<Vec<Cmd>, String> {
        check_name(to)?;
        let dir = self.server_dir(tab).ok_or("Not connected.")?;
        if to == from {
            return Ok(Vec::new());
        }
        if self.pane(tab, Side::Server).is_some_and(|p| p.entries.iter().any(|e| e.name == to)) {
            return Err("Something with that name is already here.".to_owned());
        }
        let op = FsOp::Rename { from: remote_join(&dir, from), to: remote_join(&dir, to) };
        Ok(self.send(tab, op, Pending::Change { what: "Rename", select: Some(to.to_owned()) }))
    }

    /// Sets the nine permission bits of `entries`; the special bits (setuid, setgid, sticky) each keeps.
    pub fn chmod_server(&mut self, tab: TabId, entries: &[FsEntry], bits: u32) -> Vec<Cmd> {
        let Some(dir) = self.server_dir(tab) else { return Vec::new() };
        let mut cmds = Vec::new();
        for entry in entries {
            let op = FsOp::Chmod { path: remote_join(&dir, &entry.name), mode: (entry.mode & !0o777) | (bits & 0o777) };
            cmds.extend(self.send(tab, op, Pending::Change { what: "Permissions", select: None }));
        }
        cmds
    }

    /// Deletes `entries`. A folder goes with everything in it; a link goes alone, never the folder it points to.
    pub fn delete_server(&mut self, tab: TabId, entries: &[FsEntry]) -> Vec<Cmd> {
        let Some(dir) = self.server_dir(tab) else { return Vec::new() };
        let mut cmds = Vec::new();
        for entry in entries {
            let op = FsOp::Delete { path: remote_join(&dir, &entry.name), recursive: entry.kind == EntryKind::Dir };
            cmds.extend(self.send(tab, op, Pending::Change { what: "Delete", select: None }));
        }
        cmds
    }

    // --- what the SFTP side reports -------------------------------------------------------------------------------

    pub fn on_event(&mut self, event: SftpEvent) -> Vec<Cmd> {
        match event {
            SftpEvent::Opened { key, user, generation, home } => {
                let Some(tab) = tab_of(&user) else { return Vec::new() };
                let Some(t) = self.tabs.get_mut(&tab) else { return Vec::new() };
                if t.server.key != key || t.server.channel != Channel::Opening(generation) {
                    return Vec::new();
                }
                t.server.channel = Channel::Open(generation);
                t.server.home = home.clone();
                match t.server.view.as_mut() {
                    // Back after a lost connection: the same folder, read again (or its parent if it is gone).
                    Some(view) => {
                        view.reconnected(generation);
                    }
                    None => t.server.view = Some(FilesView::new(generation, home)),
                }
                self.list(tab, None)
            }
            SftpEvent::OpenFailed { key, user, generation, error } => {
                let Some(tab) = tab_of(&user) else { return Vec::new() };
                let Some(t) = self.tabs.get_mut(&tab) else { return Vec::new() };
                if t.server.key == key && t.server.channel == Channel::Opening(generation) {
                    t.server.channel = Channel::Failed(generation);
                    t.server.pane.entries.clear();
                    t.server.pane.content = Content::Message(format!("Could not open the file view: {}", error_text(&error)));
                    self.dirty = true;
                }
                Vec::new()
            }
            SftpEvent::Done { key, generation, user, op_id, result } => {
                let (Some(tab), Some(pending)) = (tab_of(&user), self.ops.remove(&op_id)) else { return Vec::new() };
                if !self.tabs.get(&tab).is_some_and(|t| t.server.key == key) {
                    return Vec::new();
                }
                self.done(tab, generation, pending, result)
            }
            SftpEvent::Changed { key, dir } => {
                let wanted = dir.trim_end_matches('/').to_owned();
                let targets: Vec<TabId> = self
                    .tabs
                    .iter()
                    .filter(|(_, t)| {
                        t.server.shown
                            && t.server.key == key
                            && matches!(t.server.channel, Channel::Open(_))
                            && t.server.view.as_ref().is_some_and(|v| v.dir().trim_end_matches('/') == wanted)
                    })
                    .map(|(id, _)| *id)
                    .collect();
                targets.into_iter().flat_map(|tab| self.list(tab, None)).collect()
            }
            SftpEvent::Transfer(update) => {
                self.xfers.apply(update);
                Vec::new()
            }
            SftpEvent::Edit(update) => {
                self.edit_update(update);
                Vec::new()
            }
        }
    }

    fn done(&mut self, tab: TabId, generation: u64, pending: Pending, result: Result<FsReply, FsError>) -> Vec<Cmd> {
        let Some(t) = self.tabs.get_mut(&tab) else { return Vec::new() };
        let current = t.server.channel == Channel::Open(generation);
        self.dirty = true;
        match (pending, result) {
            (Pending::List { seq }, Ok(FsReply::Listing { entries, .. })) => {
                if !t.server.view.as_ref().is_some_and(|v| v.accept(generation, seq)) {
                    return Vec::new();
                }
                t.server.pane.set_entries(entries);
                // The space the foot names: the root file system's ("41 GB free on /").
                self.send(tab, FsOp::FreeSpace { path: "/".to_owned() }, Pending::Space)
            }
            (Pending::List { seq }, Err(error)) => {
                let Some(view) = t.server.view.as_ref() else { return Vec::new() };
                if !view.accept(generation, seq) {
                    return Vec::new();
                }
                if error.kind == FsErrorKind::Disconnected {
                    t.server.channel = Channel::Failed(generation);
                } else if let Some(parent) = view.list_failed(error.kind) {
                    let gone = view.dir().to_owned();
                    self.notices.push(Notice::new(format!("{} is gone", display_name(remote_name(&gone))), false));
                    return self.list(tab, Some(parent));
                }
                t.server.pane.entries.clear();
                t.server.pane.content = Content::Message(error_text(&error));
                Vec::new()
            }
            (Pending::Space, Ok(FsReply::Space(space))) => {
                if current {
                    t.server.free = space;
                }
                Vec::new()
            }
            (Pending::Change { what, select }, Ok(_)) => {
                if let (Some(name), true) = (select, current) {
                    t.server.pane.select_only(&name);
                    if what == MKDIR {
                        self.notices.push(Notice::new(format!("Created folder {}", display_name(&name)), false));
                        self.made.push((tab, Side::Server, name));
                    }
                }
                Vec::new()
            }
            (Pending::Change { what, .. }, Err(error)) => {
                self.notices.push(Notice::new(format!("{what} failed: {}", error_text(&error)), true));
                Vec::new()
            }
            (Pending::Goto { path, .. }, Ok(FsReply::Entry(entry))) => {
                if !current {
                    return Vec::new();
                }
                if entry.is_dir_like() {
                    self.typed.push((tab, Side::Server, Typed::Taken));
                    return self.list(tab, Some(path));
                }
                self.notices.push(Notice::new(format!("{} is not a folder", display_name(&path)), true));
                self.typed.push((tab, Side::Server, Typed::Refused));
                Vec::new()
            }
            (Pending::Goto { path, typed }, Err(error)) => {
                let text = match error.kind {
                    FsErrorKind::NotFound => cant_find(&typed),
                    _ => format!("Could not open {}: {}", display_name(&path), error_text(&error)),
                };
                self.notices.push(Notice::new(text, true));
                self.typed.push((tab, Side::Server, Typed::Refused));
                Vec::new()
            }
            (Pending::Folders { req }, Ok(FsReply::Listing { entries, .. })) => {
                self.folders_listed(req, Ok(entries));
                Vec::new()
            }
            (Pending::Folders { req }, Err(error)) => {
                self.folders_listed(req, Err(error_text(&error)));
                Vec::new()
            }
            // A reply of another kind than the one asked for, or a failed free-space query, changes nothing.
            (Pending::List { .. } | Pending::Space | Pending::Goto { .. } | Pending::Folders { .. }, _) => Vec::new(),
        }
    }

    // --- what a pane shows ------------------------------------------------------------------------------------------

    pub fn view(&self, tab: TabId, side: Side, now: u64, offset: i64) -> Option<PaneView> {
        let t = self.tabs.get(&tab)?;
        let (pane, trail, path, up_enabled) = match side {
            Side::Local => {
                let trail = t.local.loc.trail().into_iter().map(|(label, _)| display_name(&label)).collect();
                let path = match &t.local.loc {
                    LocalLoc::Drives => "This PC".to_owned(),
                    LocalLoc::Dir(dir) => dir.to_string_lossy().into_owned(),
                };
                (&t.local.pane, trail, path, t.local.loc.parent().is_some())
            }
            Side::Server => {
                let dir = t.server.view.as_ref().map(|v| v.dir().to_owned());
                let trail = dir.as_deref().map(remote_trail).unwrap_or_default().into_iter().map(|(label, _)| label).collect();
                let path = dir.clone().unwrap_or_default();
                (&t.server.pane, trail, path, dir.is_some_and(|d| !d.trim_end_matches('/').is_empty()))
            }
        };
        let visible = pane.visible();
        let server = side == Side::Server;
        let filtering = !pane.filter.is_empty();
        let mut rows = Vec::new();
        // The row index a click reports counts these rows, so they are there whenever `lead_rows` counts them.
        if up_enabled && !filtering {
            rows.push(RowView {
                name: "..".to_owned(),
                kind: ROW_UP,
                link: false,
                size: String::new(),
                modified: String::new(),
                perms: String::new(),
                selected: false,
            });
        }
        if pane.naming {
            rows.push(RowView {
                name: NEW_FOLDER.to_owned(),
                kind: ROW_NAMING,
                link: false,
                size: "—".to_owned(),
                modified: "Just now".to_owned(),
                perms: String::new(),
                selected: false,
            });
        }
        if !matches!(pane.content, Content::Message(_)) {
            rows.extend(visible.iter().map(|e| RowView {
                name: display_name(&e.name),
                kind: if e.is_dir_like() { ROW_DIR } else { ROW_FILE },
                link: matches!(e.kind, EntryKind::Symlink { .. }),
                size: if matches!(e.kind, EntryKind::File | EntryKind::Symlink { target_kind: Some(TargetKind::File) | None }) {
                    format_size(e.size)
                } else {
                    "—".to_owned()
                },
                modified: format_modified(e.mtime, now, offset),
                perms: if server { mode_string(e) } else { String::new() },
                selected: pane.selected.contains(&e.name),
            }));
        }
        let note = match &pane.content {
            Content::Message(text) => text.clone(),
            Content::Loading if pane.entries.is_empty() => "Loading…".to_owned(),
            _ if pane.entries.is_empty() => "This folder is empty.".to_owned(),
            _ if visible.is_empty() => format!("Nothing in this folder matches “{}”.", display_name(&pane.filter)),
            _ => String::new(),
        };
        let mut parts = Vec::new();
        let selected = pane.selection();
        if !selected.is_empty() {
            let bytes: u64 = selected.iter().filter(|e| matches!(e.kind, EntryKind::File)).map(|e| e.size).sum();
            let mut part = format!("{} selected", selected.len());
            if bytes > 0 {
                part.push_str(&format!(" ({})", format_size(bytes)));
            }
            parts.push(part);
        }
        if let (true, Some(free)) = (server, t.server.free) {
            parts.push(format!("{} free on /", format_free(free)));
        }
        let foot = foot_text(visible.len(), pane.entries.len(), filtering, &parts, side == Side::Local);
        let (listing, naming) = (pane.listing, pane.naming);
        Some(PaneView { trail, path, rows, up_enabled, foot, note, filter: pane.filter.clone(), listing, naming })
    }
}

/// Where a click on a crumb leads.
pub enum TrailStep {
    Local(LocalLoc),
    Server(String),
}

/// `(label, path)` of every step of a server path, from the root down.
fn remote_trail(dir: &str) -> Vec<(String, String)> {
    let mut steps = vec![("/".to_owned(), "/".to_owned())];
    let mut path = String::new();
    for part in dir.split('/').filter(|c| !c.is_empty()) {
        path.push('/');
        path.push_str(part);
        steps.push((display_name(part), path.clone()));
    }
    steps
}

/// The server path an address typed into the bar names: absolute, `~` or `~/x` (the server's starting folder), or
/// relative to the folder shown, with `.` and `..` settled.
fn resolve_remote(input: &str, cwd: &str, home: &str) -> String {
    let input = input.trim();
    let joined = if input == "~" {
        home.to_owned()
    } else if let Some(rest) = input.strip_prefix("~/") {
        remote_join(home, rest)
    } else if input.starts_with('/') {
        input.to_owned()
    } else {
        remote_join(cwd, input)
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Replaces each `%NAME%` that names an environment variable; anything else stays as typed.
fn expand_env(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let value = after.find('%').and_then(|end| {
            let name = &after[..end];
            let usable = !name.is_empty() && !name.contains(['=', '\0']);
            usable.then(|| std::env::var(name).ok()).flatten().map(|value| (end, value))
        });
        match value {
            Some((end, value)) => {
                out.push_str(&value);
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The place an address typed into the local pane's bar names: a Windows or Unix path (`%VAR%` on Windows), `~` for
/// the home folder, or a path relative to the folder shown, with `.` and `..` settled. Whether it exists is not asked.
fn resolve_local(input: &str, cwd: &LocalLoc, home: &LocalLoc) -> Result<LocalLoc, String> {
    let input = input.trim();
    let input = if cfg!(windows) { expand_env(input) } else { input.to_owned() };
    if input.is_empty() {
        return Err("Enter a path.".to_owned());
    }
    if cfg!(windows) && input.eq_ignore_ascii_case("This PC") {
        return Ok(LocalLoc::Drives);
    }
    let home_path = |rest: &str| match home {
        LocalLoc::Dir(dir) if rest.is_empty() => Ok(dir.clone()),
        LocalLoc::Dir(dir) => Ok(dir.join(rest)),
        LocalLoc::Drives => Err("There is no home folder here.".to_owned()),
    };
    let raw = if input == "~" {
        home_path("")?
    } else if let Some(rest) = input.strip_prefix("~/").or_else(|| input.strip_prefix("~\\")) {
        home_path(rest)?
    } else {
        let typed = PathBuf::from(&input);
        let bare_drive = input.len() == 2 && input.ends_with(':') && input.as_bytes()[0].is_ascii_alphabetic();
        if bare_drive {
            PathBuf::from(format!("{input}\\"))
        } else if typed.is_absolute() {
            typed
        } else {
            match cwd {
                LocalLoc::Dir(dir) => dir.join(typed),
                LocalLoc::Drives => return Err("Type the whole path, such as C:\\Users".to_owned()),
            }
        }
    };
    let mut path = PathBuf::new();
    for part in raw.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                path.pop();
            }
            other => path.push(other.as_os_str()),
        }
    }
    Ok(LocalLoc::Dir(path))
}

/// Whether `path` (typed as `typed`) is a folder that can be entered, else why not.
fn check_local_dir(path: &Path, typed: &str) -> Result<(), String> {
    let shown = display_name(&path.to_string_lossy());
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(format!("{shown} is not a folder")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(cant_find(typed)),
        Err(e) => Err(format!("Could not open {shown}: {e}")),
    }
}

/// Brings `model` to `rows` row by row. A row that did not change is not touched, so the window keeps the item it drew
/// for it (and the pointer state a double click rests on); replacing the whole vector would draw every row anew.
fn sync_rows<T: Clone + PartialEq + 'static>(model: &impl Model<Data = T>, rows: Vec<T>) {
    let have = model.row_count();
    for (i, row) in rows.iter().enumerate().take(have) {
        if model.row_data(i).as_ref() != Some(row) {
            model.set_row_data(i, row.clone());
        }
    }
    for i in (rows.len()..have).rev() {
        let _ = model.remove_row(i);
    }
    for row in rows.into_iter().skip(have) {
        let _ = model.push_row(row);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Transfers

/// Still to do or being done; the other states are over (a failed one can be retried).
fn is_live(state: &TransferState) -> bool {
    matches!(
        state,
        TransferState::Expanding
            | TransferState::Queued
            | TransferState::Running { .. }
            | TransferState::Conflict { .. }
            | TransferState::Paused { .. }
    )
}

/// `4 s left`, `2 min left`, `1 h 5 min left`.
fn format_eta(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} s left"),
        60..=3_599 => format!("{} min left", secs.div_ceil(60)),
        _ => format!("{} h {} min left", secs / 3_600, secs % 3_600 / 60),
    }
}

/// `29.9 of 48.2 MB`, or `612 B of 2.4 KB` when the units differ.
fn size_of_total(done: u64, total: u64) -> String {
    let (done, total) = (format_size(done), format_size(total));
    match (done.rsplit_once(' '), total.rsplit_once(' ')) {
        (Some((amount, unit)), Some((_, total_unit))) if unit == total_unit => format!("{amount} of {total}"),
        _ => format!("{done} of {total}"),
    }
}

/// `1 transfer failed`, `3 transfers failed`.
fn transfers_failed(n: usize) -> String {
    if n == 1 { "1 transfer failed".to_owned() } else { format!("{n} transfers failed") }
}

/// `done` of `total` as 0..=1; 0 while the total is unknown.
fn fraction(done: u64, total: u64) -> f32 {
    if total > 0 { (done.min(total) as f64 / total as f64) as f32 } else { 0.0 }
}

fn skip_text(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Symlink => "Skipped: a link",
        SkipReason::UnsafeName => "Skipped: the name cannot be used here",
        SkipReason::Chosen => "Skipped",
    }
}

/// `Uploading`, `Downloading`; `Syncing` for a copy no drop of this window made (an edit being saved).
fn verb(direction: Option<Direction>) -> &'static str {
    match direction {
        Some(Direction::Upload) => "Uploading",
        Some(Direction::Download) => "Downloading",
        None => "Syncing",
    }
}

struct XferJob {
    key: ConnKey,
    batch: BatchId,
    name: String,
    state: TransferState,
}

/// What a drop was made of, kept until the queue's first report on it says which batch it became.
struct Sent {
    key: ConnKey,
    direction: Direction,
    /// The folder the files go into, as the window shows it.
    dest: String,
    /// `(size, mtime)` of each dropped item by its name at the destination.
    items: HashMap<String, (u64, u64)>,
}

#[derive(Default)]
struct BatchInfo {
    direction: Option<Direction>,
    dest: String,
    items: HashMap<String, (u64, u64)>,
}

/// Drops remembered while waiting for the queue's first report on them.
const MAX_SENT: usize = 32;
/// Batches remembered after they ended: a late report of a long folder may still look one up.
const MAX_BATCHES: usize = 1_000;
/// Rows of the transfers list: the first live jobs, then the latest finished ones.
const MAX_LIVE_ROWS: usize = 200;
const MAX_FINISHED_ROWS: usize = 100;

/// The transfer bar as the window shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Bar {
    pub text: String,
    /// The line over the progress line (`Uploading build.tar.gz`), the numbers under it, and the files waiting after
    /// the one named (`2 more queued`).
    pub title: String,
    pub detail: String,
    pub queued_text: String,
    /// 0 upload, 1 download, 2 anything else.
    pub direction: i32,
    /// 0..=1 over the bytes of the files being copied.
    pub progress: f32,
    /// The file the bar names; its Cancel stops this one only.
    pub job: Option<JobId>,
    pub failed: usize,
    /// Files still to do other than the one named.
    pub queued: usize,
    pub done: u64,
    pub total: u64,
}

/// One row of the transfers list.
pub struct XferRowView {
    pub id: JobId,
    pub name: String,
    /// 0 upload, 1 download, 2 anything else.
    pub direction: i32,
    pub status: String,
    pub progress: f32,
    pub failed: bool,
    pub live: bool,
}

/// A name taken at the destination, as the dialog tells it.
pub struct ConflictAsk {
    pub job: JobId,
    pub name: String,
    pub dest: String,
    pub existing: (u64, u64),
    pub new: Option<(u64, u64)>,
}

/// Every transfer the queues report, per connection. It knows nothing of Slint or of threads: updates go in, the bar
/// and the list come out.
#[derive(Default)]
pub struct Xfers {
    jobs: BTreeMap<JobId, XferJob>,
    batches: BTreeMap<BatchId, BatchInfo>,
    sent: Vec<Sent>,
    asks: VecDeque<JobId>,
    /// Jobs that failed since the notice was last taken.
    new_failures: usize,
    state_dirty: bool,
    progress_dirty: bool,
}

impl Xfers {
    /// A drop was handed to the queue: remembered to tell later which way its files go and where.
    fn sent(&mut self, key: ConnKey, direction: Direction, dest: String, items: Vec<(String, u64, u64)>) {
        let items = items.into_iter().map(|(name, size, mtime)| (name, (size, mtime))).collect();
        self.sent.push(Sent { key, direction, dest, items });
        if self.sent.len() > MAX_SENT {
            self.sent.remove(0);
        }
    }

    pub fn apply(&mut self, update: TransferUpdate) {
        let TransferUpdate { key, job, batch, name, state } = update;
        if !self.batches.contains_key(&batch) {
            // The first report of a batch carries the name of one of the dropped items.
            let found = self.sent.iter().position(|s| s.key == key && s.items.contains_key(&name));
            let info = match found {
                Some(i) => {
                    let s = self.sent.remove(i);
                    BatchInfo { direction: Some(s.direction), dest: s.dest, items: s.items }
                }
                None => BatchInfo::default(),
            };
            self.batches.insert(batch, info);
            while self.batches.len() > MAX_BATCHES {
                self.batches.pop_first();
            }
        }
        let was = self.jobs.get(&job).map(|j| &j.state);
        let both_running = matches!((was, &state), (Some(TransferState::Running { .. }), TransferState::Running { .. }));
        if matches!(state, TransferState::Failed(_)) && !matches!(was, Some(TransferState::Failed(_))) {
            self.new_failures += 1;
        }
        if matches!(state, TransferState::Conflict { .. }) && !self.asks.contains(&job) {
            self.asks.push_back(job);
        }
        if both_running {
            self.progress_dirty = true;
        } else {
            self.state_dirty = true;
        }
        let over = !is_live(&state);
        self.jobs.insert(job, XferJob { key: key.clone(), batch, name, state });
        // Nothing left to do or to retry: the finished rows would only be clutter.
        if over && !self.jobs.values().any(|j| j.key == key && (is_live(&j.state) || matches!(j.state, TransferState::Failed(_)))) {
            self.jobs.retain(|_, j| j.key != key);
        }
    }

    /// Files still to do or being done, over every connection: what quitting would cut off.
    pub fn live_count(&self) -> usize {
        self.jobs.values().filter(|j| is_live(&j.state)).count()
    }

    /// The bar of one connection; `None` when it has nothing to do and nothing failed.
    pub fn bar(&self, key: &ConnKey) -> Option<Bar> {
        let mine: Vec<(JobId, &XferJob)> = self.jobs.iter().filter(|(_, j)| &j.key == key).map(|(id, j)| (*id, j)).collect();
        let failed = mine.iter().filter(|(_, j)| matches!(j.state, TransferState::Failed(_))).count();
        let live: Vec<(JobId, &XferJob)> = mine.into_iter().filter(|(_, j)| is_live(&j.state)).collect();
        if live.is_empty() {
            if failed == 0 {
                return None;
            }
            let text = transfers_failed(failed);
            let (title, detail, queued_text) = (text.clone(), "Show transfers to retry".to_owned(), String::new());
            return Some(Bar { text, title, detail, queued_text, direction: 2, progress: 0.0, job: None, failed, queued: 0, done: 0, total: 0 });
        }
        let (mut done, mut total, mut rate) = (0u64, 0u64, 0u64);
        let mut head = None;
        for (id, j) in &live {
            if let TransferState::Running { done: d, total: t, bytes_per_sec } = j.state {
                done = done.saturating_add(d);
                total = total.saturating_add(t);
                rate = rate.saturating_add(bytes_per_sec);
                // The oldest running file: the map walks by job id.
                head.get_or_insert((*id, *j));
            }
        }
        let running = head.is_some();
        let (id, job) = head.unwrap_or(live[0]);
        let direction = self.batches.get(&job.batch).and_then(|b| b.direction);
        let name = display_name(&job.name);
        let queued = live.len() - 1;
        let title = format!("{} {name}", verb(direction));
        let mut numbers = Vec::new();
        if running {
            if total > 0 {
                numbers.push(format!("{}%", (done.min(total) * 100 / total).min(100)));
                numbers.push(size_of_total(done, total));
            }
            if rate > 0 {
                numbers.push(format!("{}/s", format_size(rate)));
                numbers.push(format_eta(total.saturating_sub(done) / rate));
            }
        } else {
            numbers.push(match job.state {
                TransferState::Expanding => "Reading the folder…".to_owned(),
                TransferState::Conflict { .. } => "Already exists · waiting for your answer".to_owned(),
                TransferState::Paused { .. } => "Waiting for the connection".to_owned(),
                _ => "Waiting".to_owned(),
            });
        }
        if failed > 0 {
            numbers.push(format!("{failed} failed"));
        }
        let detail = numbers.join(" · ");
        let queued_text = if queued > 0 { format!("{queued} more queued") } else { String::new() };
        let text = [title.as_str(), detail.as_str(), queued_text.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ");
        let direction = match direction {
            Some(Direction::Upload) => 0,
            Some(Direction::Download) => 1,
            None => 2,
        };
        let progress = fraction(done, total);
        Some(Bar { text, title, detail, queued_text, direction, progress, job: Some(id), failed, queued, done, total })
    }

    fn status_text(state: &TransferState) -> String {
        match state {
            TransferState::Expanding => "Reading the folder…".to_owned(),
            TransferState::Queued => "Queued".to_owned(),
            // The row's bar shows how far; the numbers are on the transfer bar.
            TransferState::Running { done, total, .. } => {
                if *total > 0 { format!("{}%", done.min(total) * 100 / total) } else { format_size(*done) }
            }
            TransferState::Conflict { .. } => "Already exists — waiting for your answer".to_owned(),
            TransferState::Paused { reason } => format!("Waiting for the connection ({reason})"),
            TransferState::Done => "Done".to_owned(),
            TransferState::Skipped { reason } => skip_text(*reason).to_owned(),
            TransferState::Failed(error) => error_text(error),
            TransferState::Cancelled => "Cancelled".to_owned(),
            TransferState::Rejected { reason } => reason.clone(),
        }
    }

    /// The rows of one connection's list: what is live, then the latest that ended.
    pub fn rows(&self, key: &ConnKey) -> Vec<XferRowView> {
        let row = |id: JobId, j: &XferJob| {
            let direction = match self.batches.get(&j.batch).and_then(|b| b.direction) {
                Some(Direction::Upload) => 0,
                Some(Direction::Download) => 1,
                None => 2,
            };
            let progress = match j.state {
                TransferState::Running { done, total, .. } => fraction(done, total),
                TransferState::Done => 1.0,
                _ => 0.0,
            };
            XferRowView {
                id,
                name: display_name(&j.name),
                direction,
                status: Xfers::status_text(&j.state),
                progress,
                failed: matches!(j.state, TransferState::Failed(_)),
                live: is_live(&j.state),
            }
        };
        let mine = || self.jobs.iter().filter(|(_, j)| &j.key == key);
        let mut rows: Vec<XferRowView> =
            mine().filter(|(_, j)| is_live(&j.state)).take(MAX_LIVE_ROWS).map(|(id, j)| row(*id, j)).collect();
        let finished: Vec<XferRowView> = mine().filter(|(_, j)| !is_live(&j.state)).map(|(id, j)| row(*id, j)).collect();
        let skip = finished.len().saturating_sub(MAX_FINISHED_ROWS);
        rows.extend(finished.into_iter().skip(skip));
        rows
    }

    pub fn failed_jobs(&self, key: &ConnKey) -> Vec<JobId> {
        self.jobs.iter().filter(|(_, j)| &j.key == key && matches!(j.state, TransferState::Failed(_))).map(|(id, _)| *id).collect()
    }

    /// Forgets what ended on one connection.
    fn clear_finished(&mut self, key: &ConnKey) {
        self.jobs.retain(|_, j| &j.key != key || is_live(&j.state));
        self.state_dirty = true;
    }

    /// The next name conflict to ask about, skipping any that was settled meanwhile.
    pub fn next_ask(&mut self) -> Option<ConflictAsk> {
        while let Some(job) = self.asks.pop_front() {
            let Some(j) = self.jobs.get(&job) else { continue };
            let TransferState::Conflict { existing_size, existing_mtime } = j.state else { continue };
            let info = self.batches.get(&j.batch);
            return Some(ConflictAsk {
                job,
                name: j.name.clone(),
                dest: info.map(|b| b.dest.clone()).unwrap_or_default(),
                existing: (existing_size, existing_mtime),
                new: info.and_then(|b| b.items.get(&j.name).copied()),
            });
        }
        None
    }

    /// Whether the window has to be redrawn. Progress alone only counts when `may_progress`: it changes ten times a
    /// second and the bar text needs no more than a few.
    fn take_dirty(&mut self, may_progress: bool) -> bool {
        if self.state_dirty || (self.progress_dirty && may_progress) {
            self.state_dirty = false;
            self.progress_dirty = false;
            return true;
        }
        false
    }
}

/// What a notice offers to do about itself.
pub enum NoticeAction {
    /// Download `remote_path` of the connection `key` instead.
    Download { key: ConnKey, remote_path: String },
    OpenFolder(PathBuf),
}

/// A file edit that needs an answer: the server copy changed since it was opened.
struct EditAsk {
    session: SessionId,
    name: String,
}

// ---------------------------------------------------------------------------------------------------------------
// Local listing

/// The drives of this computer, as folders.
fn drives() -> Vec<FsEntry> {
    ('A'..='Z')
        .filter(|letter| Path::new(&format!("{letter}:\\")).exists())
        .map(|letter| FsEntry { name: format!("{letter}:"), kind: EntryKind::Dir, size: 0, mtime: 0, mode: 0 })
        .collect()
}

/// When a local file last changed, in Unix seconds; 0 when the system cannot tell.
fn mtime_secs(meta: &std::fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

fn list_local(loc: &LocalLoc) -> Result<Vec<FsEntry>, String> {
    let LocalLoc::Dir(dir) = loc else { return Ok(drives()) };
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())?.take(MAX_LISTING) {
        let Ok(entry) = entry else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        let kind = if meta.is_symlink() {
            let target = std::fs::metadata(entry.path()).ok().map(|m| if m.is_dir() { TargetKind::Dir } else { TargetKind::File });
            EntryKind::Symlink { target_kind: target }
        } else if meta.is_dir() {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        let mtime = mtime_secs(&meta);
        out.push(FsEntry { name: entry.file_name().to_string_lossy().into_owned(), kind, size: meta.len(), mtime, mode: 0 });
    }
    Ok(out)
}

struct LocalMsg {
    tab: TabId,
    seq: u64,
    menu: bool,
    result: Result<Vec<FsEntry>, String>,
}

fn spawn_local(tx: Sender<LocalMsg>, request: LocalRequest) {
    let LocalRequest { tab, seq, loc, menu } = request;
    let job = {
        let tx = tx.clone();
        move || drop(tx.send(LocalMsg { tab, seq, menu, result: list_local(&loc) }))
    };
    if let Err(e) = std::thread::Builder::new().name("files-local-list".into()).spawn(job) {
        let _ = tx.send(LocalMsg { tab, seq, menu, result: Err(format!("Could not read the folder: {e}")) });
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The window

/// The dialog open, which says what its OK does.
enum Dialog {
    Rename { tab: TabId, from: String },
    Perms { tab: TabId, entries: Vec<FsEntry> },
    EditWith { tab: TabId, remote_path: String },
}

/// The question the open dialog asks.
enum Ask {
    /// A name taken at the destination of this job.
    Conflict(JobId),
    /// The server copy of this edit session, of the file named, changed.
    Edit(SessionId, String),
}

/// Where the server pane and its rows are in the window, in logical pixels, as the view reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct ServerGeo {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    list_top: f32,
    list_bottom: f32,
    /// Top of the first row; above the list's top once it is scrolled.
    row0: f32,
}

/// Height of a file row.
const ROW_H: f32 = 32.0;

/// What a drop from the system is aimed at.
#[derive(Debug, PartialEq)]
enum Aim {
    /// A row of the server pane (a folder takes the files in; anything else means the pane's folder).
    Row(i32),
    /// The server pane, off its rows.
    Pane,
    /// Not the server pane: the other pane, or off the Files view.
    Elsewhere,
}

impl ServerGeo {
    /// `at` is the pointer in window pixels; without one (no source for it) the drop is taken as meant for the pane.
    fn aim(&self, at: Option<(f32, f32)>) -> Aim {
        let Some((x, y)) = at else { return Aim::Pane };
        if x < self.x || x >= self.x + self.w || y < self.y || y >= self.y + self.h {
            return Aim::Elsewhere;
        }
        if y >= self.list_top && y < self.list_bottom {
            let row = ((y - self.row0) / ROW_H).floor();
            if row >= 0.0 {
                return Aim::Row(row as i32);
            }
        }
        Aim::Pane
    }
}

impl From<DropGeo> for ServerGeo {
    fn from(g: DropGeo) -> ServerGeo {
        ServerGeo { x: g.x, y: g.y, w: g.w, h: g.h, list_top: g.list_top, list_bottom: g.list_bottom, row0: g.row0 }
    }
}

/// The paths of one drop from the system, which winit reports one by one.
#[derive(Default)]
struct Gesture {
    paths: Vec<PathBuf>,
    /// Where the pointer was at the first path.
    at: Option<(f32, f32)>,
}

impl Gesture {
    /// Adds a path; true when it is the first of the gesture, which has to schedule the flush.
    fn add(&mut self, path: PathBuf, at: Option<(f32, f32)>) -> bool {
        let first = self.paths.is_empty();
        if first {
            self.at = at;
        }
        self.paths.push(path);
        first
    }

    fn take(&mut self) -> (Vec<PathBuf>, Option<(f32, f32)>) {
        (std::mem::take(&mut self.paths), self.at.take())
    }
}

/// Whether a drop from the system may upload: the Files view is on screen and nothing covers it.
fn os_drop_allowed(files_shown: bool, locked: bool, vault_shown: bool, settings_shown: bool, modal_open: bool) -> bool {
    files_shown && !locked && !vault_shown && !settings_shown && !modal_open
}

/// How long paths of one drop are collected before they are queued together.
const OS_DROP_GATHER: Duration = Duration::from_millis(40);

/// How often the bar text may change while only progress moves.
const XFER_REDRAW: Duration = Duration::from_millis(250);

struct Glue {
    ctx: Weak<AppCtx>,
    xfer_rows: Rc<VecModel<XferRow>>,
    /// The bar's text was last drawn at this time.
    xfer_drawn: Instant,
    asking: Option<Ask>,
    hub: Hub,
    local_tx: Sender<LocalMsg>,
    local_rx: Receiver<LocalMsg>,
    local_rows: Rc<VecModel<FileRow>>,
    server_rows: Rc<VecModel<FileRow>>,
    perm_bits: Rc<VecModel<bool>>,
    dialog: Option<Dialog>,
    /// The tab and view the panes were last drawn for.
    drawn: Option<(TabId, bool)>,
    /// Paths of the drop from the system being gathered.
    gesture: Gesture,
    /// Per pane (this device, the server): the tab, folder and listing count last drawn.
    listed: [Option<(TabId, String, u64)>; 2],
    /// Where the open folder menu of a crumb was opened, to show its rows there once they are read.
    folder_at: (f32, f32),
}

thread_local! {
    static GLUE: RefCell<Option<Glue>> = const { RefCell::new(None) };
}

/// The nine permission bits the dialog's checkboxes hold, owner first: bit `i` is `0o400 >> i`.
fn perm_mode(bits: &VecModel<bool>) -> u32 {
    (0..9).fold(0, |acc, i| acc | if bits.row_data(i).unwrap_or(false) { 0o400 >> i } else { 0 })
}

fn with_glue<R>(f: impl FnOnce(&mut Glue) -> R) -> Option<R> {
    GLUE.with(|g| g.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

/// Sends commands to the SSH runtime.
fn send_cmds(ctx: &Rc<AppCtx>, cmds: Vec<Cmd>) {
    if cmds.is_empty() {
        return;
    }
    let Ok(mut ssh) = ctx.ssh.try_borrow_mut() else {
        overlay::toast_error("Busy, try again.");
        return;
    };
    match ssh.ensure_started() {
        Ok(tx) => cmds.into_iter().for_each(|cmd| drop(tx.send(cmd))),
        Err(e) => overlay::toast_error(&e),
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The shown tab when it shows its files.
fn files_tab(ctx: &Rc<AppCtx>) -> Option<TabId> {
    let tabs = ctx.tabs.try_borrow().ok()?;
    files_tab_in(&tabs)
}

fn files_tab_in(tabs: &Tabs) -> Option<TabId> {
    tabs.active_files().filter(|(_, view)| *view == TabView::Files).map(|(id, _)| id)
}

/// What the hub needs to know about `tab`'s connection.
fn conn_of(tabs: &Tabs, tab: TabId) -> Option<(ConnKey, Conn, String)> {
    let link = tabs.files_link(tab)?;
    Some((link.key.clone(), Conn::of(&link), link.label))
}

fn to_row(r: RowView) -> FileRow {
    FileRow {
        name: r.name.into(),
        kind: r.kind,
        link: r.link,
        size: r.size.into(),
        modified: r.modified.into(),
        perms: r.perms.into(),
        selected: r.selected,
    }
}

/// Puts the shown tab's panes on the bridge.
fn draw(ui: &App, glue: &mut Glue, tab: TabId, label: &str) {
    let bridge = ui.global::<FilesBridge>();
    let now = now_secs();
    // Times are shown in UTC: no local-offset source is available to this crate.
    let offset = 0;
    for (n, side) in [Side::Local, Side::Server].into_iter().enumerate() {
        let Some(view) = glue.hub.view(tab, side, now, offset) else { continue };
        // Another folder of the same tab, or a new listing of it: the rows play in, and a "New folder" row of the
        // folder left goes.
        let listing = (tab, view.path.clone(), view.listing);
        if let Some((was_tab, was_path, was_listing)) = glue.listed[n].replace(listing)
            && was_tab == tab
            && (was_path != view.path || was_listing != view.listing)
        {
            match side {
                Side::Local => bridge.set_local_gen(bridge.get_local_gen().wrapping_add(1)),
                Side::Server => bridge.set_server_gen(bridge.get_server_gen().wrapping_add(1)),
            }
            if was_path != view.path && !view.naming {
                match side {
                    Side::Local => bridge.set_local_new_folder(false),
                    Side::Server => bridge.set_server_new_folder(false),
                }
            }
        }
        let model = if side == Side::Local { &glue.local_rows } else { &glue.server_rows };
        sync_rows(model.as_ref(), view.rows.into_iter().map(to_row).collect::<Vec<_>>());
        let trail: Vec<slint::SharedString> = view.trail.iter().map(|s| s.as_str().into()).collect();
        match side {
            Side::Local => {
                bridge.set_local_path(view.path.into());
                bridge.set_local_trail(ModelRc::new(VecModel::from(trail)));
                bridge.set_local_foot(view.foot.into());
                bridge.set_local_note(view.note.into());
                bridge.set_local_up(view.up_enabled);
                if bridge.get_local_filter() != view.filter.as_str() {
                    bridge.set_local_filter(view.filter.into());
                }
            }
            Side::Server => {
                bridge.set_server_path(view.path.into());
                bridge.set_server_trail(ModelRc::new(VecModel::from(trail)));
                bridge.set_server_foot(view.foot.into());
                bridge.set_server_note(view.note.into());
                bridge.set_server_up(view.up_enabled);
                if bridge.get_server_filter() != view.filter.as_str() {
                    bridge.set_server_filter(view.filter.into());
                }
            }
        }
    }
    bridge.set_server_title(display_name(label).to_uppercase().into());
    draw_xfers(ui, glue, tab);
}

/// Puts the transfer bar and list of the tab's connection on the bridge.
fn draw_xfers(ui: &App, glue: &Glue, tab: TabId) {
    let bridge = ui.global::<FilesBridge>();
    let Some(key) = glue.hub.server_key(tab) else { return };
    match glue.hub.xfers.bar(&key) {
        Some(bar) => {
            bridge.set_xfer_visible(true);
            bridge.set_xfer_text(bar.text.into());
            bridge.set_xfer_title(bar.title.into());
            bridge.set_xfer_detail(bar.detail.into());
            bridge.set_xfer_queued(bar.queued_text.into());
            bridge.set_xfer_direction(bar.direction);
            bridge.set_xfer_progress(bar.progress);
            bridge.set_xfer_job(bar.job.and_then(|j| i32::try_from(j).ok()).unwrap_or(-1));
            bridge.set_xfer_failed(i32::try_from(bar.failed).unwrap_or(i32::MAX));
        }
        None => {
            bridge.set_xfer_visible(false);
            bridge.set_xfer_text("".into());
            bridge.set_xfer_job(-1);
            bridge.set_xfer_failed(0);
        }
    }
    let rows: Vec<XferRow> = glue
        .hub
        .xfers
        .rows(&key)
        .into_iter()
        .map(|r| XferRow {
            id: i32::try_from(r.id).unwrap_or(-1),
            name: r.name.into(),
            direction: r.direction,
            status: r.status.into(),
            progress: r.progress,
            failed: r.failed,
            live: r.live,
        })
        .collect();
    glue.xfer_rows.set_vec(rows);
}

/// The dialog for a name taken at a transfer's destination.
fn show_conflict(ui: &App, ask: &ConflictAsk) {
    let bridge = ui.global::<FilesBridge>();
    let name = display_name(&ask.name);
    let title = if ask.dest.is_empty() { format!("{name} already exists") } else { format!("{name} already exists in {}", display_name(&ask.dest)) };
    let now = now_secs();
    let describe = |(size, mtime): (u64, u64)| format!("{} · {}", format_size(size), format_modified(mtime, now, 0));
    let mut body = match ask.existing {
        (0, 0) => "Another file of this transfer is about to be written under this name.".to_owned(),
        existing => format!("Existing: {}", describe(existing)),
    };
    if let Some(new) = ask.new {
        body.push_str(&format!("\nNew: {}", describe(new)));
    }
    bridge.set_dlg_error("".into());
    bridge.set_dlg_kind("conflict".into());
    bridge.set_dlg_title(title.into());
    bridge.set_cf_body(body.into());
    bridge.set_cf_apply(false);
    overlay::show_modal(ui, MODAL);
}

/// The dialog for an edit whose server copy changed.
fn show_edit_conflict(ui: &App, name: &str) {
    let bridge = ui.global::<FilesBridge>();
    bridge.set_dlg_error("".into());
    bridge.set_dlg_kind("edit-conflict".into());
    bridge.set_dlg_title(format!("{name} changed on the server since you opened it").into());
    bridge.set_cf_body(
        "Overwrite replaces the server copy with yours. Discard my edit brings the server copy back over your file. Save as copy keeps both: yours goes next to the original under a new name."
            .into(),
    );
    overlay::show_modal(ui, MODAL);
}

/// Opens the next question, if none is open; a question closed without an answer gets the answer that loses nothing.
fn ask_next(ui: &App, g: &mut Glue) -> Vec<Cmd> {
    let modal = ui.global::<Ov>().get_modal();
    if g.asking.is_some() {
        let kind = ui.global::<FilesBridge>().get_dlg_kind();
        return settle_ask(&mut g.asking, &mut g.hub, modal.as_str(), kind.as_str());
    }
    if !modal.is_empty() {
        return Vec::new();
    }
    if let Some(ask) = g.hub.xfers.next_ask() {
        show_conflict(ui, &ask);
        g.asking = Some(Ask::Conflict(ask.job));
    } else if let Some((session, name)) = g.hub.take_edit_ask() {
        show_edit_conflict(ui, &name);
        g.asking = Some(Ask::Edit(session, name));
    }
    Vec::new()
}

/// The open question, judged by what the modal slot holds this frame (`modal` is `Ov.modal`, `kind` the Files dialog
/// shown). Still on screen: it stays open. Closed (Esc, the backdrop): it gets the answer that loses nothing. Replaced
/// by another dialog: nobody answered it, so it goes back in line and is asked again once that dialog closes.
fn settle_ask(asking: &mut Option<Ask>, hub: &mut Hub, modal: &str, kind: &str) -> Vec<Cmd> {
    let Some(ask) = asking.take() else { return Vec::new() };
    if modal == MODAL && matches!(kind, "conflict" | "edit-conflict") {
        *asking = Some(ask);
        return Vec::new();
    }
    if !modal.is_empty() {
        match ask {
            Ask::Conflict(job) => hub.xfers.asks.push_front(job),
            Ask::Edit(session, name) => hub.edit_asks.push_front(EditAsk { session, name }),
        }
        return Vec::new();
    }
    vec![match ask {
        Ask::Conflict(job) => Cmd::Transfer(TransferCmd::Resolve { job, choice: Choice::Skip, apply_to_batch: false }),
        Ask::Edit(session, _) => Cmd::Edit(EditCmd::Resolve { session, choice: EditChoice::SaveAsCopy }),
    }]
}

/// Shows a notice; one with an action gets a button on its toast.
fn show_notice(ctx: &Weak<AppCtx>, notice: Notice) {
    let Notice { text, error, action } = notice;
    let ctx = ctx.clone();
    match action {
        None if error => overlay::toast_error(&text),
        None => overlay::toast(&text, None),
        Some(NoticeAction::Download { key, remote_path }) => overlay::toast(
            &text,
            Some((
                "Download",
                Box::new(move || {
                    if let Some(ctx) = ctx.upgrade() {
                        download_path(&ctx, &key, &remote_path);
                    }
                }),
            )),
        ),
        Some(NoticeAction::OpenFolder(dir)) => overlay::toast(
            &text,
            Some((
                "Open folder",
                Box::new(move || {
                    if let Err(e) = crate::open_with_default_app(&dir) {
                        overlay::toast_error(&format!("Could not open the folder: {e}"));
                    }
                }),
            )),
        ),
    }
}

/// Once per frame, with the SSH events of that frame: moves the Files state along and draws it. Returns what the SSH
/// runtime has to be told.
pub fn frame(ui: &App, tabs: &Tabs, events: Vec<SftpEvent>) -> Vec<Cmd> {
    let active = files_tab_in(tabs);
    with_glue(|g| {
        while let Ok(msg) = g.local_rx.try_recv() {
            if msg.menu {
                g.hub.folders_listed(msg.seq, msg.result);
            } else {
                g.hub.local_listed(msg.tab, msg.seq, msg.result);
            }
        }
        let mut cmds: Vec<Cmd> = events.into_iter().flat_map(|e| g.hub.on_event(e)).collect();
        for tab in g.hub.shown() {
            if let Some((_, conn, _)) = conn_of(tabs, tab) {
                cmds.extend(g.hub.sync(tab, &conn));
            }
        }
        for request in g.hub.take_local_requests() {
            spawn_local(g.local_tx.clone(), request);
        }
        for notice in g.hub.take_notices() {
            show_notice(&g.ctx, notice);
        }
        for file in g.hub.take_opens() {
            if let Err(e) = files_editor::launch(file.program.as_deref(), &file.path) {
                open_failed(&g.ctx, file, &format!("Could not open the file: {e}"));
            }
        }
        cmds.extend(ask_next(ui, g));
        address_news(ui, g, active);
        let xfer_due = g.hub.take_xfer_dirty(g.xfer_drawn.elapsed() >= XFER_REDRAW);
        let changed = g.hub.take_dirty() | (g.drawn != active.map(|id| (id, true)));
        if let Some(tab) = active {
            if changed && let Some((_, _, label)) = conn_of(tabs, tab) {
                draw(ui, g, tab, &label);
                g.xfer_drawn = Instant::now();
            } else if xfer_due {
                draw_xfers(ui, g, tab);
                g.xfer_drawn = Instant::now();
            }
            g.drawn = Some((tab, true));
        } else {
            g.drawn = None;
        }
        cmds
    })
    .unwrap_or_default()
}

/// A tab closed: its channel is given up.
pub fn tab_closed(tab: TabId) -> Vec<Cmd> {
    with_glue(|g| g.hub.remove(tab)).unwrap_or_default()
}

/// Shows or hides the Files view of the shown SSH tab.
fn set_files(ctx: &Rc<AppCtx>, on: bool) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let cmds = {
        let Ok(mut tabs) = ctx.tabs.try_borrow_mut() else { return };
        let Some((tab, _)) = tabs.active_files() else { return };
        if !tabs.set_view(tab, if on { TabView::Files } else { TabView::Terminal }) {
            return;
        }
        // The window follows at once; the frame tick would be a moment late for the focus call below.
        ui.global::<TermLink>().set_files_shown(on);
        if on {
            let Some((key, conn, _)) = conn_of(&tabs, tab) else { return };
            with_glue(|g| g.hub.show(tab, &key, &conn)).unwrap_or_default()
        } else {
            with_glue(|g| g.hub.hide(tab));
            Vec::new()
        }
    };
    send_cmds(ctx, cmds);
    ui.invoke_focus_terminal();
}

/// Runs `f` on the hub for the shown Files tab, then sends what it returns.
fn act(ctx: &Rc<AppCtx>, f: impl FnOnce(&mut Hub, TabId, &Conn) -> Vec<Cmd>) {
    let Some(tab) = files_tab(ctx) else { return };
    let Some((_, conn, _)) = ctx.tabs.try_borrow().ok().and_then(|t| conn_of(&t, tab)) else { return };
    let cmds = with_glue(|g| f(&mut g.hub, tab, &conn)).unwrap_or_default();
    send_cmds(ctx, cmds);
    for path in with_glue(|g| g.hub.take_edit_requests()).unwrap_or_default() {
        edit_default(ctx, tab, path);
    }
}

/// Edits a server file with this device's default editor. One that is gone is said in the dialog that picks another.
fn edit_default(ctx: &Rc<AppCtx>, tab: TabId, remote_path: String) {
    let Some(program) = files_editor::saved() else { return edit_open(ctx, tab, remote_path, None) };
    match files_editor::check(&program.to_string_lossy()) {
        Ok(program) => edit_open(ctx, tab, remote_path, Some(program)),
        Err(why) => open_edit_with(ctx, tab, remote_path, Some(program), &why),
    }
}

/// The dialog that picks what a server file is edited with: `program`, or the system's choice, is marked.
fn open_edit_with(ctx: &Rc<AppCtx>, tab: TabId, remote_path: String, program: Option<PathBuf>, error: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let bridge = ui.global::<FilesBridge>();
    bridge.set_ew_external(program.is_some());
    bridge.set_ew_always(false);
    open_dialog(ctx, Dialog::EditWith { tab, remote_path });
    bridge.set_dlg_name(program.map_or_else(files_editor::suggested, |p| p.to_string_lossy().into_owned()).into());
    bridge.set_dlg_error(error.into());
}

/// A file did not open. When a program picked for a server file is to blame, the dialog comes back to pick another,
/// unless its Files view is gone from the screen or another dialog is open.
fn open_failed(ctx: &Weak<AppCtx>, file: OpenFile, why: &str) {
    let (OpenFile { program: Some(program), origin: Some((key, remote_path)), .. }, Some(ctx)) = (file, ctx.upgrade()) else {
        return overlay::toast_error(why);
    };
    let why = why.to_owned();
    // The frame that calls this holds the panes' state, which the dialog needs.
    slint::Timer::single_shot(Duration::ZERO, move || {
        let tab = files_tab(&ctx).filter(|&tab| with_glue(|g| g.hub.server_key(tab)).flatten().as_ref() == Some(&key));
        match tab {
            Some(tab) if os_drop_ready(&ctx) => open_edit_with(&ctx, tab, remote_path, Some(program), &why),
            _ => overlay::toast_error(&why),
        }
    });
}

/// Starts an edit session for a server file of the tab's connection, to be opened with `program` or the system's choice.
fn edit_open(ctx: &Rc<AppCtx>, tab: TabId, remote_path: String, program: Option<PathBuf>) {
    let outcome = match (ctx.tabs.try_borrow(), ctx.ssh.try_borrow_mut()) {
        (Ok(tabs), Ok(mut ssh)) => ssh.edit_open(&tabs, tab, remote_path, program),
        _ => Err("Busy, try again.".to_owned()),
    };
    if let Err(why) = outcome {
        overlay::toast_error(&why);
    }
}

/// Hands a drop to the transfer queue of the tab's connection.
fn start_transfer(ctx: &Rc<AppCtx>, tab: TabId, plan: Plan) {
    let Plan { key, direction, dest, specs, items } = plan;
    let outcome = match (ctx.tabs.try_borrow(), ctx.ssh.try_borrow_mut()) {
        (Ok(tabs), Ok(mut ssh)) => ssh.enqueue(&tabs, tab, specs),
        _ => Err("Busy, try again.".to_owned()),
    };
    match outcome {
        Ok(()) => {
            with_glue(|g| g.hub.xfers.sent(key, direction, dest, items));
        }
        Err(why) => overlay::toast_error(&why),
    }
}

/// Copies the selection of `from` over to the other pane; `row` is the row it was dropped on, `-1` for none.
fn transfer_selection(ctx: &Rc<AppCtx>, from: Side, row: i32) {
    let Some(tab) = files_tab(ctx) else { return };
    match with_glue(|g| g.hub.plan_drop(tab, from, row)) {
        Some(Ok(plan)) => start_transfer(ctx, tab, plan),
        Some(Err(why)) if !why.is_empty() => overlay::toast_error(&why),
        _ => {}
    }
}

/// Whether files from the system may be uploaded now: the shown tab shows its files, and the vault is unlocked with no
/// page or dialog over them.
fn os_drop_ready(ctx: &Rc<AppCtx>) -> bool {
    let Some(ui) = ctx.app.upgrade() else { return false };
    os_drop_allowed(
        files_tab(ctx).is_some(),
        ui.get_locked(),
        ui.get_vault_shown(),
        ui.get_settings_shown(),
        !ui.global::<Ov>().get_modal().is_empty(),
    )
}

/// Files from the system are held over (or left) the window: the server pane takes (or loses) the drop-target look.
pub fn os_hover(ctx: &Rc<AppCtx>, on: bool) {
    let Some(ui) = ctx.app.upgrade() else { return };
    ui.global::<FilesBridge>().set_os_hover(on && os_drop_ready(ctx));
}

/// A file or folder from the system was dropped on the window, with the pointer at `at` (window pixels) if known.
/// True when the Files view took it; paths of one drop are queued together a moment later.
pub fn os_dropped(ctx: &Rc<AppCtx>, path: &Path, at: Option<(f32, f32)>) -> bool {
    os_hover(ctx, false);
    if !os_drop_ready(ctx) {
        return false;
    }
    if with_glue(|g| g.gesture.add(path.to_path_buf(), at)).unwrap_or(false) {
        let ctx = ctx.clone();
        slint::Timer::single_shot(OS_DROP_GATHER, move || upload_os_drop(&ctx));
    }
    true
}

/// Queues the gathered drop: into the folder row it landed on, else the server pane's folder.
fn upload_os_drop(ctx: &Rc<AppCtx>) {
    let Some((paths, at)) = with_glue(|g| g.gesture.take()) else { return };
    let (Some(ui), Some(tab)) = (ctx.app.upgrade(), files_tab(ctx)) else { return };
    if !os_drop_ready(ctx) {
        return;
    }
    let geo = ServerGeo::from(ui.global::<FilesBridge>().get_srv_geo());
    let row = match geo.aim(at) {
        Aim::Elsewhere => {
            overlay::toast("Drop on the server pane to upload", None);
            return;
        }
        Aim::Row(row) => row,
        Aim::Pane => -1,
    };
    match with_glue(|g| g.hub.plan_upload(tab, &paths, row)) {
        Some(Ok(plan)) => start_transfer(ctx, tab, plan),
        Some(Err(why)) if !why.is_empty() => overlay::toast_error(&why),
        _ => {}
    }
}

/// Downloads one server path into the local pane's folder (the answer to "download it instead").
fn download_path(ctx: &Rc<AppCtx>, key: &ConnKey, remote_path: &str) {
    let Some(tab) = files_tab(ctx) else {
        overlay::toast_error("Open the Files view of this host to download it.");
        return;
    };
    let dest = with_glue(|g| (g.hub.server_key(tab), g.hub.local_loc(tab))).and_then(|(k, loc)| (k.as_ref() == Some(key)).then_some(loc)).flatten();
    let Some(LocalLoc::Dir(dir)) = dest else {
        overlay::toast_error("Open the Files view of this host, and a folder on this device, to download it.");
        return;
    };
    let name = remote_name(remote_path).to_owned();
    let dest = dir.to_string_lossy().into_owned();
    let plan = Plan {
        key: key.clone(),
        direction: Direction::Download,
        dest: dest.clone(),
        specs: vec![JobSpec { direction: Direction::Download, source: remote_path.to_owned(), dest_dir: dest, priority: false }],
        items: vec![(name, 0, 0)],
    };
    start_transfer(ctx, tab, plan);
}

/// Opens the entry `row` of a pane (a double click or Enter): a folder is entered, `..` goes up.
fn open_row(ctx: &Rc<AppCtx>, side: Side, row: i32) {
    act(ctx, |hub, tab, _| {
        let Ok(row) = usize::try_from(row) else { return Vec::new() };
        let Some(idx) = row.checked_sub(hub.lead_rows(tab, side)) else { return open_up(hub, tab, side) };
        let Some(entry) = hub.entry_at(tab, side, idx) else { return Vec::new() };
        open_entry(hub, tab, side, &entry)
    });
}

fn open_up(hub: &mut Hub, tab: TabId, side: Side) -> Vec<Cmd> {
    match side {
        Side::Local => {
            hub.up_local(tab);
            Vec::new()
        }
        Side::Server => hub.up_server(tab),
    }
}

fn open_entry(hub: &mut Hub, tab: TabId, side: Side, entry: &FsEntry) -> Vec<Cmd> {
    if !entry.is_dir_like() {
        // A server file opens in this device's default editor, through an edit session that sends saves back.
        match (side, hub.server_dir(tab), hub.local_loc(tab)) {
            (Side::Server, Some(dir), _) => hub.edit_requests.push(remote_join(&dir, &entry.name)),
            // A file of this device opens where the user keeps it, in the program the system picks.
            (Side::Local, _, Some(LocalLoc::Dir(dir))) => hub.opens.push(OpenFile { path: dir.join(&entry.name), program: None, origin: None }),
            _ => {}
        }
        return Vec::new();
    }
    match side {
        Side::Local => {
            if let Some(loc) = hub.local_loc(tab) {
                hub.go_local(tab, loc.child(&entry.name));
            }
            Vec::new()
        }
        Side::Server => match hub.server_dir(tab) {
            Some(dir) => hub.go_server(tab, &remote_join(&dir, &entry.name)),
            None => Vec::new(),
        },
    }
}

/// What a dialog or the drag ghost calls `entries`: the one name, or `3 items`.
fn items_label(entries: &[FsEntry]) -> String {
    match entries {
        [one] => display_name(&one.name),
        many => format!("{} items", many.len()),
    }
}

fn open_dialog(ctx: &Rc<AppCtx>, dialog: Dialog) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let bridge = ui.global::<FilesBridge>();
    bridge.set_dlg_error("".into());
    let (kind, title, label, name, confirm) = match &dialog {
        Dialog::Rename { from, .. } => ("rename", "Rename".to_owned(), "New name", from.clone(), "Rename"),
        Dialog::Perms { entries, .. } => ("perms", format!("Permissions of {}", items_label(entries)), "", String::new(), "Apply"),
        Dialog::EditWith { remote_path, .. } => {
            (EDIT_WITH, format!("Edit {} with", display_name(remote_name(remote_path))), "", String::new(), "Open")
        }
    };
    if let Dialog::Perms { entries, .. } = &dialog {
        let mode = entries.first().map_or(0, |e| e.mode);
        let bits: Vec<bool> = (0..9).map(|i| mode & (0o400 >> i) != 0).collect();
        with_glue(|g| g.perm_bits.set_vec(bits));
        bridge.set_dlg_octal(octal(mode).into());
    }
    bridge.set_dlg_kind(kind.into());
    bridge.set_dlg_title(title.into());
    bridge.set_dlg_label(label.into());
    bridge.set_dlg_name(name.into());
    bridge.set_dlg_confirm(confirm.into());
    with_glue(|g| g.dialog = Some(dialog));
    overlay::show_modal(&ui, MODAL);
}

/// The dialog's OK: runs what it was opened for, or says why it cannot.
fn submit_dialog(ctx: &Rc<AppCtx>, name: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let bridge = ui.global::<FilesBridge>();
    let Some(dialog) = with_glue(|g| g.dialog.take()).flatten() else { return };
    let outcome: Result<Vec<Cmd>, String> = match &dialog {
        Dialog::Rename { tab, from } => with_glue(|g| g.hub.rename_server(*tab, from, name)).unwrap_or_else(|| Ok(Vec::new())),
        Dialog::Perms { tab, entries } => {
            Ok(with_glue(|g| g.hub.chmod_server(*tab, entries, perm_mode(&g.perm_bits))).unwrap_or_default())
        }
        Dialog::EditWith { tab, remote_path } => {
            let program = if bridge.get_ew_external() { files_editor::check(name).map(Some) } else { Ok(None) };
            program.and_then(|program| {
                if bridge.get_ew_always() {
                    files_editor::save(program.as_deref()).map_err(|e| format!("Could not keep the choice: {e}"))?;
                }
                edit_open(ctx, *tab, remote_path.clone(), program);
                Ok(Vec::new())
            })
        }
    };
    match outcome {
        Ok(cmds) => {
            send_cmds(ctx, cmds);
            overlay::close_modal(&ui);
            ui.invoke_focus_terminal();
        }
        Err(why) => {
            // Stays open so the name can be fixed.
            with_glue(|g| g.dialog = Some(dialog));
            bridge.set_dlg_error(why.into());
        }
    }
}

/// Creates a folder in the local pane's folder, then reads it again; the new row is selected and flashes.
fn make_local_folder(tab: TabId, name: &str) -> Result<(), String> {
    check_name(name)?;
    with_glue(|g| {
        let Some(LocalLoc::Dir(dir)) = g.hub.local_loc(tab) else { return Err("Open a drive first.".to_owned()) };
        let path = sftp::local_child(&dir, name).map_err(|e| e.message)?;
        std::fs::create_dir(&path).map_err(|e| e.to_string())?;
        g.hub.local_load(tab, false);
        if let Some(pane) = g.hub.pane_mut(tab, Side::Local) {
            pane.select_only(name);
        }
        g.hub.notices.push(Notice::new(format!("Created folder {}", display_name(name)), false));
        g.hub.made.push((tab, Side::Local, name.to_owned()));
        Ok(())
    })
    .unwrap_or_else(|| Err("Busy, try again.".to_owned()))
}

/// The "New folder" row of a pane got `typed` ("" when it was given up): the folder is made under the first free
/// name, or the user is told why not.
fn name_new_folder(ctx: &Rc<AppCtx>, side: Side, typed: &str) {
    let Some(tab) = files_tab(ctx) else { return };
    let name = with_glue(|g| {
        g.hub.stop_naming(tab, side);
        g.hub.new_folder_name(tab, side, typed)
    });
    let Some(name) = name.filter(|n| !n.is_empty()) else { return };
    let outcome = match side {
        Side::Server => with_glue(|g| g.hub.mkdir_server(tab, &name)).unwrap_or_else(|| Ok(Vec::new())),
        Side::Local => make_local_folder(tab, &name).map(|()| Vec::new()),
    };
    match outcome {
        Ok(cmds) => send_cmds(ctx, cmds),
        Err(why) => overlay::toast_error(&why),
    }
}

/// The menu under a crumb's ›, at the window point `at`: the crumb folder's folders (tinted, the next step ticked),
/// "Loading…" while they are read; a pick opens that folder.
fn show_folder_menu(ctx: &Rc<AppCtx>, ui: &App, side: Side, index: usize, at: (f32, f32), rows: Option<MenuRows>) {
    let icons = ui.global::<Icons>();
    let tint = ui.global::<crate::Theme>().get_folder_tint();
    let mut names = Vec::new();
    let items: Vec<Item> = match &rows {
        None => vec![Item::new("", LOADING).disabled("")],
        Some(Err(why)) => vec![Item::new("", why).disabled("")],
        Some(Ok(rows)) => rows
            .iter()
            .map(|row| match row {
                FolderRow::Folder { name, current } => {
                    names.push(name.clone());
                    Item::new(&(names.len() - 1).to_string(), &display_name(name)).icon(icons.get_folder()).tint(tint).check(*current)
                }
                FolderRow::Empty => Item::new("", NO_FOLDERS).disabled("empty"),
            })
            .collect(),
    };
    let bridge = ui.global::<FilesBridge>();
    let open = i32::try_from(index).unwrap_or(-1);
    match side {
        Side::Local => bridge.set_local_crumb_open(open),
        Side::Server => bridge.set_server_crumb_open(open),
    }
    with_glue(|g| g.folder_at = at);
    let ctx = ctx.clone();
    overlay::show_item_menu(ui, Anchor { x: at.0, y: at.1, right: false }, items, move |pick| {
        let Some(name) = pick.parse::<usize>().ok().and_then(|i| names.get(i).cloned()) else { return };
        act(&ctx, move |hub, tab, _| match hub.crumb_child(tab, side, index, &name) {
            Some(TrailStep::Local(loc)) => {
                hub.go_local(tab, loc);
                Vec::new()
            }
            Some(TrailStep::Server(path)) => hub.go_server(tab, &path),
            None => Vec::new(),
        });
    });
}

/// Once per frame: the address bars hear what became of the paths typed into them, the rows of folders just made
/// flash, and a crumb's folder menu gets the rows it was waiting for (when it is still open).
fn address_news(ui: &App, g: &mut Glue, active: Option<TabId>) {
    let bridge = ui.global::<FilesBridge>();
    for (tab, side, typed) in g.hub.take_typed() {
        if Some(tab) != active {
            continue;
        }
        match (side, typed) {
            (Side::Local, Typed::Taken) => bridge.set_local_editing(false),
            (Side::Server, Typed::Taken) => bridge.set_server_editing(false),
            (Side::Local, Typed::Refused) => bridge.set_local_shake(bridge.get_local_shake().wrapping_add(1)),
            (Side::Server, Typed::Refused) => bridge.set_server_shake(bridge.get_server_shake().wrapping_add(1)),
        }
    }
    for (tab, side, name) in g.hub.take_made() {
        if Some(tab) == active {
            flash_row(ui, side, &name);
        }
    }
    if let Some((tab, side, index, rows)) = g.hub.take_folder_menu() {
        let open = match side {
            Side::Local => bridge.get_local_crumb_open(),
            Side::Server => bridge.get_server_crumb_open(),
        };
        let still_open = Some(tab) == active && ui.global::<Ov>().get_pop_open() && usize::try_from(open).ok() == Some(index);
        if let (true, Some(ctx)) = (still_open, g.ctx.upgrade()) {
            let at = g.folder_at;
            // The menu is rebuilt outside this borrow of the glue.
            slint::Timer::single_shot(Duration::ZERO, move || {
                if let Some(ui) = ctx.app.upgrade() {
                    show_folder_menu(&ctx, &ui, side, index, at, Some(rows));
                }
            });
        }
    }
}

/// How long the name of a folder just made stays lit for its row: the flash runs its course meanwhile.
const FLASH_FOR: Duration = Duration::from_millis(1500);

/// Lights the row of folder `name` of a pane, and puts the light out again once its flash has run.
fn flash_row(ui: &App, side: Side, name: &str) {
    let bridge = ui.global::<FilesBridge>();
    match side {
        Side::Local => bridge.set_local_flash(name.into()),
        Side::Server => bridge.set_server_flash(name.into()),
    }
    let weak = ui.as_weak();
    let name = name.to_owned();
    slint::Timer::single_shot(FLASH_FOR, move || {
        let Some(ui) = weak.upgrade() else { return };
        let bridge = ui.global::<FilesBridge>();
        match side {
            Side::Local if bridge.get_local_flash() == name.as_str() => bridge.set_local_flash("".into()),
            Side::Server if bridge.get_server_flash() == name.as_str() => bridge.set_server_flash("".into()),
            _ => {}
        }
    });
}

/// Asks, then deletes, the selected server entries.
fn confirm_delete(ctx: &Rc<AppCtx>, tab: TabId, entries: Vec<FsEntry>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let (title, body) = match entries.as_slice() {
        [] => return,
        [one] => {
            let name = display_name(&one.name);
            match one.kind {
                EntryKind::Dir => (format!("Delete the folder {name}?"), "The folder and everything in it is deleted from the server.".to_owned()),
                EntryKind::Symlink { .. } => (format!("Delete the link {name}?"), format!("Delete the link {name} (the folder it points to is kept).")),
                EntryKind::File => (format!("Delete {name}?"), "The file is deleted from the server.".to_owned()),
            }
        }
        many => {
            let folders = many.iter().filter(|e| e.kind == EntryKind::Dir).count();
            let body = if folders > 0 {
                "Folders are deleted with everything in them. Links are deleted as links; what they point to is kept.".to_owned()
            } else {
                "They are deleted from the server.".to_owned()
            };
            (format!("Delete {} items?", many.len()), body)
        }
    };
    let ctx = ctx.clone();
    overlay::show_confirm(&ui, &title, &body, "Delete", "Cancel", true, move || {
        let cmds = with_glue(|g| g.hub.delete_server(tab, &entries)).unwrap_or_default();
        send_cmds(&ctx, cmds);
    });
}

/// The server entries a command acts on, and the `Hub` view of the shown tab.
fn server_selection(ctx: &Rc<AppCtx>) -> Option<(TabId, Vec<FsEntry>)> {
    let tab = files_tab(ctx)?;
    let entries = with_glue(|g| g.hub.selection(tab, Side::Server))?;
    Some((tab, entries))
}

fn rename_selected(ctx: &Rc<AppCtx>) {
    if let Some((tab, entries)) = server_selection(ctx)
        && let [one] = entries.as_slice()
    {
        open_dialog(ctx, Dialog::Rename { tab, from: one.name.clone() });
    }
}

fn delete_selected(ctx: &Rc<AppCtx>) {
    if let Some((tab, entries)) = server_selection(ctx) {
        confirm_delete(ctx, tab, entries);
    }
}

/// The server paths of the selection.
fn selected_paths(tab: TabId, entries: &[FsEntry]) -> Vec<String> {
    let dir = with_glue(|g| g.hub.server_dir(tab)).flatten().unwrap_or_default();
    entries.iter().map(|e| remote_join(&dir, &e.name)).collect()
}

fn copy_selected_path(ctx: &Rc<AppCtx>) {
    if let Some((tab, entries)) = server_selection(ctx)
        && !entries.is_empty()
    {
        overlay::copy_text(&selected_paths(tab, &entries).join("\n"), "Path copied");
    }
}

/// "Open in terminal here": back to the terminal, which gets one `cd` line.
fn open_in_terminal(ctx: &Rc<AppCtx>, tab: TabId, path: &str) {
    let Some(line) = cd_command(path) else { return };
    let Some(ui) = ctx.app.upgrade() else { return };
    {
        let Ok(mut tabs) = ctx.tabs.try_borrow_mut() else { return };
        tabs.set_view(tab, TabView::Terminal);
        with_glue(|g| g.hub.hide(tab));
        ui.global::<TermLink>().set_files_shown(false);
        // One plain write, not a paste: a paste could carry a newline from the name past the quotes.
        if let Some(view) = tabs.active_view_mut() {
            view.send(line.as_bytes());
        }
    }
    ui.invoke_focus_terminal();
}

/// The context menu of a server row.
fn server_menu(ctx: &Rc<AppCtx>, row: &str, x: f32, y: f32) {
    let (Some(ui), Some(tab), Ok(row)) = (ctx.app.upgrade(), files_tab(ctx), row.parse::<usize>()) else { return };
    let Some(entries) = with_glue(|g| {
        let idx = row.checked_sub(g.hub.lead_rows(tab, Side::Server))?;
        // A right click on a row outside the selection selects that row alone, as a file manager does.
        if !g.hub.is_selected(tab, Side::Server, idx) {
            g.hub.select(tab, Side::Server, idx, false, false);
        }
        Some(g.hub.selection(tab, Side::Server))
    })
    .flatten() else {
        return;
    };
    if entries.is_empty() {
        return;
    }
    let dir = with_glue(|g| g.hub.server_dir(tab)).flatten().unwrap_or_default();
    show_server_menu(ctx, &ui, tab, entries, dir, x, y);
}

/// The context menu of the server rows `entries`, listed in folder `dir` of `tab`, at the window point `x`, `y`. The
/// screenshot harness calls it with made-up rows.
pub(crate) fn show_server_menu(ctx: &Rc<AppCtx>, ui: &App, tab: TabId, entries: Vec<FsEntry>, dir: String, x: f32, y: f32) {
    let single = entries.len() == 1;
    // The folder "Open in terminal here" goes to: the selected folder, else the one shown.
    let target = match entries.as_slice() {
        [one] if one.is_dir_like() => remote_join(&dir, &one.name),
        _ => dir.clone(),
    };
    let icons = ui.global::<Icons>();
    let open = Item::new("open", "Open").icon(icons.get_file()).kbd("Enter");
    let open = if single { open } else { open.disabled("select one") };
    let edit_with = Item::new("edit-with", "Edit with…").icon(icons.get_open());
    let edit_with = match entries.as_slice() {
        [one] if one.is_dir_like() => edit_with.disabled("not a file"),
        [_] => edit_with,
        _ => edit_with.disabled("select one"),
    };
    let terminal = Item::new("terminal", "Open in terminal here").icon(icons.get_cmd());
    let terminal = if cd_command(&target).is_some() { terminal } else { terminal.disabled("name has control characters") };
    let rename = Item::new("rename", "Rename").icon(icons.get_edit()).kbd("F2");
    let rename = if single { rename } else { rename.disabled("select one") };
    let perms = Item::new("perms", "Permissions…").icon(icons.get_lock());
    let perms = if single { perms.kbd(&octal(entries[0].mode)) } else { perms };
    let items = vec![
        open,
        edit_with,
        Item::new("download", "Download to this device").icon(icons.get_download()),
        terminal,
        Item::separator(),
        rename,
        Item::new("copy", "Copy path").icon(icons.get_copy()).kbd("Ctrl+Shift+C"),
        perms,
        Item::new("delete", "Delete…").icon(icons.get_trash()).kbd("Del").danger(),
    ];
    let ctx = ctx.clone();
    overlay::show_context_menu(&ui, x, y, items, move |pick| match pick.as_str() {
        "open" => {
            if let [one] = entries.as_slice() {
                let one = one.clone();
                act(&ctx, move |hub, tab, _| open_entry(hub, tab, Side::Server, &one));
            }
        }
        "edit-with" => {
            if let [one] = entries.as_slice() {
                open_edit_with(&ctx, tab, remote_join(&dir, &one.name), files_editor::saved(), "");
            }
        }
        "download" => transfer_selection(&ctx, Side::Server, -1),
        "terminal" => open_in_terminal(&ctx, tab, &target),
        "rename" => {
            if let [one] = entries.as_slice() {
                open_dialog(&ctx, Dialog::Rename { tab, from: one.name.clone() });
            }
        }
        "copy" => overlay::copy_text(&selected_paths(tab, &entries).join("\n"), "Path copied"),
        "perms" => open_dialog(&ctx, Dialog::Perms { tab, entries: entries.clone() }),
        "delete" => confirm_delete(&ctx, tab, entries.clone()),
        _ => {}
    });
}

/// What the screenshot harness shows in a Files tab: each pane's folder and entries, the space free on the server, the
/// server pane's filter, and the transfers of the connection (each drop as it was handed to the queue, then the
/// queue's reports on its files).
#[cfg(debug_assertions)]
pub(crate) struct HarnessFiles {
    pub local_dir: PathBuf,
    pub local: Vec<FsEntry>,
    pub server_dir: String,
    pub server: Vec<FsEntry>,
    pub free: u64,
    pub server_filter: String,
    pub sent: Vec<(Direction, String, Vec<(String, u64, u64)>)>,
    pub updates: Vec<TransferUpdate>,
}

/// Screenshot harness only: puts `files` into `tab`'s Files view through the hub, so its rows, feet and transfer bar
/// are worded as the hub words them. Nothing is read from disk or the network: the hub is never told the view is shown,
/// so it opens no channel and asks for no listing.
#[cfg(debug_assertions)]
pub(crate) fn show_for_harness(tab: TabId, key: ConnKey, files: HarnessFiles) {
    with_glue(|g| {
        let mut local = Pane::new();
        local.set_entries(files.local);
        let mut server = Pane::new();
        server.set_entries(files.server);
        server.filter = files.server_filter;
        let view = FilesView::new(0, files.server_dir.clone());
        let server = Server { key: key.clone(), channel: Channel::Closed, view: Some(view), home: files.server_dir, pane: server, free: Some(files.free), shown: false };
        g.hub.tabs.insert(tab, FilesTab { server, local: Local { loc: LocalLoc::Dir(files.local_dir), seq: 0, pane: local } });
        for (direction, dest, items) in files.sent {
            g.hub.xfers.sent(key.clone(), direction, dest, items);
        }
        for update in files.updates {
            g.hub.xfers.apply(update);
        }
        g.hub.dirty = true;
    });
}

/// Screenshot harness only: the folder menu of crumb `index` of pane `side` (0 this device, 1 the server) of the shown
/// Files tab, at the window point `x`, `y`, with `entries` as the listing of the crumb's folder: the harness has no
/// server to read it from.
#[cfg(debug_assertions)]
#[allow(dead_code, reason = "for the screenshot harness's files-crumbs page")]
pub(crate) fn crumb_menu_for_harness(ctx: &Rc<AppCtx>, side: i32, index: usize, x: f32, y: f32, entries: Vec<FsEntry>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let side = Side::from_index(side);
    let next = files_tab(ctx).and_then(|tab| with_glue(|g| g.hub.crumb_next(tab, side, index)).flatten());
    show_folder_menu(ctx, &ui, side, index, (x, y), Some(Ok(folder_rows(&entries, next.as_deref()))));
}

/// Screenshot harness only: a right click on row `row` of the shown Files tab's server pane, at the window point `x`, `y`.
#[cfg(debug_assertions)]
pub(crate) fn row_menu_for_harness(ctx: &Rc<AppCtx>, row: usize, x: f32, y: f32) {
    server_menu(ctx, &row.to_string(), x, y);
}

/// Screenshot harness only: the program picker for the server file `remote_path` of the shown Files tab.
#[cfg(debug_assertions)]
pub(crate) fn edit_with_for_harness(ctx: &Rc<AppCtx>, remote_path: &str) {
    if let Some(tab) = files_tab(ctx) {
        open_edit_with(ctx, tab, remote_path.to_owned(), Some(files_editor::suggested().into()), "");
    }
}

/// True when the window may close now. With a transfer going or an edit the server has not got yet it asks first, and
/// closes the window itself if the user insists; what the transfers left behind stays for a retry in this session.
pub fn close_allowed(ctx: &Rc<AppCtx>) -> bool {
    let Some(ui) = ctx.app.upgrade() else { return true };
    // A busy session cannot be asked: assume there is something to lose.
    let unsynced = ctx.ssh.try_borrow().map_or(1, |ssh| ssh.unsynced_edits());
    if !with_glue(|g| g.hub.quit_blocked(unsynced)).unwrap_or(false) {
        return true;
    }
    let weak = ui.as_weak();
    overlay::show_confirm(
        &ui,
        "Quit while work is in progress?",
        "Transfers or unsaved edits are still in progress. Quitting now stops them; partly copied files are not resumed after a restart.",
        "Quit anyway",
        "Cancel",
        false,
        move || {
            if let Some(ui) = weak.upgrade() {
                crate::window::close(&ui);
            }
        },
    );
    false
}

/// Sends one command to the SSH runtime.
fn send_cmd(ctx: &Rc<AppCtx>, cmd: Cmd) {
    send_cmds(ctx, vec![cmd]);
}

/// Connects the Files view's callbacks. Call once after the window exists.
pub fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let (local_tx, local_rx) = mpsc::channel();
    let glue = Glue {
        ctx: Rc::downgrade(ctx),
        xfer_rows: Rc::new(VecModel::default()),
        xfer_drawn: Instant::now(),
        asking: None,
        hub: Hub::new(),
        local_tx,
        local_rx,
        local_rows: Rc::new(VecModel::default()),
        server_rows: Rc::new(VecModel::default()),
        perm_bits: Rc::new(VecModel::from(vec![false; 9])),
        dialog: None,
        drawn: None,
        gesture: Gesture::default(),
        listed: [None, None],
        folder_at: (0.0, 0.0),
    };
    let bridge = ui.global::<FilesBridge>();
    bridge.set_local_rows(ModelRc::from(glue.local_rows.clone()));
    bridge.set_server_rows(ModelRc::from(glue.server_rows.clone()));
    bridge.set_dlg_perm(ModelRc::from(glue.perm_bits.clone()));
    bridge.set_xfer_rows(ModelRc::from(glue.xfer_rows.clone()));
    GLUE.with(|g| *g.borrow_mut() = Some(glue));

    ui.global::<TermLink>().on_set_files({
        let ctx = ctx.clone();
        move |on| set_files(&ctx, on)
    });
    bridge.on_navigate({
        let ctx = ctx.clone();
        move |side, index| {
            let (side, Ok(index)) = (Side::from_index(side), usize::try_from(index)) else { return };
            act(&ctx, move |hub, tab, _| match hub.trail_target(tab, side, index) {
                Some(TrailStep::Local(loc)) => {
                    hub.go_local(tab, loc);
                    Vec::new()
                }
                Some(TrailStep::Server(path)) => hub.go_server(tab, &path),
                None => Vec::new(),
            });
        }
    });
    bridge.on_go_to({
        let ctx = ctx.clone();
        move |side, text| {
            let side = Side::from_index(side);
            act(&ctx, move |hub, tab, _| match side {
                Side::Local => {
                    hub.go_local_path(tab, &text);
                    Vec::new()
                }
                Side::Server => hub.go_server_path(tab, &text),
            });
        }
    });
    bridge.on_go_up({
        let ctx = ctx.clone();
        move |side| {
            let side = Side::from_index(side);
            act(&ctx, move |hub, tab, _| open_up(hub, tab, side));
        }
    });
    bridge.on_refresh({
        let ctx = ctx.clone();
        move |side| {
            let side = Side::from_index(side);
            act(&ctx, move |hub, tab, conn| {
                hub.replay_rows(tab, side);
                hub.refresh(tab, side, conn)
            });
        }
    });
    // The "New folder" row; where the folder cannot take one (not listed yet, the drives list), the ask is dropped.
    bridge.on_new_folder({
        let ctx = ctx.clone();
        move |n| {
            let side = Side::from_index(n);
            let shown = files_tab(&ctx).and_then(|tab| with_glue(|g| g.hub.start_naming(tab, side))).unwrap_or(false);
            if let (false, Some(ui)) = (shown, ctx.app.upgrade()) {
                let bridge = ui.global::<FilesBridge>();
                if n == 0 { bridge.set_local_new_folder(false) } else { bridge.set_server_new_folder(false) }
            }
        }
    });
    bridge.on_new_folder_done({
        let ctx = ctx.clone();
        move |n, typed| {
            if let Some(ui) = ctx.app.upgrade() {
                let bridge = ui.global::<FilesBridge>();
                if n == 0 { bridge.set_local_new_folder(false) } else { bridge.set_server_new_folder(false) }
            }
            name_new_folder(&ctx, Side::from_index(n), &typed);
        }
    });
    bridge.on_crumb_menu({
        let ctx = ctx.clone();
        move |n, index, x, y| {
            let (Some(ui), Some(tab), Ok(index)) = (ctx.app.upgrade(), files_tab(&ctx), usize::try_from(index)) else { return };
            let side = Side::from_index(n);
            let Some((rows, cmds)) = with_glue(|g| g.hub.crumb_folders(tab, side, index)) else { return };
            send_cmds(&ctx, cmds);
            show_folder_menu(&ctx, &ui, side, index, (x, y), rows);
        }
    });
    bridge.on_filter_edited({
        let ctx = ctx.clone();
        move |side, text| {
            let side = Side::from_index(side);
            act(&ctx, move |hub, tab, _| {
                hub.set_filter(tab, side, &text);
                Vec::new()
            });
        }
    });
    bridge.on_row_pressed({
        let ctx = ctx.clone();
        move |side, row, ctrl, shift| {
            let (side, Ok(row)) = (Side::from_index(side), usize::try_from(row)) else { return };
            act(&ctx, move |hub, tab, _| {
                match row.checked_sub(hub.lead_rows(tab, side)) {
                    Some(idx) => hub.select(tab, side, idx, ctrl, shift),
                    None => hub.deselect(tab, side),
                }
                Vec::new()
            });
        }
    });
    bridge.on_row_opened({
        let ctx = ctx.clone();
        move |side, row| open_row(&ctx, Side::from_index(side), row)
    });
    bridge.on_activate({
        let ctx = ctx.clone();
        move |side| {
            let side = Side::from_index(side);
            act(&ctx, move |hub, tab, _| match hub.selection(tab, side).as_slice() {
                [one] => {
                    let one = one.clone();
                    open_entry(hub, tab, side, &one)
                }
                _ => Vec::new(),
            });
        }
    });
    bridge.on_rename({
        let ctx = ctx.clone();
        move |side| {
            if Side::from_index(side) == Side::Server {
                rename_selected(&ctx);
            }
        }
    });
    bridge.on_delete({
        let ctx = ctx.clone();
        move |side| {
            if Side::from_index(side) == Side::Server {
                delete_selected(&ctx);
            }
        }
    });
    bridge.on_copy_path({
        let ctx = ctx.clone();
        move |side| {
            if Side::from_index(side) == Side::Server {
                copy_selected_path(&ctx);
            }
        }
    });
    // Back in the window: both folders may have changed meanwhile, by someone or something else.
    bridge.on_window_activated({
        let ctx = ctx.clone();
        move || {
            act(&ctx, |hub, tab, conn| {
                let mut cmds = hub.refresh(tab, Side::Local, conn);
                cmds.extend(hub.refresh(tab, Side::Server, conn));
                cmds
            });
        }
    });
    bridge.on_dlg_toggle({
        let weak = ui.as_weak();
        move |index| {
            let mode = with_glue(|g| {
                if let Some((i, on)) = usize::try_from(index).ok().and_then(|i| g.perm_bits.row_data(i).map(|v| (i, v))) {
                    g.perm_bits.set_row_data(i, !on);
                }
                perm_mode(&g.perm_bits)
            });
            if let (Some(ui), Some(mode)) = (weak.upgrade(), mode) {
                ui.global::<FilesBridge>().set_dlg_octal(octal(mode).into());
            }
        }
    });
    bridge.on_dlg_submit({
        let ctx = ctx.clone();
        move |name| submit_dialog(&ctx, &name)
    });
    bridge.on_ew_browse({
        let weak = ui.as_weak();
        move || {
            // The native dialog runs its own loop: nothing is borrowed while it is open.
            let (Some(program), Some(ui)) = (files_editor::browse(), weak.upgrade()) else { return };
            let bridge = ui.global::<FilesBridge>();
            if bridge.get_dlg_kind() == EDIT_WITH {
                bridge.set_dlg_name(program.to_string_lossy().as_ref().into());
                bridge.set_dlg_error("".into());
            }
        }
    });
    // The ghost under the pointer names what is being dragged: the selection of the pane the drag began in.
    bridge.on_drag_begin({
        let ctx = ctx.clone();
        move |side| {
            let (Some(ui), Some(tab)) = (ctx.app.upgrade(), files_tab(&ctx)) else { return };
            let label = with_glue(|g| items_label(&g.hub.selection(tab, Side::from_index(side)))).unwrap_or_default();
            ui.global::<FilesBridge>().set_drag_label(label.into());
        }
    });
    bridge.on_drop_files({
        let ctx = ctx.clone();
        move |from, row| transfer_selection(&ctx, Side::from_index(from), row)
    });
    bridge.on_xfer_cancel({
        let ctx = ctx.clone();
        move |job| {
            if let Ok(job) = JobId::try_from(job) {
                send_cmd(&ctx, Cmd::Transfer(TransferCmd::Cancel { job }));
            }
        }
    });
    bridge.on_xfer_cancel_all({
        let ctx = ctx.clone();
        move || {
            if let Some(key) = files_tab(&ctx).and_then(|tab| with_glue(|g| g.hub.server_key(tab)).flatten()) {
                send_cmd(&ctx, Cmd::Transfer(TransferCmd::CancelAll { key }));
            }
        }
    });
    bridge.on_xfer_retry({
        let ctx = ctx.clone();
        move |job| {
            if let Ok(job) = JobId::try_from(job) {
                send_cmd(&ctx, Cmd::Transfer(TransferCmd::Retry { job }));
            }
        }
    });
    bridge.on_xfer_retry_failed({
        let ctx = ctx.clone();
        move || {
            let jobs = files_tab(&ctx)
                .and_then(|tab| with_glue(|g| g.hub.server_key(tab).map(|key| g.hub.xfers.failed_jobs(&key))).flatten())
                .unwrap_or_default();
            send_cmds(&ctx, jobs.into_iter().map(|job| Cmd::Transfer(TransferCmd::Retry { job })).collect());
        }
    });
    bridge.on_xfer_clear({
        let ctx = ctx.clone();
        move || {
            if let Some(tab) = files_tab(&ctx) {
                with_glue(|g| {
                    if let Some(key) = g.hub.server_key(tab) {
                        g.hub.xfers.clear_finished(&key);
                    }
                });
            }
        }
    });
    bridge.on_conflict_answer({
        let ctx = ctx.clone();
        move |choice, all| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let Some(Ask::Conflict(job)) = with_glue(|g| g.asking.take()).flatten() else { return };
            let choice = match choice {
                0 => Choice::Overwrite,
                1 => Choice::Skip,
                _ => Choice::KeepBoth,
            };
            send_cmd(&ctx, Cmd::Transfer(TransferCmd::Resolve { job, choice, apply_to_batch: all }));
            overlay::close_modal(&ui);
        }
    });
    bridge.on_edit_answer({
        let ctx = ctx.clone();
        move |choice| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let Some(Ask::Edit(session, _)) = with_glue(|g| g.asking.take()).flatten() else { return };
            let choice = match choice {
                0 => EditChoice::Overwrite,
                1 => EditChoice::Discard,
                _ => EditChoice::SaveAsCopy,
            };
            send_cmd(&ctx, Cmd::Edit(EditCmd::Resolve { session, choice }));
            overlay::close_modal(&ui);
        }
    });
    overlay::on_context_menu("files", {
        let ctx = ctx.clone();
        move |row, x, y| server_menu(&ctx, row, x, y)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ConnKey {
        ConnKey::Adhoc { user: "u".into(), host: "h".into(), port: 22 }
    }

    fn conn(generation: u64) -> Conn {
        Conn { lease: Some(Lease { key: key(), generation }), down: String::new() }
    }

    fn opened(tab: TabId, home: &str) -> SftpEvent {
        SftpEvent::Opened { key: key(), user: user_of(tab), generation: 1, home: home.into() }
    }

    fn opens(cmds: &[Cmd]) -> usize {
        cmds.iter().filter(|c| matches!(c, Cmd::OpenSftp { .. })).count()
    }

    /// `(tab, folder)` of every listing the commands ask for, in tab order.
    fn lists(cmds: &[Cmd]) -> Vec<(u64, String)> {
        let mut out: Vec<(u64, String)> = cmds
            .iter()
            .filter_map(|c| match c {
                Cmd::Sftp { user: SftpUser::View(tab), op: FsOp::List { dir, .. }, .. } => Some((*tab, dir.clone())),
                _ => None,
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_host_opens_in_terminal_and_only_opens_sftp_when_files_is_shown() {
        let mut hub = Hub::new();
        // A connected tab showing its terminal asks for nothing, frame after frame.
        assert!(hub.sync(1, &conn(1)).is_empty());
        assert!(hub.sync(1, &conn(1)).is_empty());

        // The first switch to Files opens the channel, once, however many frames pass before it answers.
        assert_eq!(opens(&hub.show(1, &key(), &conn(1))), 1);
        assert!(hub.sync(1, &conn(1)).is_empty());
        let on_open = hub.on_event(opened(1, "/srv"));
        assert_eq!(opens(&on_open), 0);
        assert_eq!(lists(&on_open), [(1, "/srv".to_owned())]);

        // Toggling back and forth reads the folders again but never opens another channel.
        for _ in 0..3 {
            hub.hide(1);
            assert!(hub.sync(1, &conn(1)).is_empty());
            let again = hub.show(1, &key(), &conn(1));
            assert_eq!(opens(&again), 0);
            assert_eq!(lists(&again), [(1, "/srv".to_owned())]);
        }

        // Closing the tab gives the channel up.
        let closed = hub.remove(1);
        assert!(matches!(closed.as_slice(), [Cmd::CloseSftp { user: SftpUser::View(1), .. }]));
    }

    #[test]
    fn a_tab_that_never_showed_files_has_nothing_to_close() {
        let mut hub = Hub::new();
        assert!(hub.remove(7).is_empty());
    }

    #[test]
    fn a_new_connection_gets_a_new_channel_and_the_same_folder_again() {
        let mut hub = Hub::new();
        hub.show(1, &key(), &conn(1));
        hub.on_event(opened(1, "/srv"));
        // The connection was replaced: the channel of the old one is gone, so one is opened on the new one.
        let reopened = hub.sync(1, &conn(2));
        assert_eq!(opens(&reopened), 1);
        let back = hub.on_event(SftpEvent::Opened { key: key(), user: user_of(1), generation: 2, home: "/home/u".into() });
        assert_eq!(lists(&back), [(1, "/srv".to_owned())], "stays in the folder it was in, not the new home");
    }

    #[test]
    fn open_in_terminal_here_cannot_run_anything_but_cd() {
        // Whatever the path holds, the whole of it is one single-quoted argument of one `cd` line.
        assert_eq!(cd_command("/srv/my app").as_deref(), Some("cd '/srv/my app'\r"));
        assert_eq!(cd_command("/srv/it's").as_deref(), Some("cd '/srv/it'\\''s'\r"));
        assert_eq!(cd_command("/srv/$(reboot);x").as_deref(), Some("cd '/srv/$(reboot);x'\r"));
        // A control character could end the line, interrupt the shell or close a bracketed paste: no line at all.
        for hostile in ["/a\u{3}b", "/a\rb", "/a\nb", "/a\u{1a}b", "/a\u{1c}b", "/a\u{1b}[201~b", "/a\u{7f}b", "/a\u{85}b"] {
            assert_eq!(cd_command(hostile), None, "{hostile:?}");
        }
    }

    #[test]
    fn a_file_name_cannot_disguise_its_type_on_screen() {
        let shown = display_name("invoice\u{202E}fdp.exe");
        assert_eq!(shown, "invoice\u{fffd}fdp.exe");
        assert_eq!(display_name("a\u{2066}b\u{200f}c\nd"), "a\u{fffd}b\u{fffd}c\u{fffd}d");
        assert_eq!(display_name("plain name.txt"), "plain name.txt");
    }

    #[test]
    fn a_change_made_in_one_files_view_shows_in_every_view_of_that_folder() {
        let mut hub = Hub::new();
        for (tab, home) in [(1, "/srv"), (2, "/srv"), (3, "/tmp")] {
            hub.show(tab, &key(), &conn(1));
            hub.on_event(opened(tab, home));
        }
        let reload = hub.on_event(SftpEvent::Changed { key: key(), dir: "/srv".into() });
        assert_eq!(lists(&reload), [(1, "/srv".to_owned()), (2, "/srv".to_owned())]);

        // Another connection's change is none of these tabs' business.
        let other = ConnKey::Adhoc { user: "x".into(), host: "other".into(), port: 22 };
        assert!(hub.on_event(SftpEvent::Changed { key: other, dir: "/srv".into() }).is_empty());
    }

    #[test]
    fn modified_shows_the_time_today_the_day_this_year_and_the_year_before() {
        let now = 1_796_817_600; // 2026-12-09 12:00 UTC
        assert_eq!(format_modified(1_796_845_200, now, 0), "Today 19:40");
        assert_eq!(format_modified(1_796_198_400, now, 0), "Dec 2");
        assert_eq!(format_modified(1_764_489_600, now, 0), "Nov 30 2025");
        assert_eq!(format_modified(0, now, 0), "—");
    }

    fn update(job: JobId, batch: BatchId, name: &str, state: TransferState) -> SftpEvent {
        SftpEvent::Transfer(TransferUpdate { key: key(), job, batch, name: name.to_owned(), state })
    }

    fn running(done: u64, total: u64) -> TransferState {
        TransferState::Running { done, total, bytes_per_sec: 1_000 }
    }

    #[test]
    fn the_transfer_bar_counts_only_files_still_to_do() {
        let mut hub = Hub::new();
        let events = [
            update(1, 1, "a.bin", running(30, 100)),
            update(2, 1, "b.bin", TransferState::Queued),
            update(3, 1, "c.bin", TransferState::Queued),
            update(4, 1, "d.bin", TransferState::Done),
            update(5, 1, "e.bin", TransferState::Failed(FsError::new(FsErrorKind::PermissionDenied, "no"))),
            update(6, 1, "f.bin", TransferState::Skipped { reason: SkipReason::Chosen }),
            update(7, 1, "g.bin", TransferState::Cancelled),
        ];
        for event in events {
            hub.on_event(event);
        }
        let bar = hub.xfers.bar(&key()).expect("a file is still running");
        assert_eq!((bar.queued, bar.done, bar.total), (2, 30, 100));
        assert_eq!(bar.job, Some(1), "the bar names the oldest running file");
        assert!(bar.text.contains("a.bin") && bar.text.contains("30%") && bar.text.contains("2 more queued"), "{}", bar.text);

        // Once the live ones end, only the failed one is left to talk about and the bar says so.
        for event in [update(1, 1, "a.bin", TransferState::Done), update(2, 1, "b.bin", TransferState::Cancelled), update(3, 1, "c.bin", TransferState::Done)] {
            hub.on_event(event);
        }
        let bar = hub.xfers.bar(&key()).expect("a failed file stays visible");
        assert_eq!((bar.queued, bar.total, bar.job, bar.failed), (0, 0, None, 1));

        // With nothing live and nothing failed the bar is gone.
        hub.on_event(update(5, 1, "e.bin", TransferState::Cancelled));
        assert!(hub.xfers.bar(&key()).is_none());
    }

    #[test]
    fn quitting_never_drops_work_silently() {
        let mut hub = Hub::new();
        assert!(!hub.quit_blocked(0), "nothing going on closes without asking");
        assert!(hub.quit_blocked(1), "an edit the server does not have yet asks first");

        hub.on_event(update(1, 1, "a.bin", running(1, 10)));
        assert!(hub.quit_blocked(0), "a live transfer asks first");
        hub.on_event(update(1, 1, "a.bin", TransferState::Paused { reason: "offline".into() }));
        assert!(hub.quit_blocked(0), "a transfer waiting for the connection is still unfinished");
        hub.on_event(update(1, 1, "a.bin", TransferState::Done));
        assert!(!hub.quit_blocked(0), "once everything finished it closes without asking");
    }

    fn file(name: &str) -> FsEntry {
        FsEntry { name: name.into(), kind: EntryKind::File, size: 10, mtime: 0, mode: 0o644 }
    }

    /// A tab whose server pane lists `names` in `/srv`.
    fn listed(hub: &mut Hub, tab: TabId, names: &[&str]) {
        hub.show(tab, &key(), &conn(1));
        let cmds = hub.on_event(opened(tab, "/srv"));
        let (op_id, dir, seq) = cmds
            .iter()
            .find_map(|c| match c {
                Cmd::Sftp { op_id, op: FsOp::List { dir, seq }, .. } => Some((*op_id, dir.clone(), *seq)),
                _ => None,
            })
            .expect("opening asks for the folder");
        let entries = names.iter().map(|n| file(n)).collect();
        let reply = Ok(FsReply::Listing { dir, seq, entries });
        hub.on_event(SftpEvent::Done { key: key(), generation: 1, user: user_of(tab), op_id, result: reply });
    }

    #[test]
    fn a_selected_file_hidden_by_the_filter_is_not_deleted_or_dragged() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &["a.txt", "b.txt", "c.txt"]);
        hub.go_local(1, LocalLoc::Dir(std::env::temp_dir()));
        // Click a.txt, filter on "b", Ctrl+click b.txt: only b.txt is on screen.
        hub.select(1, Side::Server, 0, false, false);
        hub.set_filter(1, Side::Server, "b");
        hub.select(1, Side::Server, 0, true, false);

        let deleted: Vec<String> = hub
            .delete_server(1, &hub.selection(1, Side::Server))
            .iter()
            .filter_map(|c| match c {
                Cmd::Sftp { op: FsOp::Delete { path, .. }, .. } => Some(path.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(deleted, ["/srv/b.txt"]);

        let plan = hub.plan_drop(1, Side::Server, -1).expect("b.txt is dragged");
        let dragged: Vec<&str> = plan.items.iter().map(|(name, ..)| name.as_str()).collect();
        assert_eq!(dragged, ["b.txt"]);

        // Clearing the filter shows a.txt again, still selected.
        hub.set_filter(1, Side::Server, "");
        let names: Vec<String> = hub.selection(1, Side::Server).into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a.txt", "b.txt"]);
    }

    #[test]
    fn an_open_conflict_question_is_not_answered_by_another_dialog_taking_its_place() {
        let mut hub = Hub::new();
        hub.on_event(update(1, 1, "a.bin", TransferState::Conflict { existing_size: 5, existing_mtime: 0 }));
        let mut asking = hub.xfers.next_ask().map(|a| Ask::Conflict(a.job));
        assert!(settle_ask(&mut asking, &mut hub, MODAL, "conflict").is_empty(), "on screen: still open");

        // The quit confirm replaces it: nothing is answered, and it is asked again once the slot is free.
        assert!(settle_ask(&mut asking, &mut hub, "confirm", "conflict").is_empty());
        assert!(settle_ask(&mut asking, &mut hub, "", "conflict").is_empty());
        assert_eq!(hub.xfers.next_ask().map(|a| a.job), Some(1));

        // A Files dialog in the same slot (rename) takes its place just the same.
        let mut asking = Some(Ask::Conflict(1));
        assert!(settle_ask(&mut asking, &mut hub, MODAL, "rename").is_empty());
        assert_eq!(hub.xfers.next_ask().map(|a| a.job), Some(1));

        // Closed by the user (Esc, the backdrop): the answer that loses nothing.
        let mut asking = Some(Ask::Conflict(1));
        let answer = settle_ask(&mut asking, &mut hub, "", "conflict");
        assert!(matches!(
            answer.as_slice(),
            [Cmd::Transfer(TransferCmd::Resolve { job: 1, choice: Choice::Skip, apply_to_batch: false })]
        ));
    }

    #[test]
    fn a_typed_server_address_means_the_same_folder_however_it_is_written() {
        let (cwd, home) = ("/srv/app", "/home/u");
        for (typed, folder) in [
            ("/root/.pm2", "/root/.pm2"),
            ("/root/.pm2/", "/root/.pm2"),
            ("~", "/home/u"),
            ("~/x", "/home/u/x"),
            ("logs", "/srv/app/logs"),
            ("./logs/../data", "/srv/app/data"),
            ("..", "/srv"),
            ("../../..", "/"),
            ("  /etc  ", "/etc"),
        ] {
            assert_eq!(resolve_remote(typed, cwd, home), folder, "{typed:?}");
        }
    }

    fn stat_of(cmds: &[Cmd]) -> Option<(u64, String)> {
        cmds.iter().find_map(|c| match c {
            Cmd::Sftp { op_id, op: FsOp::Stat { path }, .. } => Some((*op_id, path.clone())),
            _ => None,
        })
    }

    fn answer(hub: &mut Hub, tab: TabId, op_id: u64, result: Result<FsReply, FsError>) -> Vec<Cmd> {
        hub.on_event(SftpEvent::Done { key: key(), generation: 1, user: user_of(tab), op_id, result })
    }

    fn dir_entry() -> FsEntry {
        FsEntry { name: "data".into(), kind: EntryKind::Dir, size: 0, mtime: 0, mode: 0o755 }
    }

    #[test]
    fn a_typed_server_path_is_entered_only_when_the_server_says_it_is_a_folder() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &["a.txt"]);

        // `~/data` is checked as `/srv/data` (the starting folder is /srv); only a folder answer enters it.
        let (op, path) = stat_of(&hub.go_server_path(1, "~/data")).expect("the path is checked first");
        assert_eq!(path, "/srv/data");
        assert_eq!(hub.server_dir(1).as_deref(), Some("/srv"), "nothing moves before the answer");
        assert_eq!(lists(&answer(&mut hub, 1, op, Ok(FsReply::Entry(dir_entry())))), [(1, "/srv/data".to_owned())]);
        assert_eq!(hub.server_dir(1).as_deref(), Some("/srv/data"));

        // A file, a missing path: the folder stays, the user is told.
        let (op, _) = stat_of(&hub.go_server_path(1, "/etc/passwd")).expect("asked");
        assert!(answer(&mut hub, 1, op, Ok(FsReply::Entry(file("passwd")))).is_empty());
        let (op, _) = stat_of(&hub.go_server_path(1, "../nope")).expect("asked");
        assert!(answer(&mut hub, 1, op, Err(FsError::new(FsErrorKind::NotFound, "no such file or folder"))).is_empty());
        assert_eq!(hub.server_dir(1).as_deref(), Some("/srv/data"));
        let told: Vec<String> = hub.take_notices().into_iter().map(|n| n.text).collect();
        assert_eq!(told, ["/etc/passwd is not a folder", "Can't find “../nope”"]);
        assert_eq!(hub.view(1, Side::Server, 0, 0).map(|v| v.path).as_deref(), Some("/srv/data"));
        // The bar closes on the folder entered, and stays a field (shaking) on the two refused.
        let typed: Vec<Typed> = hub.take_typed().into_iter().map(|(_, _, t)| t).collect();
        assert_eq!(typed, [Typed::Taken, Typed::Refused, Typed::Refused]);
    }

    #[test]
    fn a_crumb_menu_of_a_folder_above_reads_it_without_leaving_the_folder_shown() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &["a.txt"]);
        // "/" is above /srv: asked for, nothing to show yet.
        let (rows, cmds) = hub.crumb_folders(1, Side::Server, 0);
        assert!(rows.is_none());
        let (op_id, dir) = cmds
            .iter()
            .find_map(|c| match c {
                Cmd::Sftp { op_id, op: FsOp::List { dir, .. }, .. } => Some((*op_id, dir.clone())),
                _ => None,
            })
            .expect("the folder above is read");
        assert_eq!(dir, "/");
        let entries = vec![dir_entry(), file("notes.txt"), FsEntry { name: "srv".into(), ..dir_entry() }];
        answer(&mut hub, 1, op_id, Ok(FsReply::Listing { dir, seq: 0, entries }));
        let (_, side, index, rows) = hub.take_folder_menu().expect("the menu has its rows");
        assert_eq!((side, index), (Side::Server, 0));
        let want = [FolderRow::Folder { name: "data".into(), current: false }, FolderRow::Folder { name: "srv".into(), current: true }];
        assert_eq!(rows, Ok(want.to_vec()));
        assert_eq!(hub.server_dir(1).as_deref(), Some("/srv"), "the pane stays where it was");
        // The folder shown answers from what it lists.
        assert_eq!(hub.crumb_folders(1, Side::Server, 1).0, Some(Ok(vec![FolderRow::Empty])));
    }

    #[test]
    fn a_new_folder_row_comes_before_the_entries_and_never_takes_a_name_in_use() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &["New folder", "b.txt"]);
        assert_eq!(hub.lead_rows(1, Side::Server), 1, "the row that goes up");
        assert!(hub.start_naming(1, Side::Server));
        assert_eq!(hub.lead_rows(1, Side::Server), 2);
        let kinds: Vec<i32> = hub.view(1, Side::Server, 0, 0).expect("shown").rows.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, [ROW_UP, ROW_NAMING, ROW_FILE, ROW_FILE]);
        assert_eq!(hub.new_folder_name(1, Side::Server, " New folder "), "New folder (2)");
        hub.stop_naming(1, Side::Server);
        assert_eq!(hub.lead_rows(1, Side::Server), 1);
        // While a filter is typed the row that goes up is not there, so clicks count from the first entry.
        hub.set_filter(1, Side::Server, "b");
        assert_eq!(hub.lead_rows(1, Side::Server), 0);
    }

    /// A folder with `inner/` and `note.txt` in it, removed again when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let root = std::env::temp_dir().join(format!("altor-files-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(root.join("inner")).expect("scratch folder");
            std::fs::write(root.join("note.txt"), b"x").expect("scratch file");
            Scratch(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_typed_local_path_goes_where_it_says_and_a_bad_one_stays_put() {
        let scratch = Scratch::new("typed");
        let root = scratch.0.clone();
        let mut hub = Hub::new();
        listed(&mut hub, 1, &[]);
        hub.go_local(1, LocalLoc::Dir(root.clone()));

        // Relative, `..` and an absolute path written with forward slashes.
        hub.go_local_path(1, "inner");
        assert_eq!(hub.local_loc(1), Some(LocalLoc::Dir(root.join("inner"))));
        hub.go_local_path(1, "..");
        assert_eq!(hub.local_loc(1), Some(LocalLoc::Dir(root.clone())));
        hub.go_local_path(1, &root.join("inner").to_string_lossy().replace('\\', "/"));
        assert_eq!(hub.local_loc(1), Some(LocalLoc::Dir(root.join("inner"))));
        assert!(hub.take_notices().is_empty());

        // Missing, and a file: still in `inner`, with the reason.
        hub.go_local_path(1, "../missing");
        hub.go_local_path(1, "../note.txt");
        assert_eq!(hub.local_loc(1), Some(LocalLoc::Dir(root.join("inner"))));
        let told: Vec<String> = hub.take_notices().into_iter().map(|n| n.text).collect();
        assert_eq!(told.len(), 2);
        assert_eq!(told[0], "Can't find “../missing”");
        assert!(told[1].ends_with("note.txt is not a folder"), "{told:?}");
        assert_eq!(hub.view(1, Side::Local, 0, 0).map(|v| v.path), Some(root.join("inner").to_string_lossy().into_owned()));
    }

    #[test]
    fn a_typed_local_address_can_start_from_home_or_the_folder_shown() {
        let (home_dir, cwd_dir) = if cfg!(windows) { ("C:\\Users\\u", "D:\\code") } else { ("/home/u", "/code") };
        let (home, cwd) = (LocalLoc::Dir(PathBuf::from(home_dir)), LocalLoc::Dir(PathBuf::from(cwd_dir)));
        let under = |base: &str, rest: &str| LocalLoc::Dir(PathBuf::from(base).join(rest));

        assert_eq!(resolve_local("~", &cwd, &home), Ok(home.clone()));
        assert_eq!(resolve_local("~/x", &cwd, &home), Ok(under(home_dir, "x")));
        assert_eq!(resolve_local("x/../y", &cwd, &home), Ok(under(cwd_dir, "y")));
        let above = PathBuf::from(cwd_dir).parent().expect("has a parent").to_path_buf();
        assert_eq!(resolve_local("..", &cwd, &home), Ok(LocalLoc::Dir(above)));
        assert!(resolve_local("   ", &cwd, &home).is_err());
        if cfg!(windows) {
            assert_eq!(resolve_local("D:/code/x", &home, &home), Ok(under("D:\\code", "x")));
            assert_eq!(resolve_local("D:\\code\\x\\..\\y", &home, &home), Ok(under("D:\\code", "y")));
            assert_eq!(resolve_local("e:", &cwd, &home), Ok(LocalLoc::Dir(PathBuf::from("e:\\"))));
            assert_eq!(resolve_local("This PC", &cwd, &home), Ok(LocalLoc::Drives));
            let profile = PathBuf::from(std::env::var("USERPROFILE").expect("set on Windows"));
            assert_eq!(resolve_local("%USERPROFILE%\\x", &cwd, &home), Ok(LocalLoc::Dir(profile.join("x"))));
            // From the drives list only a whole path makes sense.
            assert!(resolve_local("code", &LocalLoc::Drives, &home).is_err());
        }
    }

    /// A model that remembers which rows were rewritten, added or dropped.
    struct Spy {
        rows: VecModel<i32>,
        touched: RefCell<Vec<String>>,
    }

    impl Model for Spy {
        type Data = i32;
        fn row_count(&self) -> usize {
            self.rows.row_count()
        }
        fn row_data(&self, row: usize) -> Option<i32> {
            self.rows.row_data(row)
        }
        fn set_row_data(&self, row: usize, data: i32) {
            self.touched.borrow_mut().push(format!("set {row}"));
            self.rows.set_row_data(row, data);
        }
        fn push_row(&self, data: i32) -> Result<(), slint::ModelError> {
            self.touched.borrow_mut().push("push".to_owned());
            self.rows.push_row(data)
        }
        fn remove_row(&self, row: usize) -> Result<(), slint::ModelError> {
            self.touched.borrow_mut().push(format!("remove {row}"));
            self.rows.remove_row(row)
        }
        fn model_tracker(&self) -> &dyn slint::ModelTracker {
            self.rows.model_tracker()
        }
    }

    #[test]
    fn selecting_a_row_leaves_every_other_row_of_the_window_alone() {
        // The window keeps a row's item only while its row is not replaced; a double click needs the same item twice.
        let spy = Spy { rows: VecModel::from(vec![1, 2, 3, 4]), touched: RefCell::new(Vec::new()) };
        sync_rows(&spy, vec![1, 20, 3, 4]);
        assert_eq!(spy.touched.borrow().as_slice(), ["set 1"]);
        sync_rows(&spy, vec![1, 20, 3, 4]);
        assert_eq!(spy.touched.borrow().len(), 1, "nothing changed, nothing touched");

        // A shorter and a longer listing end up exactly as given.
        sync_rows(&spy, vec![1, 20]);
        assert_eq!((spy.row_count(), spy.row_data(1)), (2, Some(20)));
        sync_rows(&spy, vec![9, 20, 7]);
        assert_eq!((spy.row_count(), spy.row_data(0), spy.row_data(2)), (3, Some(9), Some(7)));
    }

    fn dropped(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|n| std::env::temp_dir().join(n)).collect()
    }

    fn server_pane() -> ServerGeo {
        // The pane at x 400..800, its rows listed from y 100, the first row scrolled 16 px up.
        ServerGeo { x: 400.0, y: 40.0, w: 400.0, h: 500.0, list_top: 100.0, list_bottom: 500.0, row0: 84.0 }
    }

    #[test]
    fn files_dropped_in_one_gesture_become_one_upload_into_the_server_folder() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &["a.txt"]);
        let mut gesture = Gesture::default();
        let paths = dropped(&["one.txt", "two.txt", "three"]);
        let firsts: Vec<bool> = paths.iter().map(|p| gesture.add(p.clone(), Some((500.0, 300.0)))).collect();
        assert_eq!(firsts, [true, false, false], "only the first path schedules the flush");

        let (gathered, at) = gesture.take();
        let plan = hub.plan_upload(1, &gathered, -1).expect("the server folder is open");
        assert_eq!(plan.dest, "/srv");
        assert_eq!(plan.direction, Direction::Upload);
        assert_eq!(plan.specs.len(), 3);
        assert!(plan.specs.iter().all(|s| s.dest_dir == "/srv" && s.direction == Direction::Upload));
        assert_eq!(plan.items.iter().map(|(n, ..)| n.as_str()).collect::<Vec<_>>(), ["one.txt", "two.txt", "three"]);
        assert_eq!(at, Some((500.0, 300.0)));
        assert!(gesture.take().0.is_empty(), "the next drop starts afresh");
    }

    #[test]
    fn a_drop_on_a_folder_row_goes_into_that_folder_and_on_a_file_or_below_the_rows_into_the_pane() {
        let mut hub = Hub::new();
        listed(&mut hub, 1, &[]);
        hub.tabs.get_mut(&1).expect("tab").server.pane.set_entries(vec![dir_entry(), file("a.txt")]);
        let up = i32::from(hub.has_up(1, Side::Server));
        let paths = dropped(&["up.txt"]);

        assert_eq!(hub.plan_upload(1, &paths, up).expect("planned").dest, "/srv/data");
        assert_eq!(hub.plan_upload(1, &paths, up + 1).expect("planned").dest, "/srv", "a file row");
        assert_eq!(hub.plan_upload(1, &paths, up + 7).expect("planned").dest, "/srv", "below the rows");
        if up == 1 {
            assert_eq!(hub.plan_upload(1, &paths, 0).expect("planned").dest, "/srv", "the .. row");
        }
    }

    #[test]
    fn nothing_is_queued_before_the_server_folder_is_open_or_when_nothing_was_dropped() {
        let mut hub = Hub::new();
        hub.show(1, &key(), &conn(1));
        assert!(hub.plan_upload(1, &dropped(&["x"]), -1).is_err_and(|e| !e.is_empty()), "the user is told why");
        listed(&mut hub, 2, &[]);
        assert_eq!(hub.plan_upload(2, &[], -1).err(), Some(String::new()));
    }

    #[test]
    fn the_pointer_decides_between_a_row_the_pane_and_somewhere_else() {
        let pane = server_pane();
        // Rows are 32 px; the first starts at 84, so y 100 is on it and 84 + 3 * 32 + 1 on the fourth.
        assert_eq!(pane.aim(Some((500.0, 100.0))), Aim::Row(0));
        assert_eq!(pane.aim(Some((500.0, 84.0 + 32.0 * 3.0 + 1.0))), Aim::Row(3));
        // The pane above its rows and below them is the pane's own folder.
        assert_eq!(pane.aim(Some((500.0, 60.0))), Aim::Pane);
        assert_eq!(pane.aim(Some((500.0, 520.0))), Aim::Pane);
        // The other pane and off the Files view upload nothing.
        assert_eq!(pane.aim(Some((200.0, 300.0))), Aim::Elsewhere);
        assert_eq!(pane.aim(Some((500.0, 10.0))), Aim::Elsewhere);
        assert_eq!(pane.aim(Some((900.0, 300.0))), Aim::Elsewhere);
        // No pointer known: the pane's folder.
        assert_eq!(pane.aim(None), Aim::Pane);
    }

    #[test]
    fn only_an_unlocked_files_view_with_nothing_over_it_takes_a_drop() {
        assert!(os_drop_allowed(true, false, false, false, false));
        assert!(!os_drop_allowed(false, false, false, false, false), "the terminal is shown");
        assert!(!os_drop_allowed(true, true, false, false, false), "the vault is locked");
        assert!(!os_drop_allowed(true, false, true, false, false), "a vault page is shown");
        assert!(!os_drop_allowed(true, false, false, true, false), "settings are shown");
        assert!(!os_drop_allowed(true, false, false, false, true), "a dialog is open");
    }
}
