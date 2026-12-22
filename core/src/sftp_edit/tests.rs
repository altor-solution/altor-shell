//! Edit sessions against an in-process SFTP server: what reaches the server, what never may, and what is cleaned up.

use std::fs::OpenOptions;
use std::sync::atomic::AtomicU64;

use super::*;
use crate::sftp::{FsOp, FsReply, SftpUser};
use crate::sftp_transfer::tests::Rig;
use crate::sftp_transfer::{Direction as Dir, JobSpec as Spec, TransferCmd, TransferState, TransferUpdate};

const WAIT: Duration = Duration::from_secs(20);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn options(cache_dir: PathBuf) -> EditOptions {
    EditOptions { cache_dir, poll: Duration::from_millis(50), settle: Duration::from_millis(50), stale_after: DAY }
}

/// Sets the file's mtime explicitly, so two saves never share a time stamp whatever the clock's granularity.
fn set_mtime(path: &Path, at: SystemTime) {
    OpenOptions::new().write(true).open(path).unwrap().set_modified(at).unwrap();
}

/// What an editor does on save: new content, a time stamp no earlier save had.
fn save(path: &Path, data: &[u8]) {
    static SAVES: AtomicU64 = AtomicU64::new(1);
    std::fs::write(path, data).unwrap();
    set_mtime(path, SystemTime::now() + Duration::from_secs(10 * SAVES.fetch_add(1, Ordering::SeqCst)));
}

struct Bench {
    rig: Rig,
    edits: Edits,
    cache: PathBuf,
    moves: Vec<TransferUpdate>,
}

impl Bench {
    fn new() -> Bench {
        let rig = Rig::new();
        let cache = rig.local.path().join("cache");
        let edits = Edits::spawn(rig.transfers.clone(), rig.channels.clone(), options(cache.clone()), Arc::default());
        Bench { rig, edits, cache, moves: Vec::new() }
    }

    /// A second manager over the same cache, as after a restart; the first one stops with its handle.
    fn restart(&mut self) {
        let (transfers, channels) = (self.rig.transfers.clone(), self.rig.channels.clone());
        self.edits = Edits::spawn(transfers, channels, options(self.cache.clone()), Arc::default());
    }

    fn open(&self, remote_path: &str) {
        self.open_with(remote_path, None);
    }

    fn open_with(&self, remote_path: &str, program: Option<&str>) {
        let key = self.rig.key.clone();
        let target = Target { host: "h".into(), port: 22, user: "u".into() };
        let (auth, known_key_algs, remote_path) = (Auth::Password(None), Vec::new(), remote_path.to_owned());
        self.edits.command(EditCmd::Open { key, target, auth, known_key_algs, remote_path, program: program.map(PathBuf::from) });
    }

    async fn next(&mut self) -> SftpEvent {
        match tokio::time::timeout(WAIT, self.rig.events.recv()).await {
            Ok(Some(event)) => {
                if let SftpEvent::Transfer(update) = &event {
                    self.moves.push(update.clone());
                }
                event
            }
            _ => panic!("nothing happened in time; transfers so far: {:#?}", self.moves),
        }
    }

    /// The next edit update `what` accepts; every event before it is dropped, so a later wait never sees an earlier one.
    async fn until(&mut self, what: impl Fn(&EditUpdate) -> bool) -> EditUpdate {
        loop {
            if let SftpEvent::Edit(update) = self.next().await
                && what(&update)
            {
                return update;
            }
        }
    }

    /// Waits for a transfer update `what` accepts, seen already or still to come.
    async fn moved(&mut self, what: impl Fn(&TransferUpdate) -> bool) {
        while !self.moves.iter().any(&what) {
            self.next().await;
        }
    }

    async fn state(&mut self, state: EditState) -> EditUpdate {
        self.until(|u| u.state == state).await
    }

    async fn opened(&mut self, remote_path: &str) -> (SessionId, PathBuf) {
        self.open(remote_path);
        let update = self.until(|u| matches!(u.state, EditState::Ready { .. })).await;
        let EditState::Ready { local_path, .. } = update.state else { unreachable!() };
        (update.session, local_path)
    }

    /// The answer to a file operation on the connection's channel.
    async fn op(&mut self, op_id: u64, op: FsOp) -> Result<FsReply, FsError> {
        self.rig.channels.run(self.rig.key.clone(), 1, SftpUser::View(1), op_id, op);
        loop {
            if let SftpEvent::Done { op_id: id, result, .. } = self.next().await
                && id == op_id
            {
                return result;
            }
        }
    }

    /// Makes the server copy differ from what was downloaded, as another person's save would.
    fn change_on_server(&self, rel: &str, data: &[u8]) {
        self.rig.put_remote(rel, data);
        set_mtime(&self.rig.remote_path(rel), SystemTime::now() + Duration::from_secs(1000));
    }

    fn cache_entry(&self, remote_path: &str) -> PathBuf {
        self.cache.join("edit").join(digest(&key_text(&self.rig.key))).join(digest(remote_path))
    }

    /// A cache entry as an earlier run left it: the file, where it came from, and what the last sync looked like.
    fn plant(&self, remote_path: &str, age: Duration, edited_after_sync: bool) -> PathBuf {
        let dir = self.cache_entry(remote_path);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ORIGIN), origin_text(&self.rig.key, remote_path)).unwrap();
        let file = dir.join(FILE_DIR).join(remote_name(remote_path));
        std::fs::create_dir_all(dir.join(FILE_DIR)).unwrap();
        std::fs::write(&file, b"as synced").unwrap();
        set_mtime(&file, SystemTime::now() - age);
        let local = local_sig(&std::fs::metadata(&file).unwrap());
        write_marker(&dir, Marker { local, remote: Sig { size: 9, mtime: 1 } });
        if edited_after_sync {
            std::fs::write(&file, b"edited and never uploaded").unwrap();
            set_mtime(&file, SystemTime::now() - age);
        }
        dir
    }
}

async fn wait_until(mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition never became true");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_saving_the_opened_file_updates_the_server_copy() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");

    let (_, local) = b.opened("/notes.txt").await;
    assert_eq!(std::fs::read(&local).unwrap(), b"v1", "the app is handed the server's content");
    save(&local, b"v2");
    b.state(EditState::Synced).await;

    assert_eq!(b.rig.remote("notes.txt"), b"v2");
    wait_until(|| b.edits.unsynced_count() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_a_server_copy_changed_by_someone_else_is_never_overwritten_silently() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (session, local) = b.opened("/notes.txt").await;

    b.change_on_server("notes.txt", b"theirs");
    save(&local, b"mine");
    b.state(EditState::Conflict).await;

    assert_eq!(b.rig.remote("notes.txt"), b"theirs", "nothing was uploaded");
    wait_until(|| b.edits.unsynced_count() == 1).await;
    b.edits.command(EditCmd::Resolve { session, choice: EditChoice::Overwrite });
    b.state(EditState::Synced).await;
    assert_eq!(b.rig.remote("notes.txt"), b"mine", "the user chose to replace it");
    wait_until(|| b.edits.unsynced_count() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_save_as_copy_keeps_both_versions() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (session, local) = b.opened("/notes.txt").await;

    b.change_on_server("notes.txt", b"theirs");
    save(&local, b"mine");
    b.state(EditState::Conflict).await;
    b.edits.command(EditCmd::Resolve { session, choice: EditChoice::SaveAsCopy });
    b.state(EditState::Synced).await;

    assert_eq!(b.rig.remote("notes.txt"), b"theirs", "the server's file is untouched");
    assert_eq!(b.rig.remote("notes (1).txt"), b"mine");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_discard_brings_the_server_version_back_and_later_saves_upload_normally() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (session, local) = b.opened("/notes.txt").await;

    b.change_on_server("notes.txt", b"theirs");
    save(&local, b"mine");
    b.state(EditState::Conflict).await;
    b.edits.command(EditCmd::Resolve { session, choice: EditChoice::Discard });
    b.state(EditState::Synced).await;
    assert_eq!(std::fs::read(&local).unwrap(), b"theirs");

    save(&local, b"again");
    b.state(EditState::Synced).await;
    assert_eq!(b.rig.remote("notes.txt"), b"again", "the server's version is the new starting point");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_opening_the_same_server_file_twice_edits_one_local_copy() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (first, path) = b.opened("/notes.txt").await;
    let downloads = b.moves.iter().filter(|u| u.state == TransferState::Done).count();

    let (second, again) = b.opened("/notes.txt").await;

    assert_eq!((first, &path), (second, &again));
    assert_eq!(b.moves.iter().filter(|u| u.state == TransferState::Done).count(), downloads, "no second download");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_old_copies_are_cleaned_up_and_recent_ones_kept() {
    let mut b = Bench::new();
    let old = b.plant("/old.txt", DAY + Duration::from_secs(3600), false);
    let recent = b.plant("/recent.txt", Duration::from_secs(3600), false);
    b.restart();

    // Commands are handled after the start-up cleanup, so an answer to one means the cleanup is over.
    b.rig.put_remote("sentinel.txt", b"s");
    b.opened("/sentinel.txt").await;

    assert!(!old.exists(), "a synced copy older than a day goes");
    assert!(recent.exists(), "a copy used within the day stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_a_change_that_never_reached_the_server_is_not_cleaned_up() {
    let mut b = Bench::new();
    let dir = b.plant("/precious.txt", DAY + Duration::from_secs(3600), true);
    b.restart();

    let reported = b.until(|u| matches!(u.state, EditState::Unsynced { .. })).await;

    assert!(dir.exists(), "the edit is still there");
    let file = dir.join(FILE_DIR).join("precious.txt");
    assert_eq!(std::fs::read(&file).unwrap(), b"edited and never uploaded");
    assert_eq!(reported.remote_path, "/precious.txt");
    assert_eq!(reported.state, EditState::Unsynced { local_path: file });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_executables_are_never_opened_from_the_server() {
    let mut b = Bench::new();
    let names = ["/setup.exe", "/run.BAT", "/invoice\u{202E}fdp.exe", "/page.js"];
    for name in names {
        b.rig.put_remote(name, b"MZ");
        b.open(name);
        let refused = b.until(|u| u.remote_path == name).await;
        let unsafe_name = matches!(&refused.state, EditState::Failed(e) if e.kind == FsErrorKind::UnsafeName);
        assert!(unsafe_name, "{name}: {:?}", refused.state);
    }

    b.rig.put_remote("ok.txt", b"fine");
    b.opened("/ok.txt").await;
    assert!(b.moves.iter().all(|u| u.name == "ok.txt"), "nothing else was fetched: {:?}", b.moves);
    assert!(!b.cache_entry("/setup.exe").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_a_script_opens_in_a_picked_program_and_never_in_the_systems() {
    let mut b = Bench::new();
    b.rig.put_remote("page.js", b"alert(1)");
    b.open_with("/page.js", Some("editor"));
    let ready = b.until(|u| matches!(u.state, EditState::Ready { .. })).await;
    let EditState::Ready { local_path, program } = ready.state else { unreachable!() };
    assert_eq!(program, Some(PathBuf::from("editor")));

    // Open in the editor already, and asked for again without one: the system would run it.
    b.open("/page.js");
    let again = b.until(|u| u.remote_path == "/page.js").await;
    assert!(matches!(&again.state, EditState::Failed(e) if e.kind == FsErrorKind::UnsafeName), "{:?}", again.state);

    // The refusal did not end the edit: a save still reaches the server.
    save(&local_path, b"alert(2)");
    b.state(EditState::Synced).await;
    assert_eq!(std::fs::read(b.rig.remote_path("page.js")).unwrap(), b"alert(2)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_opens_with_the_program_asked_for_last() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    b.open_with("/notes.txt", Some("first"));
    b.open_with("/notes.txt", Some("second"));
    let local_path = b.cache_entry("/notes.txt").join(FILE_DIR).join("notes.txt");
    b.state(EditState::Ready { local_path: local_path.clone(), program: Some("second".into()) }).await;

    b.open("/notes.txt");
    b.state(EditState::Ready { local_path, program: None }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_a_file_being_edited_cannot_be_renamed_or_deleted() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (session, _) = b.opened("/notes.txt").await;

    let rename = b.op(1, FsOp::Rename { from: "/notes.txt".into(), to: "/other.txt".into() }).await;
    let delete = b.op(2, FsOp::Delete { path: "/notes.txt".into(), recursive: false }).await;
    assert_eq!(rename.unwrap_err().kind, FsErrorKind::Busy);
    assert_eq!(delete.unwrap_err().kind, FsErrorKind::Busy);
    assert!(b.rig.remote_path("notes.txt").exists());

    // Closed, the file is an ordinary one again.
    b.edits.command(EditCmd::Close { session });
    let mut id = 2;
    loop {
        id += 1;
        let again = b.op(id, FsOp::Delete { path: "/notes.txt".into(), recursive: false }).await;
        if again.is_err_and(|e| e.kind == FsErrorKind::Busy) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        } else {
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_saving_still_works_while_a_big_transfer_holds_the_only_slot() {
    let mut b = Bench::new();
    b.rig.put_remote("notes.txt", b"v1");
    let (_, local) = b.opened("/notes.txt").await;
    let big = b.rig.local.path().join("big.bin");
    std::fs::write(&big, vec![7u8; 1024 * 1024]).unwrap();

    b.rig.knobs.hold_write.store(true, Ordering::SeqCst);
    let (key, target) = (b.rig.key.clone(), Target { host: "h".into(), port: 22, user: "u".into() });
    let source = big.to_string_lossy().into_owned();
    let batch = vec![Spec { direction: Dir::Upload, source, dest_dir: "/".into(), priority: false }];
    let (auth, known_key_algs) = (Auth::Password(None), Vec::new());
    b.rig.transfers.command(TransferCmd::Enqueue { key, target, auth, known_key_algs, batch, max_parallel: 1 });
    b.moved(|u| u.name == "big.bin" && matches!(u.state, TransferState::Running { .. })).await;

    save(&local, b"v2");
    b.moved(|u| u.name == "notes.txt" && matches!(u.state, TransferState::Running { .. })).await;
    let big_state = b.moves.iter().rev().find(|u| u.name == "big.bin").map(|u| &u.state);
    assert!(matches!(big_state, Some(TransferState::Running { .. })), "the slot is still taken: {big_state:?}");

    b.rig.knobs.release.notify_one();
    b.state(EditState::Synced).await;
    assert_eq!(b.rig.remote("notes.txt"), b"v2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_server_files_named_like_the_cache_bookkeeping_are_edited_like_any_other() {
    let mut b = Bench::new();
    b.rig.put_remote("d/.SYNCED", b"server synced");
    b.rig.put_remote("d/.ORIGIN", b"server origin");

    let (_, synced) = b.opened("/d/.SYNCED").await;
    assert_eq!(std::fs::read(&synced).unwrap(), b"server synced", "what the app opens is the server's file");
    let (_, origin) = b.opened("/d/.ORIGIN").await;
    assert_eq!(std::fs::read(&origin).unwrap(), b"server origin");

    let came_from = read_origin(&b.cache_entry("/d/.ORIGIN")).map(|(_, path)| path);
    assert_eq!(came_from.as_deref(), Some("/d/.ORIGIN"), "the cache entry still knows where its file came from");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_a_folder_is_refused_without_downloading_anything() {
    let mut b = Bench::new();
    b.rig.put_remote("folder/inner.txt", b"inside");
    b.rig.knobs.links.lock().unwrap().insert("/link".into(), "/folder".into());

    for path in ["/folder", "/link"] {
        b.open(path);
        b.until(|u| u.remote_path == path && matches!(u.state, EditState::Failed(_))).await;
    }

    assert!(b.moves.iter().all(|u| u.name != "inner.txt"), "nothing inside was fetched: {:#?}", b.moves);
}
