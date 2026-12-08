//! The transfer queue against an in-process SFTP server, reached over a fake network that can drop a connection,
//! refuse new ones and go silent.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use tokio::io::{DuplexStream, duplex};

use super::*;
use crate::sftp::test_server::{FsHandler, Knobs};
use crate::sftp::{FsOp, FsReply};
use crate::ssh::Connection;

const WAIT: Duration = Duration::from_secs(30);
const MB: usize = 1024 * 1024;

/// One fake connection; once `dead`, every SFTP pipe it carries is cut.
struct Line {
    dead: watch::Sender<bool>,
    closed: AtomicBool,
}

/// Every connection reaches the same server folder through the same knobs.
struct Net {
    root: PathBuf,
    knobs: Arc<Knobs>,
    refuse: AtomicBool,
    lines: Mutex<Vec<Arc<Line>>>,
}

impl Net {
    fn connect(self: &Arc<Net>) -> Result<FakeConn, ConnError> {
        if self.refuse.load(SeqCst) {
            return Err(ConnError::Network("refused".into()));
        }
        let line = Arc::new(Line { dead: watch::channel(false).0, closed: AtomicBool::new(false) });
        self.lines.lock().unwrap().push(line.clone());
        Ok(FakeConn { net: self.clone(), line })
    }

    /// The newest connection dies, as a network failure would kill it.
    fn kill(&self) {
        if let Some(line) = self.lines.lock().unwrap().last() {
            line.dead.send_replace(true);
        }
    }
}

struct FakeConn {
    net: Arc<Net>,
    line: Arc<Line>,
}

impl Connection for FakeConn {
    fn close(self: Arc<Self>) {
        self.line.closed.store(true, SeqCst);
        self.line.dead.send_replace(true);
    }

    fn lost(&self) -> impl Future<Output = ()> + Send {
        let mut dead = self.line.dead.subscribe();
        async move {
            let _ = dead.wait_for(|d| *d).await;
        }
    }
}

impl SftpOpener for FakeConn {
    type Stream = DuplexStream;

    fn open_sftp(&self) -> impl Future<Output = Result<DuplexStream, String>> + Send {
        let (root, knobs, mut dead) = (self.net.root.clone(), self.net.knobs.clone(), self.line.dead.subscribe());
        async move {
            if *dead.borrow() {
                return Err("the connection is gone".into());
            }
            let (near, mut a) = duplex(1 << 16);
            let (mut b, far) = duplex(1 << 16);
            russh_sftp::server::run(far, FsHandler::new(root, knobs)).await;
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                    _ = dead.wait_for(|d| *d) => {}
                }
            });
            Ok(near)
        }
    }
}

/// Joins as `HolderId::Transfers` through the pool, which forgets a dead connection as the runtime's watcher does.
fn join_through(pool: Pool<FakeConn>, net: Arc<Net>) -> Join<FakeConn> {
    Box::new(move |key, _connect| {
        let net = net.clone();
        let pending = pool.begin(key, HolderId::Transfers, move || {
            let attempt = net.connect();
            async move { attempt }
        });
        let pool = pool.clone();
        Box::pin(async move {
            let (lease, conn) = pending.wait().await?;
            let (watched, dead) = (conn.clone(), lease.clone());
            tokio::spawn(async move {
                watched.lost().await;
                pool.lost(&dead.key, dead.generation);
            });
            Ok((lease, conn))
        })
    })
}

fn quick_retry(_attempt: u32) -> Duration {
    Duration::from_millis(10)
}

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761).wrapping_add(seed) >> 24) as u8).collect()
}

fn conflict(s: &TransferState) -> bool {
    matches!(s, TransferState::Conflict { .. })
}

pub(crate) struct Rig {
    pub(crate) server: tempfile::TempDir,
    pub(crate) local: tempfile::TempDir,
    pub(crate) knobs: Arc<Knobs>,
    net: Arc<Net>,
    pool: Pool<FakeConn>,
    pub(crate) channels: SftpChannels,
    pub(crate) transfers: Transfers,
    pub(crate) events: mpsc::UnboundedReceiver<SftpEvent>,
    pub(crate) key: ConnKey,
    seen: Vec<TransferUpdate>,
    changed: Vec<String>,
    next_op: u64,
}

impl Rig {
    pub(crate) fn new() -> Rig {
        Rig::with(30, quick_retry)
    }

    fn with(timeout_secs: u64, retry_delay: fn(u32) -> Duration) -> Rig {
        let (server, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let knobs = Arc::new(Knobs::default());
        let root = server.path().to_owned();
        let net = Arc::new(Net { root, knobs: knobs.clone(), refuse: AtomicBool::new(false), lines: Mutex::default() });
        let pool = Pool::default();
        let (tx, events) = mpsc::unbounded_channel();
        let channels = SftpChannels::new(move |e| drop(tx.send(e)), timeout_secs);
        let join = join_through(pool.clone(), net.clone());
        let transfers = Transfers::spawn(pool.clone(), channels.clone(), join, TransferOptions { retry_delay });
        let key = ConnKey::Host("h".into());
        let (seen, changed) = (Vec::new(), Vec::new());
        Rig { server, local, knobs, net, pool, channels, transfers, events, key, seen, changed, next_op: 0 }
    }

    fn send(&self, cmd: TransferCmd) {
        self.transfers.command(cmd);
    }

    fn enqueue(&self, batch: Vec<JobSpec>, max_parallel: usize) {
        let target = Target { host: "h".into(), port: 22, user: "u".into() };
        let (key, auth, known_key_algs) = (self.key.clone(), Auth::Password(None), Vec::new());
        self.send(TransferCmd::Enqueue { key, target, auth, known_key_algs, batch, max_parallel });
    }

    fn resolve(&self, job: JobId, choice: Choice) {
        self.send(TransferCmd::Resolve { job, choice, apply_to_batch: false });
    }

    fn up(&self, local: &str, remote_dir: &str) -> JobSpec {
        let source = self.local_path(local).to_string_lossy().into_owned();
        JobSpec { direction: Direction::Upload, source, dest_dir: remote_dir.into(), priority: false }
    }

    fn down(&self, remote: &str, local_dir: &str) -> JobSpec {
        std::fs::create_dir_all(self.local_path(local_dir)).unwrap();
        let dest_dir = self.local_path(local_dir).to_string_lossy().into_owned();
        JobSpec { direction: Direction::Download, source: remote.into(), dest_dir, priority: false }
    }

    fn local_path(&self, rel: &str) -> PathBuf {
        self.local.path().join(rel)
    }

    pub(crate) fn remote_path(&self, rel: &str) -> PathBuf {
        self.server.path().join(rel.trim_start_matches('/'))
    }

    pub(crate) fn put(path: PathBuf, data: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    fn put_local(&self, rel: &str, data: &[u8]) {
        Rig::put(self.local_path(rel), data);
    }

    pub(crate) fn put_remote(&self, rel: &str, data: &[u8]) {
        Rig::put(self.remote_path(rel), data);
    }

    pub(crate) fn remote(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.remote_path(rel)).unwrap()
    }

    fn local(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.local_path(rel)).unwrap()
    }

    fn on_transfer(&self, at: usize, run: impl FnOnce() + Send + 'static) {
        *self.knobs.on_transfer.lock().unwrap() = Some((at as u64, Box::new(run)));
    }

    /// Partial files left anywhere, on either side.
    fn parts(&self) -> Vec<PathBuf> {
        let (mut found, mut pending) = (Vec::new(), vec![self.server.path().to_owned(), self.local.path().to_owned()]);
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.to_string_lossy().ends_with(".altor-part") {
                    found.push(path);
                }
            }
        }
        found
    }

    async fn event(&mut self) -> SftpEvent {
        match tokio::time::timeout(WAIT, self.events.recv()).await {
            Ok(Some(event)) => event,
            _ => panic!("nothing happened in time; last updates: {:#?}", &self.seen[self.seen.len().saturating_sub(6)..]),
        }
    }

    /// The first update, seen already or still to come, that `what` accepts.
    async fn until(&mut self, what: impl Fn(&TransferUpdate) -> bool) -> TransferUpdate {
        if let Some(found) = self.seen.iter().find(|u| what(u)) {
            return found.clone();
        }
        loop {
            match self.event().await {
                SftpEvent::Transfer(update) => {
                    self.seen.push(update.clone());
                    if what(&update) {
                        return update;
                    }
                }
                SftpEvent::Changed { dir, .. } => self.changed.push(dir),
                _ => {}
            }
        }
    }

    async fn state(&mut self, name: &str, want: impl Fn(&TransferState) -> bool) -> TransferUpdate {
        self.until(|u| u.name == name && want(&u.state)).await
    }

    async fn done(&mut self, name: &str) -> TransferUpdate {
        self.state(name, |s| *s == TransferState::Done).await
    }

    fn last(&self, name: &str) -> Option<&TransferState> {
        self.seen.iter().rev().find(|u| u.name == name).map(|u| &u.state)
    }

    /// Runs a file operation on connection 1's channel, as a Files view would.
    async fn op(&mut self, op: FsOp) -> Result<FsReply, FsError> {
        self.next_op += 1;
        let id = self.next_op;
        self.channels.run(self.key.clone(), 1, SftpUser::View(1), id, op);
        loop {
            match self.event().await {
                SftpEvent::Done { op_id, result, .. } if op_id == id => return result,
                SftpEvent::Transfer(update) => self.seen.push(update),
                _ => {}
            }
        }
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
async fn transfer_copied_file_arrives_complete_under_its_real_name() {
    let mut rig = Rig::new();
    let data = bytes(300_000, 1);
    rig.put_local("a.bin", &data);
    rig.put_remote("r.bin", &data);

    rig.enqueue(vec![rig.up("a.bin", "/"), rig.down("/r.bin", "dl")], DEFAULT_PARALLEL);
    rig.done("a.bin").await;
    rig.done("r.bin").await;

    assert!(rig.remote("a.bin") == data, "the upload is byte for byte the source");
    assert!(rig.local("dl/r.bin") == data, "the download is byte for byte the source");
    assert!(rig.parts().is_empty(), "no partial file is left behind: {:?}", rig.parts());
    assert!(rig.changed.contains(&"/".to_owned()), "the folder that received the upload refreshes");
}

/// Drops the connection after 40% of a 4 MB file has crossed, and checks the copy resumed rather than restarted.
async fn resumes_after_a_drop(direction: Direction) {
    let mut rig = Rig::new();
    let (size, data) = (4 * MB, bytes(4 * MB, 2));
    let at = size * 4 / 10;
    let at_drop = Arc::new(AtomicU64::new(0));
    let (net, knobs, mark) = (rig.net.clone(), rig.knobs.clone(), at_drop.clone());
    rig.on_transfer(at, move || {
        mark.store(knobs.transferred.load(SeqCst), SeqCst);
        net.kill();
    });
    let spec = match direction {
        Direction::Upload => {
            rig.put_local("f.bin", &data);
            rig.up("f.bin", "/")
        }
        Direction::Download => {
            rig.put_remote("f.bin", &data);
            rig.down("/f.bin", "dl")
        }
    };

    rig.enqueue(vec![spec], 1);
    rig.state("f.bin", |s| matches!(s, TransferState::Paused { .. })).await;
    rig.done("f.bin").await;

    let copy = if direction == Direction::Upload { rig.remote("f.bin") } else { rig.local("dl/f.bin") };
    assert!(copy == data, "the resumed file is identical to the source");
    let after = rig.knobs.transferred.load(SeqCst) - at_drop.load(SeqCst);
    let remaining = (size - at) as u64;
    let why = format!("only the rest crossed again: {after} bytes after the drop, {remaining} remained");
    assert!(after <= remaining + 512 * 1024, "{why}");
    assert!(rig.parts().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_dropped_connection_resumes_an_upload_instead_of_starting_over() {
    resumes_after_a_drop(Direction::Upload).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_dropped_connection_resumes_a_download_instead_of_starting_over() {
    resumes_after_a_drop(Direction::Download).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_silent_outage_pauses_instead_of_failing() {
    let mut rig = Rig::with(1, quick_retry);
    let data = bytes(2 * MB, 3);
    rig.put_local("f.bin", &data);
    let knobs = rig.knobs.clone();
    rig.on_transfer(MB, move || knobs.hold_write.store(true, SeqCst));

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    rig.state("f.bin", |s| matches!(s, TransferState::Paused { .. })).await;
    rig.done("f.bin").await;

    assert!(rig.remote("f.bin") == data);
    assert!(!rig.seen.iter().any(|u| matches!(u.state, TransferState::Failed(_))), "a timeout is never a failure");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_out_of_order_writes_before_a_drop_leave_no_hole() {
    let mut rig = Rig::new();
    let data = bytes(4 * MB, 4);
    rig.put_local("f.bin", &data);
    let at = 4 * MB * 4 / 10;
    *rig.knobs.lose_write_at.lock().unwrap() = Some(at as u64);
    let net = rig.net.clone();
    rig.on_transfer(at + 3 * CHUNK, move || net.kill());

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    rig.state("f.bin", |s| matches!(s, TransferState::Paused { .. })).await;
    rig.done("f.bin").await;

    assert!(rig.remote("f.bin") == data, "the write the server never applied was sent again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_source_changed_while_paused_is_sent_again_from_the_start() {
    let mut rig = Rig::with(30, |_| Duration::from_millis(100));
    rig.put_local("f.bin", &bytes(3 * MB, 5));
    let net = rig.net.clone();
    rig.on_transfer(MB, move || {
        net.refuse.store(true, SeqCst);
        net.kill();
    });

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    rig.state("f.bin", |s| matches!(s, TransferState::Paused { .. })).await;
    let changed = bytes(2 * MB + 5, 6);
    rig.put_local("f.bin", &changed);
    rig.net.refuse.store(false, SeqCst);
    rig.done("f.bin").await;

    assert!(rig.remote("f.bin") == changed, "the destination holds the new source, not a splice of old and new");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_that_could_not_reconnect_keeps_its_progress() {
    let mut rig = Rig::new();
    let data = bytes(3 * MB, 7);
    rig.put_local("f.bin", &data);
    let net = rig.net.clone();
    rig.on_transfer(MB, move || {
        net.refuse.store(true, SeqCst);
        net.kill();
    });

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    let failed =
        rig.state("f.bin", |s| matches!(s, TransferState::Failed(e) if e.kind == FsErrorKind::Disconnected)).await;
    assert_eq!(rig.parts().len(), 1, "the partial file is kept");

    let before = rig.knobs.transferred.load(SeqCst);
    rig.net.refuse.store(false, SeqCst);
    rig.send(TransferCmd::Retry { job: failed.job });
    rig.done("f.bin").await;

    assert!(rig.remote("f.bin") == data);
    assert!(rig.knobs.transferred.load(SeqCst) - before < data.len() as u64, "the retry resumed from the partial file");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_keep_both_never_overwrites() {
    let mut rig = Rig::new();
    rig.put_remote("d/f.txt", b"old");
    rig.put_remote("d/f (1).txt", b"old 1");
    rig.put_remote("d/g.txt", b"old g");
    rig.put_remote("r.txt", b"remote");
    rig.put_local("f.txt", b"new");
    rig.put_local("x/g.txt", b"g from x");
    rig.put_local("y/g.txt", b"g from y");
    rig.put_local("dl/r.txt", b"local");

    let specs = vec![rig.up("f.txt", "/d"), rig.up("x/g.txt", "/d"), rig.up("y/g.txt", "/d"), rig.down("/r.txt", "dl")];
    rig.enqueue(specs, DEFAULT_PARALLEL);
    for name in ["f.txt", "r.txt"] {
        let job = rig.state(name, conflict).await.job;
        rig.resolve(job, Choice::KeepBoth);
    }
    let first = rig.state("g.txt", conflict).await.job;
    let second = rig.until(|u| u.name == "g.txt" && conflict(&u.state) && u.job != first).await.job;
    rig.resolve(first, Choice::KeepBoth);
    rig.resolve(second, Choice::KeepBoth);
    for name in ["f (2).txt", "r (1).txt", "g (1).txt", "g (2).txt"] {
        rig.done(name).await;
    }

    assert_eq!((rig.remote("d/f.txt"), rig.remote("d/f (1).txt")), (b"old".to_vec(), b"old 1".to_vec()));
    assert_eq!(rig.remote("d/f (2).txt"), b"new", "(1) was taken, so the copy went to (2)");
    assert_eq!((rig.local("dl/r.txt"), rig.local("dl/r (1).txt")), (b"local".to_vec(), b"remote".to_vec()));
    let mut both = [rig.remote("d/g (1).txt"), rig.remote("d/g (2).txt")];
    both.sort();
    assert_eq!(both, [b"g from x".to_vec(), b"g from y".to_vec()], "two jobs for one name never share a new name");
    assert_eq!(rig.remote("d/g.txt"), b"old g");
    assert_eq!(numbered("archive.tar.gz", 1), "archive (1).tar.gz");
    assert_eq!(numbered(".env", 1), ".env (1)");
    assert_eq!(numbered("Makefile", 2), "Makefile (2)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_skip_leaves_the_existing_file_untouched_and_overwrite_replaces_it() {
    let mut rig = Rig::new();
    for (name, old, new) in [("a.txt", "old a", "new a"), ("b.txt", "old b", "new b")] {
        rig.put_remote(name, old.as_bytes());
        rig.put_local(name, new.as_bytes());
    }

    rig.enqueue(vec![rig.up("a.txt", "/"), rig.up("b.txt", "/")], DEFAULT_PARALLEL);
    let a = rig.state("a.txt", conflict).await.job;
    let b = rig.state("b.txt", conflict).await.job;
    rig.resolve(a, Choice::Skip);
    rig.resolve(b, Choice::Overwrite);
    rig.state("a.txt", |s| *s == TransferState::Skipped { reason: SkipReason::Chosen }).await;
    rig.done("b.txt").await;

    assert_eq!(rig.remote("a.txt"), b"old a");
    assert_eq!(rig.remote("b.txt"), b"new b");
    assert!(rig.parts().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_overwriting_keeps_the_file_mode_and_does_not_replace_a_symlink() {
    let mut rig = Rig::new();
    rig.put_remote("secret.env", b"old secret");
    rig.knobs.modes.lock().unwrap().insert("/secret.env".into(), 0o600);
    rig.put_remote("real.txt", b"old real");
    rig.knobs.links.lock().unwrap().insert("/link.txt".into(), "/real.txt".into());
    rig.put_local("secret.env", b"new secret");
    rig.put_local("link.txt", b"new real");

    rig.enqueue(vec![rig.up("secret.env", "/"), rig.up("link.txt", "/")], DEFAULT_PARALLEL);
    let job = rig.state("secret.env", conflict).await.job;
    rig.send(TransferCmd::Resolve { job, choice: Choice::Overwrite, apply_to_batch: true });
    rig.done("secret.env").await;
    rig.done("link.txt").await;

    assert_eq!(rig.remote("secret.env"), b"new secret");
    assert_eq!(rig.knobs.modes.lock().unwrap().get("/secret.env"), Some(&0o600), "a 0600 file stays 0600");
    assert_eq!(rig.remote("real.txt"), b"new real", "the link's target got the new content");
    let link = rig.knobs.links.lock().unwrap().get("/link.txt").cloned();
    assert_eq!(link.as_deref(), Some("/real.txt"), "the link is intact");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_file_appearing_at_the_destination_mid_transfer_is_not_overwritten() {
    let mut rig = Rig::new();
    let data = bytes(MB, 8);
    rig.put_local("x.bin", &data);
    let theirs = rig.remote_path("x.bin");
    rig.on_transfer(1, move || std::fs::write(theirs, b"theirs").unwrap());

    rig.enqueue(vec![rig.up("x.bin", "/")], 1);
    let job = rig.state("x.bin", conflict).await.job;
    assert_eq!(rig.remote("x.bin"), b"theirs");
    rig.resolve(job, Choice::KeepBoth);
    rig.done("x (1).bin").await;

    assert_eq!(rig.remote("x.bin"), b"theirs", "the file that appeared is untouched");
    assert!(rig.remote("x (1).bin") == data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_apply_to_remaining_covers_the_rest_of_that_drop_only() {
    let mut rig = Rig::new();
    for name in ["a.txt", "b.txt", "c.txt"] {
        rig.put_remote(name, b"old");
        rig.put_local(name, b"new");
    }
    rig.put_local("big.bin", &bytes(8 * MB, 9));

    rig.enqueue(vec![rig.up("a.txt", "/"), rig.up("big.bin", "/"), rig.up("b.txt", "/")], 1);
    rig.enqueue(vec![rig.up("c.txt", "/")], 1);
    let job = rig.state("a.txt", conflict).await.job;
    rig.send(TransferCmd::Resolve { job, choice: Choice::Overwrite, apply_to_batch: true });
    for name in ["a.txt", "big.bin", "b.txt"] {
        rig.done(name).await;
    }
    let c = rig.state("c.txt", conflict).await.job;

    assert_eq!((rig.remote("a.txt"), rig.remote("b.txt")), (b"new".to_vec(), b"new".to_vec()));
    rig.resolve(c, Choice::Skip);
    rig.state("c.txt", |s| matches!(s, TransferState::Skipped { .. })).await;
    assert_eq!(rig.remote("c.txt"), b"old", "another drop still asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_file_waiting_on_a_conflict_does_not_hold_up_the_others() {
    let mut rig = Rig::new();
    rig.put_remote("a.txt", b"old");
    for name in ["a.txt", "b.txt", "c.txt"] {
        rig.put_local(name, b"new");
    }

    rig.enqueue(vec![rig.up("a.txt", "/"), rig.up("b.txt", "/"), rig.up("c.txt", "/")], 1);
    rig.done("b.txt").await;
    rig.done("c.txt").await;

    assert!(matches!(rig.last("a.txt"), Some(TransferState::Conflict { .. })), "a still waits for an answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_one_unreadable_file_fails_alone() {
    let mut rig = Rig::new();
    for name in ["ok1.txt", "denied.txt", "ok2.txt"] {
        rig.put_remote(name, b"data");
    }
    rig.knobs.deny.lock().unwrap().push("/denied.txt".into());

    rig.enqueue(vec![rig.down("/ok1.txt", "dl"), rig.down("/denied.txt", "dl"), rig.down("/ok2.txt", "dl")], 1);
    let denied = rig.state("denied.txt", |s| matches!(s, TransferState::Failed(_))).await;
    rig.done("ok1.txt").await;
    rig.done("ok2.txt").await;

    assert_eq!(denied.state, TransferState::Failed(FsError::new(FsErrorKind::PermissionDenied, "permission denied")));
    assert!(!rig.local_path("dl/denied.txt").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_at_most_n_files_copy_at_once() {
    let mut rig = Rig::new();
    let names: Vec<String> = (0..10).map(|i| format!("f{i}.bin")).collect();
    for (i, name) in names.iter().enumerate() {
        rig.put_local(name, &bytes(MB, i as u32));
    }

    rig.enqueue(names[..4].iter().map(|n| rig.up(n, "/")).collect(), 1);
    for name in &names[..4] {
        rig.done(name).await;
    }
    assert_eq!(rig.knobs.peak_writes.swap(0, SeqCst), 1, "with a limit of 1, files went one at a time");

    rig.send(TransferCmd::SetParallel { n: 3 });
    rig.enqueue(names[4..].iter().map(|n| rig.up(n, "/")).collect(), 3);
    for name in &names[4..] {
        rig.done(name).await;
    }
    let peak = rig.knobs.peak_writes.swap(0, SeqCst);
    assert!((2..=3).contains(&peak), "with a limit of 3, files overlapped but never more than 3: {peak}");

    rig.put_local("big.bin", &bytes(MB, 11));
    rig.put_local("urgent.txt", b"now");
    rig.put_local("late.txt", b"later");
    rig.knobs.hold_write.store(true, SeqCst);
    rig.enqueue(vec![rig.up("big.bin", "/")], 1);
    rig.state("big.bin", |s| matches!(s, TransferState::Running { .. })).await;
    rig.enqueue(vec![rig.up("late.txt", "/"), JobSpec { priority: true, ..rig.up("urgent.txt", "/") }], 1);
    rig.state("urgent.txt", |s| matches!(s, TransferState::Running { .. })).await;

    assert!(matches!(rig.last("big.bin"), Some(TransferState::Running { .. })), "the only slot is still taken");
    assert_eq!(rig.last("late.txt"), Some(&TransferState::Queued), "an ordinary file waits for the slot");
    rig.knobs.release.notify_one();
    for name in ["urgent.txt", "big.bin", "late.txt"] {
        rig.done(name).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_folder_copy_recreates_its_tree_and_skips_links() {
    let mut rig = Rig::new();
    rig.put_local("t/a.txt", b"a");
    rig.put_local("t/sub/b.txt", b"b");
    rig.put_local("t/sub/deep/c.txt", b"c");
    std::fs::create_dir_all(rig.local_path("t/empty")).unwrap();
    std::fs::create_dir_all(rig.remote_path("up")).unwrap();
    rig.put_remote("rt/x.txt", b"x");
    rig.put_remote("rt/s/y.txt", b"y");
    rig.knobs.links.lock().unwrap().insert("/rt/l".into(), "/rt/x.txt".into());

    rig.enqueue(vec![rig.up("t", "/up"), rig.down("/rt", "dl")], DEFAULT_PARALLEL);
    for name in ["a.txt", "b.txt", "c.txt", "x.txt", "y.txt"] {
        rig.done(name).await;
    }
    rig.state("l", |s| *s == TransferState::Skipped { reason: SkipReason::Symlink }).await;

    assert_eq!(rig.remote("up/t/sub/deep/c.txt"), b"c");
    assert_eq!(rig.remote("up/t/a.txt"), b"a");
    assert!(rig.remote_path("up/t/empty").is_dir(), "empty folders are recreated too");
    assert_eq!(rig.local("dl/rt/s/y.txt"), b"y");
    assert!(!rig.local_path("dl/rt/l").exists(), "a link is neither followed nor copied");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_endless_server_folder_cannot_fill_the_disk() {
    let mut rig = Rig::new();
    std::fs::create_dir(rig.remote_path("endless")).unwrap();
    *rig.knobs.endless.lock().unwrap() = Some("/endless".into());
    std::fs::create_dir_all(rig.remote_path(&format!("deep{}", "/d".repeat(MAX_TREE_DEPTH + 1)))).unwrap();
    let too_large = |s: &TransferState| matches!(s, TransferState::Failed(e) if e.kind == FsErrorKind::TooLarge);

    rig.enqueue(vec![rig.down("/endless", "dl")], 1);
    rig.state("endless", too_large).await;
    rig.enqueue(vec![rig.down("/deep", "dl")], 1);
    rig.state("deep", too_large).await;

    std::fs::create_dir(rig.remote_path("stuck")).unwrap();
    *rig.knobs.stall.lock().unwrap() = Some("/stuck".into());
    rig.enqueue(vec![rig.down("/stuck", "dl")], 1);
    let batch = rig.state("stuck", |s| *s == TransferState::Expanding).await.batch;
    rig.send(TransferCmd::CancelBatch { batch });
    rig.state("stuck", |s| *s == TransferState::Cancelled).await;

    let created: Vec<_> = std::fs::read_dir(rig.local_path("dl")).unwrap().collect();
    assert!(created.is_empty(), "nothing was created for a tree that was refused or cancelled: {created:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_same_destination_cannot_be_written_by_two_jobs() {
    let mut rig = Rig::new();
    rig.put_local("x/same.txt", b"from x");
    rig.put_local("y/same.txt", b"from y");

    rig.enqueue(vec![rig.up("x/same.txt", "/")], DEFAULT_PARALLEL);
    rig.enqueue(vec![rig.up("y/same.txt", "/")], DEFAULT_PARALLEL);
    let written = rig.done("same.txt").await;
    let refused = rig.state("same.txt", conflict).await;

    assert_ne!(written.job, refused.job);
    let winner: &[u8] = if written.batch < refused.batch { b"from x" } else { b"from y" };
    assert_eq!(rig.remote("same.txt"), winner, "the second job waited for an answer instead of racing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_cancel_leaves_no_partial_file_and_never_touches_one_it_did_not_create() {
    let mut rig = Rig::new();
    rig.put_remote("x.zip.part", b"someone else's");
    rig.put_local("x.zip", &bytes(2 * MB, 12));
    let (transfers, key) = (rig.transfers.clone(), rig.key.clone());
    rig.on_transfer(64 * 1024, move || transfers.command(TransferCmd::CancelAll { key }));

    rig.enqueue(vec![rig.up("x.zip", "/")], 1);
    rig.state("x.zip", |s| *s == TransferState::Cancelled).await;

    let server = rig.server.path().to_owned();
    wait_until(|| std::fs::read_dir(&server).unwrap().count() == 1).await;
    assert_eq!(rig.remote("x.zip.part"), b"someone else's");
    assert!(!rig.remote_path("x.zip").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_closing_the_tab_does_not_stop_transfers() {
    let mut rig = Rig::new();
    let net = rig.net.clone();
    let tab = rig.pool.begin(rig.key.clone(), HolderId::Tab(1), move || {
        let attempt = net.connect();
        async move { attempt }
    });
    tab.wait().await.unwrap();
    let data = bytes(2 * MB, 13);
    rig.put_local("f.bin", &data);
    let (pool, key) = (rig.pool.clone(), rig.key.clone());
    rig.on_transfer(64 * 1024, move || pool.release(&key, &HolderId::Tab(1), None));

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    rig.done("f.bin").await;

    assert!(rig.remote("f.bin") == data);
    let lines = rig.net.lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "the queue joined the tab's connection instead of opening another");
    wait_until(|| lines[0].closed.load(SeqCst)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_file_in_use_or_a_folder_above_it_cannot_be_renamed_or_deleted() {
    let mut rig = Rig::new();
    rig.put_remote("d/f.txt", b"old");
    rig.put_remote("d/other.txt", b"other");
    rig.put_local("f.txt", b"new");

    rig.enqueue(vec![rig.up("f.txt", "/d")], 1);
    rig.state("f.txt", conflict).await;

    let busy = |r: Result<FsReply, FsError>| r.is_err_and(|e| e.kind == FsErrorKind::Busy);
    assert!(busy(rig.op(FsOp::Delete { path: "/d/f.txt".into(), recursive: false }).await));
    assert!(busy(rig.op(FsOp::Rename { from: "/d".into(), to: "/e".into() }).await), "nor the folder above it");
    assert_eq!(rig.op(FsOp::Delete { path: "/d/other.txt".into(), recursive: false }).await, Ok(FsReply::Done));

    std::fs::create_dir(rig.remote_path("stuck")).unwrap();
    *rig.knobs.stall.lock().unwrap() = Some("/stuck".into());
    rig.enqueue(vec![rig.down("/stuck", "dl")], 1);
    rig.state("stuck", |s| *s == TransferState::Expanding).await;
    assert!(busy(rig.op(FsOp::Delete { path: "/stuck".into(), recursive: true }).await), "a folder still being expanded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_downloads_never_write_outside_the_chosen_folder() {
    let mut rig = Rig::new();
    rig.put_remote("payload", b"evil");
    rig.put_remote("evil/fine.txt", b"fine");
    let names = ["..\\..\\x.bat", "con", "a:b"];
    for name in names {
        rig.knobs.aliases.lock().unwrap().insert(format!("/evil/{name}"), "/payload".into());
    }

    rig.enqueue(names.iter().map(|n| rig.down(&format!("/evil/{n}"), "dl")).collect(), 1);
    rig.enqueue(vec![rig.down("/evil", "dl")], 1);
    rig.done("fine.txt").await;
    rig.done("evil").await;

    let unsafe_skips = rig.seen.iter().filter(|u| u.state == TransferState::Skipped { reason: SkipReason::UnsafeName });
    assert_eq!(unsafe_skips.count(), 6, "each name refused at the top level and inside the folder");
    let (mut found, mut pending) = (Vec::new(), vec![rig.local.path().to_owned()]);
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            found.push(path.strip_prefix(rig.local.path()).unwrap().to_string_lossy().replace('\\', "/"));
            if path.is_dir() {
                pending.push(path);
            }
        }
    }
    found.sort();
    assert_eq!(found, ["dl", "dl/evil", "dl/evil/fine.txt"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_names_differing_only_by_case_do_not_overwrite_each_other() {
    let mut rig = Rig::new();
    rig.put_remote("upper", b"upper");
    rig.put_remote("lower", b"lower");
    std::fs::create_dir(rig.remote_path("case")).unwrap();
    rig.knobs.aliases.lock().unwrap().insert("/case/README".into(), "/upper".into());
    rig.knobs.aliases.lock().unwrap().insert("/case/readme".into(), "/lower".into());
    let content = |name: &str| if name == "README" { b"upper".to_vec() } else { b"lower".to_vec() };

    rig.enqueue(vec![rig.down("/case", "dl")], 1);
    let second = rig.until(|u| (u.name == "README" || u.name == "readme") && conflict(&u.state)).await;
    rig.resolve(second.job, Choice::KeepBoth);
    let first = if second.name == "README" { "readme" } else { "README" };
    rig.done(first).await;
    let kept = format!("{} (1)", second.name);
    rig.done(&kept).await;

    assert_eq!(rig.local(&format!("dl/case/{first}")), content(first));
    assert_eq!(rig.local(&format!("dl/case/{kept}")), content(&second.name));
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_downloaded_files_are_marked_as_coming_from_the_internet() {
    let mut rig = Rig::new();
    rig.put_remote("m.txt", b"from afar");

    rig.enqueue(vec![rig.down("/m.txt", "dl")], 1);
    rig.done("m.txt").await;

    let zone = std::fs::read_to_string(format!("{}:Zone.Identifier", rig.local_path("dl/m.txt").display())).unwrap();
    assert!(zone.contains("ZoneId=3"), "{zone:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_keep_both_copy_keeps_its_new_name_across_a_dropped_connection() {
    let mut rig = Rig::new();
    let data = bytes(3 * MB, 14);
    rig.put_remote("f.bin", b"theirs");
    rig.put_local("f.bin", &data);
    let net = rig.net.clone();
    rig.on_transfer(MB, move || net.kill());

    rig.enqueue(vec![rig.up("f.bin", "/")], 1);
    let job = rig.state("f.bin", conflict).await.job;
    rig.resolve(job, Choice::KeepBoth);
    rig.state("f (1).bin", |s| matches!(s, TransferState::Paused { .. })).await;
    let landed = rig.until(|u| u.job == job && u.state == TransferState::Done).await;

    assert_eq!(landed.name, "f (1).bin", "the copy lands under the name it was given, not a second one");
    assert!(rig.remote("f (1).bin") == data);
    assert_eq!(rig.remote("f.bin"), b"theirs");
    assert!(rig.parts().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_cancel_while_disconnected_still_removes_the_partial_file() {
    let mut rig = Rig::with(30, |_| Duration::from_millis(100));
    let cut = |rig: &Rig| {
        let net = rig.net.clone();
        let at = rig.knobs.transferred.load(SeqCst) as usize + MB;
        rig.on_transfer(at, move || {
            net.refuse.store(true, SeqCst);
            net.kill();
        });
    };

    // Cancelled while paused: removed once the queue has reconnected.
    rig.put_local("p.bin", &bytes(3 * MB, 15));
    cut(&rig);
    rig.enqueue(vec![rig.up("p.bin", "/")], 1);
    let paused = rig.state("p.bin", |s| matches!(s, TransferState::Paused { .. })).await;
    rig.send(TransferCmd::Cancel { job: paused.job });
    rig.state("p.bin", |s| *s == TransferState::Cancelled).await;
    assert_eq!(rig.parts().len(), 1, "nothing can be removed while disconnected");
    rig.net.refuse.store(false, SeqCst);
    wait_until(|| rig.parts().is_empty()).await;

    // Cancelled after the queue gave up: removed at the next connection to that server.
    rig.put_local("g.bin", &bytes(3 * MB, 16));
    cut(&rig);
    rig.enqueue(vec![rig.up("g.bin", "/")], 1);
    let failed = rig.state("g.bin", |s| matches!(s, TransferState::Failed(_))).await;
    rig.send(TransferCmd::Cancel { job: failed.job });
    rig.state("g.bin", |s| *s == TransferState::Cancelled).await;
    rig.net.refuse.store(false, SeqCst);
    assert_eq!(rig.parts().len(), 1);
    rig.transfers.connected(rig.key.clone());
    wait_until(|| rig.parts().is_empty()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_server_tree_of_too_many_folders_is_refused_before_anything_is_created() {
    let mut rig = Rig::new();
    for dir in ["wide/a", "wide/b", "wide/c"] {
        std::fs::create_dir_all(rig.remote_path(dir)).unwrap();
    }
    // Every listing fits the per-folder limit; together they hold more than a drop may.
    rig.knobs.extra.lock().unwrap().insert("/wide/a".into(), MAX_BATCH_FILES as u64 - 2);

    rig.enqueue(vec![rig.down("/wide", "dl")], 1);
    let refused = rig.state("wide", |s| matches!(s, TransferState::Failed(_))).await;

    assert!(matches!(&refused.state, TransferState::Failed(e) if e.kind == FsErrorKind::TooLarge), "{:?}", refused.state);
    let created: Vec<_> = std::fs::read_dir(rig.local_path("dl")).unwrap().collect();
    assert!(created.is_empty(), "nothing was created: {created:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_server_whose_file_channel_hangs_is_given_up_on_and_never_reused() {
    let mut rig = Rig::with(1, quick_retry);
    // A Files view shares the connection's channel, so the hung one stays registered unless it is replaced.
    let net = rig.net.clone();
    let tab = rig.pool.begin(rig.key.clone(), HolderId::Tab(1), move || {
        let attempt = net.connect();
        async move { attempt }
    });
    let (lease, conn) = tab.wait().await.unwrap();
    rig.channels.open(conn, lease, SftpUser::View(1));
    std::fs::create_dir(rig.remote_path("stuck")).unwrap();
    *rig.knobs.stall.lock().unwrap() = Some("/stuck".into());

    rig.enqueue(vec![rig.down("/stuck", "dl")], 1);
    // Bounded here: a queue that never gives up keeps reporting, so waiting for silence would never end.
    let gave_up = tokio::time::timeout(WAIT, rig.state("stuck", |s| matches!(s, TransferState::Failed(_))))
        .await
        .expect("the queue kept retrying a channel that never answers");

    assert!(matches!(&gave_up.state, TransferState::Failed(e) if e.kind == FsErrorKind::Disconnected), "{:?}", gave_up.state);
    assert!(rig.knobs.opened.load(SeqCst) > 1, "a later attempt opened a fresh channel instead of the hung one");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_overwrite_never_goes_ahead_without_knowing_the_file_mode() {
    let mut rig = Rig::new();
    rig.put_remote("secret.env", b"old secret");
    rig.knobs.modes.lock().unwrap().insert("/secret.env".into(), 0o600);
    rig.knobs.failing_stat.lock().unwrap().push("/secret.env".into());
    rig.put_local("secret.env", b"new secret");

    rig.enqueue(vec![rig.up("secret.env", "/")], 1);
    let job = rig.state("secret.env", conflict).await.job;
    rig.resolve(job, Choice::Overwrite);
    let ended = rig.until(|u| u.job == job && matches!(u.state, TransferState::Done | TransferState::Failed(_))).await;

    assert!(matches!(ended.state, TransferState::Failed(_)), "{:?}", ended.state);
    assert_eq!(rig.remote("secret.env"), b"old secret");
    assert!(rig.parts().is_empty());
}
