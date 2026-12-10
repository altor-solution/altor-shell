//! The Files address bar: breadcrumbs, the folder list under a crumb's chevron, and typed paths.

use altor_shell_core::sftp::FsEntry;

use crate::files::{display_name, sort_entries};

/// The one row of a folder menu whose folder holds no folders; disabled.
pub const NO_FOLDERS: &str = "No folders here";
/// The one row of a folder menu while its folder is being read; disabled.
pub const LOADING: &str = "Loading…";
/// The name a new folder row starts with.
pub const NEW_FOLDER: &str = "New folder";
/// The end of this device's foot: files go to the server by dragging them onto its pane.
pub const UPLOAD_HINT: &str = "drag to the right to upload";

/// One row of the folder menu under a crumb's ›.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderRow {
    /// A folder of the crumb's folder; `current` when it is the next step of the path shown (ticked).
    Folder { name: String, current: bool },
    /// The crumb's folder holds no folders.
    Empty,
}

/// The folder menu of a crumb: the folders (and links to folders) among `entries`, in the order the pane lists them,
/// the one named `next` ticked; one `Empty` row when there are none.
pub fn folder_rows(entries: &[FsEntry], next: Option<&str>) -> Vec<FolderRow> {
    let mut folders: Vec<FsEntry> = entries.iter().filter(|e| e.is_dir_like()).cloned().collect();
    if folders.is_empty() {
        return vec![FolderRow::Empty];
    }
    sort_entries(&mut folders);
    folders.into_iter().map(|e| FolderRow::Folder { current: next == Some(e.name.as_str()), name: e.name }).collect()
}

/// What the address bar says when a typed path names nothing.
pub fn cant_find(typed: &str) -> String {
    format!("Can't find “{}”", display_name(typed.trim()))
}

/// `base`, else `base (2)`, `base (3)`… the first name not among `taken`. A folder of this device compares without
/// regard to case (`ignore_case`), as its file system does.
pub fn unique_folder_name<'a>(base: &str, taken: impl IntoIterator<Item = &'a str>, ignore_case: bool) -> String {
    let fold = |s: &str| if ignore_case { s.to_lowercase() } else { s.to_owned() };
    let taken: Vec<String> = taken.into_iter().map(fold).collect();
    let mut name = base.to_owned();
    let mut n = 2;
    while taken.contains(&fold(&name)) {
        name = format!("{base} ({n})");
        n += 1;
    }
    name
}

/// A pane's foot: the count (`7 items`, or `2 of 7 items` while a filter is typed), then `parts` (selection, free
/// space), and on this device's pane the upload hint last.
pub fn foot_text(shown: usize, total: usize, filtering: bool, parts: &[String], local: bool) -> String {
    let items = |n: usize| if n == 1 { "1 item".to_owned() } else { format!("{n} items") };
    let mut out = if filtering { format!("{shown} of {}", items(total)) } else { items(shown) };
    for part in parts {
        out.push_str(" · ");
        out.push_str(part);
    }
    if local {
        out.push_str(" · ");
        out.push_str(UPLOAD_HINT);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use altor_shell_core::sftp::{EntryKind, TargetKind};

    fn entry(name: &str, kind: EntryKind) -> FsEntry {
        FsEntry { name: name.into(), kind, size: 0, mtime: 0, mode: 0o755 }
    }

    #[test]
    fn a_crumb_menu_lists_only_folders_in_pane_order_with_the_next_step_ticked() {
        let entries = [
            entry("notes.txt", EntryKind::File),
            entry("backups", EntryKind::Dir),
            entry("App", EntryKind::Dir),
            entry("current", EntryKind::Symlink { target_kind: Some(TargetKind::Dir) }),
            entry("latest.log", EntryKind::Symlink { target_kind: Some(TargetKind::File) }),
        ];
        assert_eq!(
            folder_rows(&entries, Some("backups")),
            [
                FolderRow::Folder { name: "App".into(), current: false },
                FolderRow::Folder { name: "backups".into(), current: true },
                FolderRow::Folder { name: "current".into(), current: false },
            ]
        );
    }

    #[test]
    fn a_crumb_menu_of_a_folder_without_folders_offers_nothing_to_pick() {
        assert_eq!(folder_rows(&[entry("a.txt", EntryKind::File)], None), [FolderRow::Empty]);
        assert_eq!(folder_rows(&[], Some("x")), [FolderRow::Empty]);
    }

    #[test]
    fn a_typed_path_that_names_nothing_is_quoted_back() {
        assert_eq!(cant_find("  /srv/nope "), "Can't find “/srv/nope”");
    }

    #[test]
    fn a_new_folder_takes_the_first_free_number() {
        assert_eq!(unique_folder_name("New folder", ["a", "b"], false), "New folder");
        assert_eq!(unique_folder_name("New folder", ["New folder", "New folder (2)"], false), "New folder (3)");
        // A server folder may differ from another in case only; a folder of this device may not.
        assert_eq!(unique_folder_name("New folder", ["new folder"], false), "New folder");
        assert_eq!(unique_folder_name("New folder", ["new folder", "NEW FOLDER (2)"], true), "New folder (3)");
    }

    #[test]
    fn a_filtered_foot_counts_what_shows_of_the_whole_folder() {
        assert_eq!(foot_text(2, 7, true, &["41 GB free on /".to_owned()], false), "2 of 7 items · 41 GB free on /");
        assert_eq!(foot_text(7, 7, false, &[], false), "7 items");
        assert_eq!(foot_text(1, 1, false, &[], false), "1 item");
    }

    #[test]
    fn this_devices_foot_ends_with_the_upload_hint() {
        assert_eq!(foot_text(7, 7, false, &[], true), "7 items · drag to the right to upload");
        let foot = foot_text(7, 7, false, &["1 selected (48.2 MB)".to_owned()], true);
        assert_eq!(foot, "7 items · 1 selected (48.2 MB) · drag to the right to upload");
    }
}
