//! The program server files are edited with, when it is not the system's choice: which one this device uses by default,
//! whether it is still there, and starting it.
//!
//! The default is kept in a file of its own next to the settings and not in them: the settings travel to the user's
//! other devices, where the program may be missing or somewhere else.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use altor_shell_core::settings;

fn store() -> Option<PathBuf> {
    settings::default_path().map(|p| p.with_file_name("file-editor.txt"))
}

/// This device's default editor; `None` leaves it to the system.
pub fn saved() -> Option<PathBuf> {
    read(&store()?)
}

/// Makes `program` this device's default editor, or leaves it to the system again with `None`.
pub fn save(program: Option<&Path>) -> io::Result<()> {
    let store = store().ok_or_else(|| io::Error::other("this device has no settings folder"))?;
    write(&store, program)
}

fn read(store: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(store).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

fn write(store: &Path, program: Option<&Path>) -> io::Result<()> {
    let Some(program) = program else {
        return match std::fs::remove_file(store) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    };
    let text = program.to_str().ok_or_else(|| io::Error::other("the program's path is not valid text"))?;
    if let Some(dir) = store.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(store, text)
}

/// The program a typed or pasted path names (quotes around it, as Explorer copies them, are dropped), or why it cannot
/// be used.
pub fn check(typed: &str) -> Result<PathBuf, String> {
    let typed = typed.trim().trim_matches('"').trim();
    if typed.is_empty() {
        return Err("Choose a program first.".to_owned());
    }
    let program = PathBuf::from(typed);
    if !program.is_absolute() {
        return Err("Type the whole path of the program, or use Browse.".to_owned());
    }
    if program.is_file() || is_app_bundle(&program) {
        Ok(program)
    } else {
        Err(format!("There is no program at {typed}."))
    }
}

/// A macOS application, which is a folder.
fn is_app_bundle(program: &Path) -> bool {
    cfg!(target_os = "macos") && program.is_dir() && program.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

/// What the dialog offers before a program was ever picked.
pub fn suggested() -> String {
    std::env::var_os("SystemRoot")
        .filter(|_| cfg!(windows))
        .map(|root| Path::new(&root).join("System32").join("notepad.exe"))
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Asks for a program with the system's file dialog.
pub fn browse() -> Option<PathBuf> {
    let dialog = rfd::FileDialog::new().set_title("Choose a program");
    let dialog = if cfg!(windows) {
        dialog.add_filter("Programs", &["exe", "com", "bat", "cmd"]).add_filter("All files", &["*"])
    } else if cfg!(target_os = "macos") {
        dialog.set_directory("/Applications")
    } else {
        dialog
    };
    dialog.pick_file()
}

/// Opens `file` with `program`, or with the system's choice. The path is handed over as one argument, never through a
/// shell: a server chose the file's name.
pub fn launch(program: Option<&Path>, file: &Path) -> Result<(), String> {
    let Some(program) = program else { return crate::open_with_default_app(file) };
    let mut command = if is_app_bundle(program) {
        let mut open = Command::new("open");
        open.arg("-a").arg(program);
        open
    } else {
        Command::new(program)
    };
    command.arg(file).spawn().map(drop).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of this test's own, removed when it ends.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("altor-files-editor-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_default_editor_is_kept_until_it_is_left_to_the_system_again() {
        let dir = Dir::new("default");
        let store = dir.0.join("new").join("file-editor.txt");
        assert_eq!(read(&store), None, "the system's choice until one is picked");
        let program = dir.0.join("Trình soạn thảo").join("code.exe");
        write(&store, Some(&program)).unwrap();
        assert_eq!(read(&store), Some(program));
        write(&store, None).unwrap();
        assert_eq!(read(&store), None);
        write(&store, None).unwrap();
    }

    #[test]
    fn only_a_program_that_is_there_can_be_picked() {
        let dir = Dir::new("check");
        let program = dir.0.join("my editor.exe");
        std::fs::write(&program, b"").unwrap();
        let path = program.to_str().unwrap();
        assert_eq!(check(path), Ok(program.clone()));
        assert_eq!(check(&format!(" \"{path}\" ")), Ok(program.clone()), "as Explorer's Copy as path gives it");
        assert!(check("  ").is_err());
        assert!(check("notepad.exe").is_err(), "a bare name could be found anywhere");
        assert!(check(dir.0.to_str().unwrap()).is_err(), "a folder");
        std::fs::remove_file(&program).unwrap();
        assert!(check(path).is_err(), "uninstalled since");
    }
}
