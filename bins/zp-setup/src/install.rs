//! Installing (`docs/spec/update.md` §3.2): the setup asks Windows for
//! administrator rights by starting itself again; that copy unpacks the
//! package into a new directory under Program Files and runs its installer
//! from there; the first copy then offers to open ZeroPass.

use std::fs;
use std::io::{self, BufRead, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::windows::{self, Elevated};
use crate::{DECLINED, FAILED, INSTALLED, payload, tell, unpack};

/// The directory under Program Files where packages are unpacked: users can
/// read it, but only administrators can change it, as anywhere under
/// Program Files.
const WORK: &str = "ZeroPass Setup";
/// The record of a quiet installation, in that directory, kept if it fails.
const LOG: &str = "setup.log";
/// Where the installer puts ZeroPass, under Program Files.
const INSTALLATION: &str = "ZeroPass";
/// Keeps a console program from opening a window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Installs: with the rights this process has if it is an administrator's,
/// otherwise by starting a copy with administrator rights. Then, unless told
/// not to, offers to open ZeroPass.
pub(crate) fn install(quiet: bool, launch: bool) -> u8 {
    let version = {
        let raw = match unpack() {
            Ok(raw) => raw,
            Err(error) => {
                tell(quiet, &error);
                return FAILED;
            }
        };
        match payload::parse(&raw).and_then(|files| payload::version(&files).map(str::to_owned)) {
            Ok(version) => version,
            Err(error) => {
                tell(quiet, &error);
                return FAILED;
            }
        }
    };
    if windows::is_administrator() {
        // An administrator's terminal, say. ZeroPass is not opened from here:
        // it would run with these rights too.
        let code = install_here(quiet, false);
        if code == INSTALLED && !quiet {
            windows::inform(&format!(
                "ZeroPass {version} is installed.\n\nOpen ZeroPass from the Start menu."
            ));
        }
        return code;
    }
    let arguments = if quiet {
        "--elevated --quiet"
    } else {
        "--elevated"
    };
    match windows::run_elevated(arguments) {
        Ok(Elevated::Declined) => DECLINED,
        Ok(Elevated::Ended(0)) => {
            let question = format!("ZeroPass {version} is installed.\n\nOpen ZeroPass now?");
            if !quiet
                && launch
                && windows::ask(&question)
                && let Err(error) = open_zeropass()
            {
                windows::report(&format!("ZeroPass could not be opened: {error}"));
            }
            INSTALLED
        }
        // The copy with administrator rights said why, in its window or in
        // the log.
        Ok(Elevated::Ended(1)) => FAILED,
        Ok(Elevated::Ended(code)) => {
            tell(
                quiet,
                &format!(
                    "The setup stopped unexpectedly (exit code {code:#x}). ZeroPass may not be installed."
                ),
            );
            FAILED
        }
        Err(error) => {
            tell(
                quiet,
                &format!("The setup could not start with administrator rights: {error}"),
            );
            FAILED
        }
    }
}

/// Opens the installed desktop application, with this process's rights.
fn open_zeropass() -> io::Result<()> {
    let installation = windows::program_files()?.join(INSTALLATION);
    Command::new(installation.join("zeropass.exe"))
        .current_dir(&installation)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Where the installation's output goes.
enum Output {
    /// The console window of this process.
    Console,
    /// The log, if it could be created.
    Log(Option<fs::File>),
}

impl Output {
    fn line(&mut self, text: &str) {
        match self {
            Output::Console => {
                let _ = writeln!(io::stdout(), "{text}");
            }
            Output::Log(Some(log)) => {
                let _ = writeln!(log, "{text}");
            }
            Output::Log(None) => {}
        }
    }
}

/// Installs with this process's rights, which must be an administrator's.
/// `started_by_setup` is set in the copy that the setup started: it lets the
/// setup bring its question to the front when this ends.
pub(crate) fn install_here(quiet: bool, started_by_setup: bool) -> u8 {
    let console = !quiet && windows::open_console();
    let mut output = if console {
        Output::Console
    } else {
        Output::Log(None)
    };
    let work = match windows::program_files() {
        Ok(path) => path.join(WORK),
        Err(error) => {
            return failed(
                &mut output,
                console,
                quiet,
                &format!("cannot find Program Files: {error}"),
            );
        }
    };
    if let Err(error) = fs::create_dir_all(&work) {
        return failed(
            &mut output,
            console,
            quiet,
            &format!("cannot create {}: {error}", work.display()),
        );
    }
    let log = work.join(LOG);
    if quiet {
        output = Output::Log(fs::File::create(&log).ok());
    }
    match install_from(&work, &mut output) {
        Ok(()) => {
            output.line("ZeroPass is installed.");
            // Closes the log before it is removed.
            drop(output);
            if quiet {
                let _ = fs::remove_file(&log);
            }
            // Only if nothing else is left in it.
            let _ = fs::remove_dir(&work);
            if started_by_setup {
                windows::hand_over_the_foreground();
            }
            INSTALLED
        }
        Err(error) => failed(&mut output, console, quiet, &error),
    }
}

/// Reports a failure: in the console window, waiting for the user to read
/// it, or else in a message box (unless the setup is quiet); and in the log.
fn failed(output: &mut Output, console: bool, quiet: bool, error: &str) -> u8 {
    let text = format!("ZeroPass was not installed: {error}");
    output.line(&text);
    if console {
        output.line("Press Enter to close this window.");
        let _ = io::stdin().lock().read_line(&mut String::new());
    } else if !quiet {
        windows::report(&text);
    }
    FAILED
}

fn install_from(work: &Path, output: &mut Output) -> Result<(), String> {
    let raw = unpack()?;
    let files = payload::parse(&raw)?;
    let version = payload::version(&files)?;
    output.line(&format!("Installing ZeroPass {version}."));
    // A directory of this run's own; one that is there already is not used.
    let dir = work.join(random_name());
    fs::create_dir(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let installed = payload::extract(&files, &dir)
        .map_err(|e| format!("cannot unpack the package into {}: {e}", dir.display()))
        .and_then(|()| run_installer(&dir, output));
    if let Err(error) = fs::remove_dir_all(&dir) {
        output.line(&format!(
            "warning: cannot remove {}: {error}",
            dir.display()
        ));
    }
    installed
}

/// Runs the package's installer with Windows PowerShell, from where Windows
/// keeps it, and with its own modules only.
fn run_installer(dir: &Path, output: &mut Output) -> Result<(), String> {
    let windows_powershell = windows::system_directory()
        .map_err(|e| format!("cannot find the system directory: {e}"))?
        .join(r"WindowsPowerShell\v1.0");
    let powershell = windows_powershell.join("powershell.exe");
    let mut command = Command::new(&powershell);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(dir.join(payload::INSTALLER))
        .current_dir(dir)
        // Not the module path of the program that started the setup: that of
        // PowerShell 7 leads Windows PowerShell to PowerShell 7's own modules,
        // which it cannot load; and an installer that runs as administrator
        // has no use for the modules in the user's documents.
        .env("PSModulePath", windows_powershell.join("Modules"))
        .stdin(Stdio::null());
    match output {
        // The console window's own output.
        Output::Console => {}
        Output::Log(log) => {
            let (stdout, stderr) = match log.as_ref().map(|log| (log.try_clone(), log.try_clone()))
            {
                Some((Ok(stdout), Ok(stderr))) => (Stdio::from(stdout), Stdio::from(stderr)),
                _ => (Stdio::null(), Stdio::null()),
            };
            command
                .stdout(stdout)
                .stderr(stderr)
                .creation_flags(CREATE_NO_WINDOW);
        }
    }
    let status = command
        .status()
        .map_err(|e| format!("cannot run {}: {e}", powershell.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the installer stopped ({status})"))
    }
}

/// A name that no other run uses: 64 bits from the system's random source.
fn random_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    format!("{:016x}", hasher.finish())
}
