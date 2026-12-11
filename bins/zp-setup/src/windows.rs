//! The Win32 calls of the setup: whether it has administrator rights,
//! starting itself again with them, message boxes, its console window, and
//! the places that Windows names.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Console::{AllocConsole, SetConsoleTitleW};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, IsUserAnAdmin, KF_FLAG_DEFAULT, SEE_MASK_FLAG_NO_UI,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION,
    MB_OK, MB_SETFOREGROUND, MB_YESNO, MESSAGEBOX_RESULT, MESSAGEBOX_STYLE, MessageBoxW,
    SW_SHOWNORMAL,
};
use windows::core::{HSTRING, PCWSTR};

/// The title of the setup's message boxes and console window.
const TITLE: &str = "ZeroPass setup";

/// Whether this process has administrator rights (the Administrators group
/// is enabled in its token: an elevated process, or one of an administrator
/// without User Account Control).
pub(crate) fn is_administrator() -> bool {
    // SAFETY: takes no arguments; reads this process's token.
    unsafe { IsUserAnAdmin() }.as_bool()
}

/// How a copy of the setup started with administrator rights ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Elevated {
    /// It ran, and ended with this exit code.
    Ended(u32),
    /// The user did not give the rights.
    Declined,
}

/// Starts this program again with administrator rights (Windows asks the
/// user), with these arguments, and waits for it to end.
pub(crate) fn run_elevated(arguments: &str) -> io::Result<Elevated> {
    let program = HSTRING::from(std::env::current_exe()?.as_path());
    let parameters = HSTRING::from(arguments);
    let verb = HSTRING::from("runas");
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(u32::MAX),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(program.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: `info` is a SHELLEXECUTEINFOW of the right size whose strings
    // outlive the call.
    if let Err(error) = unsafe { ShellExecuteExW(&mut info) } {
        if error.code() == ERROR_CANCELLED.to_hresult() {
            return Ok(Elevated::Declined);
        }
        return Err(error.into());
    }
    let process = info.hProcess;
    if process.is_invalid() {
        return Err(io::Error::other("Windows started no process"));
    }
    let mut code = 0u32;
    // SAFETY: `process` is the handle that ShellExecuteExW opened for this
    // process (SEE_MASK_NOCLOSEPROCESS); it is closed once, here.
    let ended = unsafe {
        WaitForSingleObject(process, INFINITE);
        let ended = GetExitCodeProcess(process, &mut code);
        let _ = CloseHandle(process);
        ended
    };
    ended?;
    Ok(Elevated::Ended(code))
}

/// `%ProgramFiles%`, as Windows names it (not as the environment says).
pub(crate) fn program_files() -> io::Result<PathBuf> {
    // SAFETY: the folder's identifier is a constant; no token (this user).
    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None) }?;
    // SAFETY: on success, `path` is a NUL-terminated string that the call
    // allocated; it is copied, then freed once.
    let copy = unsafe {
        let copy = OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.0 as *const _));
        copy
    };
    Ok(PathBuf::from(copy))
}

/// `%SystemRoot%\System32`, as Windows names it.
pub(crate) fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the buffer is valid for its length, which the call is given.
    let length = usize::try_from(unsafe { GetSystemDirectoryW(Some(&mut buffer)) }).unwrap_or(0);
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
}

/// Gives this process a console window of its own, with the setup's title.
/// Its standard input and output are then that window.
pub(crate) fn open_console() -> bool {
    // SAFETY: no arguments; fails if the process has a console already.
    if unsafe { AllocConsole() }.is_err() {
        return false;
    }
    // SAFETY: the title is a valid string for the call.
    let _ = unsafe { SetConsoleTitleW(&HSTRING::from(TITLE)) };
    true
}

/// Lets the setup that started this copy bring its message to the front,
/// which this copy's window holds.
pub(crate) fn hand_over_the_foreground() {
    // SAFETY: no pointers; fails harmlessly if this process may not.
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
}

fn message_box(text: &str, style: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    // SAFETY: both strings are valid for the call; no owner window.
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            &HSTRING::from(TITLE),
            style | MB_SETFOREGROUND,
        )
    }
}

/// Tells the user something.
pub(crate) fn inform(text: &str) {
    message_box(text, MB_OK | MB_ICONINFORMATION);
}

/// Tells the user what went wrong.
pub(crate) fn report(text: &str) {
    message_box(text, MB_OK | MB_ICONERROR);
}

/// Asks the user a question; true if they answer yes.
pub(crate) fn ask(text: &str) -> bool {
    message_box(text, MB_YESNO | MB_ICONQUESTION) == IDYES
}
