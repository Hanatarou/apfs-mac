//! If the program stops on a fault, the log of the run says what and where.
use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_POINTERS, SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW,
};

/// Writes the fault to the log of this run (module and offset only: no
/// names).
fn record(text: &str) {
    rawfscore::applog::error(&format!("fault: {text}"));
}

/// The module that holds `address`, and the offset inside it.
unsafe fn place(address: usize) -> String {
    let mut module = std::ptr::null_mut();
    // FROM_ADDRESS | UNCHANGED_REFCOUNT
    if GetModuleHandleExW(0x4 | 0x2, address as *const u16, &mut module) == 0 {
        let base = GetModuleHandleW(std::ptr::null()) as usize;
        return format!("0x{address:X} (program at 0x{base:X})");
    }
    let mut name = [0u16; 260];
    let n = GetModuleFileNameW(module, name.as_mut_ptr(), name.len() as u32) as usize;
    let name = String::from_utf16_lossy(&name[..n.min(name.len())]);
    format!("{name}+0x{:X}", address - module as usize)
}

unsafe extern "system" fn fault(info: *const EXCEPTION_POINTERS) -> i32 {
    if let Some(found) = info.as_ref().and_then(|i| i.ExceptionRecord.as_ref()) {
        record(&format!(
            "exception 0x{:08X} at {}",
            found.ExceptionCode as u32,
            place(found.ExceptionAddress as usize)
        ));
    }
    0 // EXCEPTION_CONTINUE_SEARCH: Windows ends the program as usual
}

pub fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        record(&info.to_string());
        default(info);
    }));
    unsafe { SetUnhandledExceptionFilter(Some(fault)) };
}
