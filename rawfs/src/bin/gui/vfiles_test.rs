//! The data object driven the way a drop target drives it, directly and
//! through COM marshaling from another apartment.
use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use windows_sys::Win32::System::Com::Marshal::CoMarshalInterThreadInterfaceInStream;
use windows_sys::Win32::System::Com::StructuredStorage::CoGetInterfaceAndReleaseStream;
use windows_sys::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, PeekMessageW, TranslateMessage,
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn OleInitialize(reserved: *mut c_void) -> i32;
    fn ReleaseStgMedium(medium: *mut Medium);
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalSize(mem: *mut c_void) -> usize;
}

const DATA: &[u8] = &[7; 700_000];

struct Fake(Arc<AtomicIsize>);

impl Host for Fake {
    fn list(&mut self) -> Option<Vec<DragItem>> {
        let item = |name: &str, is_dir, size| DragItem {
            name: name.into(),
            src: name.into(),
            is_dir,
            size,
        };
        Some(vec![
            item("roms", true, 0),
            item("roms\\a.bin", false, DATA.len() as u64),
        ])
    }
    fn read(&mut self, _: &DragItem, offset: u64, buf: &mut [u8]) -> Option<usize> {
        let rest = &DATA[(offset as usize).min(DATA.len())..];
        let n = rest.len().min(buf.len()).min(4096);
        buf[..n].copy_from_slice(&rest[..n]);
        Some(n)
    }
    fn copying(&mut self, on: bool) {
        self.0.fetch_add(if on { 1 } else { -1 }, SeqCst);
    }
}

fn ask(which: usize, index: i32) -> FormatEtc {
    FormatEtc {
        format: formats()[which],
        device: null_mut(),
        aspect: 1,
        index,
        tymed: if which == 1 {
            TYMED_ISTREAM
        } else {
            TYMED_HGLOBAL
        },
    }
}

unsafe fn vt<'a, T>(p: *mut c_void) -> &'a T {
    &**p.cast::<*const T>()
}

/// Everything a drop target does with the object.
unsafe fn consume(data: *mut c_void) {
    let v: &DataVtbl = vt(data);
    let mut m: Medium = core::mem::zeroed();
    assert_eq!((v.query_get_data)(data, &ask(0, -1)), S_OK);
    assert_eq!((v.get_data)(data, &ask(0, -1), &mut m), S_OK);
    assert!(GlobalSize(m.handle) >= 4 + 2 * 592);
    let p = GlobalLock(m.handle).cast::<u8>();
    assert_eq!(p.cast::<u32>().read_unaligned(), 2);
    let second = p.add(4 + 592).cast::<FileDescriptor>().read_unaligned();
    assert_eq!(second.size_low as usize, DATA.len());
    assert_eq!(&second.name[..5], &crate::util::w("roms\\")[..5]);
    GlobalUnlock(m.handle);
    ReleaseStgMedium(&mut m);

    let mut e: *mut c_void = null_mut();
    assert_eq!((v.enum_formats)(data, 1, &mut e), S_OK);
    assert!(!e.is_null());

    let mut m: Medium = core::mem::zeroed();
    assert_eq!((v.get_data)(data, &ask(1, 1), &mut m), S_OK);
    assert_eq!(m.tymed, TYMED_ISTREAM);
    let stream = m.handle;
    let s: &StreamVtbl = vt(stream);
    let mut stat: StatStg = core::mem::zeroed();
    assert_eq!((s.stat)(stream, &mut stat, 1), S_OK);
    assert_eq!(stat.size as usize, DATA.len());
    let mut all = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let mut n = 0u32;
        let r = (s.read)(stream, buf.as_mut_ptr(), buf.len() as u32, &mut n);
        assert!(r == S_OK || r == S_FALSE, "read {r:x}");
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n as usize]);
    }
    assert_eq!(all, DATA);
    let mut at = 0u64;
    assert_eq!((s.seek)(stream, -10, 2, &mut at), S_OK);
    assert_eq!(at as usize, DATA.len() - 10);
    ReleaseStgMedium(&mut m);
}

unsafe fn asynchronous(data: *mut c_void) {
    let v: &DataVtbl = vt(data);
    let mut a: *mut c_void = null_mut();
    assert_eq!((v.query)(data, &IID_ASYNC, &mut a), S_OK);
    let av: &AsyncVtbl = vt(a);
    let mut mode = 0;
    assert_eq!((av.get_async)(a, &mut mode), S_OK);
    assert_eq!(mode, 1);
    assert_eq!((av.start)(a, null_mut()), S_OK);
    assert_eq!((av.end)(a, S_OK, null_mut(), 1), S_OK);
    (av.release)(a);
}

#[test]
fn data_object_serves_a_drop() {
    // SAFETY: COM used as documented; every interface is released.
    unsafe {
        OleInitialize(null_mut());
        let copies = Arc::new(AtomicIsize::new(0));
        let data = data_object(Box::new(Fake(copies.clone())));
        consume(data);
        asynchronous(data);
        assert_eq!(copies.load(SeqCst), 0);
        let v: &DataVtbl = vt(data);
        assert_eq!((v.release)(data), 0);
    }
}

/// As Explorer does: from another apartment, through the system's proxies,
/// while the owner of the object pumps messages.
#[test]
fn data_object_works_through_marshaling() {
    // SAFETY: as above.
    unsafe {
        OleInitialize(null_mut());
        let data = data_object(Box::new(Fake(Arc::new(AtomicIsize::new(0)))));
        let mut carrier: *mut c_void = null_mut();
        assert_eq!(
            CoMarshalInterThreadInterfaceInStream(
                &IID_IDATAOBJECT,
                data,
                &mut carrier as *mut _ as _
            ),
            S_OK
        );
        let carrier = carrier as usize;
        let finished = Arc::new(AtomicIsize::new(0));
        let told = finished.clone();
        let other = std::thread::spawn(move || {
            CoInitializeEx(core::ptr::null(), COINIT_MULTITHREADED as u32);
            let mut proxy: *mut c_void = null_mut();
            assert_eq!(
                CoGetInterfaceAndReleaseStream(carrier as _, &IID_IDATAOBJECT, &mut proxy),
                S_OK
            );
            consume(proxy);
            asynchronous(proxy);
            let v: &DataVtbl = vt(proxy);
            (v.release)(proxy);
            // Leaving the apartment may still call back: the owner keeps
            // pumping until this is over.
            CoUninitialize();
            told.store(1, SeqCst);
        });
        while finished.load(SeqCst) == 0 && !other.is_finished() {
            let mut msg: MSG = core::mem::zeroed();
            while PeekMessageW(&mut msg, null_mut(), 0, 0, 1) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        other.join().unwrap();
        let v: &DataVtbl = vt(data);
        (v.release)(data);
    }
}

/// The target must not be asked to show its own progress: the program does.
#[test]
fn descriptors_do_not_ask_for_the_targets_progress() {
    let items = vec![DragItem {
        name: "a.bin".into(),
        src: "/a.bin".into(),
        is_dir: false,
        size: 5,
    }];
    let bytes = descriptors(&items);
    let flags = u32::from_le_bytes(bytes[4..8].try_into().expect("flags"));
    assert_eq!(flags & 0x4000, 0, "FD_PROGRESSUI is set");
    assert_ne!(flags & 0x40, 0, "FD_FILESIZE is missing");
}
