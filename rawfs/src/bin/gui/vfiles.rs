//! The data object of a drag out of the window: "virtual files". The drop
//! target gets the list of names first (FileGroupDescriptorW) and then reads
//! each file through a stream (FileContents), straight from the volume to the
//! destination. All calls arrive on the thread that started the drag (a
//! single-threaded apartment), so plain reference counting is enough.
use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::ptr::null_mut;
use rawfscore::app::DragItem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use windows_sys::Win32::System::Com::CoTaskMemAlloc;
use windows_sys::core::{GUID, HRESULT};

/// What the object takes from the program.
pub trait Host {
    /// Everything being dragged, folders before their content.
    fn list(&mut self) -> Option<Vec<DragItem>>;
    /// Reads part of one file (0 = end).
    fn read(&mut self, item: &DragItem, offset: u64, buf: &mut [u8]) -> Option<usize>;
    /// The target started or finished copying on its own time.
    fn copying(&mut self, on: bool);
    /// A line for the diagnostic log.
    fn note(&mut self, _text: &str) {}
    /// The user stopped the copy: reads are refused on purpose.
    fn cancelled(&self) -> bool {
        false
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(mem: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(mem: *mut c_void) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHCreateStdEnumFmtEtc(count: u32, formats: *const FormatEtc, out: *mut *mut c_void) -> i32;
}

const S_OK: HRESULT = 0;
const S_FALSE: HRESULT = 1;
const E_NOTIMPL: HRESULT = 0x8000_4001_u32 as i32;
const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
const E_FAIL: HRESULT = 0x8000_4005_u32 as i32;
const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;
const DV_E_FORMATETC: HRESULT = 0x8004_0064_u32 as i32;
const OLE_E_ADVISENOTSUPPORTED: HRESULT = 0x8004_0003_u32 as i32;
const STG_E_INVALIDFUNCTION: HRESULT = 0x8003_0001_u32 as i32;
const STG_E_ACCESSDENIED: HRESULT = 0x8003_0005_u32 as i32;
const STG_E_READFAULT: HRESULT = 0x8003_001E_u32 as i32;
/// HRESULT_FROM_WIN32(ERROR_CANCELLED): the shell takes it as "the user
/// stopped", with no error box.
const E_CANCELLED: HRESULT = 0x8007_04C7_u32 as i32;

const TYMED_HGLOBAL: u32 = 1;
const TYMED_ISTREAM: u32 = 4;

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_C000_000000000046);
const IID_IDATAOBJECT: GUID = GUID::from_u128(0x0000010E_0000_0000_C000_000000000046);
const IID_ASYNC: GUID = GUID::from_u128(0x3D8B0590_F691_11D2_8EA9_006097DF5BD4);
const IID_ISEQUENTIALSTREAM: GUID = GUID::from_u128(0x0C733A30_2A1C_11CE_ADE5_00AA0044773D);
const IID_ISTREAM: GUID = GUID::from_u128(0x0000000C_0000_0000_C000_000000000046);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FormatEtc {
    pub format: u16,
    pub device: *mut c_void,
    pub aspect: u32,
    pub index: i32,
    pub tymed: u32,
}

#[repr(C)]
pub struct Medium {
    pub tymed: u32,
    pub handle: *mut c_void,
    pub release: *mut c_void,
}

/// FILEDESCRIPTORW.
#[repr(C)]
pub struct FileDescriptor {
    pub flags: u32,
    pub clsid: [u32; 4],
    pub sizel: [i32; 2],
    pub pointl: [i32; 2],
    pub attributes: u32,
    pub times: [u32; 6],
    pub size_high: u32,
    pub size_low: u32,
    pub name: [u16; 260],
}

#[repr(C)]
pub struct StatStg {
    pub name: *mut u16,
    pub kind: u32,
    pub size: u64,
    pub times: [u32; 6],
    pub mode: u32,
    pub locks: u32,
    pub clsid: [u32; 4],
    pub state: u32,
    pub reserved: u32,
}

/// The registered clipboard formats: descriptor, contents, preferred effect.
pub fn formats() -> [u16; 3] {
    [
        "FileGroupDescriptorW",
        "FileContents",
        "Preferred DropEffect",
    ]
    .map(|n| {
        let wide = crate::util::w(n);
        // SAFETY: a NUL-terminated name.
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) as u16 }
    })
}

struct Shared {
    host: RefCell<Box<dyn Host>>,
    items: RefCell<Option<Rc<Vec<DragItem>>>>,
    /// FILEGROUPDESCRIPTORW of the items, built once: some targets ask for
    /// it once per item.
    group: RefCell<Option<Rc<Vec<u8>>>>,
}

impl Shared {
    fn group(&self) -> Option<Rc<Vec<u8>>> {
        if let Some(bytes) = self.group.borrow().as_ref() {
            return Some(bytes.clone());
        }
        let items = self.items()?;
        if items.is_empty() {
            return None;
        }
        let bytes = Rc::new(descriptors(&items));
        *self.group.borrow_mut() = Some(bytes.clone());
        Some(bytes)
    }

    fn items(&self) -> Option<Rc<Vec<DragItem>>> {
        if let Some(items) = self.items.borrow().as_ref() {
            return Some(items.clone());
        }
        let items = Rc::new(self.host.try_borrow_mut().ok()?.list()?);
        *self.items.borrow_mut() = Some(items.clone());
        Some(items)
    }
}

/// A panic must not unwind into the caller of a COM method.
fn guard(f: impl FnOnce() -> HRESULT) -> HRESULT {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(E_FAIL)
}

fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

// ---- IDataObject + IDataObjectAsyncCapability -------------------------------

#[repr(C)]
pub struct DataVtbl {
    pub query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    pub release: unsafe extern "system" fn(*mut c_void) -> u32,
    pub get_data: unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut Medium) -> HRESULT,
    pub get_data_here:
        unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut Medium) -> HRESULT,
    pub query_get_data: unsafe extern "system" fn(*mut c_void, *const FormatEtc) -> HRESULT,
    pub canonical:
        unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut FormatEtc) -> HRESULT,
    pub set_data:
        unsafe extern "system" fn(*mut c_void, *const FormatEtc, *mut Medium, i32) -> HRESULT,
    pub enum_formats: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
    pub advise: unsafe extern "system" fn(
        *mut c_void,
        *const FormatEtc,
        u32,
        *mut c_void,
        *mut u32,
    ) -> HRESULT,
    pub unadvise: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    pub enum_advise: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
pub struct AsyncVtbl {
    pub query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    pub release: unsafe extern "system" fn(*mut c_void) -> u32,
    pub set_async: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    pub get_async: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    pub start: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    pub in_operation: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    pub end: unsafe extern "system" fn(*mut c_void, HRESULT, *mut c_void, u32) -> HRESULT,
}

#[repr(C)]
struct DataObject {
    data: &'static DataVtbl,
    /// The second interface: its pointer is the address of this field.
    asynch: &'static AsyncVtbl,
    refs: Cell<u32>,
    mode: Cell<bool>,
    running: Cell<bool>,
    formats: [u16; 3],
    shared: Rc<Shared>,
}

static DATA_VTBL: DataVtbl = DataVtbl {
    query: data_query,
    add_ref: data_add_ref,
    release: data_release,
    get_data,
    get_data_here,
    query_get_data,
    canonical,
    set_data,
    enum_formats,
    advise,
    unadvise,
    enum_advise,
};

static ASYNC_VTBL: AsyncVtbl = AsyncVtbl {
    query: async_query,
    add_ref: async_add_ref,
    release: async_release,
    set_async,
    get_async,
    start,
    in_operation,
    end,
};

/// A new data object (an `IDataObject*` holding one reference).
pub fn data_object(host: Box<dyn Host>) -> *mut c_void {
    Box::into_raw(Box::new(DataObject {
        data: &DATA_VTBL,
        asynch: &ASYNC_VTBL,
        refs: Cell::new(1),
        mode: Cell::new(true),
        running: Cell::new(false),
        formats: formats(),
        shared: Rc::new(Shared {
            host: RefCell::new(host),
            items: RefCell::new(None),
            group: RefCell::new(None),
        }),
    }))
    .cast()
}

unsafe fn obj<'a>(this: *mut c_void) -> &'a DataObject {
    &*this.cast::<DataObject>()
}

/// From the pointer of the second interface back to the object.
unsafe fn outer(this: *mut c_void) -> *mut c_void {
    this.cast::<*const c_void>().sub(1).cast()
}

unsafe extern "system" fn data_query(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let iid = &*iid;
    *out = if same(iid, &IID_IUNKNOWN) || same(iid, &IID_IDATAOBJECT) {
        this
    } else if same(iid, &IID_ASYNC) {
        this.cast::<*const c_void>().add(1).cast()
    } else {
        *out = null_mut();
        return E_NOINTERFACE;
    };
    data_add_ref(this);
    S_OK
}

unsafe extern "system" fn data_add_ref(this: *mut c_void) -> u32 {
    let o = obj(this);
    o.refs.set(o.refs.get() + 1);
    o.refs.get()
}

unsafe extern "system" fn data_release(this: *mut c_void) -> u32 {
    let o = obj(this);
    let left = o.refs.get() - 1;
    o.refs.set(left);
    if left == 0 {
        // A target that never said it finished.
        if o.running.replace(false) {
            if let Ok(mut h) = o.shared.host.try_borrow_mut() {
                h.copying(false);
            }
        }
        drop(Box::from_raw(this.cast::<DataObject>()));
    }
    left
}

/// Which of our formats is asked for: 0 descriptor, 1 contents, 2 effect.
fn wanted(o: &DataObject, f: &FormatEtc) -> Option<usize> {
    let which = o.formats.iter().position(|&x| x == f.format)?;
    let tymed = if which == 1 {
        TYMED_ISTREAM
    } else {
        TYMED_HGLOBAL
    };
    (f.tymed & tymed != 0 && f.aspect == 1).then_some(which)
}

/// A movable global block holding `bytes`.
unsafe fn global(bytes: &[u8]) -> *mut c_void {
    let mem = GlobalAlloc(0x2 /* GMEM_MOVEABLE */, bytes.len());
    if mem.is_null() {
        return mem;
    }
    let to = GlobalLock(mem).cast::<u8>();
    if !to.is_null() {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len());
        GlobalUnlock(mem);
    }
    mem
}

/// FILEGROUPDESCRIPTORW: the count, then one descriptor per item.
fn descriptors(items: &[DragItem]) -> Vec<u8> {
    let each = size_of::<FileDescriptor>();
    let mut out = Vec::with_capacity(4 + items.len() * each);
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for it in items {
        let mut d = FileDescriptor {
            // FD_ATTRIBUTES | FD_UNICODE, FD_FILESIZE. Without FD_PROGRESSUI
            // the program shows the progress, not the target.
            flags: 0x8000_0004 | if it.is_dir { 0 } else { 0x40 },
            clsid: [0; 4],
            sizel: [0; 2],
            pointl: [0; 2],
            attributes: if it.is_dir { 0x10 } else { 0x80 },
            times: [0; 6],
            size_high: (it.size >> 32) as u32,
            size_low: it.size as u32,
            name: [0; 260],
        };
        for (to, c) in d.name.iter_mut().take(259).zip(it.name.encode_utf16()) {
            *to = c;
        }
        // SAFETY: a repr(C) structure of integers without padding.
        let bytes =
            unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&d).cast::<u8>(), each) };
        out.extend_from_slice(bytes);
    }
    out
}

unsafe extern "system" fn get_data(
    this: *mut c_void,
    format: *const FormatEtc,
    medium: *mut Medium,
) -> HRESULT {
    if format.is_null() || medium.is_null() {
        return E_POINTER;
    }
    guard(|| {
        let o = obj(this);
        let f = &*format;
        let Some(which) = wanted(o, f) else {
            return DV_E_FORMATETC;
        };
        if which != 1 || f.index <= 0 {
            note(o, &format!("GetData(format {which}, index {})", f.index));
        }
        let (tymed, handle) = match which {
            0 => match o.shared.group() {
                Some(bytes) => (TYMED_HGLOBAL, global(&bytes)),
                None => return E_FAIL,
            },
            1 => {
                let Some(items) = o.shared.items() else {
                    return E_FAIL;
                };
                let index = f.index.max(0) as usize;
                if items.get(index).is_none_or(|it| it.is_dir) {
                    return DV_E_FORMATETC;
                }
                (TYMED_ISTREAM, stream(o.shared.clone(), items, index, 0))
            }
            _ => (TYMED_HGLOBAL, global(&1u32.to_le_bytes())), // copy
        };
        if handle.is_null() {
            return E_OUTOFMEMORY;
        }
        medium.write(Medium {
            tymed,
            handle,
            release: null_mut(),
        });
        S_OK
    })
}

unsafe extern "system" fn get_data_here(
    _: *mut c_void,
    _: *const FormatEtc,
    _: *mut Medium,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn query_get_data(this: *mut c_void, format: *const FormatEtc) -> HRESULT {
    if format.is_null() {
        return E_POINTER;
    }
    match wanted(obj(this), &*format) {
        Some(_) => S_OK,
        None => DV_E_FORMATETC,
    }
}

unsafe extern "system" fn canonical(
    _: *mut c_void,
    _: *const FormatEtc,
    out: *mut FormatEtc,
) -> HRESULT {
    if !out.is_null() {
        (*out).device = null_mut();
    }
    E_NOTIMPL
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn ReleaseStgMedium(medium: *mut Medium);
}

/// The target reports what it did ("Performed DropEffect", "Paste
/// Succeeded", "Logical Performed DropEffect"): taken and noted, nothing
/// else is stored in the object.
unsafe extern "system" fn set_data(
    this: *mut c_void,
    format: *const FormatEtc,
    medium: *mut Medium,
    release: i32,
) -> HRESULT {
    if format.is_null() || medium.is_null() {
        return E_POINTER;
    }
    guard(|| {
        let f = &*format;
        let known = [
            "Performed DropEffect",
            "Paste Succeeded",
            "Logical Performed DropEffect",
        ]
        .iter()
        .position(|n| {
            let wide = crate::util::w(n);
            // SAFETY: a NUL-terminated name.
            unsafe { RegisterClipboardFormatW(wide.as_ptr()) as u16 == f.format }
        });
        let m = &*medium;
        let Some(which) = known.filter(|_| m.tymed == TYMED_HGLOBAL && !m.handle.is_null()) else {
            return E_NOTIMPL;
        };
        let mut effect = 0u32;
        let at = GlobalLock(m.handle).cast::<u8>();
        if !at.is_null() {
            effect = at.cast::<u32>().read_unaligned();
            GlobalUnlock(m.handle);
        }
        let kinds = ["performed", "paste succeeded", "logical performed"];
        note(obj(this), &format!("SetData({}: effect {effect})", kinds[which]));
        // The data object owns the medium now.
        if release != 0 {
            ReleaseStgMedium(medium);
        }
        S_OK
    })
}

unsafe extern "system" fn enum_formats(
    this: *mut c_void,
    direction: u32,
    out: *mut *mut c_void,
) -> HRESULT {
    if direction != 1
    /* DATADIR_GET */
    {
        return E_NOTIMPL;
    }
    let o = obj(this);
    let list: [FormatEtc; 3] = core::array::from_fn(|i| FormatEtc {
        format: o.formats[i],
        device: null_mut(),
        aspect: 1,
        index: -1,
        tymed: if i == 1 { TYMED_ISTREAM } else { TYMED_HGLOBAL },
    });
    SHCreateStdEnumFmtEtc(list.len() as u32, list.as_ptr(), out)
}

unsafe extern "system" fn advise(
    _: *mut c_void,
    _: *const FormatEtc,
    _: u32,
    _: *mut c_void,
    _: *mut u32,
) -> HRESULT {
    OLE_E_ADVISENOTSUPPORTED
}

unsafe extern "system" fn unadvise(_: *mut c_void, _: u32) -> HRESULT {
    OLE_E_ADVISENOTSUPPORTED
}

unsafe extern "system" fn enum_advise(_: *mut c_void, _: *mut *mut c_void) -> HRESULT {
    OLE_E_ADVISENOTSUPPORTED
}

unsafe extern "system" fn async_query(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    data_query(outer(this), iid, out)
}

unsafe extern "system" fn async_add_ref(this: *mut c_void) -> u32 {
    data_add_ref(outer(this))
}

unsafe extern "system" fn async_release(this: *mut c_void) -> u32 {
    data_release(outer(this))
}

unsafe extern "system" fn set_async(this: *mut c_void, on: i32) -> HRESULT {
    note(obj(outer(this)), &format!("SetAsyncMode({on})"));
    obj(outer(this)).mode.set(on != 0);
    S_OK
}

unsafe extern "system" fn get_async(this: *mut c_void, out: *mut i32) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    *out = i32::from(obj(outer(this)).mode.get());
    note(obj(outer(this)), &format!("GetAsyncMode -> {}", *out));
    S_OK
}

/// A line for the diagnostic log, when the host can take it right now.
fn note(o: &DataObject, text: &str) {
    if let Ok(mut h) = o.shared.host.try_borrow_mut() {
        h.note(text);
    }
}

fn set_running(o: &DataObject, on: bool) {
    if o.running.replace(on) != on {
        if let Ok(mut h) = o.shared.host.try_borrow_mut() {
            h.copying(on);
        }
    }
}

unsafe extern "system" fn start(this: *mut c_void, _: *mut c_void) -> HRESULT {
    guard(|| {
        note(obj(outer(this)), "StartOperation");
        set_running(obj(outer(this)), true);
        S_OK
    })
}

unsafe extern "system" fn in_operation(this: *mut c_void, out: *mut i32) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    *out = i32::from(obj(outer(this)).running.get());
    S_OK
}

unsafe extern "system" fn end(
    this: *mut c_void,
    result: HRESULT,
    _: *mut c_void,
    effect: u32,
) -> HRESULT {
    guard(|| {
        let text = format!("EndOperation(hr=0x{:08X}, effect={effect})", result as u32);
        note(obj(outer(this)), &text);
        set_running(obj(outer(this)), false);
        S_OK
    })
}

// ---- IStream over one file of the volume ------------------------------------

#[repr(C)]
pub struct StreamVtbl {
    pub query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    pub release: unsafe extern "system" fn(*mut c_void) -> u32,
    pub read: unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut u32) -> HRESULT,
    pub write: unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut u32) -> HRESULT,
    pub seek: unsafe extern "system" fn(*mut c_void, i64, u32, *mut u64) -> HRESULT,
    pub set_size: unsafe extern "system" fn(*mut c_void, u64) -> HRESULT,
    pub copy_to:
        unsafe extern "system" fn(*mut c_void, *mut c_void, u64, *mut u64, *mut u64) -> HRESULT,
    pub commit: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    pub revert: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    pub lock: unsafe extern "system" fn(*mut c_void, u64, u64, u32) -> HRESULT,
    pub unlock: unsafe extern "system" fn(*mut c_void, u64, u64, u32) -> HRESULT,
    pub stat: unsafe extern "system" fn(*mut c_void, *mut StatStg, u32) -> HRESULT,
    pub clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct Stream {
    vtbl: &'static StreamVtbl,
    refs: Cell<u32>,
    shared: Rc<Shared>,
    items: Rc<Vec<DragItem>>,
    index: usize,
    pos: Cell<u64>,
}

static STREAM_VTBL: StreamVtbl = StreamVtbl {
    query: stream_query,
    add_ref: stream_add_ref,
    release: stream_release,
    read: stream_read,
    write: stream_write,
    seek: stream_seek,
    set_size: stream_set_size,
    copy_to: stream_copy_to,
    commit: stream_commit,
    revert: stream_revert,
    lock: stream_lock,
    unlock: stream_lock,
    stat: stream_stat,
    clone: stream_clone,
};

fn stream(shared: Rc<Shared>, items: Rc<Vec<DragItem>>, index: usize, pos: u64) -> *mut c_void {
    Box::into_raw(Box::new(Stream {
        vtbl: &STREAM_VTBL,
        refs: Cell::new(1),
        shared,
        items,
        index,
        pos: Cell::new(pos),
    }))
    .cast()
}

unsafe fn st<'a>(this: *mut c_void) -> &'a Stream {
    &*this.cast::<Stream>()
}

impl Stream {
    /// What a read that failed answers: a stop of the user or a read fault.
    fn fault(&self) -> HRESULT {
        match self.shared.host.try_borrow() {
            Ok(h) if h.cancelled() => E_CANCELLED,
            _ => STG_E_READFAULT,
        }
    }

    /// Fills `buf` from the current position; less only at the end.
    fn fill(&self, buf: &mut [u8]) -> Option<usize> {
        let mut host = self.shared.host.try_borrow_mut().ok()?;
        let item = &self.items[self.index];
        let mut got = 0;
        while got < buf.len() {
            let n = host.read(item, self.pos.get(), &mut buf[got..])?;
            if n == 0 {
                break;
            }
            got += n;
            self.pos.set(self.pos.get() + n as u64);
        }
        Some(got)
    }
}

unsafe extern "system" fn stream_query(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let iid = &*iid;
    if same(iid, &IID_IUNKNOWN) || same(iid, &IID_ISTREAM) || same(iid, &IID_ISEQUENTIALSTREAM) {
        *out = this;
        stream_add_ref(this);
        S_OK
    } else {
        *out = null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn stream_add_ref(this: *mut c_void) -> u32 {
    let s = st(this);
    s.refs.set(s.refs.get() + 1);
    s.refs.get()
}

unsafe extern "system" fn stream_release(this: *mut c_void) -> u32 {
    let s = st(this);
    let left = s.refs.get() - 1;
    s.refs.set(left);
    if left == 0 {
        drop(Box::from_raw(this.cast::<Stream>()));
    }
    left
}

unsafe extern "system" fn stream_read(
    this: *mut c_void,
    to: *mut u8,
    len: u32,
    read: *mut u32,
) -> HRESULT {
    if to.is_null() {
        return E_POINTER;
    }
    if !read.is_null() {
        *read = 0;
    }
    guard(|| {
        core::ptr::write_bytes(to, 0, len as usize);
        let buf = core::slice::from_raw_parts_mut(to, len as usize);
        match st(this).fill(buf) {
            Some(n) => {
                if !read.is_null() {
                    *read = n as u32;
                }
                if n == len as usize { S_OK } else { S_FALSE }
            }
            None => st(this).fault(),
        }
    })
}

unsafe extern "system" fn stream_write(
    _: *mut c_void,
    _: *const u8,
    _: u32,
    _: *mut u32,
) -> HRESULT {
    STG_E_ACCESSDENIED
}

unsafe extern "system" fn stream_seek(
    this: *mut c_void,
    offset: i64,
    origin: u32,
    new_pos: *mut u64,
) -> HRESULT {
    let s = st(this);
    let base = match origin {
        0 => 0,
        1 => s.pos.get(),
        2 => s.items[s.index].size,
        _ => return STG_E_INVALIDFUNCTION,
    };
    let Some(pos) = base.checked_add_signed(offset) else {
        return STG_E_INVALIDFUNCTION;
    };
    s.pos.set(pos);
    if !new_pos.is_null() {
        *new_pos = pos;
    }
    S_OK
}

unsafe extern "system" fn stream_set_size(_: *mut c_void, _: u64) -> HRESULT {
    STG_E_ACCESSDENIED
}

unsafe extern "system" fn stream_copy_to(
    this: *mut c_void,
    to: *mut c_void,
    len: u64,
    read: *mut u64,
    written: *mut u64,
) -> HRESULT {
    if to.is_null() {
        return E_POINTER;
    }
    guard(|| {
        // ISequentialStream::Write is the fifth entry of the destination.
        let vtbl = *to.cast::<*const *const c_void>();
        let write: unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut u32) -> HRESULT =
            core::mem::transmute(*vtbl.add(4));
        let mut buf = vec![0u8; 256 * 1024];
        let (mut done_in, mut done_out) = (0u64, 0u64);
        let mut result = S_OK;
        while done_in < len {
            let want = (len - done_in).min(buf.len() as u64) as usize;
            let Some(n) = st(this).fill(&mut buf[..want]) else {
                result = st(this).fault();
                break;
            };
            if n == 0 {
                break;
            }
            done_in += n as u64;
            let mut out = 0u32;
            result = write(to, buf.as_ptr(), n as u32, &mut out);
            done_out += u64::from(out);
            if result < 0 || out as usize != n {
                break;
            }
        }
        if !read.is_null() {
            *read = done_in;
        }
        if !written.is_null() {
            *written = done_out;
        }
        result
    })
}

unsafe extern "system" fn stream_commit(_: *mut c_void, _: u32) -> HRESULT {
    S_OK
}

unsafe extern "system" fn stream_revert(_: *mut c_void) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn stream_lock(_: *mut c_void, _: u64, _: u64, _: u32) -> HRESULT {
    STG_E_INVALIDFUNCTION
}

unsafe extern "system" fn stream_stat(this: *mut c_void, out: *mut StatStg, flags: u32) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    let s = st(this);
    let item = &s.items[s.index];
    let mut stat: StatStg = core::mem::zeroed();
    stat.kind = 2; // STGTY_STREAM
    stat.size = item.size;
    if flags & 1 == 0 {
        // STATFLAG_NONAME not set: the caller frees the name.
        let name = crate::util::w(item.name.rsplit('\\').next().unwrap_or(&item.name));
        let mem = CoTaskMemAlloc(name.len() * 2).cast::<u16>();
        if mem.is_null() {
            return E_OUTOFMEMORY;
        }
        core::ptr::copy_nonoverlapping(name.as_ptr(), mem, name.len());
        stat.name = mem;
    }
    out.write(stat);
    S_OK
}

unsafe extern "system" fn stream_clone(this: *mut c_void, out: *mut *mut c_void) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    let s = st(this);
    *out = stream(s.shared.clone(), s.items.clone(), s.index, s.pos.get());
    S_OK
}

const _: () = assert!(size_of::<FileDescriptor>() == 592);

#[cfg(test)]
#[path = "vfiles_test.rs"]
mod test;
