//! Real CUDA Driver-API backend via `dlopen` of the driver library
//! (`nvcuda.dll` on Windows, `libcuda.so.1` on Linux). No CUDA toolkit needed —
//! the `cu*` signatures are declared by hand. The same calls were proven on an
//! RTX 3070; this wraps them behind the [`Backend`] trait.
//!
//! Context affinity: the CUDA context becomes current on the thread that calls
//! `cuCtxCreate`. The host runs one [`serve`](super::serve) loop per connection
//! on a single thread, and `ctx_create` is invoked on that thread, so all later
//! calls on the connection see the right current context.

use super::{Backend, CuResult};
use libloading::{Library, Symbol};
use std::ffi::{c_void, CStr, CString};
use std::os::raw::{c_char, c_int, c_uint};

#[cfg(windows)]
const CUDA_LIB: &str = "nvcuda.dll";
#[cfg(target_os = "linux")]
const CUDA_LIB: &str = "libcuda.so.1";
#[cfg(target_os = "macos")]
const CUDA_LIB: &str = "libcuda.dylib"; // not expected to exist; macOS has no CUDA

type CuResultCode = c_int;

const CUDA_ERROR_INVALID_VALUE: c_int = 1;
const CUDA_ERROR_INVALID_IMAGE: c_int = 200;
const CUDA_ERROR_INVALID_HANDLE: c_int = 400;
const CUDA_ERROR_NOT_SUPPORTED: c_int = 801;

/// CUfunction and CUkernel handles are process-local driver objects. A remoted
/// guest can accidentally send one of its own code pointers (static libcudart
/// does this for unavailable fallback kernels), and NVIDIA's driver
/// dereferences rather than validates some such values. Record every
/// launchable minted in this daemon process so untrusted wire handles fail as
/// INVALID_HANDLE instead of taking down the shared CUDA daemon. Each is kept
/// with what the driver frees it with.
fn live_cuda_functions() -> &'static std::sync::Mutex<std::collections::HashMap<u64, FunctionOwner>>
{
    static FUNCTIONS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, FunctionOwner>>,
    > = std::sync::OnceLock::new();
    FUNCTIONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// What a launchable is freed with: a CUfunction with its module and context, a
/// CUkernel (and a CUfunction made from one) with its library. 0 is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FunctionOwner {
    module: u64,
    library: u64,
    ctx: u64,
}

fn register_cuda_function(function: u64, owner: FunctionOwner) {
    if function != 0 {
        live_cuda_functions()
            .lock()
            .unwrap()
            .insert(function, owner);
    }
}

/// Launchables taken out of use ahead of the driver call that frees them, for
/// the reason given at `RetiredContext`.
#[derive(Default)]
pub(super) struct RetiredFunctions(Vec<(u64, FunctionOwner)>);

impl RetiredFunctions {
    fn of(freed: impl Fn(&FunctionOwner) -> bool) -> Self {
        let mut retired = Vec::new();
        live_cuda_functions().lock().unwrap().retain(|&f, owner| {
            let gone = freed(owner);
            if gone {
                retired.push((f, *owner));
            }
            !gone
        });
        Self(retired)
    }

    /// The functions of `ctx`.
    pub(super) fn of_context(ctx: u64) -> Self {
        Self::of(|owner| owner.ctx == ctx)
    }

    /// The driver freed none of them after all.
    pub(super) fn kept(self) {
        live_cuda_functions().lock().unwrap().extend(self.0);
    }
}

/// The owner of a launchable this process handed out and has not freed. The
/// request being dispatched uses the module or library with it, so neither is
/// unloaded by another connection until the driver call made with it is done.
fn cuda_function_owner(function: u64) -> CuResult<FunctionOwner> {
    let owner = live_cuda_functions()
        .lock()
        .unwrap()
        .get(&function)
        .copied()
        .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
    let live = (owner.module == 0 || super::module_is_live(owner.module))
        && (owner.library == 0
            || super::worker_handle_use(&super::WORKER_LIBRARIES, owner.library));
    live.then_some(owner).ok_or(CUDA_ERROR_INVALID_HANDLE)
}

fn validate_cuda_function(function: u64) -> CuResult<()> {
    cuda_function_owner(function).map(|_| ())
}

#[cfg(test)]
mod live_function_tests {
    use super::{register_cuda_function, validate_cuda_function, FunctionOwner, RetiredFunctions};
    use crate::host::{
        worker_handle_register, worker_handle_take, worker_module_register, worker_module_take,
        WORKER_LIBRARIES,
    };

    // A CUfunction is freed with its module and its context, a CUkernel with
    // its library; those of any other owner stay launchable.
    #[test]
    fn a_function_is_refused_once_its_owner_is_freed() {
        let refused = Err(super::CUDA_ERROR_INVALID_HANDLE);
        let ctx = 0x7f53_0000_1000;
        let (module, other_module, library) =
            (0x7f53_0001_1000, 0x7f53_0001_2000, 0x7f53_0001_3000);
        worker_module_register(module, 0);
        worker_module_register(other_module, 0);
        worker_handle_register(&WORKER_LIBRARIES, library, 0);
        let of = |module, library, ctx| FunctionOwner {
            module,
            library,
            ctx,
        };
        let functions = [
            (0x7f53_0000_3000, of(module, 0, 0)),
            (0x7f53_0000_4000, of(other_module, 0, 0)),
            (0x7f53_0000_5000, of(0, library, 0)),
            (0x7f53_0000_6000, of(0, library, ctx)),
        ];
        for (function, owner) in functions {
            register_cuda_function(function, owner);
        }
        let expect = |live: [bool; 4]| {
            for ((function, owner), live) in functions.into_iter().zip(live) {
                let expected = if live { Ok(()) } else { refused };
                assert_eq!(validate_cuda_function(function), expected, "{owner:?}");
            }
        };
        expect([true; 4]);
        assert!(worker_module_take(module));
        expect([false, true, true, true]);
        RetiredFunctions::of_context(ctx).kept();
        expect([false, true, true, true]);
        RetiredFunctions::of_context(ctx);
        expect([false, true, true, false]);
        assert!(worker_handle_take(&WORKER_LIBRARIES, library));
        expect([false, true, false, false]);
        assert!(worker_module_take(other_module));
    }
}

/// The copy of a guest module image to hand to `cuModuleLoadData` or
/// `cuLibraryLoadData`. Both take a bare pointer: the driver finds the end of
/// the image from the image itself (ELF tables, fatbin sizes, the NUL after PTX
/// text), so an image that names bytes outside itself makes the driver read
/// this process's heap, and the guest reads the loaded module back. Refuse
/// those, and end the copy with a zeroed fatbin header's worth of bytes: that
/// terminates text and stops a driver looking for one more container. Without
/// a length the driver cannot tell these bytes from the image's own, so only a
/// parser already past the end of what the guest sent ever reads them.
fn checked_module_image(image: &[u8]) -> CuResult<Vec<u8>> {
    module_image_is_self_contained(image)
        .then(|| [image, &[0; 16]].concat())
        .ok_or(CUDA_ERROR_INVALID_IMAGE)
}

fn module_image_is_self_contained(image: &[u8]) -> bool {
    // `__fatBinC_Wrapper_t` and the legacy `__cudaFatCudaBinary` hold
    // pointers, which from a guest would be host addresses.
    const POINTER_FORMATS: [u32; 2] = [0x4662_43b1, 0x1ee5_5a01];
    if image.starts_with(b"\x7fELF") {
        cubin_extents(image).is_some()
    } else if image.starts_with(&FATBIN_MAGIC) {
        fatbin_extents(image).is_some()
    } else {
        // Anything else is PTX text, which ends at the NUL the copy adds.
        !le_field(image, 0, 4).is_some_and(|magic| POINTER_FORMATS.contains(&(magic as u32)))
    }
}

const FATBIN_MAGIC: [u8; 4] = 0xba55_ed50_u32.to_le_bytes();

/// The little-endian unsigned field of `width` bytes at `at`.
fn le_field(bytes: &[u8], at: usize, width: usize) -> Option<u64> {
    let mut value = [0u8; 8];
    value[..width].copy_from_slice(bytes.get(at..at.checked_add(width)?)?);
    Some(u64::from_le_bytes(value))
}

/// The `len` bytes at `offset`, if `bytes` has them all.
fn extent(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    bytes.get(start..start.checked_add(usize::try_from(len).ok()?)?)
}

/// `Some` if the header tables of a cubin (a little-endian ELF64, the layout
/// the guest shims size) and every segment and section they list lie inside it.
fn cubin_extents(elf: &[u8]) -> Option<()> {
    let field = |at, width| le_field(elf, at, width);
    // An empty table, segment or section names no bytes, wherever its offset
    // points.
    let contents = |offset, len| match len {
        0 => Some(&[][..]),
        _ => extent(elf, offset, len),
    };
    if elf.get(4..6)? != [2, 1] {
        return None; // not ELFCLASS64, ELFDATA2LSB
    }
    let (phoff, phentsize, phnum) = (field(0x20, 8)?, field(0x36, 2)?, field(0x38, 2)?);
    let (shoff, shentsize, shnum) = (field(0x28, 8)?, field(0x3a, 2)?, field(0x3c, 2)?);
    let shstrndx = field(0x3e, 2)?;
    // Extended numbering keeps the real counts in section 0, and the name
    // table is found by index: neither may point past the section table.
    if phnum == 0xffff || (shnum == 0 && shoff != 0) || shstrndx >= shnum.max(1) {
        return None;
    }
    if (phnum > 0 && phentsize < 56) || (shnum > 0 && shentsize < 64) {
        return None;
    }
    let segments = contents(phoff, phentsize * phnum)?;
    for segment in segments.chunks_exact(phentsize.max(1) as usize) {
        // p_offset, p_filesz
        contents(le_field(segment, 8, 8)?, le_field(segment, 32, 8)?)?;
    }
    let sections = contents(shoff, shentsize * shnum)?;
    for section in sections.chunks_exact(shentsize.max(1) as usize) {
        // sh_offset, sh_size; an SHT_NOBITS section has no bytes in the file.
        if le_field(section, 4, 4)? != 8 {
            contents(le_field(section, 24, 8)?, le_field(section, 32, 8)?)?;
        }
    }
    Some(())
}

/// `Some` if a fatbin container, its entries, any cubin stored in one, and any
/// container chained directly behind it (the driver walks those too) lie
/// inside `image`.
fn fatbin_extents(mut image: &[u8]) -> Option<()> {
    while image.starts_with(&FATBIN_MAGIC) {
        // u32 magic, u16 version, u16 headerSize, u64 fatSize (without header).
        let header = le_field(image, 6, 2)?;
        if header < 16 {
            return None;
        }
        let mut entries = extent(image, header, le_field(image, 8, 8)?)?;
        image = &image[header as usize + entries.len()..];
        while !entries.is_empty() {
            // u16 kind, u16 version, u32 headerSize, u64 size (padded),
            // u32 compressedSize, ...: 64 bytes or more, then the payload.
            let header = le_field(entries, 4, 4)?;
            if header < 64 {
                return None;
            }
            let payload = extent(entries, header, le_field(entries, 8, 8)?)?;
            if le_field(entries, 16, 4)? > payload.len() as u64 {
                return None;
            }
            if payload.starts_with(b"\x7fELF") {
                cubin_extents(payload)?;
            }
            entries = &entries[header as usize + payload.len()..];
        }
    }
    Some(())
}

#[repr(C)]
struct FatbincWrapper {
    magic: c_uint,
    version: c_uint,
    data: *const c_void,
    filename_or_fatbins: *const c_void,
}

#[repr(C)]
struct CuMemLocation {
    type_: c_int,
    id: c_int,
}

/// CUDA 13 `CUmemPoolProps_v1`. Pointer and reserved fields are always local
/// zeroes; the guest transports only the stable scalar fields.
#[repr(C)]
struct CuMemPoolProps {
    alloc_type: c_int,
    handle_types: c_uint,
    location: CuMemLocation,
    win32_security_attributes: *mut c_void,
    max_size: usize,
    usage: u16,
    reserved: [u8; 54],
}

#[repr(C)]
struct CuMemAccessDesc {
    location: CuMemLocation,
    flags: c_int,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct CuIpcHandle {
    reserved: [u8; 64],
}

/// Hand-declared driver entry points. Stored as `'static` fn pointers; `_lib`
/// keeps the library mapped for as long as the backend lives.
pub struct GpuBackend {
    _lib: Library,
    init: unsafe extern "C" fn(c_uint) -> CuResultCode,
    device_get_count: unsafe extern "C" fn(*mut c_int) -> CuResultCode,
    device_get_name: unsafe extern "C" fn(*mut c_char, c_int, c_int) -> CuResultCode,
    device_total_mem: unsafe extern "C" fn(*mut usize, c_int) -> CuResultCode,
    driver_get_version: unsafe extern "C" fn(*mut c_int) -> CuResultCode,
    device_get_attribute: unsafe extern "C" fn(*mut c_int, c_int, c_int) -> CuResultCode,
    device_get_uuid: unsafe extern "C" fn(*mut u8, c_int) -> CuResultCode,
    device_get_pci_bus_id: unsafe extern "C" fn(*mut c_char, c_int, c_int) -> CuResultCode,
    device_get_by_pci_bus_id: unsafe extern "C" fn(*mut c_int, *const c_char) -> CuResultCode,
    device_can_access_peer: unsafe extern "C" fn(*mut c_int, c_int, c_int) -> CuResultCode,
    ctx_create: unsafe extern "C" fn(*mut *mut c_void, c_uint, c_int) -> CuResultCode,
    ctx_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    ctx_set_current: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    ctx_get_current: unsafe extern "C" fn(*mut *mut c_void) -> CuResultCode,
    ctx_enable_peer_access: unsafe extern "C" fn(*mut c_void, c_uint) -> CuResultCode,
    ctx_disable_peer_access: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    ctx_get_stream_priority_range: unsafe extern "C" fn(*mut c_int, *mut c_int) -> CuResultCode,
    primary_ctx_retain: unsafe extern "C" fn(*mut *mut c_void, c_int) -> CuResultCode,
    primary_ctx_release: unsafe extern "C" fn(c_int) -> CuResultCode,
    primary_ctx_get_state:
        Option<unsafe extern "C" fn(c_int, *mut c_uint, *mut c_int) -> CuResultCode>,
    /// The context current on this backend's serving thread, as the context
    /// calls below leave it (see [`Backend::ctx_get_current`]).
    current_ctx: u64,
    module_load_data: unsafe extern "C" fn(*mut *mut c_void, *const c_void) -> CuResultCode,
    module_get_function:
        unsafe extern "C" fn(*mut *mut c_void, *mut c_void, *const c_char) -> CuResultCode,
    module_get_global:
        unsafe extern "C" fn(*mut u64, *mut usize, *mut c_void, *const c_char) -> CuResultCode,
    module_unload: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    module_get_loading_mode: Option<unsafe extern "C" fn(*mut c_int) -> CuResultCode>,
    library_load_data: Option<
        unsafe extern "C" fn(
            *mut *mut c_void,
            *const c_void,
            *mut c_int,
            *mut *mut c_void,
            c_uint,
            *mut c_int,
            *mut *mut c_void,
            c_uint,
        ) -> CuResultCode,
    >,
    library_unload: Option<unsafe extern "C" fn(*mut c_void) -> CuResultCode>,
    library_get_kernel:
        Option<unsafe extern "C" fn(*mut *mut c_void, *mut c_void, *const c_char) -> CuResultCode>,
    library_get_module: Option<unsafe extern "C" fn(*mut *mut c_void, *mut c_void) -> CuResultCode>,
    kernel_get_function:
        Option<unsafe extern "C" fn(*mut *mut c_void, *mut c_void) -> CuResultCode>,
    kernel_get_attribute:
        Option<unsafe extern "C" fn(*mut c_int, c_int, *mut c_void, c_int) -> CuResultCode>,
    kernel_set_attribute:
        Option<unsafe extern "C" fn(c_int, c_int, *mut c_void, c_int) -> CuResultCode>,
    cuda_library_builds: LibraryBuilds,
    live_cuda_libraries: std::collections::HashSet<u64>,
    /// The module `cuLibraryGetModule` handed out for a live library. The
    /// library owns it: it is a usable module (`LIBRARY_MODULES`) for as long
    /// as the library is loaded and forgotten when that is unloaded.
    cuda_library_modules: std::collections::HashMap<u64, u64>,
    /// `cuFuncGetParamInfo` — CUDA 12.4+. `None` on older drivers, where
    /// [`Backend::func_get_param_info`] reports `CUDA_ERROR_NOT_SUPPORTED`.
    func_get_param_info:
        Option<unsafe extern "C" fn(*mut c_void, usize, *mut usize, *mut usize) -> CuResultCode>,
    /// CUDA 13 Library API kernels are `CUkernel`, not `CUfunction`, and must
    /// be queried with `cuKernelGetParamInfo` before they can be launched.
    kernel_get_param_info:
        Option<unsafe extern "C" fn(*mut c_void, usize, *mut usize, *mut usize) -> CuResultCode>,
    func_set_attribute: unsafe extern "C" fn(*mut c_void, c_int, c_int) -> CuResultCode,
    func_get_attribute: unsafe extern "C" fn(*mut c_int, c_int, *mut c_void) -> CuResultCode,
    mem_alloc: unsafe extern "C" fn(*mut u64, usize) -> CuResultCode,
    mem_free: unsafe extern "C" fn(u64) -> CuResultCode,
    mem_pool_create: unsafe extern "C" fn(*mut *mut c_void, *const CuMemPoolProps) -> CuResultCode,
    mem_pool_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    mem_pool_set_attribute: unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> CuResultCode,
    mem_pool_get_attribute: unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> CuResultCode,
    mem_pool_set_access:
        unsafe extern "C" fn(*mut c_void, *const CuMemAccessDesc, usize) -> CuResultCode,
    mem_pool_get_access:
        unsafe extern "C" fn(*mut c_int, *mut c_void, *const CuMemLocation) -> CuResultCode,
    mem_pool_trim_to: unsafe extern "C" fn(*mut c_void, usize) -> CuResultCode,
    mem_alloc_from_pool_async:
        unsafe extern "C" fn(*mut u64, usize, *mut c_void, *mut c_void) -> CuResultCode,
    mem_alloc_async: unsafe extern "C" fn(*mut u64, usize, *mut c_void) -> CuResultCode,
    mem_free_async: unsafe extern "C" fn(u64, *mut c_void) -> CuResultCode,
    device_get_default_mem_pool: unsafe extern "C" fn(*mut *mut c_void, c_int) -> CuResultCode,
    device_get_mem_pool: unsafe extern "C" fn(*mut *mut c_void, c_int) -> CuResultCode,
    device_set_mem_pool: unsafe extern "C" fn(c_int, *mut c_void) -> CuResultCode,
    memcpy_htod: unsafe extern "C" fn(u64, *const c_void, usize) -> CuResultCode,
    memcpy_dtoh: unsafe extern "C" fn(*mut c_void, u64, usize) -> CuResultCode,
    memcpy_dtod: unsafe extern "C" fn(u64, u64, usize) -> CuResultCode,
    memset_d8: unsafe extern "C" fn(u64, u8, usize) -> CuResultCode,
    mem_get_info: unsafe extern "C" fn(*mut usize, *mut usize) -> CuResultCode,
    /// `cuMemHostRegister_v2` / `cuMemHostUnregister` — pin a host range into the
    /// context so DMAs from it run at full (pinned) bandwidth instead of the
    /// ~3 GB/s pageable path. `None` on very old drivers. Used to pin guest RAM
    /// for zero-copy. Registration needs a current context, so it happens lazily
    /// on the first zero-copy transfer, not at `set_guest_ram`.
    mem_host_register: Option<unsafe extern "C" fn(*mut c_void, usize, c_uint) -> CuResultCode>,
    mem_host_get_device_pointer:
        Option<unsafe extern "C" fn(*mut u64, *mut c_void, c_uint) -> CuResultCode>,
    mem_host_unregister: Option<unsafe extern "C" fn(*mut c_void) -> CuResultCode>,
    #[allow(clippy::type_complexity)]
    launch_kernel: unsafe extern "C" fn(
        *mut c_void,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        c_uint,
        *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> CuResultCode,
    ctx_synchronize: unsafe extern "C" fn() -> CuResultCode,
    stream_create: unsafe extern "C" fn(*mut *mut c_void, c_uint) -> CuResultCode,
    // CUDA graphs (capture on the real driver; replay = one launch).
    stream_begin_capture: unsafe extern "C" fn(*mut c_void, c_int) -> CuResultCode,
    thread_exchange_capture_mode: unsafe extern "C" fn(*mut c_int) -> CuResultCode,
    stream_end_capture: unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> CuResultCode,
    stream_get_capture_info:
        unsafe extern "C" fn(*mut c_void, *mut c_int, *mut u64) -> CuResultCode,
    graph_instantiate_with_flags:
        unsafe extern "C" fn(*mut *mut c_void, *mut c_void, u64) -> CuResultCode,
    graph_launch: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CuResultCode,
    graph_exec_update: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut GraphExecUpdateResultInfo,
    ) -> CuResultCode,
    graph_exec_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    graph_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    graph_get_nodes:
        unsafe extern "C" fn(*mut c_void, *mut *mut c_void, *mut usize) -> CuResultCode,
    // M3b: graph rebuild in a fresh context (Path 3) — create + add kernel nodes
    // + wire dependencies, then instantiate.
    graph_create: unsafe extern "C" fn(*mut *mut c_void, c_uint) -> CuResultCode,
    graph_add_kernel_node: unsafe extern "C" fn(
        *mut *mut c_void,   // out node
        *mut c_void,        // graph
        *const *mut c_void, // deps
        usize,              // numDeps
        *const KernelNodeParams,
    ) -> CuResultCode,
    graph_node_get_dependencies:
        unsafe extern "C" fn(*mut c_void, *mut *mut c_void, *mut usize) -> CuResultCode,
    graph_add_dependencies: unsafe extern "C" fn(
        *mut c_void,        // graph
        *const *mut c_void, // from[]
        *const *mut c_void, // to[]
        usize,              // count
    ) -> CuResultCode,
    // Graph-node introspection + exec node-param setters — used to patch a fork
    // clone's inherited cudagraph so its baked-in device pointers hit the clone's
    // private copies (Path 2 of the fork-isolation design).
    graph_node_get_type: unsafe extern "C" fn(*mut c_void, *mut c_int) -> CuResultCode,
    graph_kernel_node_get_params:
        unsafe extern "C" fn(*mut c_void, *mut KernelNodeParams) -> CuResultCode,
    graph_exec_kernel_node_set_params:
        unsafe extern "C" fn(*mut c_void, *mut c_void, *const KernelNodeParams) -> CuResultCode,
    graph_memset_node_get_params:
        unsafe extern "C" fn(*mut c_void, *mut MemsetNodeParams) -> CuResultCode,
    graph_exec_memset_node_set_params: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *const MemsetNodeParams,
        *mut c_void,
    ) -> CuResultCode,
    graph_memcpy_node_get_params: unsafe extern "C" fn(*mut c_void, *mut Memcpy3D) -> CuResultCode,
    graph_exec_memcpy_node_set_params: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *const Memcpy3D,
        *mut c_void,
    ) -> CuResultCode,
    memset_d8_async: unsafe extern "C" fn(u64, u8, usize, *mut c_void) -> CuResultCode,
    memcpy_dtod_async: unsafe extern "C" fn(u64, u64, usize, *mut c_void) -> CuResultCode,
    memcpy_peer_async: unsafe extern "C" fn(
        u64,
        *mut c_void,
        u64,
        *mut c_void,
        usize,
        *mut c_void,
    ) -> CuResultCode,
    ipc_get_mem_handle: unsafe extern "C" fn(*mut CuIpcHandle, u64) -> CuResultCode,
    ipc_open_mem_handle: unsafe extern "C" fn(*mut u64, CuIpcHandle, c_uint) -> CuResultCode,
    ipc_close_mem_handle: unsafe extern "C" fn(u64) -> CuResultCode,
    ipc_get_event_handle: unsafe extern "C" fn(*mut CuIpcHandle, *mut c_void) -> CuResultCode,
    ipc_open_event_handle: unsafe extern "C" fn(*mut *mut c_void, CuIpcHandle) -> CuResultCode,
    stream_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    stream_synchronize: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    stream_query: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    stream_wait_event: unsafe extern "C" fn(*mut c_void, *mut c_void, c_uint) -> CuResultCode,
    // VMM (all optional: pre-Pascal drivers lack them; ops report NOT_SUPPORTED)
    vmm_address_reserve:
        Option<unsafe extern "C" fn(*mut u64, usize, usize, u64, u64) -> CuResultCode>,
    vmm_create: Option<unsafe extern "C" fn(*mut u64, usize, *const VmmProp, u64) -> CuResultCode>,
    vmm_map: Option<unsafe extern "C" fn(u64, usize, usize, u64, u64) -> CuResultCode>,
    vmm_set_access:
        Option<unsafe extern "C" fn(u64, usize, *const VmmAccessDesc, usize) -> CuResultCode>,
    vmm_unmap: Option<unsafe extern "C" fn(u64, usize) -> CuResultCode>,
    vmm_release: Option<unsafe extern "C" fn(u64) -> CuResultCode>,
    vmm_address_free: Option<unsafe extern "C" fn(u64, usize) -> CuResultCode>,
    // IPC (Path 3 address-preserving isolation): export a physical handle to a
    // POSIX fd (golden) and import it back (clone), so a clone process shares the
    // golden's weight physical at the golden's VA. `cuMemExportToShareableHandle`
    // / `cuMemImportFromShareableHandle`.
    vmm_export: Option<unsafe extern "C" fn(*mut c_int, u64, c_int, u64) -> CuResultCode>,
    vmm_import: Option<unsafe extern "C" fn(*mut u64, *mut c_void, c_int) -> CuResultCode>,
    vmm_granularity:
        Option<unsafe extern "C" fn(*mut usize, *const VmmProp, c_uint) -> CuResultCode>,
    event_query: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    event_create: unsafe extern "C" fn(*mut *mut c_void, c_uint) -> CuResultCode,
    event_destroy: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    event_record: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CuResultCode,
    event_synchronize: unsafe extern "C" fn(*mut c_void) -> CuResultCode,
    event_elapsed_time: unsafe extern "C" fn(*mut f32, *mut c_void, *mut c_void) -> CuResultCode,
    /// Real nvcomp, dlopened on demand from `SMOLVM_NVCOMP_LIB`. Kept in an
    /// `Option` because most workloads never touch it. Runs on the same primary
    /// context as everything else, so forwarded device pointers are valid.
    nvcomp: Option<Nvcomp>,
    /// Real cuBLAS, dlopened on demand from `SMOLVM_CUBLAS_LIB` (default
    /// `libcublas.so`). Runs on the same primary context.
    cublas: Option<Cublas>,
    /// Code-generated dispatch tables (library id → handlers), loaded on first use.
    cublas_gen: Option<gen_cublas::GenLib>,
    cudnn_gen: Option<gen_cudnn::GenLib>,
    /// cuDNN v8 backend (graph) API forwarder — PyTorch's convolution path.
    cudnn_backend: Option<CudnnBackend>,
    /// cuBLASLt matmul forwarder — PyTorch's `cublasLtMatmul` linear-layer path.
    cublaslt: Option<CublasLt>,
    /// Legacy cuDNN batch-norm (Ex) forwarder — PyTorch's `BatchNorm2d` path.
    cudnn_bn: Option<CudnnBn>,
    /// Guest-assigned virtual handle (bit 63 set) → kind and real host
    /// descriptor pointer. Lets the guest fire-and-forget descriptor creation:
    /// it invents the id, the host materializes and maps it, and every later
    /// reference is translated here, checked against the kind of object the
    /// parameter expects. Real pointers (bit 63 clear) resolve only if a create
    /// returned them (see [`vh_resolve`]).
    ///
    /// Behind `Arc<Mutex>` so a fork clone's reconnecting session can adopt a
    /// snapshot of its (frozen) parent's map — the descriptors are real host
    /// pointers valid in the shared primary context, so copying the id→pointer
    /// pairs is enough. Lock cost is negligible: every access already sits
    /// behind a guest round-trip. The copy names the parent's objects, so it
    /// comes with the parent's [`LineageLock`] (see [`Handles`]).
    vhandles: std::sync::Arc<VhMap>,
    /// `vhandles` is the one table every channel of a clone worker uses.
    shares_vhandles: bool,
    /// Host mappings of guest RAM, each `(gpa_start, host_va, len)`, for
    /// zero-copy `memcpy_gpa_*` (via `krun_get_guest_ram`). Empty outside a
    /// microVM / on older libkrun. Guest RAM is usually split into a low and a
    /// high region around the 4 GiB PCI hole.
    guest_ram: Vec<(u64, u64, u64)>,
    /// Fork-CLONE transport: private COW guest RAM cannot be memfd-mapped, so
    /// `guest_ram` holds the CLONE's own (gpa, host_va, len) and we read/write its
    /// LIVE pages through this open /proc/<pid>/mem. Correct on COW-diverged pages
    /// and race-free vs the socket bounce path. `None` for the golden (memfd map).
    #[cfg(unix)]
    proc_mem: Option<std::fs::File>,
    /// Clone proc-mem regions (gpa, CLONE host_va, len), resolved for pread/pwrite
    /// of /proc/<pid>/mem. Kept SEPARATE from `guest_ram` because these host VAs
    /// live in the CLONE's address space and must NEVER be dereferenced by the
    /// daemon's ring / zero-copy paths (which assume guest_ram is mapped HERE).
    #[cfg(unix)]
    proc_mem_regions: Vec<(u64, u64, u64)>,
    /// Guest-RAM host ranges `(host_va, len)` this backend pinned via
    /// `cuMemHostRegister` (to unregister on drop). Excludes ranges another
    /// connection already owns. Empty until the first zero-copy transfer.
    registered: Vec<(u64, u64)>,
    /// Tmpfs file mappings registered for guest `cuMemHostAlloc`. Each mapping
    /// is also present in `registered`; keep it alive until CUDA unregisters it.
    mapped_host_files: Vec<(u64, u64)>,
    /// Whether lazy guest-RAM pinning has been attempted (once per backend).
    guest_ram_pin_tried: bool,
    shm_pin_tried: bool,
    /// Reusable pinned host staging buffer for the gather / scatter path on
    /// fragmented zero-copy transfers. Empty until first needed, grown on
    /// demand, released on drop.
    staging: StagingBuffer,
}

/// The staging buffer of fragmented zero-copy transfers: an anonymous mapping
/// the backend owns, pinned like guest RAM with a best-effort
/// `cuMemHostRegister` (unpinned it is only slower). Held as an address (not a
/// pointer) so the backend stays `Send`; `addr` is 0 while there is none.
///
/// It must not be driver memory (`cuMemAllocHost`). The driver frees that with
/// the context it was allocated in, and the guest decides when that happens
/// (`CtxDestroy`, or the `PrimaryCtxRelease` that drops the primary context),
/// so the address cached here would dangle for the next transfer. With a
/// mapping of our own, losing the context loses only the pin.
#[derive(Default)]
struct StagingBuffer {
    addr: usize,
    cap: usize,
    /// Whether `ensure` pinned the mapping (to unregister before unmapping it).
    registered: bool,
}

impl StagingBuffer {
    /// A buffer of at least `size` bytes, the current one if it is big enough.
    /// `None` if it cannot be mapped.
    #[cfg(unix)]
    fn ensure(
        &mut self,
        size: usize,
        register: Option<unsafe extern "C" fn(*mut c_void, usize, c_uint) -> CuResultCode>,
        unregister: Option<unsafe extern "C" fn(*mut c_void) -> CuResultCode>,
    ) -> Option<*mut u8> {
        if self.addr != 0 && self.cap >= size {
            return Some(self.addr as *mut u8);
        }
        self.release(unregister);
        // Whole pages, as the driver pins them.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
        let cap = size.checked_next_multiple_of(page)?;
        // SAFETY: a fresh anonymous mapping; nothing else refers to it.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                cap,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return None;
        }
        self.addr = p as usize;
        self.cap = cap;
        if let Some(reg) = register {
            // SAFETY: [p, p+cap) is the live mapping made above.
            // 1 = CU_MEMHOSTREGISTER_PORTABLE: pinned for every context, as
            // `cuMemAllocHost` memory is.
            self.registered = unsafe { reg(p, cap, 1) } == 0;
        }
        Some(p as *mut u8)
    }

    #[cfg(not(unix))]
    fn ensure(
        &mut self,
        _size: usize,
        _register: Option<unsafe extern "C" fn(*mut c_void, usize, c_uint) -> CuResultCode>,
        _unregister: Option<unsafe extern "C" fn(*mut c_void) -> CuResultCode>,
    ) -> Option<*mut u8> {
        None
    }

    /// Unpin and unmap the buffer, if there is one.
    fn release(&mut self, unregister: Option<unsafe extern "C" fn(*mut c_void) -> CuResultCode>) {
        let Self {
            addr,
            cap,
            registered,
        } = std::mem::take(self);
        if addr == 0 {
            return;
        }
        if let (true, Some(unreg)) = (registered, unregister) {
            // SAFETY: we registered exactly this range. A failure is ignored:
            // the context it was pinned into may be gone, and the pin with it.
            unsafe { unreg(addr as *mut c_void) };
        }
        // SAFETY: `addr` is a mapping of `cap` bytes made by `ensure`, and no
        // transfer is using it (they are synchronous).
        #[cfg(unix)]
        unsafe {
            libc::munmap(addr as *mut c_void, cap)
        };
        #[cfg(not(unix))]
        let _ = cap;
    }
}

/// Live `cuMemHostAlloc` file mappings across every connection this process
/// serves: the sum of all backends' `mapped_host_files`. Each one is a mapping
/// of this process, which machines may share and whose mapping count the kernel
/// limits (`vm.max_map_count`, 65530 by default). At that limit the thread for
/// a new connection cannot be started, or aborts the process as it starts.
static MAPPED_HOST_FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `cuMemHostAlloc` file mappings one connection may hold at a time. The guest
/// names the file and may name the same one every time, so the size cap on a
/// mapping does not bound how many of them it makes this process hold.
#[cfg(target_os = "linux")]
const MAX_HOST_ALLOCATIONS: usize = 128;

/// `cuMemHostAlloc` file mappings all connections of this process may hold
/// together: far enough below the kernel's limit that no number of connections
/// uses up the mappings the process needs to serve the others.
#[cfg(target_os = "linux")]
const MAX_PROCESS_HOST_ALLOCATIONS: usize = 16 * 1024;

/// Count one more host-allocation mapping in `live` for a connection that
/// holds `held` of them. `false`, with nothing counted, at either cap.
#[cfg(target_os = "linux")]
fn reserve_host_file_mapping(live: &std::sync::atomic::AtomicUsize, held: usize) -> bool {
    use std::sync::atomic::Ordering;
    held < MAX_HOST_ALLOCATIONS
        && live
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
                (live < MAX_PROCESS_HOST_ALLOCATIONS).then_some(live + 1)
            })
            .is_ok()
}

/// Above this segment count, a fragmented zero-copy transfer gathers into one
/// pinned staging buffer and issues a single DMA instead of one DMA per segment
/// — past here the per-DMA launch overhead of thousands of tiny copies costs
/// more than a single host-side gather plus one big transfer.
const ZC_DIRECT_MAX_SEGMENTS: usize = 16;

/// Most bytes a connection stages at once; a longer transfer goes through the
/// same buffer in several DMAs. The buffer stays pinned for as long as the
/// connection lives and a guest may hold many connections, so sized by the
/// transfer it could take the guest's RAM over again for each of them.
const MAX_STAGING_BYTES: u64 = 32 * 1024 * 1024;

/// Split `segments` into consecutive runs of at most `max` bytes each, cutting
/// a segment that crosses the end of a run. Each run comes with its length.
fn staging_runs(
    segments: &[(u64, u64)],
    max: u64,
) -> impl Iterator<Item = (Vec<(u64, u64)>, u64)> + '_ {
    let mut rest = segments.iter().copied();
    let mut cut: Option<(u64, u64)> = None;
    std::iter::from_fn(move || {
        let mut run = Vec::new();
        let mut size = 0u64;
        while size < max {
            let Some((gpa, len)) = cut.take().or_else(|| rest.next()) else {
                break;
            };
            let take = len.min(max - size);
            if take < len {
                cut = Some((gpa + take, len - take));
            }
            if take > 0 {
                run.push((gpa, take));
                size += take;
            }
        }
        (size > 0).then_some((run, size))
    })
}

/// Translate a guest-physical range `[gpa, gpa+len)` to a host address, finding
/// the `(gpa_start, hva, len)` region that contains it. The whole range must lie
/// in one region (guest buffers are page-pinned and never straddle the PCI hole).
fn gpa_to_hva(regions: &[(u64, u64, u64)], gpa: u64, len: u64) -> CuResult<u64> {
    let end = gpa
        .checked_add(len)
        .ok_or(super::CUDA_ERROR_INVALID_HANDLE)?;
    for &(start, hva, rlen) in regions {
        if gpa >= start && end <= start + rlen {
            return Ok(hva + (gpa - start));
        }
    }
    Err(super::CUDA_ERROR_INVALID_HANDLE)
}

/// Total length of a guest segment list, after checking that every segment lies
/// in one of `regions` and that the lengths add up without overflow. The staging
/// buffer of a fragmented transfer is sized from this total and then filled
/// segment by segment, so the whole list must be validated before anything is
/// copied: a list whose lengths wrap the sum would otherwise get a tiny buffer
/// and have its valid leading segments copied past the end of it. The total is
/// also bounded by the guest RAM the segments can address, so overlapping
/// segments cannot demand an unbounded pinned allocation.
fn gpa_segments_total(regions: &[(u64, u64, u64)], segments: &[(u64, u64)]) -> CuResult<u64> {
    let mut total = 0u64;
    for &(gpa, len) in segments {
        gpa_to_hva(regions, gpa, len)?;
        total = total
            .checked_add(len)
            .ok_or(super::CUDA_ERROR_INVALID_VALUE)?;
    }
    let addressable = regions
        .iter()
        .fold(0u64, |sum, &(_, _, rlen)| sum.saturating_add(rlen));
    if total > addressable {
        return Err(super::CUDA_ERROR_INVALID_VALUE);
    }
    Ok(total)
}

fn containing_registered_range(
    registered: &[(u64, u64)],
    address: u64,
    len: u64,
) -> Option<(usize, u64, u64)> {
    let end = address.checked_add(len)?;
    registered
        .iter()
        .copied()
        .enumerate()
        .find(|&(_, (base, size))| {
            base <= address && base.checked_add(size).is_some_and(|limit| end <= limit)
        })
        .map(|(index, (base, size))| (index, base, size))
}

/// The most bytes of parameters a CUDA kernel can declare (CUDA 12.1+; older
/// drivers allow 4 KiB).
const MAX_KERNEL_PARAM_BYTES: usize = 32764;

/// A launch's argument values laid out for `kernelParams`: each blob at a
/// 16-byte aligned offset, then [`MAX_KERNEL_PARAM_BYTES`] of zeros.
struct KernelArgs {
    buf: Vec<u128>,
    offsets: Vec<usize>,
}

impl KernelArgs {
    fn lay_out(params: &[Vec<u8>]) -> Self {
        let mut offsets = Vec::with_capacity(params.len());
        let mut len = 0usize;
        for param in params {
            offsets.push(len);
            len += param.len().div_ceil(16) * 16;
        }
        let mut buf = vec![0u128; (len + MAX_KERNEL_PARAM_BYTES).div_ceil(16)];
        // SAFETY: `buf` holds at least `len` bytes and every blob fits at its offset.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 16)
        };
        for (param, &offset) in params.iter().zip(&offsets) {
            bytes[offset..offset + param.len()].copy_from_slice(param);
        }
        Self { buf, offsets }
    }

    fn pointers(&self) -> Vec<*mut c_void> {
        let base = self.buf.as_ptr().cast::<u8>();
        self.offsets
            .iter()
            // SAFETY: every offset lies inside `buf`.
            .map(|&offset| unsafe { base.add(offset) } as *mut c_void)
            .collect()
    }
}

/// A cuBLAS `*Ex` GEMM's alpha or beta, shipped as an f32, rebuilt as the scale
/// type cuBLAS reads for `compute` (a `cublasComputeType_t`, or a legacy
/// `cudaDataType`) and C matrix type `ctype`: half, float, double or int32, and
/// the complex pair where C is complex. 16 zeroed bytes hold the largest
/// (a complex double), so no compute type has cuBLAS read past them.
pub(super) fn gemm_scale(value: f32, compute: i32, ctype: i32) -> [u128; 1] {
    enum Base {
        Half,
        Float,
        Double,
        Int,
    }
    let base = match compute {
        64 | 65 | 2 => Base::Half,
        70 | 71 | 1 | 5 => Base::Double,
        72 | 73 | 10 => Base::Int,
        _ => Base::Float,
    };
    // Where C is complex the scale is a (real, imaginary) pair of the base
    // type; the shipped value is its real part and the zeroed rest the
    // imaginary one, so `ctype` changes only how many bytes cuBLAS reads.
    let _ = ctype;
    let mut out = [0u128; 1];
    let bytes = out.as_mut_ptr().cast::<u8>();
    // SAFETY: each write stays within the 16 bytes of `out`.
    unsafe {
        match base {
            Base::Half => std::ptr::write_unaligned(bytes.cast::<u16>(), f32_to_f16(value)),
            Base::Float => std::ptr::write_unaligned(bytes.cast::<f32>(), value),
            Base::Double => std::ptr::write_unaligned(bytes.cast::<f64>(), f64::from(value)),
            Base::Int => std::ptr::write_unaligned(bytes.cast::<i32>(), value as i32),
        }
    }
    out
}

/// IEEE 754 binary16 bits of `value`, rounded to nearest, ties to even.
fn f32_to_f16(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exponent = ((bits >> 23) & 0xff) as i32;
    let mantissa = bits & 0x007f_ffff;
    if exponent == 0xff {
        let nan = if mantissa != 0 { 0x0200 } else { 0 };
        return sign | 0x7c00 | nan;
    }
    let half_exponent = exponent - 127 + 15;
    if half_exponent >= 0x1f {
        return sign | 0x7c00;
    }
    if half_exponent <= 0 {
        if half_exponent < -10 {
            return sign;
        }
        let full = mantissa | 0x0080_0000;
        let shift = (14 - half_exponent) as u32;
        let half = full >> shift;
        let rest = full & ((1 << shift) - 1);
        let halfway = 1 << (shift - 1);
        let round = rest > halfway || (rest == halfway && half & 1 == 1);
        return sign | (half + u32::from(round)) as u16;
    }
    let half = ((half_exponent as u32) << 10) | (mantissa >> 13);
    let rest = mantissa & 0x1fff;
    let round = rest > 0x1000 || (rest == 0x1000 && half & 1 == 1);
    sign | (half + u32::from(round)) as u16
}

/// Code-generated forward-to-host-lib dispatch (see `smolvm-cuda-codegen`).
/// Each `include!`d module exposes a `GenLib` with `load()` + `dispatch()`.
mod gen_cublas {
    #![allow(non_snake_case, clippy::unnecessary_cast, unused_mut, dead_code)]
    use super::*;
    include!("../generated/cublas_host.rs");
}
mod gen_cudnn {
    #![allow(non_snake_case, clippy::unnecessary_cast, unused_mut, dead_code)]
    use super::*;
    include!("../generated/cudnn_host.rs");
}

/// Library ids on the `LibCall` wire (must match the generated `LIB_ID`).
const LIB_CUBLAS: u8 = 1;
const LIB_CUDNN: u8 = 2;
/// cuDNN v8 backend (graph) API — hand-marshaled, not codegen (opaque
/// descriptors + typed attribute arrays).
const LIB_CUDNN_BACKEND: u8 = 3;
const LIB_CUBLASLT: u8 = 4;
const LIB_CUDNN_BN: u8 = 5;
/// Driver-API extras forwarded over the generic LibCall transport (no proto
/// change needed): func 0 = cuTensorMapEncodeTiled (Hopper TMA descriptors).
const LIB_DRIVER_TMA: u8 = 6;

/// Hand-declared cuBLAS entry points (subset). `cublasStatus_t` is an enum (i32).
struct Cublas {
    _lib: Library,
    create: unsafe extern "C" fn(*mut *mut c_void) -> c_int,
    destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
    set_stream: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    #[allow(clippy::type_complexity)]
    sgemm: unsafe extern "C" fn(
        *mut c_void, // handle
        c_int,       // transa
        c_int,       // transb
        c_int,
        c_int,
        c_int, // m,n,k
        *const f32,
        *const f32,
        c_int, // alpha, A, lda
        *const f32,
        c_int, // B, ldb
        *const f32,
        *mut f32,
        c_int, // beta, C, ldc
    ) -> c_int,
}

/// Open a host CUDA library with auto-discovery: an env override wins, then
/// the plain soname (dlopen's ldconfig search), then the usual CUDA install
/// prefixes. Removes the need to export `SMOLVM_*_LIB` on typical hosts, where
/// the toolkit lives under `/opt/cuda` or `/usr/local/cuda` without ldconfig
/// entries.
///
/// The library stays loaded for the life of the process: an object created in
/// it can outlive the backend that opened it (see [`SHARED_OBJECTS`]).
pub(super) fn open_host_lib(env_var: &str, sonames: &[&str]) -> Result<Library, String> {
    let lib = find_host_lib(env_var, sonames)?;
    std::mem::forget(find_host_lib(env_var, sonames));
    Ok(lib)
}

fn find_host_lib(env_var: &str, sonames: &[&str]) -> Result<Library, String> {
    if let Ok(path) = std::env::var(env_var) {
        // SAFETY: loading a user-designated shared library.
        return unsafe { Library::new(&path).map_err(|e| format!("load {path}: {e}")) };
    }
    const PREFIXES: &[&str] = &[
        "", // plain soname: dlopen's own ldconfig search
        "/opt/cuda/lib64/",
        "/usr/local/cuda/lib64/",
        "/usr/lib/x86_64-linux-gnu/",
        "/usr/lib64/",
        "/usr/lib/",
    ];
    let mut last_err = String::new();
    for soname in sonames {
        for prefix in PREFIXES {
            let cand = format!("{prefix}{soname}");
            // SAFETY: probing well-known system library locations.
            match unsafe { Library::new(&cand) } {
                Ok(lib) => return Ok(lib),
                Err(e) => last_err = format!("load {cand}: {e}"),
            }
        }
    }
    Err(format!(
        "{last_err} (set {env_var} to the library path if it lives elsewhere)"
    ))
}

impl Cublas {
    fn load() -> Result<Cublas, String> {
        unsafe {
            let lib = open_host_lib(
                "SMOLVM_CUBLAS_LIB",
                &["libcublas.so", "libcublas.so.13", "libcublas.so.12"],
            )?;
            let c = Cublas {
                create: sym(&lib, b"cublasCreate_v2\0")?,
                destroy: sym(&lib, b"cublasDestroy_v2\0")?,
                set_stream: sym(&lib, b"cublasSetStream_v2\0")?,
                sgemm: sym(&lib, b"cublasSgemm_v2\0")?,
                _lib: lib,
            };
            Ok(c)
        }
    }
}

/// Hand-declared nvcomp batched Deflate entry points (uniform batched ABI).
struct Nvcomp {
    _lib: Library,
    temp_size: unsafe extern "C" fn(usize, usize, *mut usize, usize) -> c_int,
    #[allow(clippy::type_complexity)]
    decompress: unsafe extern "C" fn(
        *const *const c_void, // device_compressed_ptrs
        *const usize,         // device_compressed_bytes
        *const usize,         // device_uncompressed_bytes
        *mut usize,           // device_actual_uncompressed_bytes (nullable)
        usize,                // batch_size
        *mut c_void,          // device_temp
        usize,                // temp_bytes
        *const *mut c_void,   // device_uncompressed_ptrs
        *mut c_int,           // device_statuses (nullable)
        *mut c_void,          // stream (CUstream)
    ) -> c_int,
}

impl Nvcomp {
    fn load() -> Result<Nvcomp, String> {
        let path = std::env::var("SMOLVM_NVCOMP_LIB")
            .map_err(|_| "SMOLVM_NVCOMP_LIB not set".to_string())?;
        unsafe {
            let lib = Library::new(&path).map_err(|e| format!("load {path}: {e}"))?;
            let n = Nvcomp {
                temp_size: sym(&lib, b"nvcompBatchedDeflateDecompressGetTempSizeEx\0")?,
                decompress: sym(&lib, b"nvcompBatchedDeflateDecompressAsync\0")?,
                _lib: lib,
            };
            Ok(n)
        }
    }
}

/// The incremental `cuLibraryLoadData` builds open on one connection
/// (generic library id 6, functions 3..=5 and 10). Images are buffered in
/// host memory until their build is completed or cancelled, so the byte
/// budget is charged over every open build, not per build, and the number
/// of open builds is bounded: the guest shim opens one per thread inside
/// `cuLibraryLoadData` and closes it before returning, but a guest that
/// speaks the protocol itself may open any number and never close them.
#[derive(Default)]
struct LibraryBuilds {
    builds: std::collections::HashMap<u64, (u32, Vec<Vec<u8>>)>,
    next: u64,
}

impl LibraryBuilds {
    /// One primary image plus up to 4096 v2 prelinked dependencies.
    const MAX_IMAGES: usize = 4097;
    /// Image bytes buffered across every open build on the connection.
    const MAX_BYTES: usize = 2 * 1024 * 1024 * 1024;
    /// Builds open at once: one per guest thread inside `cuLibraryLoadData`.
    const MAX_OPEN: usize = 64;

    /// Open an empty build of `kind`; `None` when too many are already open.
    fn open(&mut self, kind: u32) -> Option<u64> {
        if self.builds.len() >= Self::MAX_OPEN {
            return None;
        }
        let build = self.next.max(1);
        self.next = build.wrapping_add(1).max(1);
        self.builds.insert(build, (kind, Vec::new()));
        Some(build)
    }

    /// Append `image` to `build`; `false` when the build is unknown, the
    /// image empty, or a limit would be exceeded.
    fn add_image(&mut self, build: u64, image: Vec<u8>) -> bool {
        let total = self
            .builds
            .values()
            .flat_map(|(_, images)| images)
            .try_fold(0usize, |n, image| n.checked_add(image.len()))
            .and_then(|n| n.checked_add(image.len()));
        let Some((_, images)) = self.builds.get_mut(&build) else {
            return false;
        };
        if image.is_empty()
            || images.len() >= Self::MAX_IMAGES
            || total.is_none_or(|n| n > Self::MAX_BYTES)
        {
            return false;
        }
        images.push(image);
        true
    }

    /// Close `build`, returning its kind and images.
    fn take(&mut self, build: u64) -> Option<(u32, Vec<Vec<u8>>)> {
        self.builds.remove(&build)
    }
}

unsafe fn sym<T>(lib: &Library, name: &[u8]) -> Result<T, String> {
    let s: Symbol<T> = lib
        .get(name)
        .map_err(|e| format!("symbol {}: {e}", String::from_utf8_lossy(name)))?;
    // Transmute the borrowed Symbol into a bare fn pointer; `_lib` in the
    // struct keeps the library loaded for the pointer's whole lifetime.
    Ok(std::ptr::read(&s as *const Symbol<T> as *const T))
}

/// Resolve `primary`, falling back to `fallback` — for entry points whose
/// canonical name gained a `_v2` suffix in a later CUDA release.
unsafe fn sym2<T>(lib: &Library, primary: &[u8], fallback: &[u8]) -> Result<T, String> {
    sym(lib, primary).or_else(|_| sym(lib, fallback))
}

impl GpuBackend {
    /// Load the driver and resolve every entry point. Returns the library name
    /// + error string on failure so the caller can fall back (e.g. to CPU).
    pub fn load() -> Result<GpuBackend, String> {
        unsafe {
            let lib = Library::new(CUDA_LIB).map_err(|e| format!("load {CUDA_LIB}: {e}"))?;
            let b = GpuBackend {
                init: sym(&lib, b"cuInit\0")?,
                device_get_count: sym(&lib, b"cuDeviceGetCount\0")?,
                device_get_name: sym(&lib, b"cuDeviceGetName\0")?,
                device_total_mem: sym(&lib, b"cuDeviceTotalMem_v2\0")?,
                driver_get_version: sym(&lib, b"cuDriverGetVersion\0")?,
                device_get_attribute: sym(&lib, b"cuDeviceGetAttribute\0")?,
                device_get_uuid: sym2(&lib, b"cuDeviceGetUuid_v2\0", b"cuDeviceGetUuid\0")?,
                device_get_pci_bus_id: sym(&lib, b"cuDeviceGetPCIBusId\0")?,
                device_get_by_pci_bus_id: sym(&lib, b"cuDeviceGetByPCIBusId\0")?,
                device_can_access_peer: sym(&lib, b"cuDeviceCanAccessPeer\0")?,
                ctx_create: sym(&lib, b"cuCtxCreate_v2\0")?,
                ctx_destroy: sym(&lib, b"cuCtxDestroy_v2\0")?,
                ctx_set_current: sym(&lib, b"cuCtxSetCurrent\0")?,
                ctx_get_current: sym(&lib, b"cuCtxGetCurrent\0")?,
                ctx_enable_peer_access: sym(&lib, b"cuCtxEnablePeerAccess\0")?,
                ctx_disable_peer_access: sym(&lib, b"cuCtxDisablePeerAccess\0")?,
                ctx_get_stream_priority_range: sym(&lib, b"cuCtxGetStreamPriorityRange\0")?,
                primary_ctx_retain: sym(&lib, b"cuDevicePrimaryCtxRetain\0")?,
                primary_ctx_release: sym2(
                    &lib,
                    b"cuDevicePrimaryCtxRelease_v2\0",
                    b"cuDevicePrimaryCtxRelease\0",
                )?,
                primary_ctx_get_state: sym(&lib, b"cuDevicePrimaryCtxGetState\0").ok(),
                current_ctx: 0,
                module_load_data: sym(&lib, b"cuModuleLoadData\0")?,
                module_get_function: sym(&lib, b"cuModuleGetFunction\0")?,
                module_get_global: sym2(&lib, b"cuModuleGetGlobal_v2\0", b"cuModuleGetGlobal\0")?,
                module_unload: sym(&lib, b"cuModuleUnload\0")?,
                module_get_loading_mode: sym(&lib, b"cuModuleGetLoadingMode\0").ok(),
                library_load_data: sym(&lib, b"cuLibraryLoadData\0").ok(),
                library_unload: sym(&lib, b"cuLibraryUnload\0").ok(),
                library_get_kernel: sym(&lib, b"cuLibraryGetKernel\0").ok(),
                library_get_module: sym(&lib, b"cuLibraryGetModule\0").ok(),
                kernel_get_function: sym(&lib, b"cuKernelGetFunction\0").ok(),
                kernel_get_attribute: sym(&lib, b"cuKernelGetAttribute\0").ok(),
                kernel_set_attribute: sym(&lib, b"cuKernelSetAttribute\0").ok(),
                cuda_library_builds: LibraryBuilds::default(),
                live_cuda_libraries: std::collections::HashSet::new(),
                cuda_library_modules: std::collections::HashMap::new(),
                func_get_param_info: sym(&lib, b"cuFuncGetParamInfo\0").ok(),
                kernel_get_param_info: sym(&lib, b"cuKernelGetParamInfo\0").ok(),
                func_set_attribute: sym(&lib, b"cuFuncSetAttribute\0")?,
                func_get_attribute: sym(&lib, b"cuFuncGetAttribute\0")?,
                mem_alloc: sym(&lib, b"cuMemAlloc_v2\0")?,
                mem_free: sym(&lib, b"cuMemFree_v2\0")?,
                mem_pool_create: sym(&lib, b"cuMemPoolCreate\0")?,
                mem_pool_destroy: sym(&lib, b"cuMemPoolDestroy\0")?,
                mem_pool_set_attribute: sym(&lib, b"cuMemPoolSetAttribute\0")?,
                mem_pool_get_attribute: sym(&lib, b"cuMemPoolGetAttribute\0")?,
                mem_pool_set_access: sym(&lib, b"cuMemPoolSetAccess\0")?,
                mem_pool_get_access: sym(&lib, b"cuMemPoolGetAccess\0")?,
                mem_pool_trim_to: sym(&lib, b"cuMemPoolTrimTo\0")?,
                mem_alloc_from_pool_async: sym(&lib, b"cuMemAllocFromPoolAsync\0")?,
                mem_alloc_async: sym(&lib, b"cuMemAllocAsync\0")?,
                mem_free_async: sym(&lib, b"cuMemFreeAsync\0")?,
                device_get_default_mem_pool: sym(&lib, b"cuDeviceGetDefaultMemPool\0")?,
                device_get_mem_pool: sym(&lib, b"cuDeviceGetMemPool\0")?,
                device_set_mem_pool: sym(&lib, b"cuDeviceSetMemPool\0")?,
                memcpy_htod: sym(&lib, b"cuMemcpyHtoD_v2\0")?,
                memcpy_dtoh: sym(&lib, b"cuMemcpyDtoH_v2\0")?,
                memcpy_dtod: sym(&lib, b"cuMemcpyDtoD_v2\0")?,
                memset_d8: sym(&lib, b"cuMemsetD8_v2\0")?,
                mem_get_info: sym(&lib, b"cuMemGetInfo_v2\0")?,
                mem_host_register: sym(&lib, b"cuMemHostRegister_v2\0").ok(),
                mem_host_get_device_pointer: sym2(
                    &lib,
                    b"cuMemHostGetDevicePointer_v2\0",
                    b"cuMemHostGetDevicePointer\0",
                )
                .ok(),
                mem_host_unregister: sym(&lib, b"cuMemHostUnregister\0").ok(),
                launch_kernel: sym(&lib, b"cuLaunchKernel\0")?,
                ctx_synchronize: sym(&lib, b"cuCtxSynchronize\0")?,
                stream_create: sym(&lib, b"cuStreamCreate\0")?,
                stream_begin_capture: sym2(
                    &lib,
                    b"cuStreamBeginCapture_v2\0",
                    b"cuStreamBeginCapture\0",
                )?,
                thread_exchange_capture_mode: sym(&lib, b"cuThreadExchangeStreamCaptureMode\0")?,
                stream_end_capture: sym(&lib, b"cuStreamEndCapture\0")?,
                stream_get_capture_info: sym2(
                    &lib,
                    b"cuStreamGetCaptureInfo\0",
                    b"cuStreamGetCaptureInfo_v2\0",
                )?,
                graph_instantiate_with_flags: sym(&lib, b"cuGraphInstantiateWithFlags\0")?,
                graph_launch: sym(&lib, b"cuGraphLaunch\0")?,
                // The unversioned symbol retains the legacy four-argument ABI
                // on older drivers; the public CUDA 12+ header maps the modern
                // result-info API to this explicit v2 symbol.
                graph_exec_update: sym(&lib, b"cuGraphExecUpdate_v2\0")?,
                graph_exec_destroy: sym(&lib, b"cuGraphExecDestroy\0")?,
                graph_destroy: sym(&lib, b"cuGraphDestroy\0")?,
                graph_get_nodes: sym(&lib, b"cuGraphGetNodes\0")?,
                graph_create: sym(&lib, b"cuGraphCreate\0")?,
                graph_add_kernel_node: sym(&lib, b"cuGraphAddKernelNode_v2\0")?,
                graph_node_get_dependencies: sym(&lib, b"cuGraphNodeGetDependencies\0")?,
                graph_add_dependencies: sym(&lib, b"cuGraphAddDependencies\0")?,
                graph_node_get_type: sym(&lib, b"cuGraphNodeGetType\0")?,
                graph_kernel_node_get_params: sym(&lib, b"cuGraphKernelNodeGetParams_v2\0")?,
                graph_exec_kernel_node_set_params: sym(
                    &lib,
                    b"cuGraphExecKernelNodeSetParams_v2\0",
                )?,
                graph_memset_node_get_params: sym(&lib, b"cuGraphMemsetNodeGetParams\0")?,
                graph_exec_memset_node_set_params: sym(&lib, b"cuGraphExecMemsetNodeSetParams\0")?,
                graph_memcpy_node_get_params: sym(&lib, b"cuGraphMemcpyNodeGetParams\0")?,
                graph_exec_memcpy_node_set_params: sym(&lib, b"cuGraphExecMemcpyNodeSetParams\0")?,
                memset_d8_async: sym(&lib, b"cuMemsetD8Async\0")?,
                memcpy_dtod_async: sym2(&lib, b"cuMemcpyDtoDAsync_v2\0", b"cuMemcpyDtoDAsync\0")?,
                memcpy_peer_async: sym2(&lib, b"cuMemcpyPeerAsync_v2\0", b"cuMemcpyPeerAsync\0")?,
                ipc_get_mem_handle: sym(&lib, b"cuIpcGetMemHandle\0")?,
                ipc_open_mem_handle: sym2(
                    &lib,
                    b"cuIpcOpenMemHandle_v2\0",
                    b"cuIpcOpenMemHandle\0",
                )?,
                ipc_close_mem_handle: sym(&lib, b"cuIpcCloseMemHandle\0")?,
                ipc_get_event_handle: sym(&lib, b"cuIpcGetEventHandle\0")?,
                ipc_open_event_handle: sym(&lib, b"cuIpcOpenEventHandle\0")?,
                stream_destroy: sym2(&lib, b"cuStreamDestroy_v2\0", b"cuStreamDestroy\0")?,
                stream_synchronize: sym(&lib, b"cuStreamSynchronize\0")?,
                stream_query: sym(&lib, b"cuStreamQuery\0")?,
                stream_wait_event: sym(&lib, b"cuStreamWaitEvent\0")?,
                vmm_address_reserve: sym(&lib, b"cuMemAddressReserve\0").ok(),
                vmm_create: sym(&lib, b"cuMemCreate\0").ok(),
                vmm_map: sym(&lib, b"cuMemMap\0").ok(),
                vmm_set_access: sym(&lib, b"cuMemSetAccess\0").ok(),
                vmm_unmap: sym(&lib, b"cuMemUnmap\0").ok(),
                vmm_release: sym(&lib, b"cuMemRelease\0").ok(),
                vmm_address_free: sym(&lib, b"cuMemAddressFree\0").ok(),
                vmm_export: sym(&lib, b"cuMemExportToShareableHandle\0").ok(),
                vmm_import: sym(&lib, b"cuMemImportFromShareableHandle\0").ok(),
                vmm_granularity: sym(&lib, b"cuMemGetAllocationGranularity\0").ok(),
                event_query: sym(&lib, b"cuEventQuery\0")?,
                event_create: sym(&lib, b"cuEventCreate\0")?,
                event_destroy: sym2(&lib, b"cuEventDestroy_v2\0", b"cuEventDestroy\0")?,
                event_record: sym(&lib, b"cuEventRecord\0")?,
                event_synchronize: sym(&lib, b"cuEventSynchronize\0")?,
                event_elapsed_time: sym(&lib, b"cuEventElapsedTime\0")?,
                nvcomp: None,
                cublas: None,
                cublas_gen: None,
                cudnn_gen: None,
                cudnn_backend: None,
                vhandles: if std::env::var_os("SMOLVM_CUDA_CLONE_LAYOUT").is_some() {
                    // Clone worker: every channel serves the SAME guest, so
                    // all backend instances share ONE handle map. Per-channel
                    // snapshot adoption loses handles created after the
                    // snapshot (guest creates a cuBLAS handle on one channel,
                    // GEMMs flow on another → vh-miss → NOT_INITIALIZED).
                    static WORKER_VHANDLES: std::sync::OnceLock<std::sync::Arc<VhMap>> =
                        std::sync::OnceLock::new();
                    WORKER_VHANDLES
                        .get_or_init(|| std::sync::Arc::new(VhMap::default()))
                        .clone()
                } else {
                    std::sync::Arc::new(VhMap::default())
                },
                shares_vhandles: std::env::var_os("SMOLVM_CUDA_CLONE_LAYOUT").is_some(),
                cublaslt: None,
                cudnn_bn: None,
                guest_ram: Vec::new(),
                #[cfg(unix)]
                proc_mem: None,
                #[cfg(unix)]
                proc_mem_regions: Vec::new(),
                registered: Vec::new(),
                mapped_host_files: Vec::new(),
                guest_ram_pin_tried: false,
                shm_pin_tried: false,
                staging: StagingBuffer::default(),
                _lib: lib,
            };
            Ok(b)
        }
    }

    /// The driver took the current context off this thread's context stack
    /// (`cuCtxDestroy` of it, or `cuCtxSetCurrent(NULL)`), which makes the
    /// one pushed before it, if any, current again: ask which.
    fn current_ctx_popped(&mut self) {
        let mut ctx: *mut c_void = std::ptr::null_mut();
        let status = unsafe { (self.ctx_get_current)(&mut ctx) };
        self.current_ctx = if status == 0 { ctx as u64 } else { 0 };
    }

    /// Take a library, its module and what came from them out of use before the
    /// driver frees them: the claims wait out a request on another connection
    /// that is still using one. Returns the module with its context.
    fn retire_library(&mut self, library: u64) -> Option<(u64, u64)> {
        super::worker_handle_take(&super::WORKER_LIBRARIES, library);
        let module = self.cuda_library_modules.remove(&library)?;
        let ctx = super::module_context(module);
        super::worker_handle_take(&super::LIBRARY_MODULES, module);
        Some((module, ctx))
    }

    /// Driver Library API bridge used by generic library id 6, functions
    /// 3..=11. Images arrive incrementally so a large static-runtime wrapper
    /// (NCCL has hundreds of fatbins) never exceeds the 256 MiB wire frame.
    fn cuda_driver_library_call(
        &mut self,
        func: u16,
        args: &[u8],
    ) -> Option<CuResult<(i32, Vec<u8>)>> {
        let read_handle = |bytes: &[u8]| -> Result<u64, c_int> {
            bytes
                .get(..8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                .ok_or(CUDA_ERROR_INVALID_VALUE)
        };
        // Library, kernel and module handles are host pointers the guest
        // holds by value, and the driver dereferences them: accept only the
        // ones this backend (libraries), this process (kernels, via
        // `register_cuda_function`) or this worker (modules) handed out.
        let read_library = |bytes: &[u8]| -> Result<u64, c_int> {
            let library = read_handle(bytes)?;
            self.live_cuda_libraries
                .contains(&library)
                .then_some(library)
                .ok_or(CUDA_ERROR_INVALID_HANDLE)
        };
        let read_kernel = |bytes: &[u8]| -> Result<(u64, FunctionOwner), c_int> {
            let kernel = read_handle(bytes)?;
            cuda_function_owner(kernel).map(|owner| (kernel, owner))
        };
        let read_module = |bytes: &[u8]| -> Result<u64, c_int> {
            let module = read_handle(bytes)?;
            super::module_is_live(module)
                .then_some(module)
                .ok_or(CUDA_ERROR_INVALID_HANDLE)
        };
        let response = |status: c_int, handle: *mut c_void| {
            Ok((
                status,
                if status == 0 {
                    (handle as u64).to_le_bytes().to_vec()
                } else {
                    Vec::new()
                },
            ))
        };

        Some(match func {
            3 => {
                let kind = args
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .filter(|kind| *kind <= 2)
                    .ok_or(CUDA_ERROR_INVALID_VALUE);
                match kind.map(|kind| self.cuda_library_builds.open(kind)) {
                    Ok(Some(build)) => response(0, build as *mut c_void),
                    Ok(None) => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                    Err(status) => response(status, std::ptr::null_mut()),
                }
            }
            4 => match read_handle(args) {
                Ok(_) if args.len() <= 8 => {
                    response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut())
                }
                Ok(build) => {
                    let added = checked_module_image(&args[8..]).and_then(|image| {
                        self.cuda_library_builds
                            .add_image(build, image)
                            .then_some(())
                            .ok_or(CUDA_ERROR_INVALID_VALUE)
                    });
                    response(added.err().unwrap_or(0), std::ptr::null_mut())
                }
                Err(status) => response(status, std::ptr::null_mut()),
            },
            5 => match read_handle(args) {
                Ok(build) => match self.cuda_library_builds.take(build) {
                    Some((kind, images)) if !images.is_empty() => {
                        let Some(load) = self.library_load_data else {
                            return Some(response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()));
                        };
                        if (kind < 2 && images.len() != 1) || (kind == 2 && images.len() < 2) {
                            response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut())
                        } else {
                            let pointers: Vec<*const c_void> = images
                                .iter()
                                .skip(if kind == 2 { 1 } else { 0 })
                                .map(|image| image.as_ptr().cast())
                                .chain(std::iter::once(std::ptr::null()))
                                .collect();
                            let wrapper = FatbincWrapper {
                                magic: 0x4662_43b1,
                                version: kind,
                                data: images[0].as_ptr().cast(),
                                filename_or_fatbins: if kind == 2 {
                                    pointers.as_ptr().cast()
                                } else {
                                    std::ptr::null()
                                },
                            };
                            let code = if kind == 0 {
                                images[0].as_ptr().cast()
                            } else {
                                (&wrapper as *const FatbincWrapper).cast()
                            };
                            let mut library = std::ptr::null_mut();
                            let status = unsafe {
                                load(
                                    &mut library,
                                    code,
                                    std::ptr::null_mut(),
                                    std::ptr::null_mut(),
                                    0,
                                    std::ptr::null_mut(),
                                    std::ptr::null_mut(),
                                    0,
                                )
                            };
                            if status == 0 {
                                self.live_cuda_libraries.insert(library as u64);
                                super::worker_handle_register(
                                    &super::WORKER_LIBRARIES,
                                    library as u64,
                                    0,
                                );
                            }
                            response(status, library)
                        }
                    }
                    _ => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                },
                Err(status) => response(status, std::ptr::null_mut()),
            },
            6 => match (read_library(args), self.library_unload) {
                (Ok(library), Some(unload)) => {
                    let module = self.retire_library(library);
                    let functions = RetiredFunctions::of(|owner| owner.library == library);
                    let status = unsafe { unload(library as *mut c_void) };
                    if status == 0 {
                        self.live_cuda_libraries.remove(&library);
                    } else {
                        functions.kept();
                        super::worker_handle_register(&super::WORKER_LIBRARIES, library, 0);
                        if let Some((module, ctx)) = module {
                            self.cuda_library_modules.insert(library, module);
                            super::worker_handle_register(&super::LIBRARY_MODULES, module, ctx);
                        }
                    }
                    response(status, std::ptr::null_mut())
                }
                (Err(status), _) => response(status, std::ptr::null_mut()),
                (_, None) => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
            },
            7 => match (read_library(args), self.library_get_kernel) {
                (Ok(library), Some(get_kernel)) if args.len() > 8 => {
                    match CString::new(&args[8..]) {
                        Ok(name) => {
                            let mut kernel = std::ptr::null_mut();
                            let status = unsafe {
                                get_kernel(&mut kernel, library as *mut c_void, name.as_ptr())
                            };
                            if status == 0 {
                                register_cuda_function(
                                    kernel as u64,
                                    FunctionOwner {
                                        library,
                                        ..FunctionOwner::default()
                                    },
                                );
                            }
                            response(status, kernel)
                        }
                        Err(_) => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                    }
                }
                (Err(status), _) => response(status, std::ptr::null_mut()),
                (_, None) => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
                _ => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
            },
            8 => match (read_kernel(args), self.kernel_get_function) {
                (Ok((kernel, owner)), Some(get_function)) => {
                    let mut function = std::ptr::null_mut();
                    let status = unsafe { get_function(&mut function, kernel as *mut c_void) };
                    if status == 0 {
                        register_cuda_function(
                            function as u64,
                            FunctionOwner {
                                ctx: self.current_ctx,
                                ..owner
                            },
                        );
                    }
                    response(status, function)
                }
                (Err(status), _) => response(status, std::ptr::null_mut()),
                (_, None) => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
            },
            9 => match (read_library(args), self.library_get_module) {
                (Ok(library), Some(get_module)) => {
                    let mut module = std::ptr::null_mut();
                    let status = unsafe { get_module(&mut module, library as *mut c_void) };
                    if status == 0 {
                        self.cuda_library_modules.insert(library, module as u64);
                        super::worker_handle_register(
                            &super::LIBRARY_MODULES,
                            module as u64,
                            self.current_ctx,
                        );
                    }
                    response(status, module)
                }
                (Err(status), _) => response(status, std::ptr::null_mut()),
                (_, None) => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
            },
            10 => match read_handle(args) {
                Ok(build) => response(
                    if self.cuda_library_builds.take(build).is_some() {
                        0
                    } else {
                        CUDA_ERROR_INVALID_VALUE
                    },
                    std::ptr::null_mut(),
                ),
                Err(status) => response(status, std::ptr::null_mut()),
            },
            11 => match read_module(args) {
                Ok(module) if args.len() > 8 => match CString::new(&args[8..]) {
                    Ok(name) => {
                        let mut pointer = 0u64;
                        let mut bytes = 0usize;
                        let status = unsafe {
                            (self.module_get_global)(
                                &mut pointer,
                                &mut bytes,
                                module as *mut c_void,
                                name.as_ptr(),
                            )
                        };
                        Ok((
                            status,
                            if status == 0 {
                                [pointer.to_le_bytes(), (bytes as u64).to_le_bytes()].concat()
                            } else {
                                Vec::new()
                            },
                        ))
                    }
                    Err(_) => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                },
                Ok(_) => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                Err(status) => response(status, std::ptr::null_mut()),
            },
            12 => {
                let parsed = args
                    .get(..16)
                    .and_then(|bytes| {
                        Some((
                            u64::from_le_bytes(bytes[..8].try_into().ok()?),
                            u64::from_le_bytes(bytes[8..].try_into().ok()?),
                        ))
                    })
                    .filter(|(_, len)| *len != 0);
                match (parsed, self.mem_host_register) {
                    (Some((gpa, len)), Some(register)) => {
                        let Some(hva) = self.gpa_to_hva(gpa, len) else {
                            return Some(response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()));
                        };
                        let mut unified = 0;
                        let attribute_status =
                            unsafe { (self.device_get_attribute)(&mut unified, 41, 0) };
                        if attribute_status != 0 || unified == 0 {
                            return Some(response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()));
                        }
                        if containing_registered_range(&self.registered, hva, len).is_some() {
                            return Some(response(0, hva as *mut c_void));
                        }
                        let status = unsafe { register(hva as *mut c_void, len as usize, 2) };
                        if status == 0 {
                            self.registered.push((hva, len));
                        }
                        response(status, hva as *mut c_void)
                    }
                    _ => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
                }
            }
            13 => {
                let parsed = args.get(..16).and_then(|bytes| {
                    Some((
                        u64::from_le_bytes(bytes[..8].try_into().ok()?),
                        u64::from_le_bytes(bytes[8..].try_into().ok()?),
                    ))
                });
                match parsed {
                    Some((hva, len)) => {
                        let owned =
                            self.registered
                                .iter()
                                .position(|&(registered, registered_len)| {
                                    registered == hva && registered_len == len
                                });
                        match (owned, self.mem_host_unregister) {
                            (Some(index), Some(unregister)) => {
                                let status = unsafe { unregister(hva as *mut c_void) };
                                if status == 0 {
                                    self.registered.swap_remove(index);
                                    self.unmap_mapped_host_file(hva, len);
                                }
                                response(status, std::ptr::null_mut())
                            }
                            // A containing whole-RAM pin owns this allocation;
                            // keep it until the backend's normal teardown.
                            _ if containing_registered_range(&self.registered, hva, len)
                                .is_some() =>
                            {
                                response(0, std::ptr::null_mut())
                            }
                            _ => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                        }
                    }
                    None => response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()),
                }
            }
            #[cfg(target_os = "linux")]
            14 => {
                use std::os::unix::io::AsRawFd;
                const TMPFS_MAGIC: libc::c_long = 0x0102_1994;
                const MAX_HOST_ALLOCATION: u64 = 256 * 1024 * 1024;

                let parsed = args.get(..8).and_then(|bytes| {
                    let len = u64::from_le_bytes(bytes.try_into().ok()?);
                    (len > 0 && len <= MAX_HOST_ALLOCATION && args.len() > 8)
                        .then_some((len, &args[8..]))
                });
                match (parsed, self.mem_host_register) {
                    (Some((len, name)), Some(register)) => {
                        let Ok(len_usize) = usize::try_from(len) else {
                            return Some(response(CUDA_ERROR_INVALID_VALUE, std::ptr::null_mut()));
                        };
                        let file = match super::open_ring_file(name, len_usize) {
                            Ok(file) => file,
                            Err(status) => {
                                return Some(response(status, std::ptr::null_mut()));
                            }
                        };
                        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0
                            || !is_tmpfs(&stat, TMPFS_MAGIC)
                        {
                            return Some(response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()));
                        }
                        // Past either cap the guest falls back to registering
                        // its own RAM, as it does when the mapping itself fails.
                        if !reserve_host_file_mapping(
                            &MAPPED_HOST_FILES,
                            self.mapped_host_files.len(),
                        ) {
                            return Some(response(2, std::ptr::null_mut()));
                        }
                        let mapping = unsafe {
                            libc::mmap(
                                std::ptr::null_mut(),
                                len_usize,
                                libc::PROT_READ | libc::PROT_WRITE,
                                libc::MAP_SHARED,
                                file.as_raw_fd(),
                                0,
                            )
                        };
                        if mapping == libc::MAP_FAILED {
                            MAPPED_HOST_FILES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                            return Some(response(2, std::ptr::null_mut()));
                        }
                        let hva = mapping as u64;
                        let mut unified = 0;
                        let attribute_status =
                            unsafe { (self.device_get_attribute)(&mut unified, 41, 0) };
                        if attribute_status != 0 || unified == 0 {
                            unsafe { libc::munmap(mapping, len_usize) };
                            MAPPED_HOST_FILES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                            return Some(response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()));
                        }
                        let status = unsafe { register(mapping, len_usize, 2) };
                        if status == 0 {
                            self.registered.push((hva, len));
                            self.mapped_host_files.push((hva, len));
                            // The guest can still shrink the file under the
                            // mapping; a SIGBUS in it must not take the
                            // process down (see `GuestFileMap` in host.rs).
                            super::GuestFileMap::register(hva as usize, len_usize);
                        } else {
                            unsafe { libc::munmap(mapping, len_usize) };
                            MAPPED_HOST_FILES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        response(status, mapping)
                    }
                    _ => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
                }
            }
            15 => {
                let parsed = args.get(..16).and_then(|bytes| {
                    Some((
                        u64::from_le_bytes(bytes[..8].try_into().ok()?),
                        i32::from_le_bytes(bytes[8..12].try_into().ok()?),
                        i32::from_le_bytes(bytes[12..16].try_into().ok()?),
                    ))
                });
                match (parsed, self.kernel_get_attribute) {
                    (Some((kernel, attrib, device)), Some(get_attribute)) => {
                        if let Err(status) = validate_cuda_function(kernel) {
                            return Some(response(status, std::ptr::null_mut()));
                        }
                        let mut value = 0;
                        let status = unsafe {
                            get_attribute(&mut value, attrib, kernel as *mut c_void, device)
                        };
                        Ok((
                            status,
                            if status == 0 {
                                value.to_le_bytes().to_vec()
                            } else {
                                Vec::new()
                            },
                        ))
                    }
                    _ => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
                }
            }
            16 => {
                let parsed = args.get(..20).and_then(|bytes| {
                    Some((
                        u64::from_le_bytes(bytes[..8].try_into().ok()?),
                        i32::from_le_bytes(bytes[8..12].try_into().ok()?),
                        i32::from_le_bytes(bytes[12..16].try_into().ok()?),
                        i32::from_le_bytes(bytes[16..20].try_into().ok()?),
                    ))
                });
                match (parsed, self.kernel_set_attribute) {
                    (Some((kernel, attrib, value, device)), Some(set_attribute)) => {
                        if let Err(status) = validate_cuda_function(kernel) {
                            return Some(response(status, std::ptr::null_mut()));
                        }
                        let status =
                            unsafe { set_attribute(attrib, value, kernel as *mut c_void, device) };
                        response(status, std::ptr::null_mut())
                    }
                    _ => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
                }
            }
            17 => match self.module_get_loading_mode {
                Some(get_loading_mode) if args.is_empty() => {
                    let mut mode = 0;
                    let status = unsafe { get_loading_mode(&mut mode) };
                    Ok((
                        status,
                        if status == 0 {
                            mode.to_le_bytes().to_vec()
                        } else {
                            Vec::new()
                        },
                    ))
                }
                _ => response(CUDA_ERROR_NOT_SUPPORTED, std::ptr::null_mut()),
            },
            _ => return None,
        })
    }
}

/// Map a raw `CUresult`: 0 → `Ok`, else the code as `Err`.
fn chk(code: CuResultCode) -> CuResult<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(code)
    }
}

/// Registry of live sessions' `vhandles` maps, keyed by lineage token. Holds
/// `Weak` refs so a session's entry evaporates when its connection closes; a
/// fork clone resuming a dead token just starts with an empty map. Lets a
/// clone's fresh connection adopt a snapshot of its (frozen) parent's handle
/// map — see [`GpuBackend::begin_session`].
type VhMap = std::sync::Mutex<Handles>;
static HANDOFF: std::sync::Mutex<Option<std::collections::HashMap<u64, std::sync::Weak<VhMap>>>> =
    std::sync::Mutex::new(None);

/// Library objects (real pointers) a handoff copied into a second session's
/// map → how many sessions' maps name them. The parent is not frozen in
/// general — a golden's reconnect and a forked guest process both resume a
/// token whose session keeps serving — so a destroy on one side only retires
/// that session's names ([`vh_retire`]): the others would keep handing the
/// freed pointer to the library. The last session to let go of an object
/// frees it, and its entry here goes with it.
static SHARED_OBJECTS: std::sync::Mutex<Option<std::collections::HashMap<u64, usize>>> =
    std::sync::Mutex::new(None);

/// Serialises the library calls of every session a handoff gave the same
/// objects. [`SHARED_OBJECTS`] keeps such an object alive; this keeps two
/// sessions' threads from being inside the library on it at the same moment,
/// which cuDNN does not allow (its handles and descriptors carry no lock).
type LineageLock = std::sync::Arc<std::sync::Mutex<()>>;

/// What a session's `vhandles` mutex guards: its handle table, and the lock
/// its library calls hold (see [`GpuBackend::gen_lib_call`]). They are kept
/// together so a handoff cannot copy one without the other: whichever token
/// the table is resumed through, the copy serialises with every session that
/// can name the same objects.
#[derive(Clone, Default)]
struct Handles {
    table: VhTable,
    serial: LineageLock,
}

/// A session forgets `real`. Whether another session's map still names it.
fn let_go_of_shared(real: u64) -> bool {
    let mut shared = SHARED_OBJECTS.lock().unwrap();
    let Some(shared) = shared.as_mut() else {
        return false;
    };
    let Some(sessions) = shared.get_mut(&real) else {
        return false;
    };
    *sessions -= 1;
    let still_named = *sessions > 0;
    if !still_named {
        shared.remove(&real);
    }
    still_named
}

/// The distinct objects a handle table names, each with its kind.
fn objects_in(table: &VhTable) -> std::collections::HashMap<u64, VhKind> {
    table
        .values()
        .filter(|&&(_, real)| real != 0)
        .map(|&(kind, real)| (real, kind))
        .collect()
}

fn next_lineage_token<V>(taken: &std::collections::HashMap<u64, V>) -> u64 {
    // Random, so one machine's session cannot name another's map by guessing
    // the next number. 0 means "no handoff" on the wire: it is never drawn, and
    // it is the answer when there is no randomness (the clone starts empty).
    loop {
        let mut token = [0u8; 8];
        if getrandom::fill(&mut token).is_err() {
            return 0;
        }
        let token = u64::from_le_bytes(token);
        if token != 0 && !taken.contains_key(&token) {
            return token;
        }
    }
}

/// Adopt `resume_token`'s descriptor map into `dst`, then register `dst` under
/// a fresh token and return it. The parent's entries are real host pointers
/// valid in the shared primary context, so copying id→pointer pairs is enough
/// for a fork clone to keep using them. The parent may well stay live, so the
/// copied objects are counted in [`SHARED_OBJECTS`] under the parent's map
/// lock (the lock its destroys hold while they decide whether to free) and
/// outlive either session's destroy, and `dst` takes over the parent's
/// [`LineageLock`] with the table so the two never call the library on one of
/// them at once. What `dst` held before comes back with the token, for the
/// caller to destroy. Closed sessions' entries (dead `Weak`s) are pruned on
/// the way through.
fn handoff_register(dst: &std::sync::Arc<VhMap>, resume_token: u64) -> (u64, Option<Handles>) {
    let mut replaced = None;
    let mut reg = HANDOFF.lock().unwrap();
    let reg = reg.get_or_insert_with(std::collections::HashMap::new);
    if resume_token != 0 {
        if let Some(parent) = reg.get(&resume_token).and_then(|w| w.upgrade()) {
            // ptr_eq guard: in a clone worker every backend shares ONE map
            // (see the WORKER_VHANDLES init) — self-adoption would deadlock
            // on the same mutex and is a no-op anyway.
            if !std::sync::Arc::ptr_eq(&parent, dst) {
                let parent = parent.lock().unwrap();
                {
                    let mut shared = SHARED_OBJECTS.lock().unwrap();
                    let shared = shared.get_or_insert_with(Default::default);
                    for real in objects_in(&parent.table).into_keys() {
                        *shared.entry(real).or_insert(1) += 1;
                    }
                }
                // The table, and with it the lock its objects are used under.
                replaced = Some(std::mem::replace(&mut *dst.lock().unwrap(), parent.clone()));
            }
        }
    }
    reg.retain(|_, w| w.strong_count() > 0);
    let token = next_lineage_token(reg);
    if token != 0 {
        reg.insert(token, std::sync::Arc::downgrade(dst));
    }
    (token, replaced)
}

impl Backend for GpuBackend {
    fn init(&mut self) -> CuResult<()> {
        unsafe { chk((self.init)(0)) }
    }
    fn begin_session(&mut self, resume_token: u64) -> u64 {
        let (token, replaced) = handoff_register(&self.vhandles, resume_token);
        if let Some(replaced) = replaced {
            self.destroy_library_objects(replaced);
        }
        token
    }
    fn release_library_objects(&mut self) {
        // A clone worker's channels share one table, whose objects are in use
        // on the others: they go with the process.
        if !self.shares_vhandles {
            let handles = std::mem::take(&mut *self.vhandles.lock().unwrap());
            self.destroy_library_objects(handles);
        }
    }
    fn end_session(&mut self) {
        self.release_context_state();
    }
    fn device_get_count(&mut self) -> CuResult<i32> {
        let mut n = 0;
        unsafe { chk((self.device_get_count)(&mut n))? };
        Ok(n)
    }
    fn device_get_name(&mut self, device: i32) -> CuResult<String> {
        let mut buf = [0i8; 256];
        unsafe {
            chk((self.device_get_name)(
                buf.as_mut_ptr() as *mut c_char,
                256,
                device,
            ))?
        };
        let name = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        Ok(name)
    }
    fn device_total_mem(&mut self, device: i32) -> CuResult<u64> {
        let mut bytes: usize = 0;
        unsafe { chk((self.device_total_mem)(&mut bytes, device))? };
        Ok(bytes as u64)
    }
    fn driver_get_version(&mut self) -> CuResult<i32> {
        let mut v = 0;
        unsafe { chk((self.driver_get_version)(&mut v))? };
        Ok(v)
    }
    fn device_get_attribute(&mut self, attrib: i32, device: i32) -> CuResult<i32> {
        let mut v = 0;
        unsafe { chk((self.device_get_attribute)(&mut v, attrib, device))? };
        Ok(v)
    }
    fn device_get_uuid(&mut self, device: i32) -> CuResult<[u8; 16]> {
        let mut uuid = [0u8; 16];
        unsafe { chk((self.device_get_uuid)(uuid.as_mut_ptr(), device))? };
        Ok(uuid)
    }
    fn device_get_pci_bus_id(&mut self, device: i32) -> CuResult<String> {
        let mut value: [c_char; 32] = [0; 32];
        unsafe {
            chk((self.device_get_pci_bus_id)(
                value.as_mut_ptr(),
                value.len() as c_int,
                device,
            ))?
        };
        Ok(unsafe { CStr::from_ptr(value.as_ptr()) }
            .to_string_lossy()
            .into_owned())
    }
    fn device_get_by_pci_bus_id(&mut self, pci_bus_id: &str) -> CuResult<i32> {
        let pci_bus_id = CString::new(pci_bus_id).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        let mut device = 0;
        unsafe {
            chk((self.device_get_by_pci_bus_id)(
                &mut device,
                pci_bus_id.as_ptr(),
            ))?
        };
        Ok(device)
    }
    fn device_can_access_peer(&mut self, device: i32, peer: i32) -> CuResult<i32> {
        let mut can_access = 0;
        unsafe { chk((self.device_can_access_peer)(&mut can_access, device, peer))? };
        Ok(can_access)
    }
    fn ctx_create(&mut self, device: i32) -> CuResult<u64> {
        let mut ctx: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.ctx_create)(&mut ctx, 0, device))? };
        self.current_ctx = ctx as u64;
        Ok(ctx as u64)
    }
    fn ctx_destroy(&mut self, ctx: u64) -> CuResult<()> {
        unsafe { chk((self.ctx_destroy)(ctx as *mut c_void))? };
        if self.current_ctx == ctx {
            self.current_ctx_popped();
        }
        Ok(())
    }
    fn ctx_set_current(&mut self, ctx: u64) -> CuResult<()> {
        unsafe { chk((self.ctx_set_current)(ctx as *mut c_void))? };
        if ctx == 0 {
            self.current_ctx_popped();
        } else {
            self.current_ctx = ctx;
        }
        Ok(())
    }
    fn ctx_get_current(&mut self) -> u64 {
        self.current_ctx
    }
    fn ctx_enable_peer_access(&mut self, peer_ctx: u64, flags: u32) -> CuResult<()> {
        unsafe {
            chk((self.ctx_enable_peer_access)(
                peer_ctx as *mut c_void,
                flags,
            ))
        }
    }
    fn ctx_disable_peer_access(&mut self, peer_ctx: u64) -> CuResult<()> {
        unsafe { chk((self.ctx_disable_peer_access)(peer_ctx as *mut c_void)) }
    }
    fn ctx_get_stream_priority_range(&mut self) -> CuResult<(i32, i32)> {
        let mut least = 0;
        let mut greatest = 0;
        unsafe {
            chk((self.ctx_get_stream_priority_range)(
                &mut least,
                &mut greatest,
            ))?
        };
        Ok((least, greatest))
    }
    fn primary_ctx_retain(&mut self, device: i32) -> CuResult<u64> {
        let mut ctx: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.primary_ctx_retain)(&mut ctx, device))? };
        // Unlike cuCtxCreate, retain does not bind the context to the calling
        // thread — bind it here so every later call on this connection's
        // serving thread (module load, alloc, launch) has a current context.
        unsafe { chk((self.ctx_set_current)(ctx))? };
        self.current_ctx = ctx as u64;
        Ok(ctx as u64)
    }
    fn primary_ctx_release(&mut self, device: i32) -> CuResult<()> {
        unsafe { chk((self.primary_ctx_release)(device)) }
    }
    fn primary_ctx_active(&mut self, device: i32) -> bool {
        let Some(get_state) = self.primary_ctx_get_state else {
            return false;
        };
        let (mut flags, mut active) = (0, 0);
        unsafe { get_state(device, &mut flags, &mut active) == 0 && active != 0 }
    }
    fn module_load_data(&mut self, image: &[u8]) -> CuResult<u64> {
        // cuModuleLoadData reads a NUL-terminated PTX string or a cubin blob.
        // The checked copy ends in NULs so PTX text is well-formed for the JIT.
        let buf = checked_module_image(image)?;
        let mut module: *mut c_void = std::ptr::null_mut();
        let code = unsafe { (self.module_load_data)(&mut module, buf.as_ptr() as *const c_void) };
        if code != 0 {
            // Debug: keep failing images for cuobjdump post-mortem.
            if let Some(dir) = std::env::var_os("SMOLVM_CUDA_DUMP_BAD_MODULES") {
                let n = buf.len();
                let path = std::path::Path::new(&dir).join(format!("badmod-{code}-{n}.bin"));
                let _ = std::fs::write(path, &buf);
            }
            return Err(code);
        }
        Ok(module as u64)
    }
    fn module_get_function(&mut self, module: u64, name: &str) -> CuResult<u64> {
        let cname = CString::new(name).map_err(|_| super::CUDA_ERROR_NOT_FOUND)?;
        let mut func: *mut c_void = std::ptr::null_mut();
        unsafe {
            chk((self.module_get_function)(
                &mut func,
                module as *mut c_void,
                cname.as_ptr(),
            ))?
        };
        register_cuda_function(
            func as u64,
            FunctionOwner {
                module,
                library: 0,
                ctx: super::module_context(module),
            },
        );
        Ok(func as u64)
    }
    fn module_get_global(&mut self, module: u64, name: &str) -> CuResult<(u64, u64)> {
        let cname = CString::new(name).map_err(|_| super::CUDA_ERROR_NOT_FOUND)?;
        let mut dptr = 0u64;
        let mut bytes = 0usize;
        unsafe {
            chk((self.module_get_global)(
                &mut dptr,
                &mut bytes,
                module as *mut c_void,
                cname.as_ptr(),
            ))?
        };
        Ok((dptr, bytes as u64))
    }
    fn module_unload(&mut self, module: u64) -> CuResult<()> {
        let functions = RetiredFunctions::of(|owner| owner.module == module);
        let unloaded = unsafe { chk((self.module_unload)(module as *mut c_void)) };
        if unloaded.is_err() {
            functions.kept();
        }
        unloaded
    }
    fn func_get_param_info(&mut self, function: u64) -> CuResult<Vec<u32>> {
        // CUDA 12.4+. Walk parameter indices until INVALID_VALUE marks the end.
        // CUDA 13's Library API returns an opaque CUkernel. cuLaunchKernel
        // accepts that handle, but cuFuncGetParamInfo rejects it with
        // INVALID_RESOURCE_HANDLE; retry with the matching kernel API.
        const CUDA_ERROR_INVALID_VALUE: i32 = 1;
        const CUDA_ERROR_INVALID_RESOURCE_HANDLE: i32 = 400;
        const CUDA_ERROR_NOT_SUPPORTED: i32 = 801;
        validate_cuda_function(function)?;
        let func_info = self.func_get_param_info.ok_or(CUDA_ERROR_NOT_SUPPORTED)?;
        let mut selected = func_info;
        let mut sizes = Vec::new();
        let mut i = 0;
        loop {
            let (mut offset, mut size): (usize, usize) = (0, 0);
            let mut code = unsafe { selected(function as *mut c_void, i, &mut offset, &mut size) };
            if i == 0 && code == CUDA_ERROR_INVALID_RESOURCE_HANDLE {
                let kernel_info = self
                    .kernel_get_param_info
                    .ok_or(CUDA_ERROR_INVALID_RESOURCE_HANDLE)?;
                selected = kernel_info;
                code = unsafe { selected(function as *mut c_void, i, &mut offset, &mut size) };
            }
            match code {
                0 => sizes.push(size as u32),
                CUDA_ERROR_INVALID_VALUE => break,
                other => return Err(other),
            }
            i += 1;
        }
        Ok(sizes)
    }
    fn func_set_attribute(&mut self, function: u64, attrib: i32, value: i32) -> CuResult<()> {
        validate_cuda_function(function)?;
        unsafe {
            chk((self.func_set_attribute)(
                function as *mut c_void,
                attrib,
                value,
            ))
        }
    }
    fn func_get_attribute(&mut self, function: u64, attrib: i32) -> CuResult<i32> {
        validate_cuda_function(function)?;
        let mut v = 0;
        unsafe {
            chk((self.func_get_attribute)(
                &mut v,
                attrib,
                function as *mut c_void,
            ))?
        };
        Ok(v)
    }
    fn mem_alloc(&mut self, bytes: u64) -> CuResult<u64> {
        let mut dptr: u64 = 0;
        unsafe { chk((self.mem_alloc)(&mut dptr, bytes as usize))? };
        Ok(dptr)
    }
    fn mem_free(&mut self, dptr: u64) -> CuResult<()> {
        unsafe { chk((self.mem_free)(dptr)) }
    }
    fn mem_pool_create(
        &mut self,
        alloc_type: i32,
        handle_types: u32,
        location_type: i32,
        location_id: i32,
        max_size: u64,
        usage: u16,
    ) -> CuResult<u64> {
        let props = CuMemPoolProps {
            alloc_type,
            handle_types,
            location: CuMemLocation {
                type_: location_type,
                id: location_id,
            },
            win32_security_attributes: std::ptr::null_mut(),
            max_size: usize::try_from(max_size).map_err(|_| CUDA_ERROR_INVALID_VALUE)?,
            usage,
            reserved: [0; 54],
        };
        let mut pool = std::ptr::null_mut();
        unsafe { chk((self.mem_pool_create)(&mut pool, &props))? };
        Ok(pool as u64)
    }
    fn mem_pool_destroy(&mut self, pool: u64) -> CuResult<()> {
        unsafe { chk((self.mem_pool_destroy)(pool as *mut c_void)) }
    }
    fn mem_pool_set_attribute(&mut self, pool: u64, attr: i32, value: u64) -> CuResult<()> {
        let mut value = value;
        unsafe {
            chk((self.mem_pool_set_attribute)(
                pool as *mut c_void,
                attr,
                (&mut value as *mut u64).cast(),
            ))
        }
    }
    fn mem_pool_get_attribute(&mut self, pool: u64, attr: i32) -> CuResult<u64> {
        let mut value = 0u64;
        unsafe {
            chk((self.mem_pool_get_attribute)(
                pool as *mut c_void,
                attr,
                (&mut value as *mut u64).cast(),
            ))?
        };
        Ok(value)
    }
    fn mem_pool_set_access(&mut self, pool: u64, descriptors: &[(i32, i32, u64)]) -> CuResult<()> {
        let descriptors = descriptors
            .iter()
            .map(|&(type_, id, flags)| {
                Ok(CuMemAccessDesc {
                    location: CuMemLocation { type_, id },
                    flags: i32::try_from(flags).map_err(|_| CUDA_ERROR_INVALID_VALUE)?,
                })
            })
            .collect::<CuResult<Vec<_>>>()?;
        unsafe {
            chk((self.mem_pool_set_access)(
                pool as *mut c_void,
                descriptors.as_ptr(),
                descriptors.len(),
            ))
        }
    }
    fn mem_pool_get_access(
        &mut self,
        pool: u64,
        location_type: i32,
        location_id: i32,
    ) -> CuResult<u64> {
        let location = CuMemLocation {
            type_: location_type,
            id: location_id,
        };
        let mut flags = 0i32;
        unsafe {
            chk((self.mem_pool_get_access)(
                &mut flags,
                pool as *mut c_void,
                &location,
            ))?
        };
        Ok(flags as u32 as u64)
    }
    fn mem_pool_trim_to(&mut self, pool: u64, min_bytes: u64) -> CuResult<()> {
        let min_bytes = usize::try_from(min_bytes).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        unsafe { chk((self.mem_pool_trim_to)(pool as *mut c_void, min_bytes)) }
    }
    fn mem_alloc_from_pool_async(&mut self, bytes: u64, pool: u64, stream: u64) -> CuResult<u64> {
        let mut dptr = 0;
        let bytes = usize::try_from(bytes).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        unsafe {
            chk((self.mem_alloc_from_pool_async)(
                &mut dptr,
                bytes,
                pool as *mut c_void,
                stream as *mut c_void,
            ))?
        };
        Ok(dptr)
    }
    fn mem_alloc_async(&mut self, bytes: u64, stream: u64) -> CuResult<u64> {
        let mut dptr = 0;
        let bytes = usize::try_from(bytes).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        unsafe {
            chk((self.mem_alloc_async)(
                &mut dptr,
                bytes,
                stream as *mut c_void,
            ))?
        };
        Ok(dptr)
    }
    fn mem_free_async(&mut self, dptr: u64, stream: u64) -> CuResult<()> {
        unsafe { chk((self.mem_free_async)(dptr, stream as *mut c_void)) }
    }
    fn device_get_default_mem_pool(&mut self, device: i32) -> CuResult<u64> {
        let mut pool = std::ptr::null_mut();
        unsafe { chk((self.device_get_default_mem_pool)(&mut pool, device))? };
        Ok(pool as u64)
    }
    fn device_get_mem_pool(&mut self, device: i32) -> CuResult<u64> {
        let mut pool = std::ptr::null_mut();
        unsafe { chk((self.device_get_mem_pool)(&mut pool, device))? };
        Ok(pool as u64)
    }
    fn device_set_mem_pool(&mut self, device: i32, pool: u64) -> CuResult<()> {
        unsafe { chk((self.device_set_mem_pool)(device, pool as *mut c_void)) }
    }
    fn memcpy_htod(&mut self, dptr: u64, data: &[u8], stream: u64) -> CuResult<()> {
        self.wait_stream(stream)?;
        unsafe {
            chk((self.memcpy_htod)(
                dptr,
                data.as_ptr() as *const c_void,
                data.len(),
            ))
        }
    }
    fn memcpy_dtoh(&mut self, dptr: u64, bytes: u64, stream: u64) -> CuResult<Vec<u8>> {
        self.wait_stream(stream)?;
        let mut out = vec![0u8; bytes as usize];
        unsafe {
            chk((self.memcpy_dtoh)(
                out.as_mut_ptr() as *mut c_void,
                dptr,
                bytes as usize,
            ))?
        };
        Ok(out)
    }
    fn memcpy_dtod(&mut self, dst: u64, src: u64, bytes: u64) -> CuResult<()> {
        unsafe { chk((self.memcpy_dtod)(dst, src, bytes as usize)) }
    }
    fn memset_d8(&mut self, dptr: u64, value: u8, bytes: u64) -> CuResult<()> {
        unsafe { chk((self.memset_d8)(dptr, value, bytes as usize)) }
    }
    fn mem_get_info(&mut self) -> CuResult<(u64, u64)> {
        let (mut free, mut total): (usize, usize) = (0, 0);
        unsafe { chk((self.mem_get_info)(&mut free, &mut total))? };
        Ok((free as u64, total as u64))
    }

    // The shared-memory data channel is Linux-only (`crate::shm`); on other
    // platforms these fall back to the trait's not-supported default.
    #[cfg(target_os = "linux")]
    fn memcpy_shm_htod(&mut self, dptr: u64, offset: u64, size: u64, stream: u64) -> CuResult<()> {
        // Read straight from the shared region (no bytes over the socket) and
        // DMA to the GPU — one copy instead of three.
        self.wait_stream(stream)?;
        let region = crate::shm::get_or_create().ok_or(super::CUDA_ERROR_NOT_FOUND)?;
        let src = region
            .checked(offset, size)
            .ok_or(super::CUDA_ERROR_INVALID_HANDLE)?;
        unsafe {
            chk((self.memcpy_htod)(
                dptr,
                src as *const c_void,
                size as usize,
            ))
        }
    }
    /// Hash in place from the same shared-region mapping the DMA reads, so a
    /// zero-copy upload still records a verifiable crc (no extra copy, no
    /// socket traffic) and its chunk stays eligible for fork weight sharing.
    #[cfg(target_os = "linux")]
    fn hash_shm_range(&mut self, offset: u64, start: u64, end: u64) -> Option<u64> {
        if start >= end {
            return None;
        }
        let region = crate::shm::get_or_create()?;
        let src = region.checked(offset.checked_add(start)?, end - start)?;
        // SAFETY: `checked` bounds the range inside the mapped shared region,
        // which stays mapped for the lifetime of the process.
        let bytes = unsafe { std::slice::from_raw_parts(src as *const u8, (end - start) as usize) };
        Some(crate::proto::fnv64(bytes))
    }
    #[cfg(target_os = "linux")]
    fn memcpy_shm_dtoh(&mut self, offset: u64, dptr: u64, size: u64, stream: u64) -> CuResult<()> {
        self.wait_stream(stream)?;
        let region = crate::shm::get_or_create().ok_or(super::CUDA_ERROR_NOT_FOUND)?;
        let dst = region
            .checked(offset, size)
            .ok_or(super::CUDA_ERROR_INVALID_HANDLE)?;
        unsafe { chk((self.memcpy_dtoh)(dst as *mut c_void, dptr, size as usize)) }
    }

    fn set_guest_ram(&mut self, regions: Vec<(u64, u64, u64)>) {
        self.guest_ram = regions;
    }

    #[cfg(unix)]
    fn set_guest_ram_procmem(&mut self, mem: std::fs::File, regions: Vec<(u64, u64, u64)>) -> bool {
        // `mem` is the clone's /proc/<pid>/mem as the embedder opened it while
        // it could still tell whose memory that was. Nothing here opens one by
        // pid: the number may have passed to another process since, and a
        // root daemon or worker could open any. The regions' host VAs live in
        // the CLONE's address space and are only ever offsets into `mem`, so
        // they stay out of `guest_ram`, where the normal GPA path would deref
        // them.
        self.proc_mem = Some(mem);
        self.proc_mem_regions = regions;
        true
    }

    fn gpa_to_hva(&mut self, gpa: u64, len: u64) -> Option<u64> {
        self.guest_ram.iter().find_map(|&(gs, hva, rlen)| {
            (gpa >= gs && gpa.checked_add(len)? <= gs + rlen).then(|| hva + (gpa - gs))
        })
    }

    fn mem_address_reserve(&mut self, size: u64, align: u64) -> CuResult<u64> {
        let f = self
            .vmm_address_reserve
            .ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let mut va = 0u64;
        unsafe { chk(f(&mut va, size as usize, align as usize, 0, 0))? };
        Ok(va)
    }
    fn mem_create(&mut self, size: u64, device: i32) -> CuResult<u64> {
        let f = self.vmm_create.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let prop = vmm_prop(device);
        let mut h = 0u64;
        unsafe { chk(f(&mut h, size as usize, &prop, 0))? };
        Ok(h)
    }
    fn mem_map(&mut self, va: u64, size: u64, offset: u64, handle: u64) -> CuResult<()> {
        let f = self.vmm_map.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        unsafe { chk(f(va, size as usize, offset as usize, handle, 0)) }
    }
    fn mem_set_access(&mut self, va: u64, size: u64, device: i32) -> CuResult<()> {
        let f = self.vmm_set_access.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let desc = VmmAccessDesc {
            location_type: 1,
            location_id: device,
            flags: 3,
        };
        unsafe { chk(f(va, size as usize, &desc, 1)) }
    }
    fn mem_set_access_ro(&mut self, va: u64, size: u64, device: i32) -> CuResult<()> {
        let f = self.vmm_set_access.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let desc = VmmAccessDesc {
            location_type: 1,
            location_id: device,
            flags: 1, // CU_MEM_ACCESS_FLAGS_PROT_READ
        };
        unsafe { chk(f(va, size as usize, &desc, 1)) }
    }
    fn mem_unmap(&mut self, va: u64, size: u64) -> CuResult<()> {
        let f = self.vmm_unmap.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        unsafe { chk(f(va, size as usize)) }
    }
    fn mem_release(&mut self, handle: u64) -> CuResult<()> {
        let f = self.vmm_release.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        unsafe { chk(f(handle)) }
    }
    fn mem_address_free(&mut self, va: u64, size: u64) -> CuResult<()> {
        let f = self
            .vmm_address_free
            .ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        unsafe { chk(f(va, size as usize)) }
    }
    // ---- Path 3 address-preserving isolation primitives ----
    /// Reserve a VA at a FIXED address (`cuMemAddressReserve` addr hint), so a
    /// clone process can place memory at the golden's exact virtual address.
    fn mem_address_reserve_fixed(&mut self, size: u64, align: u64, fixed: u64) -> CuResult<u64> {
        let f = self
            .vmm_address_reserve
            .ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let mut va = 0u64;
        unsafe { chk(f(&mut va, size as usize, align as usize, fixed, 0))? };
        Ok(va)
    }
    /// `cuMemCreate` with POSIX-fd handle type requested, so the physical can be
    /// IPC-exported to a clone process.
    fn mem_create_exportable(&mut self, size: u64, device: i32) -> CuResult<u64> {
        let f = self.vmm_create.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let mut prop = vmm_prop(device);
        prop.requested_handle_types = 1; // CU_MEM_HANDLE_TYPE_POSIX_FILE_DESCRIPTOR
        let mut h = 0u64;
        unsafe { chk(f(&mut h, size as usize, &prop, 0))? };
        Ok(h)
    }
    /// Export a physical handle to a POSIX fd (`cuMemExportToShareableHandle`).
    fn mem_export_handle(&mut self, handle: u64) -> CuResult<i32> {
        let f = self.vmm_export.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let mut fd: c_int = -1;
        unsafe { chk(f(&mut fd, handle, 1, 0))? }; // 1 = POSIX_FILE_DESCRIPTOR
        Ok(fd as i32)
    }
    /// Import a physical handle from a POSIX fd (`cuMemImportFromShareableHandle`).
    /// The fd's int value is passed as the `osHandle` pointer, per the CUDA ABI.
    fn mem_import_handle(&mut self, fd: i32) -> CuResult<u64> {
        let f = self.vmm_import.ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let mut h = 0u64;
        unsafe { chk(f(&mut h, fd as usize as *mut c_void, 1))? };
        Ok(h)
    }
    fn mem_get_allocation_granularity(&mut self, device: i32, flags: u32) -> CuResult<u64> {
        let f = self
            .vmm_granularity
            .ok_or(super::CUDA_ERROR_NOT_SUPPORTED)?;
        let prop = vmm_prop(device);
        let mut g = 0usize;
        unsafe { chk(f(&mut g, &prop, flags))? };
        Ok(g as u64)
    }

    /// Hash the guest-RAM bytes backing payload subrange `[start, end)` of a
    /// zero-copy H2D, reading through the very mapping the DMA uses. Called
    /// once per overlapped VMM chunk, so the temporary is chunk-sized (VMM
    /// granularity), not payload-sized. `None` (→ crc 0 → chunk stays private)
    /// whenever any part is unreachable, e.g. a clone served via /proc mem.
    fn hash_gpa_range(&mut self, segments: &[(u64, u64)], start: u64, end: u64) -> Option<u64> {
        if start >= end || self.guest_ram.is_empty() {
            return None;
        }
        let mut buf = Vec::with_capacity((end - start) as usize);
        let mut off = 0u64; // payload offset where the current segment begins
        for &(gpa, len) in segments {
            let (seg_s, seg_e) = (off, off + len);
            off = seg_e;
            let (a, b) = (start.max(seg_s), end.min(seg_e));
            if a >= b {
                continue;
            }
            let src = self.gpa_to_host(gpa + (a - seg_s), b - a).ok()?;
            // SAFETY: gpa_to_host validated [gpa, gpa+len) against a mapped
            // guest-RAM region, so `src` is readable for `b - a` bytes.
            buf.extend_from_slice(unsafe {
                std::slice::from_raw_parts(src as *const u8, (b - a) as usize)
            });
        }
        // A short read means the segments did not cover the range: refuse
        // rather than record a crc over the wrong bytes.
        (buf.len() as u64 == end - start).then(|| crate::proto::fnv64(&buf))
    }

    fn memcpy_gpa_htod(&mut self, dptr: u64, segments: &[(u64, u64)], stream: u64) -> CuResult<()> {
        #[cfg(unix)]
        if self.proc_mem.is_some() {
            self.wait_stream(stream)?;
            return self.gpa_procmem(dptr, segments, false);
        }
        if self.guest_ram.is_empty() {
            return Err(super::CUDA_ERROR_NOT_FOUND);
        }
        self.wait_stream(stream)?;
        self.ensure_guest_ram_pinned();
        zc_trace_segments("H2D", segments);
        // Few segments: DMA each straight from its guest-RAM host mapping to the
        // right device offset — no staging copy. The common contiguous case is a
        // single big DMA at full pinned bandwidth.
        if segments.len() <= ZC_DIRECT_MAX_SEGMENTS {
            let mut off = 0u64;
            for &(gpa, len) in segments {
                let src = self.gpa_to_host(gpa, len)?;
                unsafe {
                    chk((self.memcpy_htod)(
                        dptr + off,
                        src as *const c_void,
                        len as usize,
                    ))?
                };
                off += len;
            }
            return Ok(());
        }
        // Heavily fragmented: gather into the pinned staging buffer and issue
        // one DMA per buffer filled, avoiding thousands of tiny per-segment
        // transfers. Every segment is validated here, before anything is copied.
        let total = gpa_segments_total(&self.guest_ram, segments)?;
        if let Some(stg) = self.ensure_staging(total) {
            let mut done = 0u64;
            for (run, size) in staging_runs(segments, MAX_STAGING_BYTES) {
                let mut off = 0usize;
                for (gpa, len) in run {
                    let src = self.gpa_to_host(gpa, len)?;
                    unsafe { std::ptr::copy_nonoverlapping(src, stg.add(off), len as usize) };
                    off += len as usize;
                }
                unsafe {
                    chk((self.memcpy_htod)(
                        dptr + done,
                        stg as *const c_void,
                        size as usize,
                    ))?
                };
                done += size;
            }
            return Ok(());
        }
        // No staging available → fall back to direct per-segment DMA.
        let mut off = 0u64;
        for &(gpa, len) in segments {
            let src = self.gpa_to_host(gpa, len)?;
            unsafe {
                chk((self.memcpy_htod)(
                    dptr + off,
                    src as *const c_void,
                    len as usize,
                ))?
            };
            off += len;
        }
        Ok(())
    }

    fn memcpy_gpa_dtoh(&mut self, dptr: u64, segments: &[(u64, u64)], stream: u64) -> CuResult<()> {
        #[cfg(unix)]
        if self.proc_mem.is_some() {
            self.wait_stream(stream)?;
            return self.gpa_procmem(dptr, segments, true);
        }
        if self.guest_ram.is_empty() {
            return Err(super::CUDA_ERROR_NOT_FOUND);
        }
        self.wait_stream(stream)?;
        self.ensure_guest_ram_pinned();
        zc_trace_segments("D2H", segments);
        if segments.len() <= ZC_DIRECT_MAX_SEGMENTS {
            let mut off = 0u64;
            for &(gpa, len) in segments {
                let dst = self.gpa_to_host(gpa, len)?;
                unsafe {
                    chk((self.memcpy_dtoh)(
                        dst as *mut c_void,
                        dptr + off,
                        len as usize,
                    ))?
                };
                off += len;
            }
            return Ok(());
        }
        // Heavily fragmented: DMA into pinned staging, then scatter to the
        // guest segments, one buffer at a time. Every segment is validated
        // here, before anything is copied.
        let total = gpa_segments_total(&self.guest_ram, segments)?;
        if let Some(stg) = self.ensure_staging(total) {
            let mut done = 0u64;
            for (run, size) in staging_runs(segments, MAX_STAGING_BYTES) {
                unsafe {
                    chk((self.memcpy_dtoh)(
                        stg as *mut c_void,
                        dptr + done,
                        size as usize,
                    ))?
                };
                let mut off = 0usize;
                for (gpa, len) in run {
                    let dst = self.gpa_to_host(gpa, len)?;
                    unsafe {
                        std::ptr::copy_nonoverlapping(stg.add(off) as *const u8, dst, len as usize)
                    };
                    off += len as usize;
                }
                done += size;
            }
            return Ok(());
        }
        let mut off = 0u64;
        for &(gpa, len) in segments {
            let dst = self.gpa_to_host(gpa, len)?;
            unsafe {
                chk((self.memcpy_dtoh)(
                    dst as *mut c_void,
                    dptr + off,
                    len as usize,
                ))?
            };
            off += len;
        }
        Ok(())
    }
    fn launch_kernel(
        &mut self,
        function: u64,
        grid: [u32; 3],
        block: [u32; 3],
        shared_bytes: u32,
        stream: u64,
        params: &[Vec<u8>],
    ) -> CuResult<()> {
        validate_cuda_function(function)?;
        // The Driver API wants `void* kernelParams[]`, each pointing at one
        // argument's value, and CUDA reads each at the size the kernel declares
        // for it, whatever the guest sent. The blobs go into one buffer followed
        // by the most a kernel can take in parameters, zeroed, so a short one is
        // read on into the guest's own later arguments or zeros, never into the
        // host memory after it.
        let arena = KernelArgs::lay_out(params);
        let mut ptrs: Vec<*mut c_void> = arena.pointers();
        let params_ptr = if ptrs.is_empty() {
            std::ptr::null_mut()
        } else {
            ptrs.as_mut_ptr()
        };
        unsafe {
            chk((self.launch_kernel)(
                function as *mut c_void,
                grid[0],
                grid[1],
                grid[2],
                block[0],
                block[1],
                block[2],
                shared_bytes,
                stream as *mut c_void,
                params_ptr,
                std::ptr::null_mut(),
            ))
        }
    }
    fn launch_kernel_packed(
        &mut self,
        function: u64,
        grid: [u32; 3],
        block: [u32; 3],
        shared_bytes: u32,
        stream: u64,
        args: &[u8],
    ) -> CuResult<()> {
        if let Err(code) = validate_cuda_function(function) {
            if std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                eprintln!(
                    "[launch-packed] unregistered fn={function:#x} stream={stream:#x} args={} code={code}",
                    args.len()
                );
            }
            return Err(code);
        }
        // CUDA's packed launch ABI is an alternating key/value array. The
        // argument buffer remains live for the duration of cuLaunchKernel.
        const CU_LAUNCH_PARAM_BUFFER_POINTER: usize = 1;
        const CU_LAUNCH_PARAM_BUFFER_SIZE: usize = 2;
        let mut args_len = args.len();
        let mut extra = [
            CU_LAUNCH_PARAM_BUFFER_POINTER as *mut c_void,
            args.as_ptr() as *mut c_void,
            CU_LAUNCH_PARAM_BUFFER_SIZE as *mut c_void,
            (&mut args_len as *mut usize).cast::<c_void>(),
            std::ptr::null_mut(),
        ];
        unsafe {
            let code = (self.launch_kernel)(
                function as *mut c_void,
                grid[0],
                grid[1],
                grid[2],
                block[0],
                block[1],
                block[2],
                shared_bytes,
                stream as *mut c_void,
                std::ptr::null_mut(),
                extra.as_mut_ptr(),
            );
            if code != 0 && std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                let mut context = std::ptr::null_mut();
                let context_code = (self.ctx_get_current)(&mut context);
                let mut max_threads = 0;
                let function_code =
                    (self.func_get_attribute)(&mut max_threads, 0, function as *mut c_void);
                let stream_code = if stream == 0 {
                    0
                } else {
                    (self.stream_query)(stream as *mut c_void)
                };
                eprintln!(
                    "[launch-packed] code={code} fn={function:#x} stream={stream:#x} ctx={context:p} ctx_code={context_code} fn_code={function_code} stream_code={stream_code} args={}",
                    args.len()
                );
            }
            chk(code)
        }
    }
    fn host_get_device_pointer(&mut self, source: u8, address: u64) -> CuResult<u64> {
        let host = match source {
            0 => {
                #[cfg(target_os = "linux")]
                {
                    crate::shm::get_or_create()
                        .and_then(|region| region.checked(address, 1))
                        .ok_or(CUDA_ERROR_INVALID_VALUE)?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return Err(CUDA_ERROR_NOT_SUPPORTED);
                }
            }
            1 => self.gpa_to_host(address, 1)?,
            _ => return Err(CUDA_ERROR_INVALID_VALUE),
        };
        if source == 0 && !self.shm_pin_tried {
            #[cfg(target_os = "linux")]
            {
                self.shm_pin_tried = true;
                let region = crate::shm::get_or_create().ok_or(CUDA_ERROR_NOT_SUPPORTED)?;
                let register = self.mem_host_register.ok_or(CUDA_ERROR_NOT_SUPPORTED)?;
                let code = unsafe { register(region.base().cast(), region.len(), 3) };
                if code != 0 && code != 712 {
                    return Err(code);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(CUDA_ERROR_NOT_SUPPORTED);
            }
        } else if source == 1 {
            self.ensure_guest_ram_pinned();
        }
        let get = self
            .mem_host_get_device_pointer
            .ok_or(CUDA_ERROR_NOT_SUPPORTED)?;
        let mut pointer = 0u64;
        unsafe { chk(get(&mut pointer, host.cast(), 0))? };
        Ok(pointer)
    }
    fn ctx_synchronize(&mut self) -> CuResult<()> {
        unsafe { chk((self.ctx_synchronize)()) }
    }
    fn stream_create(&mut self, flags: u32) -> CuResult<u64> {
        let mut s: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.stream_create)(&mut s, flags))? };
        if std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
            eprintln!("[strm] host created {:#x}", s as u64);
        }
        Ok(s as u64)
    }
    fn thread_exchange_capture_mode(&mut self, mode: i32) -> CuResult<i32> {
        let mut m: c_int = mode;
        unsafe { chk((self.thread_exchange_capture_mode)(&mut m))? };
        Ok(m)
    }
    fn stream_begin_capture(&mut self, stream: u64, mode: i32) -> CuResult<()> {
        unsafe { chk((self.stream_begin_capture)(stream as *mut c_void, mode)) }
    }
    fn stream_end_capture(&mut self, stream: u64) -> CuResult<u64> {
        let mut g: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.stream_end_capture)(stream as *mut c_void, &mut g))? };
        Ok(g as u64)
    }
    fn stream_capture_info(&mut self, stream: u64) -> CuResult<(u64, u64)> {
        let mut status: c_int = 0;
        let mut id: u64 = 0;
        unsafe {
            chk((self.stream_get_capture_info)(
                stream as *mut c_void,
                &mut status,
                &mut id,
            ))?
        };
        Ok((status as u64, id))
    }
    fn graph_instantiate(&mut self, graph: u64) -> CuResult<u64> {
        let mut e: *mut c_void = std::ptr::null_mut();
        unsafe {
            chk((self.graph_instantiate_with_flags)(
                &mut e,
                graph as *mut c_void,
                0,
            ))?
        };
        Ok(e as u64)
    }
    fn graph_launch(&mut self, graph_exec: u64, stream: u64) -> CuResult<()> {
        unsafe {
            chk((self.graph_launch)(
                graph_exec as *mut c_void,
                stream as *mut c_void,
            ))
        }
    }
    fn graph_exec_update(&mut self, graph_exec: u64, graph: u64) -> CuResult<i32> {
        let mut info = GraphExecUpdateResultInfo {
            result: 0,
            error_node: std::ptr::null_mut(),
            error_from_node: std::ptr::null_mut(),
        };
        let status = unsafe {
            (self.graph_exec_update)(graph_exec as *mut c_void, graph as *mut c_void, &mut info)
        };
        // CUDA_ERROR_GRAPH_EXEC_UPDATE_FAILURE (910) is a compatibility result,
        // not a transport failure; the specific reason is carried in `result`.
        if status == 0 || status == 910 {
            Ok(info.result)
        } else {
            Err(status)
        }
    }
    fn graph_exec_patch(
        &mut self,
        exec: u64,
        graph: u64,
        trans: &[(u64, u64, u64)],
    ) -> CuResult<()> {
        // Enumerate the graph's nodes and rewrite each node's device-pointer
        // params through `trans`, so a fork clone's inherited cudagraph writes its
        // OWN private copies instead of the golden's memory (Path 2).
        let mut count: usize = 0;
        unsafe {
            chk((self.graph_get_nodes)(
                graph as *mut c_void,
                std::ptr::null_mut(),
                &mut count,
            ))?
        };
        if count == 0 {
            return Ok(());
        }
        let mut nodes: Vec<*mut c_void> = vec![std::ptr::null_mut(); count];
        unsafe {
            chk((self.graph_get_nodes)(
                graph as *mut c_void,
                nodes.as_mut_ptr(),
                &mut count,
            ))?
        };
        let dbg = std::env::var_os("SMOLVM_CUDA_GRAPH_DEBUG").is_some();
        // Diagnostic: rewrite translated pointers to a definitely-unmapped address
        // instead of the real copy. If the patched exec is what actually runs, the
        // clone must crash with an illegal access; if it keeps producing the same
        // garbage without crashing, the patched exec is NOT the one being launched.
        let poison = std::env::var_os("SMOLVM_CUDA_GRAPH_POISON").is_some();
        const POISON: u64 = 0x0000_dead_dead_0000;
        if dbg {
            eprintln!("[gpatch] graph {graph:#x} exec {exec:#x}: {count} nodes");
        }
        let mut type_hist: std::collections::HashMap<c_int, u32> = std::collections::HashMap::new();
        // Diagnostic: find the MISSED pointer class. Scan every kernel param's raw
        // bytes (8-aligned) for values that look like device VAs but are NOT in any
        // trans range. Under full-copy (COPY_ALL=1) every mutable buffer is in trans,
        // so any hit here is a pointer we fail to translate — keyed by param size to
        // reveal struct-embedded pointers (size != 8) vs plain missed 8-byte args.
        const VA_LO: u64 = 0x10_0000_0000; // 64 GiB
        const VA_HI: u64 = 0x1_0000_0000_0000; // 256 TiB
        let mut missed_by_size: std::collections::HashMap<usize, u32> =
            std::collections::HashMap::new();
        let mut missed_examples: Vec<(usize, u64)> = Vec::new();
        for &node in nodes.iter().take(count) {
            let mut ty: c_int = -1;
            unsafe { chk((self.graph_node_get_type)(node, &mut ty))? };
            *type_hist.entry(ty).or_insert(0) += 1;
            match ty {
                0 => {
                    // KERNEL node: translate 8-byte pointer args (sized via the
                    // function's param info; args are stored as pointers-to-values).
                    let mut kp: KernelNodeParams = unsafe { std::mem::zeroed() };
                    unsafe { chk((self.graph_kernel_node_get_params)(node, &mut kp))? };
                    if kp.kernel_params.is_null() {
                        // Args packed via `extra` (CU_LAUNCH_PARAM_BUFFER_*): an opaque
                        // blob we don't parse, so we can't translate any device
                        // pointers inside it. Fail loud rather than launch with the
                        // golden's addresses (silent cross-clone corruption). opt-350m
                        // never hits this; a model that does must use enforce_eager.
                        eprintln!(
                            "[gpatch] kernel node {:#x} packs args via `extra` (untranslatable); \
                             refusing to launch this inherited graph in an isolated clone. \
                             Use enforce_eager for this model.",
                            kp.func as u64
                        );
                        return Err(super::CUDA_ERROR_NOT_SUPPORTED);
                    }
                    let sizes = self.func_get_param_info(kp.func as u64)?;
                    // Copy EVERY arg value (full size, 8-byte-aligned) into our own
                    // buffer, translating 8-byte pointers, and point the new
                    // kernelParams entirely into it — never reuse the driver's
                    // returned arg pointers.
                    let mut offsets = Vec::with_capacity(sizes.len());
                    let mut total = 0usize;
                    for &sz in &sizes {
                        total = total.next_multiple_of(8);
                        offsets.push(total);
                        total += sz as usize;
                    }
                    let mut buf = vec![0u8; total.max(8)];
                    let mut changed = false;
                    for (i, &sz) in sizes.iter().enumerate() {
                        let sz = sz as usize;
                        let argptr = unsafe { *kp.kernel_params.add(i) } as *const u8;
                        if argptr.is_null() || sz == 0 {
                            continue;
                        }
                        let o = offsets[i];
                        unsafe {
                            std::ptr::copy_nonoverlapping(argptr, buf.as_mut_ptr().add(o), sz);
                        }
                        // Translate EVERY 8-byte-aligned device pointer embedded in
                        // this param, not just standalone 8-byte pointer args. vLLM's
                        // attention/sampling kernels pass large by-value structs (e.g.
                        // 360 B) that embed many device pointers; those must be
                        // redirected to the clone's private copies too. A window is
                        // rewritten only when its value lands inside a known golden
                        // allocation range (`xlat_range` returns a different address),
                        // so shared read-only weights and scalar fields are untouched.
                        let mut w = 0usize;
                        while w + 8 <= sz {
                            let v = u64::from_ne_bytes(buf[o + w..o + w + 8].try_into().unwrap());
                            let t = xlat_range(trans, v);
                            if t != v {
                                let nw = if poison { POISON } else { t };
                                buf[o + w..o + w + 8].copy_from_slice(&nw.to_ne_bytes());
                                changed = true;
                            } else if dbg && (VA_LO..VA_HI).contains(&v) {
                                *missed_by_size.entry(sz).or_insert(0) += 1;
                                if missed_examples.len() < 12 {
                                    missed_examples.push((sz, v));
                                }
                            }
                            w += 8;
                        }
                    }
                    if !changed {
                        continue;
                    }
                    let new_ptrs: Vec<*mut c_void> = offsets
                        .iter()
                        .map(|&o| unsafe { buf.as_mut_ptr().add(o) } as *mut c_void)
                        .collect();
                    let mut kp2 = kp;
                    kp2.kernel_params = new_ptrs.as_ptr() as *mut *mut c_void;
                    let rc = unsafe {
                        (self.graph_exec_kernel_node_set_params)(exec as *mut c_void, node, &kp2)
                    };
                    if dbg || rc != 0 {
                        eprintln!(
                            "[gpatch] KERNEL func={:#x} nargs={} extra_null={} rc={rc}",
                            kp.func as u64,
                            sizes.len(),
                            kp.extra.is_null()
                        );
                    }
                    chk(rc)?;
                }
                2 => {
                    // MEMSET node: translate the destination.
                    let mut mp: MemsetNodeParams = unsafe { std::mem::zeroed() };
                    unsafe { chk((self.graph_memset_node_get_params)(node, &mut mp))? };
                    let t = xlat_range(trans, mp.dst);
                    if t != mp.dst {
                        mp.dst = if poison { POISON } else { t };
                        let mut ctx: *mut c_void = std::ptr::null_mut();
                        unsafe { chk((self.ctx_get_current)(&mut ctx))? };
                        unsafe {
                            chk((self.graph_exec_memset_node_set_params)(
                                exec as *mut c_void,
                                node,
                                &mp,
                                ctx,
                            ))?
                        };
                    }
                }
                1 => {
                    // MEMCPY node: translate src/dst device pointers.
                    let mut cp: Memcpy3D = unsafe { std::mem::zeroed() };
                    unsafe { chk((self.graph_memcpy_node_get_params)(node, &mut cp))? };
                    let (ns, nd) = (
                        xlat_range(trans, cp.src_device),
                        xlat_range(trans, cp.dst_device),
                    );
                    if ns != cp.src_device || nd != cp.dst_device {
                        cp.src_device = if poison && ns != cp.src_device {
                            POISON
                        } else {
                            ns
                        };
                        cp.dst_device = if poison && nd != cp.dst_device {
                            POISON
                        } else {
                            nd
                        };
                        let mut ctx: *mut c_void = std::ptr::null_mut();
                        unsafe { chk((self.ctx_get_current)(&mut ctx))? };
                        let rc = unsafe {
                            (self.graph_exec_memcpy_node_set_params)(
                                exec as *mut c_void,
                                node,
                                &cp,
                                ctx,
                            )
                        };
                        if dbg || rc != 0 {
                            eprintln!("[gpatch] MEMCPY src->{ns:#x} dst->{nd:#x} rc={rc}");
                        }
                        chk(rc)?;
                    }
                }
                // Host(3), empty(5), wait-event(6), event-record(7), ext-sema
                // signal(8)/wait(9): carry no device pointers we must translate.
                3 | 5 | 6 | 7 | 8 | 9 => {}
                // Child-graph(4), mem-alloc(10)/free(11), batch-mem-op(12) and any
                // future type CAN reference device memory we don't yet translate.
                // Fail loud rather than replay the golden's addresses (silent
                // corruption); the clone should fall back to enforce_eager.
                other => {
                    eprintln!(
                        "[gpatch] unsupported graph node type {other} in an isolated clone's \
                         inherited graph; refusing to launch (would corrupt across clones). \
                         Use enforce_eager for this model."
                    );
                    return Err(super::CUDA_ERROR_NOT_SUPPORTED);
                }
            }
        }
        if dbg {
            eprintln!("[gpatch] node types (type:count): {type_hist:?}");
            if missed_by_size.is_empty() {
                eprintln!(
                    "[gpatch] MISSED-CLASS scan: 0 untranslated device-VA values in kernel params"
                );
            } else {
                let mut sizes: Vec<(usize, u32)> = missed_by_size.into_iter().collect();
                sizes.sort_unstable();
                eprintln!(
                    "[gpatch] MISSED-CLASS scan: untranslated device-VA values by param size {sizes:?}; examples (size,val) {:#x?}",
                    &missed_examples[..missed_examples.len().min(12)]
                );
            }
        }
        Ok(())
    }
    fn graph_exec_destroy(&mut self, graph_exec: u64) -> CuResult<()> {
        unsafe { chk((self.graph_exec_destroy)(graph_exec as *mut c_void)) }
    }
    fn graph_destroy(&mut self, graph: u64) -> CuResult<()> {
        unsafe { chk((self.graph_destroy)(graph as *mut c_void)) }
    }
    fn graph_get_node_count(&mut self, graph: u64) -> CuResult<u64> {
        let mut n: usize = 0;
        unsafe {
            chk((self.graph_get_nodes)(
                graph as *mut c_void,
                std::ptr::null_mut(),
                &mut n,
            ))?
        };
        Ok(n as u64)
    }
    fn graph_introspect(&mut self, graph: u64) -> CuResult<Option<super::GraphSer>> {
        // Enumerate the golden graph's nodes.
        let mut count: usize = 0;
        unsafe {
            chk((self.graph_get_nodes)(
                graph as *mut c_void,
                std::ptr::null_mut(),
                &mut count,
            ))?
        };
        if count == 0 {
            // A working captured graph that reports zero nodes is OPAQUE, not
            // empty — torch.compile(reduce-overhead)'s cudagraph trees hide
            // their kernels from cuGraphGetNodes. Rebuilding it would produce a
            // genuinely empty graph whose replay silently returns wrong data
            // (stale/zero outputs); skipping keeps the inherited exec, which
            // fails loud in the clone instead.
            return Ok(None);
        }
        let mut nodes: Vec<*mut c_void> = vec![std::ptr::null_mut(); count];
        unsafe {
            chk((self.graph_get_nodes)(
                graph as *mut c_void,
                nodes.as_mut_ptr(),
                &mut count,
            ))?
        };
        // Node pointer -> index, for turning dependency edges into indices.
        let idx: std::collections::HashMap<usize, u32> = nodes
            .iter()
            .take(count)
            .enumerate()
            .map(|(i, &n)| (n as usize, i as u32))
            .collect();
        let mut out = super::GraphSer::default();
        for &node in nodes.iter().take(count) {
            let mut ty: c_int = -1;
            unsafe { chk((self.graph_node_get_type)(node, &mut ty))? };
            if ty != 0 {
                // Non-KERNEL node (memcpy/memset/child-graph/event/...). Rebuild
                // isn't implemented for these yet; bail so the caller keeps the
                // golden's exec (which fails loud) rather than a wrong graph.
                return Ok(None);
            }
            let mut kp: KernelNodeParams = unsafe { std::mem::zeroed() };
            unsafe { chk((self.graph_kernel_node_get_params)(node, &mut kp))? };
            if kp.kernel_params.is_null() {
                // Args packed via `extra` — opaque, can't serialize. Bail.
                return Ok(None);
            }
            let sizes = self.func_get_param_info(kp.func as u64)?;
            let mut params: Vec<Vec<u8>> = Vec::with_capacity(sizes.len());
            for (i, &sz) in sizes.iter().enumerate() {
                let sz = sz as usize;
                let argptr = unsafe { *kp.kernel_params.add(i) } as *const u8;
                if argptr.is_null() || sz == 0 {
                    params.push(Vec::new());
                    continue;
                }
                let mut v = vec![0u8; sz];
                unsafe { std::ptr::copy_nonoverlapping(argptr, v.as_mut_ptr(), sz) };
                params.push(v);
            }
            out.nodes.push(super::GraphKernelNode {
                func: kp.func as u64,
                grid: [kp.grid_x, kp.grid_y, kp.grid_z],
                block: [kp.block_x, kp.block_y, kp.block_z],
                shared_mem: kp.shared_mem_bytes,
                params,
            });
        }
        // Dependency edges: for each node, its predecessors -> (pred, node).
        for (&node, to) in nodes.iter().take(count).zip(0u32..) {
            let mut dn: usize = 0;
            unsafe {
                chk((self.graph_node_get_dependencies)(
                    node,
                    std::ptr::null_mut(),
                    &mut dn,
                ))?
            };
            if dn == 0 {
                continue;
            }
            let mut deps: Vec<*mut c_void> = vec![std::ptr::null_mut(); dn];
            unsafe {
                chk((self.graph_node_get_dependencies)(
                    node,
                    deps.as_mut_ptr(),
                    &mut dn,
                ))?
            };
            for &d in deps.iter().take(dn) {
                if let Some(&from) = idx.get(&(d as usize)) {
                    out.edges.push((from, to));
                }
            }
        }
        Ok(Some(out))
    }
    fn graph_rebuild(
        &mut self,
        ser: &super::GraphSer,
        funcs: &std::collections::HashMap<u64, u64>,
    ) -> CuResult<u64> {
        let mut graph: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.graph_create)(&mut graph, 0))? };
        let mut new_nodes: Vec<*mut c_void> = Vec::with_capacity(ser.nodes.len());
        for n in &ser.nodes {
            // Keep each arg's bytes alive for the add call; kernel_params points
            // at them. Addresses are preserved across the fork, so the bytes
            // (which may embed device pointers) are used verbatim.
            let bufs = n.params.clone();
            let mut argp: Vec<*mut c_void> = bufs
                .iter()
                .map(|b| {
                    if b.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        b.as_ptr() as *mut c_void
                    }
                })
                .collect();
            let func = funcs.get(&n.func).copied().unwrap_or(n.func);
            let kp = KernelNodeParams {
                func: func as *mut c_void,
                grid_x: n.grid[0],
                grid_y: n.grid[1],
                grid_z: n.grid[2],
                block_x: n.block[0],
                block_y: n.block[1],
                block_z: n.block[2],
                shared_mem_bytes: n.shared_mem,
                kernel_params: if argp.is_empty() {
                    std::ptr::null_mut()
                } else {
                    argp.as_mut_ptr()
                },
                extra: std::ptr::null_mut(),
                kern: std::ptr::null_mut(),
                ctx: std::ptr::null_mut(),
            };
            let mut node: *mut c_void = std::ptr::null_mut();
            unsafe {
                chk((self.graph_add_kernel_node)(
                    &mut node,
                    graph,
                    std::ptr::null(),
                    0,
                    &kp,
                ))?
            };
            new_nodes.push(node);
        }
        if !ser.edges.is_empty() {
            let from: Vec<*mut c_void> = ser
                .edges
                .iter()
                .map(|&(f, _)| new_nodes[f as usize])
                .collect();
            let to: Vec<*mut c_void> = ser
                .edges
                .iter()
                .map(|&(_, t)| new_nodes[t as usize])
                .collect();
            unsafe {
                chk((self.graph_add_dependencies)(
                    graph,
                    from.as_ptr(),
                    to.as_ptr(),
                    from.len(),
                ))?
            };
        }
        Ok(graph as u64)
    }
    fn memset_d8_async(&mut self, dptr: u64, value: u8, bytes: u64, stream: u64) -> CuResult<()> {
        unsafe {
            chk((self.memset_d8_async)(
                dptr,
                value,
                bytes as usize,
                stream as *mut c_void,
            ))
        }
    }
    fn memcpy_dtod_async(&mut self, dst: u64, src: u64, bytes: u64, stream: u64) -> CuResult<()> {
        unsafe {
            chk((self.memcpy_dtod_async)(
                dst,
                src,
                bytes as usize,
                stream as *mut c_void,
            ))
        }
    }
    fn memcpy_peer_async(
        &mut self,
        dst: u64,
        dst_ctx: u64,
        src: u64,
        src_ctx: u64,
        bytes: u64,
        stream: u64,
    ) -> CuResult<()> {
        let bytes = usize::try_from(bytes).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        unsafe {
            chk((self.memcpy_peer_async)(
                dst,
                dst_ctx as *mut c_void,
                src,
                src_ctx as *mut c_void,
                bytes,
                stream as *mut c_void,
            ))
        }
    }
    fn ipc_get_mem_handle(&mut self, dptr: u64) -> CuResult<[u8; 64]> {
        let mut handle = CuIpcHandle { reserved: [0; 64] };
        unsafe { chk((self.ipc_get_mem_handle)(&mut handle, dptr))? };
        Ok(handle.reserved)
    }
    fn ipc_open_mem_handle(&mut self, handle: [u8; 64], flags: u32) -> CuResult<u64> {
        let mut dptr = 0;
        unsafe {
            chk((self.ipc_open_mem_handle)(
                &mut dptr,
                CuIpcHandle { reserved: handle },
                flags,
            ))?
        };
        Ok(dptr)
    }
    fn ipc_close_mem_handle(&mut self, dptr: u64) -> CuResult<()> {
        unsafe { chk((self.ipc_close_mem_handle)(dptr)) }
    }
    fn ipc_get_event_handle(&mut self, event: u64) -> CuResult<[u8; 64]> {
        let mut handle = CuIpcHandle { reserved: [0; 64] };
        unsafe {
            chk((self.ipc_get_event_handle)(
                &mut handle,
                event as *mut c_void,
            ))?
        };
        Ok(handle.reserved)
    }
    fn ipc_open_event_handle(&mut self, handle: [u8; 64]) -> CuResult<u64> {
        let mut event = std::ptr::null_mut();
        unsafe {
            chk((self.ipc_open_event_handle)(
                &mut event,
                CuIpcHandle { reserved: handle },
            ))?
        };
        Ok(event as u64)
    }
    fn stream_destroy(&mut self, stream: u64) -> CuResult<()> {
        unsafe { chk((self.stream_destroy)(stream as *mut c_void)) }
    }
    fn stream_query(&mut self, stream: u64) -> CuResult<i32> {
        // 600 (NOT_READY) is a status, not an error — return the raw code.
        Ok(unsafe { (self.stream_query)(stream as *mut c_void) })
    }
    fn stream_wait_event(&mut self, stream: u64, event: u64, flags: u32) -> CuResult<()> {
        unsafe {
            chk((self.stream_wait_event)(
                stream as *mut c_void,
                event as *mut c_void,
                flags,
            ))
        }
    }
    fn event_query(&mut self, event: u64) -> CuResult<i32> {
        Ok(unsafe { (self.event_query)(event as *mut c_void) })
    }
    fn stream_synchronize(&mut self, stream: u64) -> CuResult<()> {
        unsafe { chk((self.stream_synchronize)(stream as *mut c_void)) }
    }
    fn event_create(&mut self, flags: u32) -> CuResult<u64> {
        let mut e: *mut c_void = std::ptr::null_mut();
        unsafe { chk((self.event_create)(&mut e, flags))? };
        Ok(e as u64)
    }
    fn event_destroy(&mut self, event: u64) -> CuResult<()> {
        unsafe { chk((self.event_destroy)(event as *mut c_void)) }
    }
    fn event_record(&mut self, event: u64, stream: u64) -> CuResult<()> {
        unsafe {
            chk((self.event_record)(
                event as *mut c_void,
                stream as *mut c_void,
            ))
        }
    }
    fn event_synchronize(&mut self, event: u64) -> CuResult<()> {
        unsafe { chk((self.event_synchronize)(event as *mut c_void)) }
    }
    fn event_elapsed_time(&mut self, start: u64, end: u64) -> CuResult<f32> {
        let mut ms: f32 = 0.0;
        unsafe {
            chk((self.event_elapsed_time)(
                &mut ms,
                start as *mut c_void,
                end as *mut c_void,
            ))?
        };
        Ok(ms)
    }

    fn nvcomp_deflate_temp_size(
        &mut self,
        num_chunks: u64,
        max_uncompressed_chunk_bytes: u64,
        max_total_uncompressed_bytes: u64,
    ) -> CuResult<(i32, u64)> {
        let nv = self.ensure_nvcomp()?;
        let mut temp: usize = 0;
        let st = unsafe {
            (nv.temp_size)(
                num_chunks as usize,
                max_uncompressed_chunk_bytes as usize,
                &mut temp,
                max_total_uncompressed_bytes as usize,
            )
        };
        Ok((st, temp as u64))
    }

    fn nvcomp_deflate_decompress(
        &mut self,
        device_compressed_ptrs: u64,
        device_compressed_bytes: u64,
        device_uncompressed_bytes: u64,
        device_actual_uncompressed_bytes: u64,
        batch_size: u64,
        device_temp: u64,
        temp_bytes: u64,
        device_uncompressed_ptrs: u64,
        device_statuses: u64,
        stream: u64,
    ) -> CuResult<i32> {
        let nv = self.ensure_nvcomp()?;
        if std::env::var_os("SMOLVM_CUDA_HOST_TRACE").is_some() {
            eprintln!(
                "cuda-host: nvcompDecompress batch={batch_size} temp_bytes={temp_bytes} \
                 comp_ptrs={device_compressed_ptrs:#x} uncomp_ptrs={device_uncompressed_ptrs:#x} \
                 stream={stream:#x} — calling real nvcomp"
            );
        }
        // Every pointer is already a real host device address in this process's
        // primary context; pass them straight to real nvcomp.
        let st = unsafe {
            (nv.decompress)(
                device_compressed_ptrs as *const *const c_void,
                device_compressed_bytes as *const usize,
                device_uncompressed_bytes as *const usize,
                device_actual_uncompressed_bytes as *mut usize,
                batch_size as usize,
                device_temp as *mut c_void,
                temp_bytes as usize,
                device_uncompressed_ptrs as *const *mut c_void,
                device_statuses as *mut c_int,
                stream as *mut c_void,
            )
        };
        if std::env::var_os("SMOLVM_CUDA_HOST_TRACE").is_some() {
            eprintln!("cuda-host: nvcompDecompress returned status={st}");
        }
        Ok(st)
    }

    fn cublas_create(&mut self) -> CuResult<u64> {
        let cb = self.ensure_cublas()?;
        let mut h: *mut c_void = std::ptr::null_mut();
        let st = unsafe { (cb.create)(&mut h) };
        if st != 0 {
            return Err(st);
        }
        Ok(h as u64)
    }
    fn cublas_destroy(&mut self, handle: u64) -> CuResult<()> {
        let cb = self.ensure_cublas()?;
        chk_cublas(unsafe { (cb.destroy)(handle as *mut c_void) })
    }
    fn cublas_set_stream(&mut self, handle: u64, stream: u64) -> CuResult<()> {
        let cb = self.ensure_cublas()?;
        chk_cublas(unsafe { (cb.set_stream)(handle as *mut c_void, stream as *mut c_void) })
    }
    #[allow(clippy::too_many_arguments)]
    fn cublas_sgemm(
        &mut self,
        handle: u64,
        transa: u32,
        transb: u32,
        m: i32,
        n: i32,
        k: i32,
        alpha: f32,
        a: u64,
        lda: i32,
        b: u64,
        ldb: i32,
        beta: f32,
        c: u64,
        ldc: i32,
    ) -> CuResult<()> {
        let cb = self.ensure_cublas()?;
        // alpha/beta are host scalars (default cuBLAS pointer mode); the matrix
        // pointers are real device addresses in this process's primary context.
        chk_cublas(unsafe {
            (cb.sgemm)(
                handle as *mut c_void,
                transa as c_int,
                transb as c_int,
                m,
                n,
                k,
                &alpha,
                a as *const f32,
                lda,
                b as *const f32,
                ldb,
                &beta,
                c as *mut f32,
                ldc,
            )
        })
    }

    fn lib_call(
        &mut self,
        lib: u8,
        func: u16,
        args: &[u8],
        streams: &std::collections::HashMap<u64, u64>,
    ) -> CuResult<(i32, Vec<u8>)> {
        if lib == 6 {
            if let Some(result) = self.cuda_driver_library_call(func, args) {
                return result;
            }
        }
        self.gen_lib_call(lib, func, args, streams)
    }
    fn lib_handle_alias(&mut self, golden: u64, real: u64) {
        // The golden's handle names the same kind of object as the worker's
        // re-created one, which its create call just recorded.
        let mut vh = self.vhandles.lock().unwrap();
        if let Some(&entry) = vh.table.get(&real) {
            vh.table.insert(golden, entry);
        }
    }
}

/// cuBLAS status: 0 = `CUBLAS_STATUS_SUCCESS`, else the code as `Err`.
fn chk_cublas(st: c_int) -> CuResult<()> {
    if st == 0 {
        Ok(())
    } else {
        Err(st)
    }
}

/// Byte size of one element of a `cudnnBackendAttributeType_t`. PyTorch's conv
/// graph uses handles/pointers (8), enums/int32/float (4), int64/double (8),
/// bool/char (1). Everything else defaults to a 4-byte enum.
fn cudnn_elem_size(attr_type: i32) -> usize {
    match attr_type {
        0 | 3 | 5 | 6 | 15 => 8, // HANDLE, INT64, DOUBLE, VOID_PTR, BACKEND_DESCRIPTOR
        2 | 24 => 1,             // BOOLEAN, CHAR
        26 => 16,                // FRACTION
        _ => 4,                  // DATA_TYPE / enums / FLOAT / INT32 / ...
    }
}

/// Byte size of a cuDNN attribute array of `count` elements of `attr_type`.
/// `None` when the count is negative, or the product wraps or exceeds what one
/// frame can carry: cuDNN is told the array holds `count` elements, so the
/// size must be exact and a guest-chosen count must not size a host
/// allocation freely.
fn cudnn_attr_bytes(count: i64, attr_type: i32) -> Option<usize> {
    usize::try_from(count)
        .ok()?
        .checked_mul(cudnn_elem_size(attr_type))
        .filter(|&bytes| bytes <= crate::proto::MAX_MSG)
}

/// `CUDNN_ATTR_TENSOR_IS_BY_VALUE`: the tensor's data is a scalar in host memory.
const CUDNN_ATTR_TENSOR_IS_BY_VALUE: i32 = 908;
/// `CUDNN_ATTR_EXECUTION_PLAN_JSON_REPRESENTATION`: setting it deserializes a
/// whole execution plan, tensors included.
const CUDNN_ATTR_EXECUTION_PLAN_JSON_REPRESENTATION: i32 = 405;

/// Whether a `cudnnBackendSetAttribute` of `name` with the element bytes
/// `elems` could give cuDNN a pass-by-value tensor. cuDNN reads the
/// variant-pack pointer of such a tensor on the CPU, as HOST memory, when a
/// plan executes, and every `VOID_PTR` on this wire is a value the guest chose,
/// forwarded as a device address for the driver to check. Read as a host
/// address it would let the guest pick what this process reads. So no tensor
/// may become by-value: the flag may only be cleared (every byte zero,
/// whatever element type the guest claims), and a serialized plan, which
/// brings its own tensors with their flags, is not loaded at all.
fn cudnn_sets_by_value(name: i32, elems: &[u8]) -> bool {
    match name {
        CUDNN_ATTR_TENSOR_IS_BY_VALUE => elems.iter().any(|&b| b != 0),
        CUDNN_ATTR_EXECUTION_PLAN_JSON_REPRESENTATION => true,
        _ => false,
    }
}

/// The 6-function cuDNN v8 **backend (graph) API** PyTorch uses for convolution.
/// Descriptors and device pointers passing through are the server's real host
/// pointers (opaque to the guest), so attribute arrays forward as raw bytes.
/// Pass-by-value tensors are refused (see [`cudnn_sets_by_value`]).
struct CudnnBackend {
    _lib: Library,
    create: unsafe extern "C" fn(c_int, *mut *mut c_void) -> c_int,
    destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
    /// `cudnnDestroy`, for a handle whose destroy waited for the descriptors
    /// holding it (see [`Holds`]).
    destroy_handle: unsafe extern "C" fn(*mut c_void) -> c_int,
    set_attr: unsafe extern "C" fn(*mut c_void, c_int, c_int, i64, *const c_void) -> c_int,
    get_attr: unsafe extern "C" fn(*mut c_void, c_int, c_int, i64, *mut i64, *mut c_void) -> c_int,
    finalize: unsafe extern "C" fn(*mut c_void) -> c_int,
    execute: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int,
}

impl CudnnBackend {
    fn load() -> Result<CudnnBackend, String> {
        unsafe {
            let lib = open_host_lib(
                "SMOLVM_CUDNN_LIB",
                &["libcudnn.so", "libcudnn.so.9", "libcudnn.so.8"],
            )?;
            let b = CudnnBackend {
                create: sym(&lib, b"cudnnBackendCreateDescriptor\0")?,
                destroy: sym(&lib, b"cudnnBackendDestroyDescriptor\0")?,
                destroy_handle: sym(&lib, b"cudnnDestroy\0")?,
                set_attr: sym(&lib, b"cudnnBackendSetAttribute\0")?,
                get_attr: sym(&lib, b"cudnnBackendGetAttribute\0")?,
                finalize: sym(&lib, b"cudnnBackendFinalize\0")?,
                execute: sym(&lib, b"cudnnBackendExecute\0")?,
                _lib: lib,
            };
            Ok(b)
        }
    }

    /// `func` selects the entry point; `args` is the hand-packed little-endian
    /// argument blob (see the guest shim). Returns `(cudnnStatus, out_bytes)`.
    /// Descriptor handles may be guest-assigned virtual ids (`vh`); attribute
    /// arrays of type `CUDNN_TYPE_BACKEND_DESCRIPTOR` embed handles and are
    /// translated element-wise.
    fn dispatch(&self, func: u16, args: &[u8], vh: &mut VhTable) -> (i32, Vec<u8>) {
        /// `cudnnBackendAttributeType_t` values whose 8-byte elements are
        /// handles the guest may know only by virtual id: HANDLE(0) — the
        /// cudnnHandle_t itself — and BACKEND_DESCRIPTOR(15). VOID_PTR(6)
        /// elements are device pointers (untagged), translated harmlessly:
        /// no tensor is by-value (see `cudnn_sets_by_value`), so cuDNN never
        /// reads one as host memory.
        fn handle_bearing(ty: i32) -> bool {
            matches!(ty, 0 | 6 | 15)
        }
        /// The kind of object a HANDLE(0) / BACKEND_DESCRIPTOR(15) element names.
        fn element_kind(ty: i32) -> VhKind {
            if ty == 0 {
                VhKind::CudnnHandle
            } else {
                VhKind::CudnnBackendDescriptor
            }
        }
        // Bytes of fixed arguments each call reads at fixed offsets below. The
        // guest chooses the blob's length, so a shorter one is refused here.
        let fixed = match func {
            0 => 4,
            1 | 4 => 8,
            2 | 3 | 5 => 24,
            _ => 0,
        };
        if args.len() < fixed {
            return (CUDA_ERROR_INVALID_VALUE, Vec::new());
        }
        let rd_u64 = |a: &[u8], o: usize| u64::from_le_bytes(a[o..o + 8].try_into().unwrap());
        let rd_i32 = |a: &[u8], o: usize| i32::from_le_bytes(a[o..o + 4].try_into().unwrap());
        let rd_i64 = |a: &[u8], o: usize| i64::from_le_bytes(a[o..o + 8].try_into().unwrap());
        match func {
            0 => {
                // create(type[, virtual-id]) -> handle. With a virtual id the
                // guest fired-and-forgot: map it and reply with the real
                // pointer (ignored by a pipelining guest, used by an old one).
                let ty = rd_i32(args, 0);
                let mut desc: *mut c_void = std::ptr::null_mut();
                let st = unsafe { (self.create)(ty, &mut desc) };
                if st == 0 {
                    vh_record(vh, VhKind::CudnnBackendDescriptor, desc as u64);
                }
                if st == 0 && args.len() >= 12 {
                    let id = rd_u64(args, 4);
                    if id & VHANDLE_TAG != 0 {
                        vh.insert(id, (VhKind::CudnnBackendDescriptor, desc as u64));
                    }
                }
                (st, (desc as u64).to_le_bytes().to_vec())
            }
            1 => {
                let Some(desc) = vh_retire(vh, rd_u64(args, 0), VhKind::CudnnBackendDescriptor)
                else {
                    return (0, Vec::new());
                };
                // The objects only this descriptor still held are freed with
                // it, as the guest asked earlier (see [`Holds`]).
                let due = vh_release(desc);
                let st = unsafe { (self.destroy)(desc as *mut c_void) };
                for (kind, real) in due {
                    if kind == VhKind::CudnnHandle {
                        unsafe { (self.destroy_handle)(real as *mut c_void) };
                    } else {
                        unsafe { (self.destroy)(real as *mut c_void) };
                    }
                }
                (st, Vec::new())
            }
            2 => {
                // set_attr(desc, name, type, count, elements...)
                let desc =
                    vh_resolve(vh, rd_u64(args, 0), VhKind::CudnnBackendDescriptor) as *mut c_void;
                let name = rd_i32(args, 8);
                let ty = rd_i32(args, 12);
                let count = rd_i64(args, 16);
                let mut elems = args[24..].to_vec();
                // cuDNN reads `count` elements from `elems`: the guest must
                // have sent at least that many bytes.
                match cudnn_attr_bytes(count, ty) {
                    Some(n) if n <= elems.len() => {}
                    _ => return (CUDA_ERROR_INVALID_VALUE, Vec::new()),
                }
                // A by-value tensor's VOID_PTR would be read as host memory.
                if cudnn_sets_by_value(name, &elems) {
                    return (CUDA_ERROR_INVALID_VALUE, Vec::new());
                }
                if handle_bearing(ty) {
                    for chunk in elems.as_chunks_mut::<8>().0 {
                        let h = u64::from_le_bytes(*chunk);
                        // VOID_PTR(6) = device pointer (fork-translate); HANDLE(0)
                        // / BACKEND_DESCRIPTOR(15) = opaque handle (vh_resolve).
                        let r = if ty == 6 {
                            dptr_resolve(h)
                        } else {
                            // cuDNN keeps this pointer in `desc`: the object
                            // must outlive it.
                            let r = vh_resolve(vh, h, element_kind(ty));
                            vh_hold(desc as u64, r);
                            r
                        };
                        *chunk = r.to_le_bytes();
                    }
                }
                let st = unsafe { (self.set_attr)(desc, name, ty, count, elems.as_ptr().cast()) };
                (st, Vec::new())
            }
            3 => {
                // get_attr(desc, name, type, requestedCount, input_bytes) -> count + bytes.
                // For descriptor-array attributes the caller pre-creates the
                // descriptors and passes their handles in; cuDNN populates them
                // in place. So seed the buffer with the forwarded input
                // (translated — the guest may pass virtual ids).
                let desc =
                    vh_resolve(vh, rd_u64(args, 0), VhKind::CudnnBackendDescriptor) as *mut c_void;
                let name = rd_i32(args, 8);
                let ty = rd_i32(args, 12);
                let req = rd_i64(args, 16);
                // cuDNN is told the buffer holds `req` elements, so its byte
                // size must be exact (no wrap) and fit one reply frame.
                let Some(cap) = cudnn_attr_bytes(req, ty) else {
                    return (CUDA_ERROR_INVALID_VALUE, Vec::new());
                };
                let input = &args[24..];
                let mut buf = vec![0u8; cap];
                // Seed whole elements only: the translation below works on
                // whole elements, so a trailing partial handle would reach
                // cuDNN as sent, zero-extended to an address the guest chose.
                let seed = input.len().min(cap);
                let seed = seed - seed % cudnn_elem_size(ty);
                buf[..seed].copy_from_slice(&input[..seed]);
                if handle_bearing(ty) {
                    for chunk in buf[..seed].as_chunks_mut::<8>().0 {
                        let h = u64::from_le_bytes(*chunk);
                        let r = if ty == 6 {
                            dptr_resolve(h)
                        } else {
                            vh_resolve(vh, h, element_kind(ty))
                        };
                        *chunk = r.to_le_bytes();
                    }
                }
                let mut count: i64 = 0;
                let ptr = if cap == 0 {
                    std::ptr::null_mut()
                } else {
                    buf.as_mut_ptr().cast()
                };
                let st = unsafe { (self.get_attr)(desc, name, ty, req, &mut count, ptr) };
                let n = (count.max(0) as usize) * cudnn_elem_size(ty);
                let mut out = count.to_le_bytes().to_vec();
                out.extend_from_slice(&buf[..n.min(buf.len())]);
                (st, out)
            }
            4 => {
                let desc =
                    vh_resolve(vh, rd_u64(args, 0), VhKind::CudnnBackendDescriptor) as *mut c_void;
                (unsafe { (self.finalize)(desc) }, Vec::new())
            }
            5 => {
                // execute(handle, plan, variantPack)
                let handle = vh_resolve(vh, rd_u64(args, 0), VhKind::CudnnHandle) as *mut c_void;
                let plan =
                    vh_resolve(vh, rd_u64(args, 8), VhKind::CudnnBackendDescriptor) as *mut c_void;
                let vpack =
                    vh_resolve(vh, rd_u64(args, 16), VhKind::CudnnBackendDescriptor) as *mut c_void;
                (unsafe { (self.execute)(handle, plan, vpack) }, Vec::new())
            }
            _ => (super::CUDA_ERROR_NOT_FOUND, Vec::new()),
        }
    }
}

/// The 11-function cuBLASLt matmul API PyTorch uses for linear layers.
/// Descriptors, layouts, preferences and device pointers passing through are the
/// server's real host pointers (opaque to the guest); scalars, attribute buffers
/// and the opaque algo blob forward as raw little-endian bytes. The "light
/// handle" is the connection's real cuBLAS handle (torch reuses it), forwarded as
/// a handle just like every other pointer.
struct CublasLt {
    _lib: Library,
    matmul: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        usize,
        *mut c_void,
    ) -> c_int,
    algo_get_heuristic: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        c_int,
        *mut c_void,
        *mut c_int,
    ) -> c_int,
    desc_create: unsafe extern "C" fn(*mut *mut c_void, c_int, c_int) -> c_int,
    desc_destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
    desc_set_attr: unsafe extern "C" fn(*mut c_void, c_int, *const c_void, usize) -> c_int,
    layout_create: unsafe extern "C" fn(*mut *mut c_void, c_int, u64, u64, i64) -> c_int,
    layout_destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
    layout_set_attr: unsafe extern "C" fn(*mut c_void, c_int, *const c_void, usize) -> c_int,
    pref_create: unsafe extern "C" fn(*mut *mut c_void) -> c_int,
    pref_destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
    pref_set_attr: unsafe extern "C" fn(*mut c_void, c_int, *const c_void, usize) -> c_int,
    // Standalone callers (not PyTorch, which reuses the cuBLAS handle) create a
    // dedicated cuBLASLt handle.
    lt_create: unsafe extern "C" fn(*mut *mut c_void) -> c_int,
    lt_destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
}

impl CublasLt {
    fn load() -> Result<CublasLt, String> {
        // cuBLASLt ships in its own soname; fall back to the cuBLAS path's dir.
        unsafe {
            let lib = open_host_lib(
                "SMOLVM_CUBLASLT_LIB",
                &["libcublasLt.so", "libcublasLt.so.13", "libcublasLt.so.12"],
            )?;
            let b = CublasLt {
                matmul: sym(&lib, b"cublasLtMatmul\0")?,
                algo_get_heuristic: sym(&lib, b"cublasLtMatmulAlgoGetHeuristic\0")?,
                desc_create: sym(&lib, b"cublasLtMatmulDescCreate\0")?,
                desc_destroy: sym(&lib, b"cublasLtMatmulDescDestroy\0")?,
                desc_set_attr: sym(&lib, b"cublasLtMatmulDescSetAttribute\0")?,
                layout_create: sym(&lib, b"cublasLtMatrixLayoutCreate\0")?,
                layout_destroy: sym(&lib, b"cublasLtMatrixLayoutDestroy\0")?,
                layout_set_attr: sym(&lib, b"cublasLtMatrixLayoutSetAttribute\0")?,
                pref_create: sym(&lib, b"cublasLtMatmulPreferenceCreate\0")?,
                pref_destroy: sym(&lib, b"cublasLtMatmulPreferenceDestroy\0")?,
                pref_set_attr: sym(&lib, b"cublasLtMatmulPreferenceSetAttribute\0")?,
                lt_create: sym(&lib, b"cublasLtCreate\0")?,
                lt_destroy: sym(&lib, b"cublasLtDestroy\0")?,
                _lib: lib,
            };
            Ok(b)
        }
    }

    /// `func` selects the entry point; `args` is the hand-packed little-endian
    /// argument blob (see the guest shim). Returns `(cublasStatus, out_bytes)`.
    fn dispatch(
        &self,
        func: u16,
        args: &[u8],
        vh: &mut VhTable,
        streams: &std::collections::HashMap<u64, u64>,
    ) -> (i32, Vec<u8>) {
        // Fire-and-forget creates append a guest-minted virtual id after the
        // regular args; register it so later (deferred) calls resolve.
        fn register_vh(vh: &mut VhTable, kind: VhKind, args: &[u8], fixed: usize, real: u64) {
            vh_record(vh, kind, real);
            if args.len() >= fixed + 8 {
                let id = u64::from_le_bytes(args[fixed..fixed + 8].try_into().unwrap());
                if id & VHANDLE_TAG != 0 {
                    vh.insert(id, (kind, real));
                }
            }
        }
        // The light handle may also be a cuBLAS handle: a `cublasHandle_t` is
        // documented as usable in place of a `cublasLtHandle_t` (torch reuses
        // its cuBLAS handle), but nothing else is.
        fn light_resolve(vh: &VhTable, h: u64) -> *mut c_void {
            let kind = match vh.get(&h) {
                Some(&(VhKind::CublasHandle, _)) => VhKind::CublasHandle,
                _ => VhKind::CublasLtHandle,
            };
            vh_resolve(vh, h, kind) as *mut c_void
        }
        // sizeof(cublasLtMatmulHeuristicResult_t): algo[64] + workspaceSize(8)
        // + state(4) + wavesCount(4) + reserved[4](16) = 96 bytes.
        const HEUR_RESULT_SZ: usize = 96;
        // Bytes of fixed arguments each call reads at fixed offsets below. The
        // guest chooses the blob's length, so a shorter one is refused here.
        let fixed = match func {
            0 | 1 | 4 | 7 | 12 => 8,
            2 | 5 | 8 => 12,
            3 => 28,
            9 => 60,
            10 => 208,
            _ => 0,
        };
        if args.len() < fixed {
            return (CUDA_ERROR_INVALID_VALUE, Vec::new());
        }
        let rd_u64 = |o: usize| u64::from_le_bytes(args[o..o + 8].try_into().unwrap());
        let rd_i64 = |o: usize| i64::from_le_bytes(args[o..o + 8].try_into().unwrap());
        let rd_i32 = |o: usize| i32::from_le_bytes(args[o..o + 4].try_into().unwrap());
        match func {
            0 => {
                // desc_create(computeType, scaleType) -> handle
                let compute = rd_i32(0);
                let scale = rd_i32(4);
                let mut d: *mut c_void = std::ptr::null_mut();
                let st = unsafe { (self.desc_create)(&mut d, compute, scale) };
                register_vh(vh, VhKind::CublasLtMatmulDesc, args, 8, d as u64);
                (st, (d as u64).to_le_bytes().to_vec())
            }
            1 => {
                let Some(real) = vh_retire(vh, rd_u64(0), VhKind::CublasLtMatmulDesc) else {
                    return (0, Vec::new());
                };
                (
                    unsafe { (self.desc_destroy)(real as *mut c_void) },
                    Vec::new(),
                )
            }
            2 => {
                // desc_set_attr(desc, attr, buf, size)
                let desc = vh_resolve(vh, rd_u64(0), VhKind::CublasLtMatmulDesc) as *mut c_void;
                let attr = rd_i32(8);
                let buf = &args[12..];
                let st =
                    unsafe { (self.desc_set_attr)(desc, attr, buf.as_ptr().cast(), buf.len()) };
                (st, Vec::new())
            }
            3 => {
                // layout_create(type, rows, cols, ld) -> handle
                let ty = rd_i32(0);
                let rows = rd_u64(4);
                let cols = rd_u64(12);
                let ld = rd_i64(20);
                let mut l: *mut c_void = std::ptr::null_mut();
                let st = unsafe { (self.layout_create)(&mut l, ty, rows, cols, ld) };
                register_vh(vh, VhKind::CublasLtMatrixLayout, args, 28, l as u64);
                (st, (l as u64).to_le_bytes().to_vec())
            }
            4 => {
                let Some(real) = vh_retire(vh, rd_u64(0), VhKind::CublasLtMatrixLayout) else {
                    return (0, Vec::new());
                };
                (
                    unsafe { (self.layout_destroy)(real as *mut c_void) },
                    Vec::new(),
                )
            }
            5 => {
                let layout = vh_resolve(vh, rd_u64(0), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let attr = rd_i32(8);
                let buf = &args[12..];
                let st =
                    unsafe { (self.layout_set_attr)(layout, attr, buf.as_ptr().cast(), buf.len()) };
                (st, Vec::new())
            }
            6 => {
                // pref_create() -> handle
                let mut p: *mut c_void = std::ptr::null_mut();
                let st = unsafe { (self.pref_create)(&mut p) };
                register_vh(vh, VhKind::CublasLtMatmulPreference, args, 0, p as u64);
                (st, (p as u64).to_le_bytes().to_vec())
            }
            7 => {
                let Some(real) = vh_retire(vh, rd_u64(0), VhKind::CublasLtMatmulPreference) else {
                    return (0, Vec::new());
                };
                (
                    unsafe { (self.pref_destroy)(real as *mut c_void) },
                    Vec::new(),
                )
            }
            8 => {
                let pref =
                    vh_resolve(vh, rd_u64(0), VhKind::CublasLtMatmulPreference) as *mut c_void;
                let attr = rd_i32(8);
                let buf = &args[12..];
                let st =
                    unsafe { (self.pref_set_attr)(pref, attr, buf.as_ptr().cast(), buf.len()) };
                (st, Vec::new())
            }
            9 => {
                // algo_get_heuristic(light, opDesc, A, B, C, D, pref, requested)
                //   -> returnCount + returnCount * heuristicResult structs.
                let light = light_resolve(vh, rd_u64(0));
                let op = vh_resolve(vh, rd_u64(8), VhKind::CublasLtMatmulDesc) as *mut c_void;
                let a = vh_resolve(vh, rd_u64(16), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let b = vh_resolve(vh, rd_u64(24), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let c = vh_resolve(vh, rd_u64(32), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let d = vh_resolve(vh, rd_u64(40), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let pref =
                    vh_resolve(vh, rd_u64(48), VhKind::CublasLtMatmulPreference) as *mut c_void;
                let requested = rd_i32(56).max(0);
                // cuBLASLt is told the buffer holds `requested` results; one
                // reply frame bounds how many the guest may ask for.
                if requested as usize * HEUR_RESULT_SZ > crate::proto::MAX_MSG {
                    return (CUDA_ERROR_INVALID_VALUE, Vec::new());
                }
                let mut results = vec![0u8; requested as usize * HEUR_RESULT_SZ];
                let mut count: c_int = 0;
                let st = unsafe {
                    (self.algo_get_heuristic)(
                        light,
                        op,
                        a,
                        b,
                        c,
                        d,
                        pref,
                        requested,
                        results.as_mut_ptr().cast(),
                        &mut count,
                    )
                };
                let n = (count.max(0) as usize) * HEUR_RESULT_SZ;
                let mut out = (count as i64).to_le_bytes().to_vec();
                out.extend_from_slice(&results[..n.min(results.len())]);
                (st, out)
            }
            10 => {
                // matmul(light, desc, alpha[16], A, Adesc, B, Bdesc, beta[16],
                //   C, Cdesc, D, Ddesc, algo[64], workspace, wsSize, stream)
                let light = light_resolve(vh, rd_u64(0));
                let desc = vh_resolve(vh, rd_u64(8), VhKind::CublasLtMatmulDesc) as *mut c_void;
                let alpha = &args[16..32];
                // A/B/C/D and the workspace are device pointers — translate them
                // through the fork-isolation map so a clone's matmul hits its
                // private copies (untranslated for normal sessions).
                let a = dptr_resolve(rd_u64(32)) as *mut c_void;
                let adesc = vh_resolve(vh, rd_u64(40), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let b = dptr_resolve(rd_u64(48)) as *mut c_void;
                let bdesc = vh_resolve(vh, rd_u64(56), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let beta = &args[64..80];
                let c = dptr_resolve(rd_u64(80)) as *mut c_void;
                let cdesc = vh_resolve(vh, rd_u64(88), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let dd = dptr_resolve(rd_u64(96)) as *mut c_void;
                let ddesc =
                    vh_resolve(vh, rd_u64(104), VhKind::CublasLtMatrixLayout) as *mut c_void;
                let algo = &args[112..176];
                let algo_present = rd_u64(176) != 0;
                let workspace = dptr_resolve(rd_u64(184)) as *mut c_void;
                let ws_size = rd_u64(192) as usize;
                // Session-minted stream id → real host stream (see stream_resolve).
                let stream = match stream_resolve(streams, rd_u64(200)) {
                    Ok(stream) => stream as *mut c_void,
                    Err(st) => return (st, Vec::new()),
                };
                let algo_ptr = if algo_present {
                    algo.as_ptr().cast()
                } else {
                    std::ptr::null()
                };
                let st = unsafe {
                    (self.matmul)(
                        light,
                        desc,
                        alpha.as_ptr().cast(),
                        a,
                        adesc,
                        b,
                        bdesc,
                        beta.as_ptr().cast(),
                        c,
                        cdesc,
                        dd,
                        ddesc,
                        algo_ptr,
                        workspace,
                        ws_size,
                        stream,
                    )
                };
                (st, Vec::new())
            }
            11 => {
                let mut h: *mut c_void = std::ptr::null_mut();
                let st = unsafe { (self.lt_create)(&mut h) };
                if st == 0 {
                    vh_record(vh, VhKind::CublasLtHandle, h as u64);
                }
                (st, (h as u64).to_le_bytes().to_vec())
            }
            12 => {
                let Some(h) = vh_retire(vh, rd_u64(0), VhKind::CublasLtHandle) else {
                    return (0, Vec::new());
                };
                (unsafe { (self.lt_destroy)(h as *mut c_void) }, Vec::new())
            }
            _ => (super::CUDA_ERROR_NOT_FOUND, Vec::new()),
        }
    }
}

/// The tag bit marking a guest-assigned virtual handle. Host userspace
/// pointers and CUDA device VAs never have bit 63 set, so tagged values are
/// unambiguous on the wire.
const VHANDLE_TAG: u64 = 1 << 63;

/// The C type of a library object in the handle table. The libraries tell
/// their handle types apart only at compile time (each is a pointer to its own
/// private struct) and reject nothing but NULL at run time, so the host must
/// not hand an object of one kind to a parameter of another: the library would
/// read, write or free it as the wrong struct.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VhKind {
    CublasHandle,
    CublasLtHandle,
    CublasLtMatmulDesc,
    CublasLtMatrixLayout,
    CublasLtMatmulPreference,
    CudnnHandle,
    CudnnTensor,
    CudnnFilter,
    CudnnConvolution,
    CudnnActivation,
    CudnnBackendDescriptor,
}

/// The `LibCall` library and function that destroy an object of `kind`, given
/// its handle. `None` for a kind no forwarded call creates.
fn destroy_call(kind: VhKind) -> Option<(u8, u16)> {
    Some(match kind {
        VhKind::CublasHandle => (LIB_CUBLAS, 1),
        VhKind::CudnnHandle => (LIB_CUDNN, 1),
        VhKind::CudnnTensor => (LIB_CUDNN, 5),
        VhKind::CudnnFilter => (LIB_CUDNN, 8),
        VhKind::CudnnConvolution => (LIB_CUDNN, 11),
        VhKind::CudnnBackendDescriptor => (LIB_CUDNN_BACKEND, 1),
        VhKind::CublasLtMatmulDesc => (LIB_CUBLASLT, 1),
        VhKind::CublasLtMatrixLayout => (LIB_CUBLASLT, 4),
        VhKind::CublasLtMatmulPreference => (LIB_CUBLASLT, 7),
        VhKind::CublasLtHandle => (LIB_CUBLASLT, 12),
        VhKind::CudnnActivation => return None,
    })
}

/// Guest-visible handle → (kind, real host pointer) of every library object
/// the session created, keyed both by the guest-assigned virtual id (when the
/// create carried one) and by the real pointer the create reply returned.
type VhTable = std::collections::HashMap<u64, (VhKind, u64)>;

/// Resolve a possibly-virtual handle to an object of kind `kind`. Every value
/// must be mapped — a guest-assigned virtual id, a real pointer a create call
/// returned (see [`vh_record`]), or a clone worker's alias — and name an object
/// created as `kind`, else it resolves to 0, a guaranteed invalid-handle error
/// from the library.
fn vh_resolve(map: &VhTable, h: u64, kind: VhKind) -> u64 {
    let entry = map.get(&h).copied();
    if let Some((k, _)) = entry.filter(|&(k, _)| k != kind) {
        // A live object of another type. Always-log, like a miss: a correct
        // guest never does this.
        eprintln!(
            "[vh-kind] pid={} handle {h:#x} is a {k:?}, not a {kind:?}",
            std::process::id()
        );
        return 0;
    }
    let r = entry.map_or(0, |(_, r)| r);
    if h & VHANDLE_TAG != 0 {
        if r == 0 {
            // A tagged id with no mapping resolves to NULL and the library
            // call fails (cuBLAS: NOT_INITIALIZED). Always-log: this is a
            // bug signature, not a hot path.
            eprintln!(
                "[vh-miss] pid={} tagged handle {h:#x} unmapped (map has {} entries)",
                std::process::id(),
                map.len()
            );
        }
        r
    } else {
        // Untagged values are real host pointers the guest got from a create
        // reply (cuBLASLt returns raw pointers to the guest), including an
        // inherited raw library handle in a fork-clone worker, which the
        // worker aliased to its own re-created handle at staging. Any other
        // value is an address the guest made up; passing it on would let the
        // guest pick what the library reads, writes or frees.
        r
    }
}

/// Record a library object a create call returned. Its real pointer goes back
/// to the guest in the reply, so it becomes a handle the guest may name
/// untagged (see [`vh_resolve`]).
fn vh_record(map: &mut VhTable, kind: VhKind, real: u64) {
    if real != 0 {
        map.insert(real, (kind, real));
    }
}

/// Resolve the handle a destroy call of kind `kind` is about to free and retire
/// it: no name of the object — its virtual id, its real pointer or a clone
/// alias — resolves afterwards. A handle naming an object of another kind is
/// left alone. Linear in the table, which a destroy can afford. `None` when
/// another session still names the object ([`SHARED_OBJECTS`]) or a cuDNN
/// backend descriptor still holds it ([`Holds`]): it must then stay alive, and
/// the destroy is complete once this session has forgotten it.
fn vh_retire(map: &mut VhTable, h: u64, kind: VhKind) -> Option<u64> {
    let real = vh_resolve(map, h, kind);
    if real != 0 {
        map.retain(|_, &mut (_, r)| r != real);
    }
    (real == 0 || !(let_go_of_shared(real) || vh_defer(real, kind))).then_some(real)
}

/// Library objects (real pointers) that cuDNN backend descriptors hold. A
/// HANDLE or BACKEND_DESCRIPTOR attribute puts the bare pointer of one object
/// inside another, where the handle table cannot retire it, and the library
/// follows it later (an operation graph uses its cuDNN handle when finalized).
/// The guest chooses the order of its destroys, so the host keeps a held
/// object alive: its destroy only retires the names ([`vh_retire`]) and the
/// object is freed with the last descriptor holding it ([`vh_release`]).
#[derive(Default)]
struct Holds {
    /// Descriptor → the objects set on it. Kept until the descriptor is freed:
    /// the host does not know which later call makes cuDNN drop a pointer.
    held_by: std::collections::HashMap<u64, std::collections::HashSet<u64>>,
    /// Held object → the number of descriptors holding it.
    holders: std::collections::HashMap<u64, usize>,
    /// Held objects the guest has destroyed, with the kind to free them as.
    owed: std::collections::HashMap<u64, VhKind>,
}
static HOLDS: std::sync::Mutex<Option<Holds>> = std::sync::Mutex::new(None);

/// Descriptor `holder` is given the pointer of `held` to keep. A descriptor
/// naming itself needs no entry: nothing else reaches it once it is freed.
fn vh_hold(holder: u64, held: u64) {
    if holder == 0 || held == 0 || holder == held {
        return;
    }
    let mut holds = HOLDS.lock().unwrap();
    let holds = holds.get_or_insert_with(Holds::default);
    if holds.held_by.entry(holder).or_default().insert(held) {
        *holds.holders.entry(held).or_default() += 1;
    }
}

/// Whether a descriptor holds `real`, which a destroy of kind `kind` is about
/// to free. If so the free is owed until [`vh_release`] finds it due.
fn vh_defer(real: u64, kind: VhKind) -> bool {
    let mut holds = HOLDS.lock().unwrap();
    let Some(holds) = holds.as_mut() else {
        return false;
    };
    let held = holds.holders.contains_key(&real);
    if held {
        holds.owed.insert(real, kind);
    }
    held
}

/// Descriptor `holder` is about to be freed and holds nothing any more. Call
/// this before the free: afterwards the library may give the address to a new
/// descriptor, of any session. Returns the objects no other descriptor holds
/// and whose destroy is owed, for the caller to free after `holder`, in this
/// order: a descriptor among them lets go of what it held in turn, and comes
/// before it.
fn vh_release(holder: u64) -> Vec<(VhKind, u64)> {
    let mut holds = HOLDS.lock().unwrap();
    let Some(holds) = holds.as_mut() else {
        return Vec::new();
    };
    let mut due = Vec::new();
    let mut freed = vec![holder];
    while let Some(holder) = freed.pop() {
        for held in holds.held_by.remove(&holder).unwrap_or_default() {
            let Some(n) = holds.holders.get_mut(&held) else {
                continue;
            };
            *n -= 1;
            if *n == 0 {
                holds.holders.remove(&held);
                if let Some(kind) = holds.owed.remove(&held) {
                    due.push((kind, held));
                    freed.push(held);
                }
            }
        }
    }
    due
}

/// Resolve a wire `cudaStream_t` against the session stream table. Streams are
/// raw host pointers on the wire (see `StreamCreate` in host.rs), so a value
/// this process never created would be read as a pointer and crash the
/// library: `live_stream` admits only this process's streams, a clone's
/// translation of an inherited one, 0 (the default stream) and the legacy
/// 0x1/0x2 stream constants, and refuses the rest as INVALID_HANDLE.
fn stream_resolve(map: &std::collections::HashMap<u64, u64>, s: u64) -> CuResult<u64> {
    // Clone workers remap inherited streams, and transparent graph capture
    // temporarily redirects every stream (including the default stream) to a
    // private capture stream. With no mapping this remains identity.
    super::live_stream(map.get(&s).copied().unwrap_or(s))
}

/// Convert a real library stream back to the session-scoped handle that the
/// guest CUDA runtime minted for it.
fn stream_unresolve(map: &std::collections::HashMap<u64, u64>, raw: u64) -> u64 {
    if raw == 0 {
        return 0;
    }
    map.keys()
        .find(|&&guest| stream_resolve(map, guest) == Ok(raw))
        .copied()
        .unwrap_or(raw)
}

// Fork-isolation pointer translation for forwarded library calls (cuBLAS/cuDNN).
// The generated `dispatch` reads each DevPtr arg through `dptr_resolve`, so a
// clone's inherited device pointers hit its private copies — TYPED at the exact
// arg offset, unlike the byte-scan used for opaque kernel args. Kept in a
// thread-local (one serve thread per connection) so the generated code needs no
// extra parameter; `host::dispatch` refreshes it whenever the map changes.
thread_local! {
    static LIB_TRANS: std::cell::RefCell<Vec<(u64, u64, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Install this connection's `(base, size, copy)` translation ranges for the
/// generated library dispatch. No-op cost when empty (the common case).
pub(super) fn set_lib_trans(trans: &[(u64, u64, u64)]) {
    LIB_TRANS.with(|c| {
        let mut v = c.borrow_mut();
        v.clear();
        v.extend_from_slice(trans);
    });
}

/// Translate a device pointer arg of a forwarded library call to the clone's
/// private copy; untranslated pointers (weights, fresh allocations) pass through.
pub(super) fn dptr_resolve(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    LIB_TRANS.with(|c| {
        for &(base, size, copy) in c.borrow().iter() {
            if p >= base && p < base + size {
                return copy + (p - base);
            }
        }
        p
    })
}

/// Little-endian cursor over a hand-packed argument blob (host side of the
/// batchnorm forwarder). Mirrors the guest shim's packing exactly.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
    /// Virtual-handle table for resolving handles and descriptors in
    /// [`Cur::ptr`]. Device pointers are read with [`Cur::dptr`] instead.
    vh: &'a VhTable,
}
impl Cur<'_> {
    /// The next `n` bytes, or `None` when the blob ends before them: the guest
    /// chooses its length, so every read is checked against what is left.
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.b.get(self.p..)?.get(..n)?;
        self.p += n;
        Some(s)
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    /// An array of `n` i32s. `n` is the guest's too: the blob must hold that
    /// many before anything is allocated for them.
    fn i32s(&mut self, n: usize) -> Option<Vec<c_int>> {
        let bytes = self.take(n.checked_mul(4)?)?;
        let elems = bytes.as_chunks::<4>().0;
        Some(elems.iter().map(|e| i32::from_le_bytes(*e)).collect())
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f32(&mut self) -> Option<f32> {
        Some(f32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn f64(&mut self) -> Option<f64> {
        Some(f64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn ptr(&mut self, kind: VhKind) -> Option<*mut c_void> {
        Some(vh_resolve(self.vh, self.u64()?, kind) as *mut c_void)
    }
    /// A device pointer: fork-isolation translated like the generated
    /// dispatch's `DevPtr` args, never looked up as a handle.
    fn dptr(&mut self) -> Option<*mut c_void> {
        Some(dptr_resolve(self.u64()?) as *mut c_void)
    }
}

/// The legacy cuDNN **batch-norm (Ex) + N-D tensor descriptor** API PyTorch uses
/// for `BatchNorm2d`. Tensor/activation descriptors and device pointers are the
/// server's real host pointers; alpha/beta are float scalars, epsilon/factor are
/// doubles, and the N-D descriptor's dim/stride arrays forward as raw i32s.
#[allow(clippy::type_complexity)]
struct CudnnBn {
    _lib: Library,
    set_nd: unsafe extern "C" fn(*mut c_void, c_int, c_int, *const c_int, *const c_int) -> c_int,
    derive_bn: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int,
    fwd_infer: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        f64,
    ) -> c_int,
    fwd_train_ex: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *const c_void,
        *const c_void,
        f64,
        *mut c_void,
        *mut c_void,
        f64,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        usize,
        *mut c_void,
        usize,
    ) -> c_int,
    bwd_ex: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        *const c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        f64,
        *const c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
        usize,
        *mut c_void,
        usize,
    ) -> c_int,
    ws_train: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut usize,
    ) -> c_int,
    ws_bwd: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut usize,
    ) -> c_int,
    reserve: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        *mut c_void,
        *mut c_void,
        *mut usize,
    ) -> c_int,
}

impl CudnnBn {
    fn load() -> Result<CudnnBn, String> {
        unsafe {
            let lib = open_host_lib(
                "SMOLVM_CUDNN_LIB",
                &["libcudnn.so", "libcudnn.so.9", "libcudnn.so.8"],
            )?;
            let b = CudnnBn {
                set_nd: sym(&lib, b"cudnnSetTensorNdDescriptor\0")?,
                derive_bn: sym(&lib, b"cudnnDeriveBNTensorDescriptor\0")?,
                fwd_infer: sym(&lib, b"cudnnBatchNormalizationForwardInference\0")?,
                fwd_train_ex: sym(&lib, b"cudnnBatchNormalizationForwardTrainingEx\0")?,
                bwd_ex: sym(&lib, b"cudnnBatchNormalizationBackwardEx\0")?,
                ws_train: sym(
                    &lib,
                    b"cudnnGetBatchNormalizationForwardTrainingExWorkspaceSize\0",
                )?,
                ws_bwd: sym(&lib, b"cudnnGetBatchNormalizationBackwardExWorkspaceSize\0")?,
                reserve: sym(
                    &lib,
                    b"cudnnGetBatchNormalizationTrainingExReserveSpaceSize\0",
                )?,
                _lib: lib,
            };
            Ok(b)
        }
    }

    fn dispatch(&self, func: u16, args: &[u8], vh: &VhTable) -> (i32, Vec<u8>) {
        let mut c = Cur { b: args, p: 0, vh };
        // `None`: the blob ended before the arguments of the call it names.
        self.call(func, &mut c)
            .unwrap_or((CUDA_ERROR_INVALID_VALUE, Vec::new()))
    }

    /// Unpack one call's arguments from `c` and make it. `None` when the blob
    /// is too short for them; the library is not called then.
    fn call(&self, func: u16, c: &mut Cur<'_>) -> Option<(i32, Vec<u8>)> {
        let reply = match func {
            0 => {
                // set_nd(desc, dataType, nbDims, dimA[], strideA[])
                let desc = c.ptr(VhKind::CudnnTensor)?;
                let dtype = c.i32()?;
                let nb = c.i32()?;
                let n = nb.max(0) as usize;
                let dims = c.i32s(n)?;
                let strides = c.i32s(n)?;
                let st = unsafe { (self.set_nd)(desc, dtype, nb, dims.as_ptr(), strides.as_ptr()) };
                (st, Vec::new())
            }
            1 => {
                let derived = c.ptr(VhKind::CudnnTensor)?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let mode = c.i32()?;
                (
                    unsafe { (self.derive_bn)(derived, xdesc, mode) },
                    Vec::new(),
                )
            }
            2 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let alpha = c.f32()?;
                let beta = c.f32()?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let x = c.dptr()?;
                let ydesc = c.ptr(VhKind::CudnnTensor)?;
                let y = c.dptr()?;
                let bndesc = c.ptr(VhKind::CudnnTensor)?;
                let scale = c.dptr()?;
                let bias = c.dptr()?;
                let mean = c.dptr()?;
                let var = c.dptr()?;
                let eps = c.f64()?;
                let st = unsafe {
                    (self.fwd_infer)(
                        handle,
                        mode,
                        (&alpha as *const f32).cast(),
                        (&beta as *const f32).cast(),
                        xdesc,
                        x.cast_const(),
                        ydesc,
                        y,
                        bndesc,
                        scale.cast_const(),
                        bias.cast_const(),
                        mean.cast_const(),
                        var.cast_const(),
                        eps,
                    )
                };
                (st, Vec::new())
            }
            3 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let bn_ops = c.i32()?;
                let alpha = c.f32()?;
                let beta = c.f32()?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let x = c.dptr()?;
                let zdesc = c.ptr(VhKind::CudnnTensor)?;
                let z = c.dptr()?;
                let ydesc = c.ptr(VhKind::CudnnTensor)?;
                let y = c.dptr()?;
                let bndesc = c.ptr(VhKind::CudnnTensor)?;
                let scale = c.dptr()?;
                let bias = c.dptr()?;
                let factor = c.f64()?;
                let run_mean = c.dptr()?;
                let run_var = c.dptr()?;
                let eps = c.f64()?;
                let save_mean = c.dptr()?;
                let save_ivar = c.dptr()?;
                let act = c.ptr(VhKind::CudnnActivation)?;
                let ws = c.dptr()?;
                let ws_sz = c.u64()? as usize;
                let rs = c.dptr()?;
                let rs_sz = c.u64()? as usize;
                let st = unsafe {
                    (self.fwd_train_ex)(
                        handle,
                        mode,
                        bn_ops,
                        (&alpha as *const f32).cast(),
                        (&beta as *const f32).cast(),
                        xdesc,
                        x.cast_const(),
                        zdesc,
                        z.cast_const(),
                        ydesc,
                        y,
                        bndesc,
                        scale.cast_const(),
                        bias.cast_const(),
                        factor,
                        run_mean,
                        run_var,
                        eps,
                        save_mean,
                        save_ivar,
                        act,
                        ws,
                        ws_sz,
                        rs,
                        rs_sz,
                    )
                };
                (st, Vec::new())
            }
            4 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let bn_ops = c.i32()?;
                let alpha_d = c.f32()?;
                let beta_d = c.f32()?;
                let alpha_p = c.f32()?;
                let beta_p = c.f32()?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let x = c.dptr()?;
                let ydesc = c.ptr(VhKind::CudnnTensor)?;
                let y = c.dptr()?;
                let dydesc = c.ptr(VhKind::CudnnTensor)?;
                let dy = c.dptr()?;
                let dzdesc = c.ptr(VhKind::CudnnTensor)?;
                let dz = c.dptr()?;
                let dxdesc = c.ptr(VhKind::CudnnTensor)?;
                let dx = c.dptr()?;
                let dbndesc = c.ptr(VhKind::CudnnTensor)?;
                let scale = c.dptr()?;
                let bias = c.dptr()?;
                let dscale = c.dptr()?;
                let dbias = c.dptr()?;
                let eps = c.f64()?;
                let save_mean = c.dptr()?;
                let save_ivar = c.dptr()?;
                let act = c.ptr(VhKind::CudnnActivation)?;
                let ws = c.dptr()?;
                let ws_sz = c.u64()? as usize;
                let rs = c.dptr()?;
                let rs_sz = c.u64()? as usize;
                let st = unsafe {
                    (self.bwd_ex)(
                        handle,
                        mode,
                        bn_ops,
                        (&alpha_d as *const f32).cast(),
                        (&beta_d as *const f32).cast(),
                        (&alpha_p as *const f32).cast(),
                        (&beta_p as *const f32).cast(),
                        xdesc,
                        x.cast_const(),
                        ydesc,
                        y.cast_const(),
                        dydesc,
                        dy.cast_const(),
                        dzdesc,
                        dz,
                        dxdesc,
                        dx,
                        dbndesc,
                        scale.cast_const(),
                        bias.cast_const(),
                        dscale,
                        dbias,
                        eps,
                        save_mean.cast_const(),
                        save_ivar.cast_const(),
                        act,
                        ws,
                        ws_sz,
                        rs,
                        rs_sz,
                    )
                };
                (st, Vec::new())
            }
            5 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let bn_ops = c.i32()?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let zdesc = c.ptr(VhKind::CudnnTensor)?;
                let ydesc = c.ptr(VhKind::CudnnTensor)?;
                let bndesc = c.ptr(VhKind::CudnnTensor)?;
                let act = c.ptr(VhKind::CudnnActivation)?;
                let mut size: usize = 0;
                let st = unsafe {
                    (self.ws_train)(
                        handle, mode, bn_ops, xdesc, zdesc, ydesc, bndesc, act, &mut size,
                    )
                };
                (st, (size as u64).to_le_bytes().to_vec())
            }
            6 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let bn_ops = c.i32()?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let ydesc = c.ptr(VhKind::CudnnTensor)?;
                let dydesc = c.ptr(VhKind::CudnnTensor)?;
                let dzdesc = c.ptr(VhKind::CudnnTensor)?;
                let dxdesc = c.ptr(VhKind::CudnnTensor)?;
                let bndesc = c.ptr(VhKind::CudnnTensor)?;
                let act = c.ptr(VhKind::CudnnActivation)?;
                let mut size: usize = 0;
                let st = unsafe {
                    (self.ws_bwd)(
                        handle, mode, bn_ops, xdesc, ydesc, dydesc, dzdesc, dxdesc, bndesc, act,
                        &mut size,
                    )
                };
                (st, (size as u64).to_le_bytes().to_vec())
            }
            7 => {
                let handle = c.ptr(VhKind::CudnnHandle)?;
                let mode = c.i32()?;
                let bn_ops = c.i32()?;
                let act = c.ptr(VhKind::CudnnActivation)?;
                let xdesc = c.ptr(VhKind::CudnnTensor)?;
                let mut size: usize = 0;
                let st = unsafe { (self.reserve)(handle, mode, bn_ops, act, xdesc, &mut size) };
                (st, (size as u64).to_le_bytes().to_vec())
            }
            _ => (super::CUDA_ERROR_NOT_FOUND, Vec::new()),
        };
        Some(reply)
    }
}

impl GpuBackend {
    /// Give back what this backend holds inside the connection's CUDA contexts.
    /// Runs at [`Backend::end_session`], ahead of the destroy of the contexts
    /// the session created, and again at drop, where nothing is left to do.
    fn release_context_state(&mut self) {
        if let Some(unload) = self.library_unload {
            for library in std::mem::take(&mut self.live_cuda_libraries) {
                self.retire_library(library);
                RetiredFunctions::of(|owner| owner.library == library);
                // SAFETY: these handles were returned by cuLibraryLoadData in
                // this backend and have not been unloaded successfully yet.
                unsafe {
                    unload(library as *mut c_void);
                }
            }
        }
        // Release any guest-RAM pins this backend took so the next connection can
        // re-register them. Safe to call here: the context is still alive.
        if let Some(unreg) = self.mem_host_unregister {
            for (hva, _) in self.registered.drain(..) {
                // SAFETY: we registered exactly this host range earlier.
                unsafe {
                    unreg(hva as *mut c_void);
                }
            }
        }
        self.staging.release(self.mem_host_unregister);
    }
}

impl Drop for GpuBackend {
    fn drop(&mut self) {
        self.release_library_objects();
        self.release_context_state();
        for (address, len) in self.mapped_host_files.drain(..) {
            MAPPED_HOST_FILES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            #[cfg(unix)]
            if let (Ok(address), Ok(len)) = (usize::try_from(address), usize::try_from(len)) {
                super::GuestFileMap::release_at(address);
                unsafe { libc::munmap(address as *mut c_void, len) };
            }
            #[cfg(not(unix))]
            let _ = (address, len);
        }
    }
}

/// `CUDA_KERNEL_NODE_PARAMS_v2` — a graph kernel node's launch config (CUDA 12+;
/// torch captures kernels through the v2 API, so we use v2 get/set with the extra
/// `kern`/`ctx` tail). We read it to translate a fork clone's inherited pointer
/// args, then set it on the exec. Fields are read by the driver via FFI.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct KernelNodeParams {
    func: *mut c_void,
    grid_x: c_uint,
    grid_y: c_uint,
    grid_z: c_uint,
    block_x: c_uint,
    block_y: c_uint,
    block_z: c_uint,
    shared_mem_bytes: c_uint,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
    kern: *mut c_void, // v2: CUkernel
    ctx: *mut c_void,  // v2: CUcontext
}

#[repr(C)]
struct GraphExecUpdateResultInfo {
    result: c_int,
    error_node: *mut c_void,
    error_from_node: *mut c_void,
}

/// `CUDA_MEMSET_NODE_PARAMS` — a graph memset node's target + fill.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct MemsetNodeParams {
    dst: u64,
    pitch: usize,
    value: c_uint,
    element_size: c_uint,
    width: usize,
    height: usize,
}

/// `CUDA_MEMCPY3D` — a graph memcpy node's descriptor. We translate the src/dst
/// device pointers; host-memory copies leave those 0 (pass through).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Memcpy3D {
    src_x: usize,
    src_y: usize,
    src_z: usize,
    src_lod: usize,
    src_mem_type: c_uint,
    src_host: *const c_void,
    src_device: u64,
    src_array: *mut c_void,
    reserved0: *mut c_void,
    src_pitch: usize,
    src_height: usize,
    dst_x: usize,
    dst_y: usize,
    dst_z: usize,
    dst_lod: usize,
    dst_mem_type: c_uint,
    dst_host: *mut c_void,
    dst_device: u64,
    dst_array: *mut c_void,
    reserved1: *mut c_void,
    dst_pitch: usize,
    dst_height: usize,
    width: usize,
    height: usize,
    depth: usize,
}

/// Translate a device pointer through a clone's `(base, size, copy)` ranges
/// (mirrors `host::xlat`); untranslated pointers pass through.
fn xlat_range(trans: &[(u64, u64, u64)], p: u64) -> u64 {
    if p == 0 {
        return p;
    }
    for &(base, size, copy) in trans {
        if p >= base && p < base + size {
            return copy + (p - base);
        }
    }
    p
}

/// `CUmemAllocationProp` prefix we populate: pinned device memory on one
/// device, no export handles. Zeroed tail keeps future fields defined.
#[repr(C)]
pub struct VmmProp {
    type_: c_int, // CU_MEM_ALLOCATION_TYPE_PINNED = 1
    requested_handle_types: c_int,
    location_type: c_int, // CU_MEM_LOCATION_TYPE_DEVICE = 1
    location_id: c_int,
    win32_handle_meta: *mut c_void,
    alloc_flags: [u8; 8],
}

/// `CUmemAccessDesc`: device location + RW flags.
#[repr(C)]
pub struct VmmAccessDesc {
    location_type: c_int,
    location_id: c_int,
    flags: c_int, // CU_MEM_ACCESS_FLAGS_PROT_READWRITE = 3
}

fn vmm_prop(device: i32) -> VmmProp {
    VmmProp {
        type_: 1,
        requested_handle_types: 0,
        location_type: 1,
        location_id: device,
        win32_handle_meta: std::ptr::null_mut(),
        alloc_flags: [0; 8],
    }
}

impl GpuBackend {
    #[cfg(unix)]
    fn unmap_mapped_host_file(&mut self, address: u64, len: u64) {
        if let Some(index) = self
            .mapped_host_files
            .iter()
            .position(|&(candidate, candidate_len)| candidate == address && candidate_len == len)
        {
            self.mapped_host_files.swap_remove(index);
            MAPPED_HOST_FILES.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            if let (Ok(address), Ok(len)) = (usize::try_from(address), usize::try_from(len)) {
                super::GuestFileMap::release_at(address);
                unsafe { libc::munmap(address as *mut c_void, len) };
            }
        }
    }

    #[cfg(not(unix))]
    fn unmap_mapped_host_file(&mut self, _address: u64, _len: u64) {}

    /// CLONE transport: move `total` bytes between the GPU (`dptr`) and the
    /// clone's LIVE guest RAM via /proc/<pid>/mem + pinned staging. `to_guest`:
    /// D2H (GPU -> pwrite guest); else H2D (pread guest -> GPU).
    #[cfg(unix)]
    fn gpa_procmem(&mut self, dptr: u64, segments: &[(u64, u64)], to_guest: bool) -> CuResult<()> {
        let total = gpa_segments_total(&self.proc_mem_regions, segments)?;
        if total == 0 {
            return Ok(());
        }
        let stg = self
            .ensure_staging(total)
            .ok_or(super::CUDA_ERROR_NOT_FOUND)?;
        let memfd = {
            use std::os::unix::io::AsRawFd as _;
            self.proc_mem
                .as_ref()
                .ok_or(super::CUDA_ERROR_NOT_FOUND)?
                .as_raw_fd()
        };
        let mut done = 0u64;
        for (run, size) in staging_runs(segments, MAX_STAGING_BYTES) {
            if to_guest {
                // D2H: GPU -> staging, then pwrite each segment into the clone.
                unsafe {
                    chk((self.memcpy_dtoh)(
                        stg as *mut c_void,
                        dptr + done,
                        size as usize,
                    ))?
                };
            }
            let mut off = 0usize;
            for (gpa, len) in run {
                let hva = gpa_to_hva(&self.proc_mem_regions, gpa, len)? as i64;
                let r = unsafe {
                    let at = stg.add(off) as *mut c_void;
                    if to_guest {
                        libc::pwrite(memfd, at, len as usize, hva)
                    } else {
                        libc::pread(memfd, at, len as usize, hva)
                    }
                };
                if r < 0 || r as u64 != len {
                    return Err(super::CUDA_ERROR_INVALID_HANDLE);
                }
                off += len as usize;
            }
            if !to_guest {
                // H2D: the segments pread into staging -> GPU.
                unsafe {
                    chk((self.memcpy_htod)(
                        dptr + done,
                        stg as *const c_void,
                        size as usize,
                    ))?
                };
            }
            done += size;
        }
        Ok(())
    }

    /// Order a blocking copy after prior work on `stream`. Torch creates its
    /// pool streams non-blocking, so the NULL-stream blocking `cuMemcpy*` our
    /// copies use does NOT wait for them — without this wait, a stream-ordered
    /// `cudaMemcpyAsync` from the guest could overwrite (or read) memory that
    /// kernels still running on `stream` are using.
    fn wait_stream(&mut self, stream: u64) -> CuResult<()> {
        if stream == 0 {
            return Ok(()); // legacy default stream: blocking copies already order
        }
        unsafe { chk((self.stream_synchronize)(stream as *mut c_void)) }
    }

    /// Pin the guest-RAM host mappings into the current CUDA context on the first
    /// zero-copy transfer, so subsequent DMAs from guest RAM run at full pinned
    /// bandwidth (~9 GB/s) instead of the ~3 GB/s pageable path. Best-effort and
    /// one-shot: a driver without the API, memory that can't be pinned, or a
    /// range another connection already owns just leaves that region pageable.
    /// Requires a current context, which exists by the time a transfer happens.
    fn ensure_guest_ram_pinned(&mut self) {
        if self.guest_ram_pin_tried {
            return;
        }
        self.guest_ram_pin_tried = true;
        let Some(reg) = self.mem_host_register else {
            zc_trace("[zc-host] driver lacks cuMemHostRegister — pageable DMA");
            return;
        };
        for &(_, hva, len) in &self.guest_ram {
            // SAFETY: [hva, hva+len) is a live host mapping of guest RAM.
            let rc = unsafe { reg(hva as *mut c_void, len as usize, 3) };
            match rc {
                0 => {
                    self.registered.push((hva, len));
                    zc_trace(&format!(
                        "[zc-host] pinned guest RAM hva={hva:#x} len={len}"
                    ));
                }
                // CUDA_ERROR_HOST_MEMORY_ALREADY_REGISTERED: another connection
                // owns this pin — leave it, but don't unregister it on drop.
                712 => zc_trace(&format!("[zc-host] guest RAM hva={hva:#x} already pinned")),
                _ => zc_trace(&format!(
                    "[zc-host] pin guest RAM hva={hva:#x} len={len} failed rc={rc} (pageable)"
                )),
            }
        }
    }

    /// The pinned host staging buffer for a transfer of `total` bytes, grown on
    /// demand up to [`MAX_STAGING_BYTES`] and reused across transfers. `None` if
    /// it cannot be mapped (the caller then DMAs each segment directly).
    fn ensure_staging(&mut self, total: u64) -> Option<*mut u8> {
        self.staging.ensure(
            total.min(MAX_STAGING_BYTES) as usize,
            self.mem_host_register,
            self.mem_host_unregister,
        )
    }

    /// Translate a guest-physical range `[gpa, gpa+len)` to a host pointer into
    /// the VMM's own guest-RAM mapping (see `gpa_to_hva`).
    fn gpa_to_host(&self, gpa: u64, len: u64) -> CuResult<*mut u8> {
        gpa_to_hva(&self.guest_ram, gpa, len).map(|hva| hva as *mut u8)
    }

    /// Load real nvcomp on first use (from `SMOLVM_NVCOMP_LIB`).
    fn ensure_nvcomp(&mut self) -> CuResult<&Nvcomp> {
        if self.nvcomp.is_none() {
            match Nvcomp::load() {
                Ok(n) => self.nvcomp = Some(n),
                Err(e) => {
                    tracing_note(&e);
                    return Err(super::CUDA_ERROR_NOT_FOUND);
                }
            }
        }
        Ok(self.nvcomp.as_ref().unwrap())
    }
    /// Load real cuBLAS on first use (from `SMOLVM_CUBLAS_LIB`).
    fn ensure_cublas(&mut self) -> CuResult<&Cublas> {
        if self.cublas.is_none() {
            match Cublas::load() {
                Ok(c) => self.cublas = Some(c),
                Err(e) => {
                    tracing_note(&e);
                    return Err(super::CUDA_ERROR_NOT_FOUND);
                }
            }
        }
        Ok(self.cublas.as_ref().unwrap())
    }

    /// Destroy the library objects of a session that is over, as its guest
    /// would have: they hold device memory (a cuBLAS handle's workspace) that
    /// would otherwise stay with this process. One another session still names
    /// is only forgotten. Descriptors go first, then what they point at.
    fn destroy_library_objects(&mut self, handles: Handles) {
        let _serial = handles.serial.lock().unwrap_or_else(|e| e.into_inner());
        let mut table = handles.table;
        let mut objects: Vec<_> = objects_in(&table).into_iter().collect();
        objects.sort_by_key(|&(_, kind)| match kind {
            VhKind::CudnnBackendDescriptor => 0,
            VhKind::CublasHandle | VhKind::CublasLtHandle | VhKind::CudnnHandle => 2,
            _ => 1,
        });
        let streams = std::collections::HashMap::new();
        for (real, kind) in objects {
            let Some((lib, func)) = destroy_call(kind) else {
                continue;
            };
            // Named by its real pointer, which every table of it has: a create
            // records it, and an alias or a handoff copies the entry with it.
            table.insert(real, (kind, real));
            let _ = self.lib_call_on(&mut table, lib, func, &real.to_le_bytes(), &streams);
        }
    }

    /// Dispatch a generic `LibCall` to the code-generated handler for `lib`.
    fn gen_lib_call(
        &mut self,
        lib: u8,
        func: u16,
        args: &[u8],
        streams: &std::collections::HashMap<u64, u64>,
    ) -> CuResult<(i32, Vec<u8>)> {
        // Held across the call by every session that can name the same
        // library objects (see `LineageLock`). It guards no data, so a
        // session that panicked inside a call does not stop the others.
        let serial = self.vhandles.lock().unwrap().serial.clone();
        let _serial = serial.lock().unwrap_or_else(|e| e.into_inner());
        let vhandles = self.vhandles.clone();
        let mut vh = vhandles.lock().unwrap();
        self.lib_call_on(&mut vh.table, lib, func, args, streams)
    }

    /// [`Self::gen_lib_call`] with its handles in `table`, whose
    /// [`LineageLock`] the caller holds.
    fn lib_call_on(
        &mut self,
        table: &mut VhTable,
        lib: u8,
        func: u16,
        args: &[u8],
        streams: &std::collections::HashMap<u64, u64>,
    ) -> CuResult<(i32, Vec<u8>)> {
        match lib {
            LIB_DRIVER_TMA => {
                // cuTensorMapEncodeTiled: 152-byte blob (see the guest shim),
                // reply = the 128-byte CUtensorMap. The global address goes
                // through the clone translation like every other device
                // pointer; the descriptor embeds the RESOLVED address, so
                // clone kernels using it touch their own memory.
                if func != 0 || args.len() < 152 {
                    return Err(1); // CUDA_ERROR_INVALID_VALUE
                }
                type EncodeTiled = unsafe extern "C" fn(
                    *mut u8,
                    c_int,
                    u32,
                    *mut c_void,
                    *const u64,
                    *const u64,
                    *const u32,
                    *const u32,
                    c_int,
                    c_int,
                    c_int,
                    c_int,
                ) -> c_int;
                let f: EncodeTiled = unsafe {
                    sym(&self._lib, b"cuTensorMapEncodeTiled\0")
                        .map_err(|_| super::CUDA_ERROR_NOT_SUPPORTED)?
                };
                let rd_u32 = |o: usize| u32::from_le_bytes(args[o..o + 4].try_into().unwrap());
                let rd_u64 = |o: usize| u64::from_le_bytes(args[o..o + 8].try_into().unwrap());
                let dtype = rd_u32(0) as c_int;
                let rank = rd_u32(4).min(5);
                let gaddr = dptr_resolve(rd_u64(8));
                let mut gdim = [0u64; 5];
                let mut gstr = [0u64; 5];
                let mut bdim = [0u32; 5];
                let mut estr = [0u32; 5];
                for i in 0..5 {
                    gdim[i] = rd_u64(16 + i * 8);
                    gstr[i] = rd_u64(56 + i * 8);
                    bdim[i] = rd_u32(96 + i * 4);
                    estr[i] = rd_u32(116 + i * 4);
                }
                let mut map = [0u8; 128];
                // SAFETY: real driver entry point with in-range arrays; the
                // descriptor out-buffer is exactly CUtensorMap-sized.
                let st = unsafe {
                    f(
                        map.as_mut_ptr(),
                        dtype,
                        rank,
                        gaddr as *mut c_void,
                        gdim.as_ptr(),
                        gstr.as_ptr(),
                        bdim.as_ptr(),
                        estr.as_ptr(),
                        rd_u32(136) as c_int,
                        rd_u32(140) as c_int,
                        rd_u32(144) as c_int,
                        rd_u32(148) as c_int,
                    )
                };
                Ok((st, if st == 0 { map.to_vec() } else { Vec::new() }))
            }
            LIB_CUBLAS => {
                if self.cublas_gen.is_none() {
                    match gen_cublas::GenLib::load() {
                        Ok(g) => self.cublas_gen = Some(g),
                        Err(e) => {
                            tracing_note(&e);
                            return Err(super::CUDA_ERROR_NOT_FOUND);
                        }
                    }
                }
                Ok(self
                    .cublas_gen
                    .as_ref()
                    .unwrap()
                    .dispatch(func, args, table, streams))
            }
            LIB_CUDNN => {
                if self.cudnn_gen.is_none() {
                    match gen_cudnn::GenLib::load() {
                        Ok(g) => self.cudnn_gen = Some(g),
                        Err(e) => {
                            tracing_note(&e);
                            return Err(super::CUDA_ERROR_NOT_FOUND);
                        }
                    }
                }
                Ok(self
                    .cudnn_gen
                    .as_ref()
                    .unwrap()
                    .dispatch(func, args, table, streams))
            }
            LIB_CUDNN_BACKEND => {
                if self.cudnn_backend.is_none() {
                    match CudnnBackend::load() {
                        Ok(b) => self.cudnn_backend = Some(b),
                        Err(e) => {
                            tracing_note(&e);
                            return Err(super::CUDA_ERROR_NOT_FOUND);
                        }
                    }
                }
                Ok(self
                    .cudnn_backend
                    .as_ref()
                    .unwrap()
                    .dispatch(func, args, table))
            }
            LIB_CUBLASLT => {
                if self.cublaslt.is_none() {
                    match CublasLt::load() {
                        Ok(b) => self.cublaslt = Some(b),
                        Err(e) => {
                            tracing_note(&e);
                            return Err(super::CUDA_ERROR_NOT_FOUND);
                        }
                    }
                }
                Ok(self
                    .cublaslt
                    .as_ref()
                    .unwrap()
                    .dispatch(func, args, table, streams))
            }
            LIB_CUDNN_BN => {
                if self.cudnn_bn.is_none() {
                    match CudnnBn::load() {
                        Ok(b) => self.cudnn_bn = Some(b),
                        Err(e) => {
                            tracing_note(&e);
                            return Err(super::CUDA_ERROR_NOT_FOUND);
                        }
                    }
                }
                Ok(self.cudnn_bn.as_ref().unwrap().dispatch(func, args, table))
            }
            _ => Err(super::CUDA_ERROR_NOT_FOUND),
        }
    }
}

fn tracing_note(msg: &str) {
    eprintln!("cuda-host: nvcomp unavailable: {msg}");
}

/// Emit a host-side zero-copy trace line. Goes to the file named by
/// `SMOLVM_CUDA_HOST_TRACE_FILE` if set (the boot subprocess silences stderr),
/// else to stderr when `SMOLVM_CUDA_HOST_TRACE` is set.
pub(crate) fn zc_trace(msg: &str) {
    if let Some(path) = std::env::var_os("SMOLVM_CUDA_HOST_TRACE_FILE") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{msg}");
        }
    } else if std::env::var_os("SMOLVM_CUDA_HOST_TRACE").is_some() {
        eprintln!("{msg}");
    }
}

fn zc_trace_enabled() -> bool {
    std::env::var_os("SMOLVM_CUDA_HOST_TRACE_FILE").is_some()
        || std::env::var_os("SMOLVM_CUDA_HOST_TRACE").is_some()
}

/// Trace guest-RAM zero-copy transfers: direction, total bytes, and how many
/// physical segments the buffer coalesced to (1 = physically contiguous → a
/// single DMA).
fn zc_trace_segments(dir: &str, segments: &[(u64, u64)]) {
    if zc_trace_enabled() {
        // Traced before the list is validated, so the sum must not overflow.
        let total = segments
            .iter()
            .fold(0u64, |sum, &(_, len)| sum.saturating_add(len));
        zc_trace(&format!(
            "[zc-host] {dir} gpa memcpy: {total} bytes in {} segment(s)",
            segments.len()
        ));
    }
}

/// Whether `stat` describes a filesystem of type `magic`. The type of
/// `f_type` differs between glibc and musl, so both sides are widened.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn is_tmpfs(stat: &libc::statfs, magic: libc::c_long) -> bool {
    stat.f_type as i64 == magic as i64
}

#[cfg(test)]
mod library_builds_tests {
    use super::LibraryBuilds;

    // Images are kept in host memory until their build is completed or
    // cancelled, so the byte budget is one per connection: a second build
    // does not get its own 2 GiB on top of a full first one.
    #[test]
    fn byte_budget_is_shared_by_every_open_build() {
        let mut builds = LibraryBuilds::default();
        let first = builds.open(2).unwrap();
        assert!(builds.add_image(first, b"x".to_vec()));
        // Fill the budget with a zeroed image placed straight into the table:
        // never copied or read, so the test does not touch 2 GiB.
        let filler = vec![0u8; LibraryBuilds::MAX_BYTES - 1];
        builds.builds.get_mut(&first).unwrap().1.push(filler);
        assert!(
            !builds.add_image(first, b"x".to_vec()),
            "the budget is full"
        );

        let second = builds.open(2).unwrap();
        assert!(
            !builds.add_image(second, b"x".to_vec()),
            "another build on the same connection shares the budget"
        );

        // Completing or cancelling a build returns its bytes to the budget.
        assert_eq!(builds.take(first).map(|(_, images)| images.len()), Some(2));
        assert!(builds.add_image(second, b"x".to_vec()));
        assert!(builds.take(second).is_some());
        assert!(builds.take(second).is_none(), "a build closes once");
    }

    #[test]
    fn open_builds_are_bounded() {
        let mut builds = LibraryBuilds::default();
        let open: Vec<u64> = (0..LibraryBuilds::MAX_OPEN)
            .map(|_| builds.open(0).expect("within the bound"))
            .collect();
        assert!(builds.open(0).is_none(), "one build too many");
        assert!(builds.take(open[0]).is_some());
        assert!(builds.open(0).is_some(), "closing one frees a slot");
    }

    #[test]
    fn rejects_unknown_builds_empty_images_and_too_many_images() {
        let mut builds = LibraryBuilds::default();
        let build = builds.open(2).unwrap();
        assert!(!builds.add_image(build + 1, b"x".to_vec()));
        assert!(!builds.add_image(build, b"".to_vec()));
        for _ in 0..LibraryBuilds::MAX_IMAGES {
            assert!(builds.add_image(build, b"x".to_vec()));
        }
        assert!(!builds.add_image(build, b"x".to_vec()));
    }
}

#[cfg(test)]
mod registered_range_tests {
    use super::containing_registered_range;

    #[test]
    fn finds_the_registration_containing_a_subrange() {
        let ranges = [(0x1000, 0x1000), (0x4000, 0x2000)];
        assert_eq!(
            containing_registered_range(&ranges, 0x4800, 0x400),
            Some((1, 0x4000, 0x2000))
        );
        assert_eq!(containing_registered_range(&ranges, 0x3000, 1), None);
        assert_eq!(containing_registered_range(&ranges, 0x5f00, 0x200), None);
    }

    #[test]
    fn rejects_overflowing_ranges() {
        assert_eq!(
            containing_registered_range(&[(0, u64::MAX)], u64::MAX, 2),
            None
        );
    }
}

#[cfg(test)]
mod gpa_segment_tests {
    use super::{gpa_segments_total, gpa_to_hva, staging_runs};

    // One 1 MiB guest-RAM region at gpa 0x1000_0000, mapped at host 0x7f00_0000_0000.
    const RAM: [(u64, u64, u64); 1] = [(0x1000_0000, 0x7f00_0000_0000, 1 << 20)];

    #[test]
    fn translates_a_range_inside_a_region() {
        assert_eq!(gpa_to_hva(&RAM, 0x1000_1000, 0x1000), Ok(0x7f00_0000_1000));
        assert!(gpa_to_hva(&RAM, 0x1000_0000, (1 << 20) + 1).is_err());
        assert!(gpa_to_hva(&RAM, 0x0fff_f000, 0x2000).is_err());
        assert!(gpa_to_hva(&RAM, u64::MAX, 2).is_err());
    }

    #[test]
    fn sums_valid_segments() {
        let segments = [(0x1000_0000, 4096); 17];
        assert_eq!(gpa_segments_total(&RAM, &segments), Ok(17 * 4096));
        assert_eq!(gpa_segments_total(&RAM, &[]), Ok(0));
    }

    // 17 valid pages followed by a length that wraps the
    // u64 sum of all 18 to 16. The staging buffer used to be sized from that
    // wrapped sum while the valid segments were copied into it.
    #[test]
    fn rejects_a_list_whose_lengths_wrap_the_sum() {
        let mut segments = vec![(0x1000_0000, 4096); 17];
        segments.push((0x1000_0000, u64::MAX - 17 * 4096 + 17));
        assert!(gpa_segments_total(&RAM, &segments).is_err());
    }

    #[test]
    fn rejects_a_segment_outside_guest_ram() {
        let mut segments = vec![(0x1000_0000, 4096); 17];
        segments.push((0x1000_0000 + (1 << 20) - 0x800, 0x1000));
        assert!(gpa_segments_total(&RAM, &segments).is_err());
    }

    // Overlapping segments could otherwise ask for a pinned staging buffer far
    // larger than the guest's RAM.
    #[test]
    fn rejects_a_total_beyond_guest_ram() {
        let segments = vec![(0x1000_0000, 1 << 20); 2];
        assert!(gpa_segments_total(&RAM, &segments).is_err());
        assert_eq!(gpa_segments_total(&RAM, &segments[..1]), Ok(1 << 20));
    }

    // A connection keeps its staging buffer pinned, so a long transfer goes
    // through it in runs that fit, byte for byte in the order of the list.
    #[test]
    fn a_long_transfer_is_staged_in_runs_that_fit() {
        let segments = [(100, 3), (200, 0), (300, 10), (400, 2), (500, 1)];
        let runs: Vec<_> = staging_runs(&segments, 4).collect();
        assert_eq!(
            runs,
            [
                (vec![(100, 3), (300, 1)], 4),
                (vec![(301, 4)], 4),
                (vec![(305, 4)], 4),
                (vec![(309, 1), (400, 2), (500, 1)], 4),
            ]
        );
        let bytes = |list: &[(u64, u64)]| -> Vec<u64> {
            list.iter().flat_map(|&(gpa, len)| gpa..gpa + len).collect()
        };
        for max in 1..20 {
            let mut staged = Vec::new();
            for (run, size) in staging_runs(&segments, max) {
                assert!(size <= max);
                assert_eq!(run.iter().map(|&(_, len)| len).sum::<u64>(), size);
                staged.extend(run);
            }
            assert_eq!(bytes(&staged), bytes(&segments), "max {max}");
        }
        assert_eq!(staging_runs(&[], 4).count(), 0);
        assert_eq!(staging_runs(&[(100, 0)], 4).count(), 0);
    }
}

#[cfg(all(test, unix))]
mod staging_buffer_tests {
    use super::{CuResultCode, StagingBuffer};
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::os::raw::c_uint;

    thread_local! {
        /// The driver as these tests need it: what is pinned, and every
        /// `cuMemHostUnregister` it was asked for. Each test starts it afresh.
        static PINNED: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
        static UNREGISTERED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    unsafe extern "C" fn register(p: *mut c_void, len: usize, flags: c_uint) -> CuResultCode {
        assert_eq!(flags, 1, "CU_MEMHOSTREGISTER_PORTABLE");
        PINNED.with_borrow_mut(|pinned| pinned.push((p as usize, len)));
        0
    }

    unsafe extern "C" fn unregister(p: *mut c_void) -> CuResultCode {
        UNREGISTERED.with_borrow_mut(|calls| calls.push(p as usize));
        PINNED.with_borrow_mut(|pinned| {
            match pinned.iter().position(|&(addr, _)| addr == p as usize) {
                Some(index) => {
                    pinned.swap_remove(index);
                    0
                }
                None => 713, // CUDA_ERROR_HOST_MEMORY_NOT_REGISTERED
            }
        })
    }

    fn fresh_driver() {
        PINNED.take();
        UNREGISTERED.take();
    }

    /// What `cuCtxDestroy` does to the context's pinned host memory.
    fn destroy_context() {
        PINNED.take();
    }

    fn pinned() -> Vec<(usize, usize)> {
        PINNED.with_borrow(Vec::clone)
    }

    fn unregistered() -> Vec<usize> {
        UNREGISTERED.with_borrow(Vec::clone)
    }

    fn fill(p: *mut u8, len: usize) {
        // SAFETY: the caller passes a buffer `ensure` returned for `len` bytes.
        unsafe { std::ptr::write_bytes(p, 0x42, len) };
    }

    // The guest can destroy the context a transfer staged in and transfer
    // again. The buffer was driver memory of that context, freed with it, and
    // the next transfer copied guest RAM to the stale address.
    #[test]
    fn the_buffer_outlives_the_context_it_was_pinned_in() {
        fresh_driver();
        let mut staging = StagingBuffer::default();
        let p = staging
            .ensure(17 * 4096, Some(register), Some(unregister))
            .unwrap();
        fill(p, 17 * 4096);
        assert_eq!(pinned(), [(p as usize, staging.cap)]);

        destroy_context();
        assert_eq!(
            staging.ensure(17 * 4096, Some(register), Some(unregister)),
            Some(p),
            "still this backend's mapping"
        );
        fill(p, 17 * 4096);

        // Growing it drops the old mapping (whose pin is gone: the failure is
        // ignored) and pins the new one.
        let q = staging
            .ensure(1 << 20, Some(register), Some(unregister))
            .unwrap();
        fill(q, 1 << 20);
        assert_eq!(unregistered(), [p as usize]);
        assert_eq!(pinned(), [(q as usize, staging.cap)]);

        staging.release(Some(unregister));
        assert_eq!(unregistered(), [p as usize, q as usize]);
        assert!(pinned().is_empty());
        assert_eq!((staging.addr, staging.cap), (0, 0));
    }

    #[test]
    fn a_buffer_the_driver_cannot_pin_is_still_used() {
        unsafe extern "C" fn refuse(_: *mut c_void, _: usize, _: c_uint) -> CuResultCode {
            1 // CUDA_ERROR_INVALID_VALUE
        }
        fresh_driver();
        for register in [None, Some(refuse as unsafe extern "C" fn(_, _, _) -> _)] {
            let mut staging = StagingBuffer::default();
            let p = staging
                .ensure(4096 + 1, register, Some(unregister))
                .unwrap();
            assert!(staging.cap > 4096 && staging.cap % 4096 == 0, "whole pages");
            fill(p, staging.cap);
            assert_eq!(staging.ensure(1, register, Some(unregister)), Some(p));
            staging.release(Some(unregister));
        }
        assert!(
            unregistered().is_empty(),
            "nothing was pinned, so nothing is unregistered"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod host_file_mapping_tests {
    use super::{reserve_host_file_mapping, MAX_HOST_ALLOCATIONS, MAX_PROCESS_HOST_ALLOCATIONS};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A guest may ask for the same file to be mapped again and again: its
    // connection is refused at its own cap until it frees a mapping.
    #[test]
    fn a_connection_is_refused_past_its_own_cap() {
        let live = AtomicUsize::new(0);
        for held in 0..MAX_HOST_ALLOCATIONS {
            assert!(reserve_host_file_mapping(&live, held));
        }
        assert!(!reserve_host_file_mapping(&live, MAX_HOST_ALLOCATIONS));
        assert_eq!(
            live.load(Ordering::Relaxed),
            MAX_HOST_ALLOCATIONS,
            "a refusal counts nothing"
        );
        live.fetch_sub(1, Ordering::Relaxed);
        assert!(reserve_host_file_mapping(&live, MAX_HOST_ALLOCATIONS - 1));
    }

    // Connections each below their own cap are refused together at the
    // process's, whichever of them holds the mappings.
    #[test]
    fn connections_together_are_refused_past_the_process_cap() {
        let live = AtomicUsize::new(MAX_PROCESS_HOST_ALLOCATIONS - 1);
        assert!(reserve_host_file_mapping(&live, 0));
        assert!(!reserve_host_file_mapping(&live, 0));
        assert_eq!(live.load(Ordering::Relaxed), MAX_PROCESS_HOST_ALLOCATIONS);
        live.fetch_sub(1, Ordering::Relaxed);
        assert!(reserve_host_file_mapping(&live, 0));
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::{Handles, VhKind, VhMap};
    use std::sync::{Arc, Mutex};

    const K: VhKind = VhKind::CudnnTensor;

    fn map(pairs: &[(u64, u64)]) -> Arc<VhMap> {
        Arc::new(Mutex::new(Handles {
            table: pairs.iter().map(|&(id, real)| (id, (K, real))).collect(),
            ..Default::default()
        }))
    }

    fn handoff_register(dst: &Arc<VhMap>, resume_token: u64) -> u64 {
        super::handoff_register(dst, resume_token).0
    }

    fn same_serial(a: &VhMap, b: &VhMap) -> bool {
        Arc::ptr_eq(&a.lock().unwrap().serial, &b.lock().unwrap().serial)
    }

    // A fork clone (fresh, empty handle map) resuming its parent's token adopts
    // the parent's live descriptor map — the mechanism that keeps a clone's
    // cuBLAS/cuDNN handles valid after it reconnects.
    #[test]
    fn clone_adopts_parent_handle_map() {
        // Parent registers (fresh), then creates a descriptor after the fact —
        // the clone must see it because the registry holds the live map.
        let parent = map(&[]);
        let ptoken = handoff_register(&parent, 0);
        assert_ne!(ptoken, 0, "a session gets a non-zero lineage token");
        parent
            .lock()
            .unwrap()
            .table
            .insert(1 << 63, (K, 0xdead_beef));

        let clone = map(&[]);
        let ctoken = handoff_register(&clone, ptoken);
        assert_ne!(ctoken, ptoken, "the clone gets its own token");
        assert_eq!(
            clone.lock().unwrap().table.get(&(1 << 63)).copied(),
            Some((K, 0xdead_beef)),
            "clone adopted the parent's descriptor"
        );

        // The clone's own later descriptors do not leak back into the parent.
        clone
            .lock()
            .unwrap()
            .table
            .insert((1 << 63) | 2, (K, 0x1234));
        assert!(
            !parent.lock().unwrap().table.contains_key(&((1 << 63) | 2)),
            "clone and parent maps are independent copies"
        );
    }

    // The parent is not frozen: a destroy on either side only forgets the
    // object there, and the library never frees what the other still names.
    #[test]
    fn handed_off_objects_outlive_either_sessions_destroy() {
        use super::{vh_resolve, vh_retire, VHANDLE_TAG};
        let (real, id) = (0x7f00_dead_1000, VHANDLE_TAG | 0x1234);
        let parent = map(&[(id, real)]);
        let ptoken = handoff_register(&parent, 0);
        let clone = map(&[]);
        handoff_register(&clone, ptoken);

        assert_eq!(
            vh_retire(&mut parent.lock().unwrap().table, id, K),
            None,
            "not freed: the clone still names it"
        );
        assert_eq!(
            vh_resolve(&parent.lock().unwrap().table, id, K),
            0,
            "forgotten by the parent"
        );
        assert_eq!(
            vh_resolve(&clone.lock().unwrap().table, id, K),
            real,
            "still the clone's"
        );
        assert_eq!(
            vh_retire(&mut clone.lock().unwrap().table, id, K),
            Some(real),
            "freed with the last session that names it"
        );

        // An object created after the handoff is the creator's alone.
        let (own, own_id) = (0x7f00_dead_2000, VHANDLE_TAG | 0x1235);
        parent.lock().unwrap().table.insert(own_id, (K, own));
        assert_eq!(
            vh_retire(&mut parent.lock().unwrap().table, own_id, K),
            Some(own)
        );
        assert_eq!(vh_resolve(&parent.lock().unwrap().table, own_id, K), 0);
        // An unmapped id still reaches the library as NULL (its error reply).
        assert_eq!(
            vh_retire(&mut parent.lock().unwrap().table, own_id, K),
            Some(0)
        );
    }

    // A second Init replaces the session's own objects with the resumed ones;
    // the caller gets them back to destroy.
    #[test]
    fn a_handoff_returns_the_table_it_replaces() {
        let parent = map(&[(super::VHANDLE_TAG | 0x1240, 0x7f00_dead_5000)]);
        let ptoken = handoff_register(&parent, 0);
        let own = [(super::VHANDLE_TAG | 0x1241, 0x7f00_dead_6000)];
        let session = map(&own);
        let (token, replaced) = super::handoff_register(&session, ptoken);
        assert_eq!(replaced.unwrap().table, map(&own).lock().unwrap().table);
        // Resuming itself, or nothing, replaces nothing.
        assert!(super::handoff_register(&session, token).1.is_none());
        assert!(super::handoff_register(&session, 0).1.is_none());
    }

    // Every kind a forwarded call creates is destroyed by the function the
    // generated and hand-written dispatchers have under that number.
    #[test]
    fn each_kind_is_destroyed_by_its_own_function() {
        let arm = |source: &str, func: u16| {
            let start = source.find(&format!("\n            {func} => {{")).unwrap();
            source[start..].lines().take(9).collect::<String>()
        };
        for (kind, destroy) in [
            (VhKind::CublasHandle, "cublasDestroy_v2"),
            (VhKind::CudnnHandle, "cudnnDestroy)"),
            (VhKind::CudnnTensor, "cudnnDestroyTensorDescriptor"),
            (VhKind::CudnnFilter, "cudnnDestroyFilterDescriptor"),
            (
                VhKind::CudnnConvolution,
                "cudnnDestroyConvolutionDescriptor",
            ),
        ] {
            let (lib, func) = super::destroy_call(kind).unwrap();
            let source = match lib {
                super::LIB_CUBLAS => include_str!("../generated/cublas_host.rs"),
                _ => include_str!("../generated/cudnn_host.rs"),
            };
            assert!(arm(source, func).contains(destroy), "{kind:?}");
        }
        assert_eq!(super::destroy_call(VhKind::CudnnActivation), None);
    }

    // Resuming a token whose session has closed (its map dropped) is not an
    // error — the clone simply starts empty instead of faulting.
    #[test]
    fn resuming_a_dead_token_is_harmless() {
        let dead_token = {
            let gone = map(&[(1 << 63, 7)]);
            handoff_register(&gone, 0)
            // `gone` drops here; the registry's Weak can no longer upgrade.
        };
        let clone = map(&[]);
        let t = handoff_register(&clone, dead_token);
        assert_ne!(t, 0);
        assert!(
            clone.lock().unwrap().table.is_empty(),
            "no parent to adopt → empty map, no panic"
        );
    }

    // The parent keeps serving, so from the handoff on two sessions' threads
    // can name one library object. They must then hold ONE lock across their
    // library calls: the library itself does not order them.
    #[test]
    fn sessions_sharing_objects_share_the_library_call_lock() {
        let parent = map(&[(1 << 63, 0x7f00_dead_3000)]);
        let ptoken = handoff_register(&parent, 0);
        let clone = map(&[]);
        let ctoken = handoff_register(&clone, ptoken);
        assert!(same_serial(&parent, &clone), "clone serialises with parent");

        // The lock follows the objects down the lineage ...
        let grandchild = map(&[]);
        handoff_register(&grandchild, ctoken);
        assert!(same_serial(&parent, &grandchild));

        // ... and nowhere else: a fresh session, or one resuming a token that
        // gave it nothing, shares no object and waits for nobody.
        let unrelated = map(&[]);
        handoff_register(&unrelated, 0);
        assert!(!same_serial(&parent, &unrelated));
        let dead_token = handoff_register(&map(&[]), 0);
        let orphan = map(&[]);
        handoff_register(&orphan, dead_token);
        assert!(!same_serial(&parent, &orphan));
    }

    // A session that resumes another after its own first Init keeps its first
    // token. Whoever resumes THAT token is handed the adopted objects, so it
    // must be handed the lock they are used under too, not the one the
    // session had when the token was minted.
    #[test]
    fn an_earlier_token_hands_off_the_lock_the_objects_are_used_under() {
        let (real, id) = (0x7f00_dead_4000, super::VHANDLE_TAG | 0x1236);
        let parent = map(&[(id, real)]);
        let ptoken = handoff_register(&parent, 0);

        let middle = map(&[]);
        let first_token = handoff_register(&middle, 0);
        assert!(!same_serial(&parent, &middle));
        handoff_register(&middle, ptoken);
        assert!(same_serial(&parent, &middle));

        let late = map(&[]);
        handoff_register(&late, first_token);
        assert_eq!(
            late.lock().unwrap().table.get(&id).copied(),
            Some((K, real)),
            "the earlier token names the parent's object now"
        );
        assert!(same_serial(&parent, &late));
    }
}

#[cfg(test)]
mod vh_tests {
    use super::{vh_record, vh_resolve, vh_retire, VhKind, VhTable, VHANDLE_TAG};

    // Only handles the host handed out resolve: an address the guest made up,
    // or one whose object was destroyed, resolves to NULL.
    #[test]
    fn only_recorded_handles_resolve() {
        const T: VhKind = VhKind::CudnnTensor;
        let mut vh = VhTable::new();
        let (real, id) = (0x7f00_0000_1000, VHANDLE_TAG | 1);
        vh_record(&mut vh, T, real);
        vh.insert(id, (T, real));
        assert_eq!(vh_resolve(&vh, real, T), real);
        assert_eq!(vh_resolve(&vh, id, T), real);
        assert_eq!(vh_resolve(&vh, real - 32, T), 0, "made-up address");
        assert_eq!(vh_resolve(&vh, 0, T), 0);

        assert_eq!(vh_retire(&mut vh, id, T), Some(real));
        assert_eq!(vh_resolve(&vh, real, T), 0, "destroyed via its virtual id");
        assert!(vh.is_empty());
    }

    // A handle resolves only as the kind of object it was created as, whether
    // named by its virtual id or by its real pointer: the library would
    // otherwise read, write or free it as another struct.
    #[test]
    fn handles_resolve_only_as_their_kind() {
        let mut vh = VhTable::new();
        let (real, id) = (0x7f00_0000_2000, VHANDLE_TAG | 2);
        vh_record(&mut vh, VhKind::CudnnFilter, real);
        vh.insert(id, (VhKind::CudnnFilter, real));
        for h in [id, real] {
            assert_eq!(vh_resolve(&vh, h, VhKind::CudnnTensor), 0);
            assert_eq!(vh_resolve(&vh, h, VhKind::CudnnHandle), 0);
            assert_eq!(vh_retire(&mut vh, h, VhKind::CudnnTensor), Some(0));
        }
        assert_eq!(vh.len(), 2, "a wrong-kind destroy retires nothing");
        assert_eq!(vh_resolve(&vh, id, VhKind::CudnnFilter), real);
        assert_eq!(vh_retire(&mut vh, real, VhKind::CudnnFilter), Some(real));
        assert!(vh.is_empty(), "destroyed via its real pointer");
    }
}

#[cfg(test)]
mod hold_tests {
    use super::{vh_hold, vh_record, vh_release, vh_resolve, vh_retire, VhKind, VhTable};

    const H: VhKind = VhKind::CudnnHandle;
    const D: VhKind = VhKind::CudnnBackendDescriptor;

    // The holds are process-wide, like the addresses: each test has its own.
    fn table(objects: &[(VhKind, u64)]) -> VhTable {
        let mut vh = VhTable::new();
        for &(kind, real) in objects {
            vh_record(&mut vh, kind, real);
        }
        vh
    }

    // A cuDNN handle set on a descriptor is not freed by its destroy while
    // the descriptor lives: the guest loses the name, the library keeps the
    // object until the last descriptor holding it is freed.
    #[test]
    fn a_held_object_is_freed_with_its_last_holder() {
        let (handle, graph, plan) = (0x7f00_0001_1000, 0x7f00_0001_2000, 0x7f00_0001_3000);
        let mut vh = table(&[(H, handle), (D, graph), (D, plan)]);
        vh_hold(graph, handle);
        vh_hold(graph, handle);
        vh_hold(plan, handle);

        assert_eq!(vh_retire(&mut vh, handle, H), None, "held: not freed");
        assert_eq!(vh_resolve(&vh, handle, H), 0, "but no longer named");
        assert_eq!(vh_retire(&mut vh, graph, D), Some(graph));
        assert_eq!(vh_release(graph), [], "the plan still holds the handle");
        assert_eq!(vh_retire(&mut vh, plan, D), Some(plan));
        assert_eq!(vh_release(plan), [(H, handle)]);
        assert_eq!(vh_release(plan), [], "freed once");
    }

    // Destroyed in the order a C program uses, nothing is deferred.
    #[test]
    fn a_released_object_is_freed_by_its_own_destroy() {
        let (handle, graph) = (0x7f00_0002_1000, 0x7f00_0002_2000);
        let mut vh = table(&[(H, handle), (D, graph)]);
        vh_hold(graph, handle);
        vh_hold(graph, graph);
        vh_hold(graph, 0);
        vh_hold(0, handle);

        assert_eq!(vh_retire(&mut vh, graph, D), Some(graph));
        assert_eq!(vh_release(graph), []);
        assert_eq!(vh_retire(&mut vh, handle, H), Some(handle));
    }

    // A held descriptor keeps what it holds until it is freed itself, and is
    // freed before it.
    #[test]
    fn a_held_descriptor_still_holds() {
        let (handle, op, graph) = (0x7f00_0003_1000, 0x7f00_0003_2000, 0x7f00_0003_3000);
        let mut vh = table(&[(H, handle), (D, op), (D, graph)]);
        vh_hold(op, handle);
        vh_hold(graph, op);

        assert_eq!(vh_retire(&mut vh, op, D), None);
        assert_eq!(vh_retire(&mut vh, handle, H), None);
        assert_eq!(vh_retire(&mut vh, graph, D), Some(graph));
        assert_eq!(vh_release(graph), [(D, op), (H, handle)]);
    }

    // The guest's calls against a library that records what it is asked to
    // free: a handle set on an operation graph and destroyed first is still
    // there when the graph is finalized, and is freed after the graph.
    #[cfg(unix)]
    #[test]
    fn a_handle_destroyed_before_its_graph_is_freed_after_it() {
        use super::{c_int, c_void, CudnnBackend, VHANDLE_TAG};

        const HANDLE: u64 = 0x7f00_0004_1000;
        const GRAPH: u64 = 0x7f00_0004_2000;
        static CALLS: std::sync::Mutex<Vec<(&str, u64)>> = std::sync::Mutex::new(Vec::new());
        fn called(what: &'static str, object: *mut c_void) -> c_int {
            CALLS.lock().unwrap().push((what, object as u64));
            0
        }
        unsafe extern "C" fn create(_: c_int, desc: *mut *mut c_void) -> c_int {
            unsafe { *desc = GRAPH as *mut c_void };
            0
        }
        unsafe extern "C" fn destroy(desc: *mut c_void) -> c_int {
            called("destroy descriptor", desc)
        }
        unsafe extern "C" fn destroy_handle(handle: *mut c_void) -> c_int {
            called("destroy handle", handle)
        }
        unsafe extern "C" fn set_attr(
            _: *mut c_void,
            _: c_int,
            _: c_int,
            _: i64,
            elems: *const c_void,
        ) -> c_int {
            let first = unsafe { elems.cast::<*mut c_void>().read_unaligned() };
            called("set", first)
        }
        unsafe extern "C" fn get_attr(
            _: *mut c_void,
            _: c_int,
            _: c_int,
            _: i64,
            _: *mut i64,
            _: *mut c_void,
        ) -> c_int {
            0
        }
        unsafe extern "C" fn finalize(desc: *mut c_void) -> c_int {
            called("finalize", desc)
        }
        unsafe extern "C" fn execute(_: *mut c_void, _: *mut c_void, _: *mut c_void) -> c_int {
            0
        }
        let cudnn = CudnnBackend {
            _lib: libloading::os::unix::Library::this().into(),
            create,
            destroy,
            destroy_handle,
            set_attr,
            get_attr,
            finalize,
            execute,
        };

        let (handle, graph) = (VHANDLE_TAG | 1, VHANDLE_TAG | 2);
        let mut vh = table(&[(H, HANDLE)]);
        vh.insert(handle, (H, HANDLE));
        // cudnnBackendCreateDescriptor(OPERATIONGRAPH) as `graph`.
        let mut args = 15i32.to_le_bytes().to_vec();
        args.extend(graph.to_le_bytes());
        assert_eq!(cudnn.dispatch(0, &args, &mut vh).0, 0);
        // cudnnBackendSetAttribute(graph, OPERATIONGRAPH_HANDLE, HANDLE, 1, [handle]).
        let mut args = graph.to_le_bytes().to_vec();
        args.extend(800i32.to_le_bytes());
        args.extend(0i32.to_le_bytes());
        args.extend(1i64.to_le_bytes());
        args.extend(handle.to_le_bytes());
        assert_eq!(cudnn.dispatch(2, &args, &mut vh).0, 0);
        // cudnnDestroy(handle), as the generated cuDNN dispatch starts it.
        assert_eq!(vh_retire(&mut vh, handle, H), None, "the graph holds it");
        assert_eq!(cudnn.dispatch(4, &graph.to_le_bytes(), &mut vh).0, 0);
        assert_eq!(cudnn.dispatch(1, &graph.to_le_bytes(), &mut vh).0, 0);
        assert_eq!(
            *CALLS.lock().unwrap(),
            [
                ("set", HANDLE),
                ("finalize", GRAPH),
                ("destroy descriptor", GRAPH),
                ("destroy handle", HANDLE),
            ]
        );
        assert!(vh.is_empty());
    }
}

#[cfg(test)]
mod cudnn_attr_bytes_tests {
    use super::{
        cudnn_attr_bytes, cudnn_sets_by_value, CUDNN_ATTR_EXECUTION_PLAN_JSON_REPRESENTATION,
        CUDNN_ATTR_TENSOR_IS_BY_VALUE,
    };

    // The variant-pack pointer of a by-value tensor is host memory cuDNN reads
    // on the CPU, and the guest chooses that pointer: the flag must not be set,
    // whatever element type and count the guest claims for it.
    #[test]
    fn refuses_making_a_tensor_by_value() {
        assert!(cudnn_sets_by_value(CUDNN_ATTR_TENSOR_IS_BY_VALUE, &[1]));
        assert!(cudnn_sets_by_value(CUDNN_ATTR_TENSOR_IS_BY_VALUE, &[2]));
        assert!(cudnn_sets_by_value(
            CUDNN_ATTR_TENSOR_IS_BY_VALUE,
            &[0, 0, 0, 1]
        ));
        // A serialized plan would bring by-value tensors of its own.
        assert!(cudnn_sets_by_value(
            CUDNN_ATTR_EXECUTION_PLAN_JSON_REPRESENTATION,
            b"{}"
        ));
        // Clearing the flag, and every other attribute, forwards.
        assert!(!cudnn_sets_by_value(CUDNN_ATTR_TENSOR_IS_BY_VALUE, &[0]));
        assert!(!cudnn_sets_by_value(CUDNN_ATTR_TENSOR_IS_BY_VALUE, &[]));
        assert!(!cudnn_sets_by_value(401, &[0; 8])); // EXECUTION_PLAN_ENGINE_CONFIG
        assert!(!cudnn_sets_by_value(907, &[1])); // TENSOR_IS_VIRTUAL
        assert!(!cudnn_sets_by_value(1001, &[1, 0, 0, 0, 0, 0, 0, 0])); // VARIANT_PACK_DATA_POINTERS
    }

    #[test]
    fn sizes_an_attribute_array() {
        assert_eq!(cudnn_attr_bytes(8, 3), Some(64)); // 8 x INT64
        assert_eq!(cudnn_attr_bytes(2, 26), Some(32)); // 2 x FRACTION
        assert_eq!(cudnn_attr_bytes(0, 3), Some(0));
        assert_eq!(cudnn_attr_bytes(-1, 3), None);
    }

    // cuDNN is handed the element count, not the byte size, so a count whose
    // byte size wraps (2^61 + 1 INT64s is an 8-byte buffer) or is larger than a
    // frame must never size a buffer.
    #[test]
    fn rejects_a_count_whose_byte_size_wraps_or_exceeds_a_frame() {
        assert_eq!(cudnn_attr_bytes((1 << 61) + 1, 3), None);
        assert_eq!(cudnn_attr_bytes(i64::MAX, 2), None); // 1-byte BOOLEAN
        assert_eq!(cudnn_attr_bytes(1 << 40, 3), None); // 8 TiB
        assert_eq!(
            cudnn_attr_bytes((crate::proto::MAX_MSG / 8) as i64, 3),
            Some(crate::proto::MAX_MSG)
        );
        assert_eq!(
            cudnn_attr_bytes((crate::proto::MAX_MSG / 8) as i64 + 1, 3),
            None
        );
    }
}

#[cfg(test)]
mod launch_and_scale_tests {
    use super::*;

    #[test]
    fn a_short_argument_reads_on_into_zeros_never_past_the_buffer() {
        // A guest sends 1 byte for an argument the kernel declares as 8.
        let args = KernelArgs::lay_out(&[vec![0xab], vec![1, 2, 3, 4]]);
        let ptrs = args.pointers();
        assert_eq!(ptrs.len(), 2);
        let buffer_end = args.buf.as_ptr().cast::<u8>() as usize + args.buf.len() * 16;
        for &ptr in &ptrs {
            assert_eq!(ptr as usize % 16, 0, "each argument is 16-byte aligned");
            assert!(ptr as usize + MAX_KERNEL_PARAM_BYTES <= buffer_end);
        }
        let first = unsafe { std::slice::from_raw_parts(ptrs[0].cast::<u8>(), 8) };
        assert_eq!(first, &[0xab, 0, 0, 0, 0, 0, 0, 0]);
        let second = unsafe { std::slice::from_raw_parts(ptrs[1].cast::<u8>(), 4) };
        assert_eq!(second, &[1, 2, 3, 4]);
    }

    #[test]
    fn no_arguments_lay_out_to_none() {
        assert!(KernelArgs::lay_out(&[]).pointers().is_empty());
    }

    fn read<T: Copy>(scale: &[u128; 1]) -> T {
        unsafe { std::ptr::read_unaligned(scale.as_ptr().cast::<T>()) }
    }

    #[test]
    fn a_gemm_scale_is_rebuilt_as_the_type_its_compute_type_selects() {
        // cublasComputeType_t: 32F, 32F_FAST_TF32 → float.
        assert_eq!(read::<f32>(&gemm_scale(1.5, 68, 0)), 1.5);
        assert_eq!(read::<f32>(&gemm_scale(1.5, 77, 0)), 1.5);
        // 64F and 64F_PEDANTIC → double.
        assert_eq!(read::<f64>(&gemm_scale(0.25, 70, 1)), 0.25);
        assert_eq!(read::<f64>(&gemm_scale(-2.0, 71, 1)), -2.0);
        // 16F → half; 32I → int.
        assert_eq!(read::<u16>(&gemm_scale(1.0, 64, 2)), 0x3c00);
        assert_eq!(read::<i32>(&gemm_scale(3.0, 72, 10)), 3);
        // A legacy cudaDataType compute type (CUDA_R_64F).
        assert_eq!(read::<f64>(&gemm_scale(2.0, 1, 1)), 2.0);
    }

    #[test]
    fn a_complex_gemm_scale_has_a_zero_imaginary_part_and_nothing_past_16_bytes() {
        // C is CUDA_C_64F with 64F compute: cuBLAS reads a cuDoubleComplex.
        let scale = gemm_scale(1.0, 70, 5);
        let pair: [f64; 2] = read(&scale);
        assert_eq!(pair, [1.0, 0.0]);
        let pair: [f32; 2] = read(&gemm_scale(0.5, 68, 4));
        assert_eq!(pair, [0.5, 0.0]);
    }

    #[test]
    fn f32_converts_to_half_bits() {
        assert_eq!(f32_to_f16(0.0), 0x0000);
        assert_eq!(f32_to_f16(-0.0), 0x8000);
        assert_eq!(f32_to_f16(1.0), 0x3c00);
        assert_eq!(f32_to_f16(0.5), 0x3800);
        assert_eq!(f32_to_f16(-2.0), 0xc000);
        assert_eq!(f32_to_f16(65504.0), 0x7bff);
        assert_eq!(f32_to_f16(1.0e6), 0x7c00);
        assert_eq!(f32_to_f16(f32::INFINITY), 0x7c00);
        assert_eq!(f32_to_f16(f32::NAN) & 0x7c00, 0x7c00);
        assert_ne!(f32_to_f16(f32::NAN) & 0x03ff, 0);
        // Smallest subnormal half, and one rounding to it.
        assert_eq!(f32_to_f16(5.960_464_5e-8), 0x0001);
        // 1 + 2^-11 is halfway between 1.0 and the next half: ties to even.
        assert_eq!(f32_to_f16(1.0 + 1.0 / 2048.0), 0x3c00);
        assert_eq!(f32_to_f16(1.0 + 3.0 / 2048.0), 0x3c02);
    }
}

#[cfg(test)]
mod module_image_tests {
    use super::{checked_module_image, CUDA_ERROR_INVALID_IMAGE};

    const GLOBALS: &[u8] = b"GLOBALS!";

    /// An ELF64 cubin: header, one section header, then the section's 8 bytes
    /// at offset 128. The section claims `size` bytes at `offset`.
    fn cubin(section_type: u32, offset: u64, size: u64) -> Vec<u8> {
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(0x28, 0);
        elf.extend_from_slice(&64u64.to_le_bytes()); // e_shoff
        elf.resize(0x3a, 0);
        elf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf.extend_from_slice(&1u16.to_le_bytes()); // e_shnum
        elf.resize(64 + 4, 0);
        elf.extend_from_slice(&section_type.to_le_bytes());
        elf.resize(64 + 24, 0);
        elf.extend_from_slice(&offset.to_le_bytes());
        elf.extend_from_slice(&size.to_le_bytes());
        elf.resize(128, 0);
        elf.extend_from_slice(GLOBALS);
        elf
    }

    /// A fatbin container holding `entries` back to back.
    fn fatbin(entries: &[Vec<u8>]) -> Vec<u8> {
        let body = entries.concat();
        let mut fat = 0xba55_ed50_u32.to_le_bytes().to_vec();
        fat.extend_from_slice(&1u16.to_le_bytes());
        fat.extend_from_slice(&16u16.to_le_bytes());
        fat.extend_from_slice(&(body.len() as u64).to_le_bytes());
        fat.extend_from_slice(&body);
        fat
    }

    /// A fatbin entry: a 64-byte header claiming `size` payload bytes, then
    /// `payload`.
    fn entry(size: u64, payload: &[u8]) -> Vec<u8> {
        let mut entry = 2u16.to_le_bytes().to_vec(); // an ELF entry
        entry.extend_from_slice(&0x101u16.to_le_bytes());
        entry.extend_from_slice(&64u32.to_le_bytes());
        entry.extend_from_slice(&size.to_le_bytes());
        entry.resize(64, 0);
        entry.extend_from_slice(payload);
        entry
    }

    fn refused(image: &[u8]) -> bool {
        checked_module_image(image) == Err(CUDA_ERROR_INVALID_IMAGE)
    }

    #[test]
    fn text_is_terminated() {
        let ptx = b"// PTX\n.version 7.0\n";
        let image = checked_module_image(ptx).unwrap();
        assert_eq!(image[..ptx.len()], ptx[..]);
        assert_eq!(image[ptx.len()..], [0; 16]);
        assert_eq!(checked_module_image(b""), Ok(vec![0; 16]));
    }

    // A wrapper's fields are pointers: the guest would be naming host addresses.
    #[test]
    fn refuses_the_formats_that_hold_pointers() {
        let mut wrapper = 0x4662_43b1_u32.to_le_bytes().to_vec();
        wrapper.extend_from_slice(&[1, 0, 0, 0]);
        wrapper.extend_from_slice(&0x7f00_0000_0000_u64.to_le_bytes());
        wrapper.extend_from_slice(&[0; 8]);
        assert!(refused(&wrapper));
        assert!(refused(&0x1ee5_5a01_u64.to_le_bytes()));
    }

    #[test]
    fn accepts_a_cubin_whose_contents_are_inside_it() {
        let image = cubin(1, 128, 8);
        assert_eq!(
            checked_module_image(&image).unwrap()[..image.len()],
            image[..]
        );
        // SHT_NOBITS occupies no bytes of the file, and neither does an empty
        // section.
        assert!(!refused(&cubin(8, 1 << 40, 1 << 20)));
        assert!(!refused(&cubin(1, 1 << 40, 0)));
    }

    // The 4 KiB in front of the image, and the bytes behind it.
    #[test]
    fn refuses_a_cubin_section_outside_the_image() {
        assert!(refused(&cubin(1, u64::MAX - 4095, 4096)));
        assert!(refused(&cubin(1, 128, 9)));
        assert!(refused(&cubin(1, 136, 4096)));
        assert!(refused(&cubin(1, u64::MAX, 2)));
    }

    #[test]
    fn refuses_cubin_tables_outside_the_image() {
        let honest = cubin(1, 128, 8);
        let patched = |at: usize, bytes: &[u8]| {
            let mut image = honest.clone();
            image[at..at + bytes.len()].copy_from_slice(bytes);
            image
        };
        assert!(refused(&patched(0x28, &(1u64 << 32).to_le_bytes()))); // e_shoff
        assert!(refused(&patched(0x3c, &3u16.to_le_bytes()))); // e_shnum
        assert!(refused(&patched(0x3a, &8u16.to_le_bytes()))); // e_shentsize
        assert!(refused(&patched(0x3c, &0u16.to_le_bytes()))); // extended e_shnum
        assert!(refused(&patched(0x3e, &1u16.to_le_bytes()))); // e_shstrndx
        assert!(refused(&patched(4, &[1]))); // ELFCLASS32
        assert!(refused(&honest[..0x3e])); // cut inside the ELF header

        // One program header in place of the section's bytes, then the same
        // header naming a segment that runs past the end.
        let mut segment = patched(0x20, &128u64.to_le_bytes()); // e_phoff
        segment[0x36..0x3a].copy_from_slice(&[56, 0, 1, 0]); // e_phentsize, e_phnum
        segment.resize(128 + 56, 0);
        segment[128 + 8..128 + 16].copy_from_slice(&128u64.to_le_bytes()); // p_offset
        segment[128 + 32..128 + 40].copy_from_slice(&56u64.to_le_bytes()); // p_filesz
        assert!(!refused(&segment));
        segment[128 + 32..128 + 40].copy_from_slice(&57u64.to_le_bytes());
        assert!(refused(&segment));
    }

    #[test]
    fn accepts_fatbins_that_stay_inside_the_image() {
        let honest = cubin(1, 128, 8);
        let one = fatbin(&[entry(honest.len() as u64, &honest), entry(4, b"ptx\0")]);
        assert!(!refused(&one));
        assert!(!refused(&fatbin(&[])));
        // Containers chained back to back, as nvcc emits them.
        assert!(!refused(&[one.clone(), one].concat()));
    }

    #[test]
    fn refuses_fatbins_that_reach_outside_the_image() {
        let honest = cubin(1, 128, 8);
        let one = fatbin(&[entry(honest.len() as u64, &honest)]);

        let mut long = one.clone();
        long[8..16].copy_from_slice(&(one.len() as u64 - 15).to_le_bytes()); // fatSize
        assert!(refused(&long));
        let mut wrapped = one.clone();
        wrapped[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(refused(&wrapped));
        assert!(refused(&one[..12])); // cut inside the container header

        // An entry longer than its container, and one with no room for a header.
        assert!(refused(&fatbin(&[entry(honest.len() as u64 + 1, &honest)])));
        assert!(refused(&fatbin(&[entry(0, &[]), vec![0; 63]])));
        // More compressed bytes than the entry holds.
        let mut compressed = entry(8, &[0; 8]);
        compressed[16..20].copy_from_slice(&9u32.to_le_bytes());
        assert!(refused(&fatbin(&[compressed])));

        // A cubin stored in an entry is held to the entry's bytes.
        let outside = cubin(1, u64::MAX - 4095, 4096);
        assert!(refused(&fatbin(&[entry(outside.len() as u64, &outside)])));
        let next = cubin(1, 128, 8 + 64);
        assert!(refused(&fatbin(&[
            entry(next.len() as u64, &next),
            entry(0, &[])
        ])));

        // A second container chained behind a good one is checked too.
        assert!(refused(&[one.clone(), long].concat()));
    }
}

// The guest chooses the length of a `LibCall` argument blob. The hand-written
// forwarders must refuse one too short for the call it names: a read past its
// end would panic the thread serving the connection.
#[cfg(all(test, unix))]
mod short_lib_call_tests {
    use super::{CublasLt, CudnnBackend, Cur, VhTable, CUDA_ERROR_INVALID_VALUE};
    use libloading::Library;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::os::raw::c_int;

    /// What the stand-in library entry points return: the call got through.
    const REACHED: c_int = 77;
    /// Longer than any forwarder's fixed arguments (cublasLtMatmul: 208).
    const LONGEST: usize = 256;

    type P = *mut c_void;
    type C = *const c_void;

    // Stand-ins for the library: blobs are all zero, so every handle and
    // pointer reaching them is NULL and they touch nothing.
    unsafe extern "C" fn out_handle(_: *mut P) -> c_int {
        REACHED
    }
    unsafe extern "C" fn destroy(_: P) -> c_int {
        REACHED
    }
    unsafe extern "C" fn lt_set_attr(_: P, _: c_int, _: C, _: usize) -> c_int {
        REACHED
    }
    unsafe extern "C" fn lt_desc_create(_: *mut P, _: c_int, _: c_int) -> c_int {
        REACHED
    }
    unsafe extern "C" fn lt_layout_create(_: *mut P, _: c_int, _: u64, _: u64, _: i64) -> c_int {
        REACHED
    }
    #[rustfmt::skip]
    unsafe extern "C" fn lt_heuristic(
        _: P, _: P, _: P, _: P, _: P, _: P, _: P, _: c_int, _: P, _: *mut c_int,
    ) -> c_int {
        REACHED
    }
    #[rustfmt::skip]
    unsafe extern "C" fn lt_matmul(
        _: P, _: P, _: C, _: C, _: P, _: C, _: P, _: C, _: C, _: P, _: P, _: P, _: C, _: P,
        _: usize, _: P,
    ) -> c_int {
        REACHED
    }
    unsafe extern "C" fn dnn_create(_: c_int, _: *mut P) -> c_int {
        REACHED
    }
    unsafe extern "C" fn dnn_set_attr(_: P, _: c_int, _: c_int, _: i64, _: C) -> c_int {
        REACHED
    }
    unsafe extern "C" fn dnn_get_attr(
        _: P,
        _: c_int,
        _: c_int,
        _: i64,
        _: *mut i64,
        _: P,
    ) -> c_int {
        REACHED
    }
    unsafe extern "C" fn dnn_execute(_: P, _: P, _: P) -> c_int {
        REACHED
    }

    /// The forwarders keep their library loaded; the test process stands in.
    fn this_process() -> Library {
        libloading::os::unix::Library::this().into()
    }

    /// Send `call` an all-zero blob of every length up to [`LONGEST`]: each
    /// must be refused or reach the library, and none may panic. Returns the
    /// shortest length that got through.
    fn shortest_accepted(call: impl Fn(&[u8]) -> i32) -> usize {
        let zeros = [0u8; LONGEST];
        let accepted = (0..=LONGEST)
            .find(|&len| call(&zeros[..len]) == REACHED)
            .expect("a full-length blob reaches the library");
        for len in 0..=LONGEST {
            let expected = if len < accepted {
                CUDA_ERROR_INVALID_VALUE
            } else {
                REACHED
            };
            assert_eq!(call(&zeros[..len]), expected, "blob of {len} bytes");
        }
        accepted
    }

    #[test]
    fn cublaslt_refuses_a_blob_shorter_than_its_arguments() {
        let lt = CublasLt {
            _lib: this_process(),
            matmul: lt_matmul,
            algo_get_heuristic: lt_heuristic,
            desc_create: lt_desc_create,
            desc_destroy: destroy,
            desc_set_attr: lt_set_attr,
            layout_create: lt_layout_create,
            layout_destroy: destroy,
            layout_set_attr: lt_set_attr,
            pref_create: out_handle,
            pref_destroy: destroy,
            pref_set_attr: lt_set_attr,
            lt_create: out_handle,
            lt_destroy: destroy,
        };
        let streams = HashMap::new();
        let accepted: Vec<usize> = (0..=12)
            .map(|func| {
                shortest_accepted(|args| lt.dispatch(func, args, &mut VhTable::new(), &streams).0)
            })
            .collect();
        assert_eq!(accepted, [8, 8, 12, 28, 8, 12, 0, 8, 12, 60, 208, 0, 8]);
    }

    #[test]
    fn cudnn_backend_refuses_a_blob_shorter_than_its_arguments() {
        let backend = CudnnBackend {
            _lib: this_process(),
            create: dnn_create,
            destroy,
            destroy_handle: destroy,
            set_attr: dnn_set_attr,
            get_attr: dnn_get_attr,
            finalize: destroy,
            execute: dnn_execute,
        };
        let accepted: Vec<usize> = (0..=5)
            .map(|func| {
                shortest_accepted(|args| backend.dispatch(func, args, &mut VhTable::new()).0)
            })
            .collect();
        assert_eq!(accepted, [4, 8, 24, 24, 8, 24]);
    }

    fn cursor<'a>(b: &'a [u8], vh: &'a VhTable) -> Cur<'a> {
        Cur { b, p: 0, vh }
    }

    // The batch-norm forwarder reads its blob through `Cur`.
    #[test]
    fn batchnorm_cursor_stops_at_the_end_of_the_blob() {
        let vh = VhTable::new();
        let mut c = cursor(&[1, 0, 0, 0, 2, 0, 0, 0, 3, 0], &vh);
        assert_eq!(c.i32(), Some(1));
        assert_eq!(c.u64(), None, "six bytes left");
        assert_eq!(c.f64(), None);
        assert!(c.dptr().is_none());
        assert_eq!(c.i32(), Some(2), "a refused read consumes nothing");
        assert_eq!(c.f32(), None, "two bytes left");
        assert_eq!(c.take(2), Some(&[3, 0][..]));
        assert_eq!(c.take(0), Some(&[][..]));
        assert_eq!(c.take(1), None);
        assert_eq!(cursor(&[], &vh).i32(), None, "an empty blob");
    }

    // cudnnSetTensorNdDescriptor's dimension count comes from the guest: the
    // dim and stride arrays must be in the blob, however many it claims.
    #[test]
    fn batchnorm_cursor_bounds_a_guest_chosen_element_count() {
        let vh = VhTable::new();
        let mut c = cursor(&[7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0], &vh);
        assert_eq!(c.i32s(2), Some(vec![7, 8]));
        assert_eq!(c.i32s(2), None, "one element left");
        assert_eq!(c.i32s(i32::MAX as usize), None);
        assert_eq!(c.i32s(usize::MAX), None, "a byte count that wraps");
        assert_eq!(c.i32s(1), Some(vec![9]));
        assert_eq!(c.i32s(0), Some(Vec::new()));
    }
}
