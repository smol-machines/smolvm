//! Host-side CUDA-RPC server: dispatch decoded [`Request`]s to a [`Backend`].
//!
//! The dispatch layer ([`serve`]) owns opaque→raw handle tables for modules,
//! functions and contexts, so the guest only ever sees host-minted ids and
//! cannot forge a host pointer; an unknown id is rejected with
//! `CUDA_ERROR_INVALID_HANDLE`. Device pointers (`CUdeviceptr`) pass through by
//! value because kernel launch parameters embed them — exactly as the Driver
//! API works.
//!
//! Two backends ship: [`GpuBackend`] (the real driver via `nvcuda.dll` /
//! `libcuda.so.1`) and [`CpuBackend`] (emulates a known test kernel so the full
//! protocol + transport can be exercised on a host with no NVIDIA GPU).

use crate::proto::{
    decode_request, encode_request, encode_response, fnv64, read_msg, write_msg, Request, Response,
};
use std::collections::{hash_map::Entry, HashMap};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::sync::{Arc, Mutex};

/// `Ok(value)` or `Err(CUresult)` — a non-zero CUDA error code.
pub type CuResult<T> = Result<T, i32>;

/// `CUDA_ERROR_INVALID_HANDLE`.
pub const CUDA_ERROR_INVALID_HANDLE: i32 = 400;
/// `CUDA_ERROR_INVALID_VALUE`.
pub const CUDA_ERROR_INVALID_VALUE: i32 = 1;
/// `CUDA_ERROR_INVALID_CONTEXT`.
pub const CUDA_ERROR_INVALID_CONTEXT: i32 = 201;
/// Bit-63 marks a guest-minted virtual handle (see `raw_graph`, cublas vh).
const VHANDLE_TAG: u64 = 1 << 63;
/// `CUDA_ERROR_NOT_FOUND`.
pub const CUDA_ERROR_NOT_FOUND: i32 = 500;
pub const CUDA_ERROR_NOT_SUPPORTED: i32 = 801;

#[cfg(unix)]
const MAX_PUBLISHED_TENSORS: usize = 65_536;
#[cfg(unix)]
const MAX_PUBLISHED_MANIFEST: usize = 1 << 20;
#[cfg(unix)]
const MAX_PUBLISHED_BYTES: u64 = 16 << 30;

/// One range inside a packed device-resident tensor bundle. Offsets are chosen
/// by the host from the explicit source ranges; the caller's manifest cannot
/// redirect a consumer to memory outside this allocation.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedTensorRange {
    pub offset: u64,
    pub size: u64,
}

/// An immutable allocation staged for a local managed consumer. `allocation`
/// owns the CUDA-export fd; dropping an unconsumed bundle releases that driver
/// reference automatically.
#[cfg(unix)]
#[derive(Debug)]
pub struct DeviceTensorBundle {
    pub allocation: OwnedFd,
    pub allocation_size: u64,
    pub manifest: Vec<u8>,
    pub tensors: Vec<PublishedTensorRange>,
}

#[cfg(unix)]
pub type TensorBundlePublisher =
    dyn Fn(DeviceTensorBundle) -> CuResult<Vec<u8>> + Send + Sync + 'static;

/// Process-local publication hook installed only by an isolated clone worker.
/// The shared daemon intentionally leaves this unset: a request can therefore
/// never use a shared CUDA context to name another session's allocation.
#[cfg(unix)]
static TENSOR_BUNDLE_PUBLISHER: Mutex<Option<Arc<TensorBundlePublisher>>> = Mutex::new(None);

/// Live events one connection may own. Creating one costs the guest a few
/// bytes (`EventCreateBatch` makes 256 per quiet frame) and the host a driver
/// object plus its bookkeeping until the connection ends, so the count is
/// bounded the way device memory is by the VRAM quota. Frameworks pool a few
/// thousand events at most.
const MAX_SESSION_EVENTS: usize = 65_536;
/// Live streams one connection may own, for the same reason. Frameworks keep
/// far fewer streams than events.
const MAX_SESSION_STREAMS: usize = 65_536;

const AUTO_GRAPH_CACHE_ENTRIES: usize = 32;
const AUTO_GRAPH_MAX_OPS: usize = 512;
const AUTO_GRAPH_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Budget for P3b capture-replay logs: what one session may record during a
/// capture, and what one golden layout may retain for its clones. The logs
/// are guest-sent wire bytes (one `LibCall` frame can approach `MAX_MSG`) and
/// the guest decides how long a capture stays open, so an uncapped log pins
/// whatever the guest sends. Real captures are far smaller: vLLM records
/// about 1200 kernel launches and library calls per graph, for a few dozen
/// graphs. A log over budget is dropped; the clone falls back to node rebuild
/// or fails loudly, as it does for concurrent captures.
const CAPTURE_REPLAY_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct AutoGraphEntry {
    /// One eager observation is required before capture so CUDA libraries can
    /// lazily initialize outside a capture window.
    seen: u8,
    exec: Option<u64>,
    last_ops: Vec<Vec<u8>>,
    failures: u8,
    last_used: u64,
    eager_time_ns: u128,
    eager_samples: u32,
    exact_time_ns: u128,
    exact_samples: u32,
    update_time_ns: u128,
    update_samples: u32,
    exact_disabled: bool,
    update_disabled: bool,
}

#[derive(Clone, Copy)]
enum AutoGraphMeasureMode {
    Eager,
    Exact,
    Update,
}

struct AutoGraphMeasurement {
    signature: Vec<u8>,
    stream: u64,
    started: std::time::Instant,
    mode: AutoGraphMeasureMode,
}

#[derive(Clone, Copy)]
enum IpcExport {
    Memory {
        dptr: u64,
        handle: [u8; 64],
        bytes: u64,
        context: u64,
        device: i32,
    },
    Event {
        event: u64,
        handle: [u8; 64],
        context: u64,
    },
}

/// CUDA IPC handles exchanged by guest processes are daemon-local opaque
/// capabilities. Keeping the driver's raw handle behind a random token stops
/// one VM from probing another connection's CUDA address space while retaining
/// the fixed 64-byte ABI expected by NCCL and CUDA-aware multiprocessing.
static IPC_EXPORTS: std::sync::Mutex<Option<HashMap<[u8; 64], IpcExport>>> =
    std::sync::Mutex::new(None);

/// Publish `export` for `object` (an allocation or event its session owns) and
/// record the token in that session's `tokens`. An object has one token for as
/// long as it lives: exporting it again refreshes the entry and returns the
/// same token, so a guest repeating the call cannot grow the table past the
/// objects it owns.
fn publish_ipc_handle(
    tokens: &mut HashMap<u64, [u8; 64]>,
    object: u64,
    export: IpcExport,
) -> CuResult<[u8; 64]> {
    let mut exports = IPC_EXPORTS.lock().unwrap();
    let exports = exports.get_or_insert_with(HashMap::new);
    if let Some(&token) = tokens.get(&object) {
        exports.insert(token, export);
        return Ok(token);
    }
    let mut token = [0u8; 64];
    for _ in 0..8 {
        getrandom::fill(&mut token).map_err(|_| 999)?;
        if let std::collections::hash_map::Entry::Vacant(entry) = exports.entry(token) {
            entry.insert(export);
            tokens.insert(object, token);
            return Ok(token);
        }
    }
    Err(999)
}

fn resolve_ipc_handle(token: &[u8]) -> CuResult<IpcExport> {
    let token: [u8; 64] = token.try_into().map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
    IPC_EXPORTS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|exports| exports.get(&token))
        .copied()
        .ok_or(CUDA_ERROR_INVALID_HANDLE)
}

fn remove_ipc_handle(token: &[u8; 64]) {
    if let Some(exports) = IPC_EXPORTS.lock().unwrap().as_mut() {
        exports.remove(token);
    }
}

/// Withdraw the token of an `object` its session has freed or destroyed, so the
/// token stops naming it and the entry does not outlive it.
fn withdraw_ipc_handle(tokens: &mut HashMap<u64, [u8; 64]>, object: u64) {
    if let Some(token) = tokens.remove(&object) {
        remove_ipc_handle(&token);
    }
}

/// Install or clear the clone worker's tensor-bundle sink.
#[cfg(unix)]
pub fn set_tensor_bundle_publisher(publisher: Option<Arc<TensorBundlePublisher>>) {
    *TENSOR_BUNDLE_PUBLISHER.lock().unwrap() = publisher;
}

/// M3b: one KERNEL node of a captured CUDA graph, in a portable form. `func` is
/// the golden's `CUfunction` (re-resolved in the worker); `params` are the raw
/// bytes of each kernel argument in declaration order (address-preserving fork
/// keeps device pointers valid verbatim, so they are copied, not translated).
#[derive(Clone, PartialEq)]
pub struct GraphKernelNode {
    pub func: u64,
    pub grid: [u32; 3],
    pub block: [u32; 3],
    pub shared_mem: u32,
    pub params: Vec<Vec<u8>>,
}

/// M3b: a captured CUDA graph reduced to kernel nodes + dependency edges, so a
/// clone worker can rebuild it in its own context. `edges` are `(from, to)`
/// indices into `nodes` (from runs before to).
#[derive(Clone, Default, PartialEq)]
pub struct GraphSer {
    pub nodes: Vec<GraphKernelNode>,
    pub edges: Vec<(u32, u32)>,
}

/// A CUDA Driver-API implementation. Handles returned here are the backend's
/// own raw values (e.g. real `CUmodule` pointers); [`serve`] hides them behind
/// opaque ids before they reach the guest.
pub trait Backend: Send {
    fn init(&mut self) -> CuResult<()>;
    /// Begin a session on this connection and return its lineage token (0 if
    /// the backend has no handoff support). `resume_token` is 0 for a fresh
    /// session, or a token from a prior `begin_session` whose (frozen) library
    /// handle map this connection should adopt — the mechanism a forked VM
    /// clone uses to keep its parent's cuBLAS/cuDNN descriptors valid.
    fn begin_session(&mut self, _resume_token: u64) -> u64 {
        0
    }
    /// The connection is over: destroy the cuBLAS / cuDNN objects it created
    /// through [`Backend::lib_call`] and left behind, while the memory, streams
    /// and contexts they refer to are still there.
    fn release_library_objects(&mut self) {}
    /// The connection is over and its session objects are reclaimed: release
    /// what the backend itself holds in the connection's contexts (pinned
    /// staging, host registrations, loaded libraries) while those are alive.
    /// The contexts the session created are destroyed right after.
    fn end_session(&mut self) {}
    fn device_get_count(&mut self) -> CuResult<i32>;
    fn device_get_name(&mut self, device: i32) -> CuResult<String>;
    fn device_total_mem(&mut self, device: i32) -> CuResult<u64>;
    fn driver_get_version(&mut self) -> CuResult<i32>;
    fn device_get_attribute(&mut self, attrib: i32, device: i32) -> CuResult<i32>;
    fn device_get_uuid(&mut self, device: i32) -> CuResult<[u8; 16]>;
    fn device_get_pci_bus_id(&mut self, device: i32) -> CuResult<String>;
    fn device_get_by_pci_bus_id(&mut self, pci_bus_id: &str) -> CuResult<i32>;
    fn device_can_access_peer(&mut self, _device: i32, _peer: i32) -> CuResult<i32> {
        Ok(0)
    }
    fn ctx_create(&mut self, device: i32) -> CuResult<u64>;
    fn ctx_destroy(&mut self, ctx: u64) -> CuResult<()>;
    fn ctx_set_current(&mut self, _ctx: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    /// The context current on this connection's serving thread, 0 for none:
    /// the one a stream, event or module created now belongs to and is freed
    /// with (see `RetiredContext`). Only the backend can tell:
    /// destroying the current context makes the one under it current again,
    /// and a clone worker binds its context before any session exists.
    fn ctx_get_current(&mut self) -> u64;
    fn ctx_enable_peer_access(&mut self, _peer_ctx: u64, _flags: u32) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ctx_disable_peer_access(&mut self, _peer_ctx: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ctx_get_stream_priority_range(&mut self) -> CuResult<(i32, i32)>;
    fn primary_ctx_retain(&mut self, device: i32) -> CuResult<u64>;
    fn primary_ctx_release(&mut self, device: i32) -> CuResult<()>;
    /// Whether `device`'s primary context exists, i.e. the process still
    /// holds a reference on it. A backend that cannot tell says it does not,
    /// so that nothing created in it is trusted after a release.
    fn primary_ctx_active(&mut self, device: i32) -> bool;
    fn module_load_data(&mut self, image: &[u8]) -> CuResult<u64>;
    fn module_get_function(&mut self, module: u64, name: &str) -> CuResult<u64>;
    fn module_get_global(&mut self, _module: u64, _name: &str) -> CuResult<(u64, u64)> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn module_unload(&mut self, module: u64) -> CuResult<()>;
    /// Per-parameter byte sizes of the kernel's arguments, in declaration order.
    fn func_get_param_info(&mut self, function: u64) -> CuResult<Vec<u32>>;
    /// Set a `CUfunction_attribute` (e.g. raise max dynamic shared memory).
    fn func_set_attribute(&mut self, function: u64, attrib: i32, value: i32) -> CuResult<()>;
    /// Read a `CUfunction_attribute`; default 0 (CPU backend has no kernels).
    fn func_get_attribute(&mut self, _function: u64, _attrib: i32) -> CuResult<i32> {
        Ok(0)
    }
    fn mem_alloc(&mut self, bytes: u64) -> CuResult<u64>;
    fn mem_free(&mut self, dptr: u64) -> CuResult<()>;
    fn mem_pool_create(
        &mut self,
        alloc_type: i32,
        handle_types: u32,
        location_type: i32,
        location_id: i32,
        max_size: u64,
        usage: u16,
    ) -> CuResult<u64>;
    fn mem_pool_destroy(&mut self, pool: u64) -> CuResult<()>;
    fn mem_pool_set_attribute(&mut self, pool: u64, attr: i32, value: u64) -> CuResult<()>;
    fn mem_pool_get_attribute(&mut self, pool: u64, attr: i32) -> CuResult<u64>;
    fn mem_pool_set_access(&mut self, pool: u64, descriptors: &[(i32, i32, u64)]) -> CuResult<()>;
    fn mem_pool_get_access(
        &mut self,
        pool: u64,
        location_type: i32,
        location_id: i32,
    ) -> CuResult<u64>;
    fn mem_pool_trim_to(&mut self, pool: u64, min_bytes: u64) -> CuResult<()>;
    fn mem_alloc_from_pool_async(&mut self, bytes: u64, pool: u64, stream: u64) -> CuResult<u64>;
    fn mem_alloc_async(&mut self, bytes: u64, stream: u64) -> CuResult<u64>;
    fn mem_free_async(&mut self, dptr: u64, stream: u64) -> CuResult<()>;
    fn device_get_default_mem_pool(&mut self, device: i32) -> CuResult<u64>;
    fn device_get_mem_pool(&mut self, device: i32) -> CuResult<u64>;
    fn device_set_mem_pool(&mut self, device: i32, pool: u64) -> CuResult<()>;
    /// Copy with stream ordering: prior work on `stream` (0 = legacy default)
    /// must complete first. Torch's pool streams are created non-blocking, so
    /// a NULL-stream copy does NOT order against them — dropping `stream`
    /// makes a `cudaMemcpyAsync` overwrite buffers still-running kernels read.
    fn memcpy_htod(&mut self, dptr: u64, data: &[u8], stream: u64) -> CuResult<()>;
    /// See `memcpy_htod` for the `stream` contract.
    fn memcpy_dtoh(&mut self, dptr: u64, bytes: u64, stream: u64) -> CuResult<Vec<u8>>;
    fn memcpy_dtod(&mut self, dst: u64, src: u64, bytes: u64) -> CuResult<()>;
    #[allow(clippy::too_many_arguments)]
    fn memcpy_peer_async(
        &mut self,
        _dst: u64,
        _dst_ctx: u64,
        _src: u64,
        _src_ctx: u64,
        _bytes: u64,
        _stream: u64,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ipc_get_mem_handle(&mut self, _dptr: u64) -> CuResult<[u8; 64]> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ipc_open_mem_handle(&mut self, _handle: [u8; 64], _flags: u32) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ipc_close_mem_handle(&mut self, _dptr: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ipc_get_event_handle(&mut self, _event: u64) -> CuResult<[u8; 64]> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ipc_open_event_handle(&mut self, _handle: [u8; 64]) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn memset_d8(&mut self, dptr: u64, value: u8, bytes: u64) -> CuResult<()>;
    fn mem_get_info(&mut self) -> CuResult<(u64, u64)>;
    fn launch_kernel(
        &mut self,
        function: u64,
        grid: [u32; 3],
        block: [u32; 3],
        shared_bytes: u32,
        stream: u64,
        params: &[Vec<u8>],
    ) -> CuResult<()>;
    #[allow(clippy::too_many_arguments)]
    fn launch_kernel_packed(
        &mut self,
        _function: u64,
        _grid: [u32; 3],
        _block: [u32; 3],
        _shared_bytes: u32,
        _stream: u64,
        _args: &[u8],
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn host_get_device_pointer(&mut self, _source: u8, _address: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn ctx_synchronize(&mut self) -> CuResult<()>;
    fn stream_create(&mut self, flags: u32) -> CuResult<u64>;
    /// Begin capturing `stream`'s work into a CUDA graph (mode per
    /// `cudaStreamCaptureMode`).
    fn stream_begin_capture(&mut self, stream: u64, mode: i32) -> CuResult<()>;
    /// Exchange this (serving) thread's capture interaction mode; returns the
    /// previous mode. Lets a guest run capture-unsafe calls (allocator growth)
    /// under `cudaStreamCaptureModeRelaxed` exactly like PyTorch does natively.
    fn thread_exchange_capture_mode(&mut self, mode: i32) -> CuResult<i32>;
    /// Raw `cuStreamQuery` code as a value (0 complete, 600 not ready) — not
    /// an error, so it rides the response body.
    fn stream_query(&mut self, stream: u64) -> CuResult<i32>;
    /// `cuStreamWaitEvent`: make `stream` wait for `event`.
    fn stream_wait_event(&mut self, stream: u64, event: u64, flags: u32) -> CuResult<()>;
    /// Raw `cuEventQuery` code as a value (0 complete, 600 not ready).
    fn event_query(&mut self, event: u64) -> CuResult<i32>;
    /// End capture; returns the raw `cudaGraph_t`.
    fn stream_end_capture(&mut self, stream: u64) -> CuResult<u64>;
    /// `(capture_status, capture_id)` for `stream`.
    fn stream_capture_info(&mut self, stream: u64) -> CuResult<(u64, u64)>;
    /// Instantiate a captured graph; returns the raw `cudaGraphExec_t`.
    fn graph_instantiate(&mut self, graph: u64) -> CuResult<u64>;
    /// Replay an instantiated graph on `stream`.
    fn graph_launch(&mut self, graph_exec: u64, stream: u64) -> CuResult<()>;
    /// Update an instantiated graph from a topology-compatible graph. Returns
    /// `CUgraphExecUpdateResult`; update incompatibility is reported through
    /// that value while transport/driver failures remain `Err`.
    fn graph_exec_update(&mut self, graph_exec: u64, graph: u64) -> CuResult<i32>;
    /// Rewrite `exec`'s node params so device pointers baked in at capture are
    /// translated through `trans` to a fork clone's private copies (Path 2).
    /// Default: no-op (a backend without graph support has nothing to patch).
    fn graph_exec_patch(
        &mut self,
        _exec: u64,
        _graph: u64,
        _trans: &[(u64, u64, u64)],
    ) -> CuResult<()> {
        Ok(())
    }
    fn graph_exec_destroy(&mut self, graph_exec: u64) -> CuResult<()>;
    fn graph_destroy(&mut self, graph: u64) -> CuResult<()>;
    /// Number of nodes in a captured graph (PyTorch warns on empty graphs).
    fn graph_get_node_count(&mut self, graph: u64) -> CuResult<u64>;
    /// M3b: introspect a captured graph into a portable, rebuildable form so a
    /// Path-3 clone worker can reconstruct it in its OWN context (the golden's
    /// CUgraph/CUgraphExec are context-scoped and invalid there). Returns `None`
    /// if the graph contains any non-KERNEL node (unsupported — the caller then
    /// keeps the golden's exec, which fails loud rather than mis-executing).
    /// Address-preserving fork means kernel-arg bytes are captured verbatim;
    /// only each node's `func` is golden-scoped and re-resolved in the worker.
    fn graph_introspect(&mut self, _graph: u64) -> CuResult<Option<GraphSer>> {
        Ok(None)
    }
    /// M3b: rebuild `ser` as a NEW CUDA graph in THIS context, mapping every
    /// node's golden `func` handle through `funcs` (golden CUfunction → this
    /// context's reloaded function). Returns the new `cudaGraph_t`.
    fn graph_rebuild(&mut self, _ser: &GraphSer, _funcs: &HashMap<u64, u64>) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    /// Stream-ordered memset (capture-safe; the sync form would invalidate an
    /// active capture).
    fn memset_d8_async(&mut self, dptr: u64, value: u8, bytes: u64, stream: u64) -> CuResult<()>;
    /// Stream-ordered device-to-device copy (capture-safe).
    fn memcpy_dtod_async(&mut self, dst: u64, src: u64, bytes: u64, stream: u64) -> CuResult<()>;
    fn stream_destroy(&mut self, stream: u64) -> CuResult<()>;
    fn stream_synchronize(&mut self, stream: u64) -> CuResult<()>;
    fn event_create(&mut self, flags: u32) -> CuResult<u64>;
    fn event_destroy(&mut self, event: u64) -> CuResult<()>;
    fn event_record(&mut self, event: u64, stream: u64) -> CuResult<()>;
    fn event_synchronize(&mut self, event: u64) -> CuResult<()>;
    fn event_elapsed_time(&mut self, start: u64, end: u64) -> CuResult<f32>;

    // ---- forward-to-host-lib: nvcomp batched Deflate ----
    // Return the library's own `nvcompStatus_t` (0 = success) rather than a
    // CUresult; the transport status stays 0 and the shim surfaces this verbatim.
    /// `(nvcomp_status, temp_bytes)`.
    fn nvcomp_deflate_temp_size(
        &mut self,
        num_chunks: u64,
        max_uncompressed_chunk_bytes: u64,
        max_total_uncompressed_bytes: u64,
    ) -> CuResult<(i32, u64)>;
    #[allow(clippy::too_many_arguments)]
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
    ) -> CuResult<i32>;

    // ---- forward-to-host-lib: cuBLAS ----
    /// Returns the backend's raw `cublasHandle_t`.
    fn cublas_create(&mut self) -> CuResult<u64>;
    fn cublas_destroy(&mut self, handle: u64) -> CuResult<()>;
    fn cublas_set_stream(&mut self, handle: u64, stream: u64) -> CuResult<()>;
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
    ) -> CuResult<()>;

    /// Generic forward-to-host-lib dispatch (code-generated per function).
    /// `streams` is the session's stream table (wire id → raw host stream) for
    /// resolving `cudaStream_t` parameters. Returns `(library_status,
    /// serialized_outputs)`. Default: unsupported.
    fn lib_call(
        &mut self,
        _lib: u8,
        _func: u16,
        _args: &[u8],
        _streams: &HashMap<u64, u64>,
    ) -> CuResult<(i32, Vec<u8>)> {
        Err(CUDA_ERROR_NOT_FOUND)
    }

    /// Alias an inherited raw library-handle value (the GOLDEN process's
    /// pointer, e.g. what cublasLtCreate returned there) to `real`, a handle
    /// created in THIS process — so a clone's calls on the inherited value
    /// resolve to a live handle instead of a foreign pointer. Default: no-op.
    fn lib_handle_alias(&mut self, _golden: u64, _real: u64) {}

    /// Zero-copy H2D: DMA `size` bytes from shared-region `offset` to `dptr`.
    /// Default: no shared region → caller must fall back to byte-shipping.
    fn memcpy_shm_htod(
        &mut self,
        _dptr: u64,
        _offset: u64,
        _size: u64,
        _stream: u64,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    /// Content hash of the shared-region bytes a [`Self::memcpy_shm_htod`] of
    /// `(offset, size)` would upload, over payload subrange `[start, end)`.
    /// Lets Path 3 record a VERIFIABLE crc for a zero-copy upload so the chunk
    /// stays eligible for fork weight sharing. Default: source unreachable.
    fn hash_shm_range(&mut self, _offset: u64, _start: u64, _end: u64) -> Option<u64> {
        None
    }
    /// Zero-copy D2H: DMA `size` bytes from `dptr` to shared-region `offset`.
    fn memcpy_shm_dtoh(
        &mut self,
        _offset: u64,
        _dptr: u64,
        _size: u64,
        _stream: u64,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }

    /// Provide the host mappings of guest RAM (`gpa_start, host_va, len` triples)
    /// so `memcpy_gpa_*` can read guest memory directly. Set once per connection
    /// by the embedder. Guest RAM is usually split around the 4 GiB PCI hole.
    fn set_guest_ram(&mut self, _regions: Vec<(u64, u64, u64)>) {}
    /// Fork-CLONE variant: `regions` are the clone's own (gpa, host_va, len);
    /// the backend reaches its LIVE pages through `mem`, that process's open
    /// /proc/<pid>/mem. The embedder opens it, while it can still verify whose
    /// memory it is, and hands over the descriptor rather than the pid: a pid
    /// is reused, a descriptor keeps naming the one address space. Returns
    /// whether the backend took it. Default no-op.
    fn set_guest_ram_procmem(
        &mut self,
        _mem: std::fs::File,
        _regions: Vec<(u64, u64, u64)>,
    ) -> bool {
        false
    }
    /// Zero-copy H2D from guest RAM: gather `segments` and DMA to `dptr`.
    fn memcpy_gpa_htod(
        &mut self,
        _dptr: u64,
        _segments: &[(u64, u64)],
        _stream: u64,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    /// Content hash of the guest-RAM bytes a [`Self::memcpy_gpa_htod`] of
    /// `segments` would upload, over payload subrange `[start, end)` (offsets
    /// relative to the first segment's first byte). Path 3 uses it to record a
    /// verifiable crc for a zero-copy upload; see [`Self::hash_shm_range`].
    fn hash_gpa_range(&mut self, _segments: &[(u64, u64)], _start: u64, _end: u64) -> Option<u64> {
        None
    }
    /// Zero-copy D2H to guest RAM: DMA from `dptr` and scatter into `segments`.
    fn memcpy_gpa_dtoh(
        &mut self,
        _dptr: u64,
        _segments: &[(u64, u64)],
        _stream: u64,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    /// Host virtual address of `len` bytes at guest-physical `gpa`, when the
    /// embedder mapped guest RAM (in-VM only). Rings need long-lived page
    /// mappings, unlike the per-call `memcpy_gpa_*` segment reads.
    fn gpa_to_hva(&mut self, _gpa: u64, _len: u64) -> Option<u64> {
        None
    }
    // VMM (torch expandable-segments allocator). Defaults: unsupported.
    fn mem_address_reserve(&mut self, _size: u64, _align: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_create(&mut self, _size: u64, _device: i32) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_map(&mut self, _va: u64, _size: u64, _offset: u64, _handle: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_set_access(&mut self, _va: u64, _size: u64, _device: i32) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    /// Like `mem_set_access` but READ-ONLY (CU_MEM_ACCESS_FLAGS_PROT_READ). Used
    /// for `--share-weights` clones so a kernel that writes the shared frozen
    /// base faults loudly instead of silently corrupting every sibling clone
    /// that maps the same physical (the N>=3 concurrent-training nan).
    fn mem_set_access_ro(&mut self, _va: u64, _size: u64, _device: i32) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_unmap(&mut self, _va: u64, _size: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_release(&mut self, _handle: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_address_free(&mut self, _va: u64, _size: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_get_allocation_granularity(&mut self, _device: i32, _flags: u32) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    // Path 3 address-preserving isolation primitives. Defaults: unsupported.
    fn mem_address_reserve_fixed(&mut self, _size: u64, _align: u64, _fixed: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_create_exportable(&mut self, _size: u64, _device: i32) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_export_handle(&mut self, _handle: u64) -> CuResult<i32> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn mem_import_handle(&mut self, _fd: i32) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
}

#[cfg(unix)]
fn tensor_publish_stage<T>(stage: &str, result: CuResult<T>) -> CuResult<T> {
    if let Err(error) = &result {
        eprintln!("[cuda-tensor-publish] {stage} failed code={error}");
    }
    result
}

#[cfg(unix)]
fn publish_tensor_bundle(
    b: &mut dyn Backend,
    device: i32,
    manifest: Vec<u8>,
    tensors: Vec<(u64, u64)>,
) -> CuResult<Vec<u8>> {
    use std::os::fd::FromRawFd;

    if manifest.len() > MAX_PUBLISHED_MANIFEST
        || tensors.is_empty()
        || tensors.len() > MAX_PUBLISHED_TENSORS
        || tensors.iter().any(|&(dptr, size)| dptr == 0 || size == 0)
    {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    let publisher = TENSOR_BUNDLE_PUBLISHER
        .lock()
        .unwrap()
        .clone()
        .ok_or(CUDA_ERROR_NOT_SUPPORTED)?;
    let payload_size = tensors.iter().try_fold(0u64, |total, &(_, size)| {
        total.checked_add(size).ok_or(CUDA_ERROR_INVALID_HANDLE)
    })?;
    if payload_size > MAX_PUBLISHED_BYTES {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    let granularity = tensor_publish_stage(
        "allocation granularity",
        b.mem_get_allocation_granularity(device, 0),
    )?
    .max(1 << 16);
    let allocation_size = payload_size
        .checked_add(granularity - 1)
        .ok_or(CUDA_ERROR_INVALID_HANDLE)?
        / granularity
        * granularity;
    let handle = tensor_publish_stage(
        "exportable allocation",
        b.mem_create_exportable(allocation_size, device),
    )?;
    let va = match b.mem_address_reserve(allocation_size, 0) {
        Ok(va) => va,
        Err(error) => {
            eprintln!("[cuda-tensor-publish] address reservation failed code={error}");
            let _ = b.mem_release(handle);
            return Err(error);
        }
    };
    let mut mapped = false;
    let staged: CuResult<DeviceTensorBundle> = (|| {
        tensor_publish_stage("allocation map", b.mem_map(va, allocation_size, 0, handle))?;
        mapped = true;
        tensor_publish_stage(
            "allocation access",
            b.mem_set_access(va, allocation_size, device),
        )?;
        let mut offset = 0u64;
        let mut ranges = Vec::with_capacity(tensors.len());
        for (dptr, size) in tensors {
            tensor_publish_stage("device copy", b.memcpy_dtod(va + offset, dptr, size))?;
            ranges.push(PublishedTensorRange { offset, size });
            offset += size;
        }
        // The export must not become visible before work on framework-owned
        // streams has settled and every D2D copy into the immutable allocation
        // is complete.
        tensor_publish_stage("copy synchronization", b.ctx_synchronize())?;
        let fd = tensor_publish_stage("allocation export", b.mem_export_handle(handle))?;
        // SAFETY: a successful backend export transfers one newly owned POSIX
        // descriptor; OwnedFd closes it on every callback/error path.
        let allocation = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(DeviceTensorBundle {
            allocation,
            allocation_size,
            manifest,
            tensors: ranges,
        })
    })();
    if mapped {
        let _ = b.mem_unmap(va, allocation_size);
    }
    let _ = b.mem_address_free(va, allocation_size);
    let _ = b.mem_release(handle);
    tensor_publish_stage("parent publication channel", publisher(staged?))
}

/// Per-connection opaque→raw handle translation. Ids are dense and monotonic so
/// a stale/forged id from the guest never aliases a live resource.
#[derive(Default)]
struct Session {
    /// Optional host-assigned logical VRAM limit for this connection. This is
    /// advertised by the per-VM proxy before any guest RPC reaches a shared
    /// daemon, so one long-lived daemon can serve machines with different
    /// capacity policies.
    vram_limit_bytes: Option<u64>,
    /// Number of forked workers the golden is expected to produce. Goldens get
    /// the density-oriented load budget; workers get a fair share for private
    /// post-fork growth before frameworks size caches during initialization.
    fork_pool_size: Option<u32>,
    /// Whether this connection belongs to a fork clone. A golden needs enough
    /// logical capacity to load the shared base model before it forks; only
    /// clones should divide private growth across the whole pool.
    fork_clone: bool,
    next_id: u64,
    modules: HashMap<u64, u64>,
    functions: HashMap<u64, u64>,
    contexts: HashMap<u64, u64>,
    context_devices: HashMap<u64, i32>,
    primary_contexts: HashMap<i32, u64>,
    current_context: u64,
    streams: HashMap<u64, u64>,
    events: HashMap<u64, u64>,
    /// Pool ids → raw `CUmemoryPool`. An id can outlast its pool, which another
    /// connection may have created and destroyed: see [`WORKER_MEM_POOLS`].
    mem_pools: HashMap<u64, u64>,
    owned_mem_pools: std::collections::HashSet<u64>,
    cublas_handles: HashMap<u64, u64>,
    /// Guest-minted virtual graph/exec handles → (kind, real) (bit-63 tagged).
    /// The guest invents stable handles and the host maps them after successful
    /// capture / instantiation. Shared via
    /// [`GRAPH_HANDOFF`] so a fork clone inherits a snapshot of its parent's
    /// captured graphs (the reals are context-scoped, valid across connections).
    graph_vhandles: std::sync::Arc<GraphVhMap>,
    /// Real graph/exec handles THIS session created (not inherited), each with
    /// the kind it was created as. Only these are destroyed on reclaim — mirrors
    /// `owned_modules`, so a clone dropping never frees a graph its (still-live)
    /// parent handed it.
    owned_graph_reals: HashMap<u64, GraphKind>,
    /// Live resources this connection created, reclaimed when it ends —
    /// a guest that dies mid-run must not leak GPU memory (device
    /// allocations are the multi-GB hazard; modules/streams/events are
    /// hygiene). Raw backend handles.
    owned_dptrs: HashMap<u64, u64>, // dptr → size (also the quota ledger)
    /// VMM state for reclaim: physical handles → size (quota ledger too),
    /// live mappings (va → size), and address reservations (va → size).
    owned_vmm_handles: HashMap<u64, u64>,
    /// Guest-minted VMM virtual handle → real handle (burst-path creates:
    /// `MemCreateVh` is fire-and-forget, so the guest never sees the real).
    vmm_vhandles: HashMap<u64, u64>,
    /// Host GPU this session is pinned to (guest device 0 maps here; the
    /// guest sees exactly one device). (0, false) = unpinned legacy behavior.
    device_base: i32,
    device_pinned: bool,
    owned_vmm_maps: HashMap<u64, u64>,
    owned_vmm_reservations: HashMap<u64, u64>,
    owned_modules: std::collections::HashSet<u64>,
    owned_streams: std::collections::HashSet<u64>,
    owned_events: std::collections::HashSet<u64>,
    /// Raw contexts this session made with `CtxCreate` and has not destroyed.
    /// Kept apart from `contexts`, which also names the shared primary
    /// contexts (released through `primary_retains`, never destroyed).
    owned_contexts: std::collections::HashSet<u64>,
    primary_retains: HashMap<i32, u32>,
    peer_contexts: HashMap<i32, u64>,
    /// Exported allocation (dptr) → its token in [`IPC_EXPORTS`]. One token per
    /// live allocation however often it is exported, withdrawn when it is freed.
    ipc_exported_mem: HashMap<u64, [u8; 64]>,
    /// Exported event (raw) → its token, under the same rule.
    ipc_exported_events: HashMap<u64, [u8; 64]>,
    /// Imported pointer → (bytes, requires cuIpcCloseMemHandle). Same-context
    /// opens borrow the producer's raw object and must not close it.
    ipc_opened_mem: HashMap<u64, (u64, bool)>,
    /// Guest event id → requires cuEventDestroy for an actual IPC import.
    ipc_opened_events: HashMap<u64, bool>,
    /// This session's live device allocations (dptr → size), shared via
    /// [`DPTR_HANDOFF`] so a fork clone in isolation mode can enumerate the
    /// parent's buffers and give itself private copies. Mirrors `owned_dptrs`.
    alloc_table: std::sync::Arc<std::sync::Mutex<HashMap<u64, (u64, bool)>>>,
    /// This session's live VMM-mapped ranges (mapped-va → size), shared via
    /// [`VMM_HANDOFF`] so a fork clone copies them privately. Torch's default
    /// `expandable_segments` allocator serves the whole pool from VMM
    /// (`cuMemCreate`/`cuMemMap`), whose memory never lands in `alloc_table` —
    /// without this the fork misses the entire model (0 copies). Always copied,
    /// never shared: an expandable segment mixes weights and activations, so it
    /// can't be shared read-only like a discrete weight buffer.
    vmm_ranges: std::sync::Arc<VmmRanges>,
    /// Path 3: this session's VMM layout (reservations + maps→physical handle),
    /// handed off so a clone worker reconstructs memory at the golden's VAs (M2).
    golden_layout: std::sync::Arc<LayoutCell>,
    /// Fork-isolation pointer map: `(parent_base, size, private_copy_base)`.
    /// Empty unless this session is an isolating clone. Every inherited dptr the
    /// guest sends is rewritten through these ranges to the clone's own copy, so
    /// two clones of one golden write disjoint VRAM instead of colliding.
    dptr_trans: Vec<(u64, u64, u64)>,
    /// Parent lineage token whose allocations must be copied privately on the
    /// first `PrimaryCtxRetain` (when a context is finally current). 0 = none.
    pending_isolate: u64,
    /// Inherited read-only (weight) buffers this isolating clone SHARES with its
    /// parent: `(base, size)`. Shared until the clone writes one, at which point
    /// it's copied-on-write into `dptr_trans` and dropped from here. Lets clones
    /// share gigabytes of weights while still isolating anything they mutate.
    shared_ranges: Vec<(u64, u64)>,
    /// Per-clone patched graph execs: inherited exec (real) → this clone's own
    /// exec (real) with node pointers translated to its private copies. Freed via
    /// `owned_graph_reals` on teardown. Empty for non-isolating sessions.
    clone_graph_execs: HashMap<u64, u64>,
    /// P3b capture-replay recording. `Some((capture stream vh, recorded op
    /// payloads))` while a stream capture is active on this session. Every
    /// capturable op (kernel launch, library call, async memset/memcpy, event
    /// op) issued during the window is recorded verbatim (wire bytes) so a
    /// clone can RE-CAPTURE the same sequence in its own context — the robust
    /// alternative to node-by-node graph rebuild, which can't reconstruct
    /// library-API (cuBLAS) kernels or non-kernel nodes.
    capture_rec: Option<(u64, Vec<Vec<u8>>)>,
    /// What `capture_rec` holds so far, in [`replay_op_bytes`], charged
    /// against [`CAPTURE_REPLAY_MAX_BYTES`].
    capture_rec_bytes: usize,
    /// Capture roots currently active while recording clone replay logs. A single log
    /// can safely absorb opaque library calls only while this set has one item.
    capture_rec_roots: std::collections::HashSet<u64>,
    /// Concurrent captures make opaque library-call attribution ambiguous.
    /// Disable replay-log publication until all of them end rather than hand a
    /// clone a silently mixed graph.
    capture_rec_ambiguous: bool,
    /// Worker-side (clone) inherited capture-replay logs, keyed by the golden's
    /// exec vhandle: the ordered op payloads to re-capture on first launch.
    /// Drained from the layout at clone resume.
    clone_graph_oplogs: HashMap<u64, Vec<Vec<u8>>>,
    /// Transparent, fence-delimited graph segments keyed by normalized CUDA
    /// operation shape. Entries are per session/context and never shared
    /// across trust or device boundaries.
    auto_graphs: HashMap<Vec<u8>, AutoGraphEntry>,
    auto_graph_clock: u64,
    auto_graph_measurements: Vec<AutoGraphMeasurement>,
}

/// Free everything a finished connection still owns. Failures are ignored —
/// the driver may already have reclaimed (context destruction, device reset).
fn reclaim_session(sess: &mut Session, b: &mut dyn Backend) {
    for token in std::mem::take(&mut sess.ipc_exported_mem)
        .into_values()
        .chain(std::mem::take(&mut sess.ipc_exported_events).into_values())
    {
        remove_ipc_handle(&token);
    }
    // Library handles first: they refer to the memory and streams freed below.
    for (_, handle) in std::mem::take(&mut sess.cublas_handles) {
        let _ = b.cublas_destroy(handle);
    }
    b.release_library_objects();
    for (dptr, (_, needs_close)) in std::mem::take(&mut sess.ipc_opened_mem) {
        if needs_close {
            let _ = b.ipc_close_mem_handle(dptr);
        }
    }
    for (event, needs_destroy) in std::mem::take(&mut sess.ipc_opened_events) {
        if let Some(raw) = sess.events.remove(&event) {
            if needs_destroy && worker_handle_take_own(&WORKER_EVENTS, raw) {
                let _ = b.event_destroy(raw);
            }
        }
    }
    for entry in std::mem::take(&mut sess.auto_graphs).into_values() {
        if let Some(exec) = entry.exec {
            let _ = b.graph_exec_destroy(exec);
        }
    }
    for (d, _size) in std::mem::take(&mut sess.owned_dptrs) {
        if device_range_take_own(RangeKind::Allocation, d) {
            let _ = b.mem_free(d);
        }
    }
    for pool in std::mem::take(&mut sess.owned_mem_pools) {
        if worker_handle_take_own(&WORKER_MEM_POOLS, pool) {
            let _ = b.mem_pool_destroy(pool);
        }
    }
    // VMM teardown order: unmap, release physical, free reservations.
    // The fork layout is shared with the process's other channels and can
    // outlive this session, so forget each range before the driver frees it,
    // as the explicit `MemUnmap` / `MemAddressFree` do: a clone spawn
    // re-reserves every range the layout still lists and exports every chunk's
    // handle. A sibling channel that panicked may have poisoned the lock; the
    // frees below must run regardless.
    sess.owned_vmm_maps
        .retain(|&va, _| device_range_take_own(RangeKind::Mapping, va));
    sess.owned_vmm_reservations
        .retain(|&va, _| device_range_take_own(RangeKind::Reservation, va));
    if !sess.owned_vmm_maps.is_empty() || !sess.owned_vmm_reservations.is_empty() {
        let mut layout = sess.golden_layout.lock().unwrap_or_else(|e| e.into_inner());
        for va in sess.owned_vmm_maps.keys() {
            layout.maps.remove(va);
        }
        for va in sess.owned_vmm_reservations.keys() {
            layout.reservations.remove(va);
        }
    }
    for (va, size) in std::mem::take(&mut sess.owned_vmm_maps) {
        let _ = b.mem_unmap(va, size);
    }
    for (h, _size) in std::mem::take(&mut sess.owned_vmm_handles) {
        if worker_handle_take_own(&WORKER_VMM_HANDLES, h) {
            let _ = b.mem_release(h);
        }
    }
    for (va, size) in std::mem::take(&mut sess.owned_vmm_reservations) {
        let _ = b.mem_address_free(va, size);
    }
    for m in std::mem::take(&mut sess.owned_modules) {
        if worker_handle_take_own(&WORKER_MODULES, m) {
            let _ = b.module_unload(m);
            let mut layout = sess.golden_layout.lock().unwrap_or_else(|e| e.into_inner());
            forget_module(&mut layout, m);
        }
    }
    for st in std::mem::take(&mut sess.owned_streams) {
        if worker_handle_take_own(&WORKER_STREAMS, st) {
            let _ = b.stream_destroy(st);
        }
    }
    for e in std::mem::take(&mut sess.owned_events) {
        if worker_handle_take_own(&WORKER_EVENTS, e) {
            let _ = b.event_destroy(e);
        }
    }
    // A resume of this session's token from here on copies nothing; one that
    // copied earlier marked what it took (see `graph_handoff_register`).
    sess.graph_vhandles.lock().unwrap().clear();
    for (real, kind) in std::mem::take(&mut sess.owned_graph_reals) {
        // Only reals this session created — never a graph inherited from a
        // still-live parent (those stay in the shared map, owned by the parent),
        // nor one handed off to a session that can still launch it, nor a
        // template: a clone that inherited only the exec re-instantiates its
        // template on launch (Path 2), so it stays alive as in `GraphDestroy`.
        // Exec vs graph is unknown here; try exec destroy first, then graph
        // destroy — the wrong one errors harmlessly.
        if graph_handed_off(real) || template_graph_is(real) {
            continue;
        }
        // Each goes to the destroy of the kind it was created as; the driver
        // is never asked to tell a graph from an exec.
        let _ = match kind {
            GraphKind::Exec => b.graph_exec_destroy(real),
            GraphKind::Graph => b.graph_destroy(real),
        };
    }
    // Contexts go last, once nothing of this connection lives in them: first
    // what the backend itself keeps there, then the contexts `CtxCreate` made
    // (nobody can name them once the session is gone), then the primary ones.
    b.end_session();
    for ctx in std::mem::take(&mut sess.owned_contexts) {
        let _ = destroy_context(b, ctx);
    }
    for (device, count) in std::mem::take(&mut sess.primary_retains) {
        for _ in 0..count {
            let _ = release_primary_context(b, device);
        }
    }
}

impl Session {
    fn mint(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

/// The C type of a graph object in a session's tables. A captured graph
/// (`CUgraph`) and an instantiated one (`CUgraphExec`) are pointers to
/// different driver structs that the wire carries as the same `u64`, so the
/// host must not hand an object of one kind to a call that takes the other:
/// the driver would read, write or free it as the wrong struct. Mirrors
/// `VhKind` in `host::gpu` for the library-handle map.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GraphKind {
    Graph,
    Exec,
}

/// Registry of live sessions' `graph_vhandles` maps, keyed by the lineage token
/// [`Backend::begin_session`] returns. `Weak` refs so a session's entry
/// evaporates when its connection closes. Parallels the cuBLAS `HANDOFF` in
/// `host::gpu`, but lives here because graph vhandles are session state (the
/// generic dispatch owns them, not the concrete GPU backend). A fork clone
/// resuming a parent token adopts a snapshot of the parent's captured graphs.
type GraphVhMap = std::sync::Mutex<HashMap<u64, (GraphKind, u64)>>;
static GRAPH_HANDOFF: std::sync::Mutex<Option<HashMap<u64, std::sync::Weak<GraphVhMap>>>> =
    std::sync::Mutex::new(None);

/// Maps an instantiated graph exec (real handle) → its source graph template
/// (real handle). Populated at GraphInstantiate; lets an isolating fork clone
/// re-instantiate + patch an inherited exec (Path 2 graph-mode isolation).
/// Real handles are context-global, so one process-wide map serves all sessions.
static EXEC_TEMPLATES: std::sync::Mutex<Option<HashMap<u64, u64>>> = std::sync::Mutex::new(None);

fn exec_template_register(exec: u64, graph: u64) {
    EXEC_TEMPLATES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(exec, graph);
}

fn exec_template_lookup(exec: u64) -> Option<u64> {
    EXEC_TEMPLATES.lock().unwrap().as_ref()?.get(&exec).copied()
}

/// Graph templates an isolating clone may need to re-instantiate. PyTorch/vLLM
/// destroy the cuGraph right after instantiating its exec, so we keep templates
/// alive (leaking them — acceptable on the opt-in isolation path) so a clone can
/// re-instantiate + patch them later.
static TEMPLATE_GRAPHS: std::sync::Mutex<Option<std::collections::HashSet<u64>>> =
    std::sync::Mutex::new(None);

fn template_graph_mark(graph: u64) {
    TEMPLATE_GRAPHS
        .lock()
        .unwrap()
        .get_or_insert_with(std::collections::HashSet::new)
        .insert(graph);
}

fn template_graph_is(graph: u64) -> bool {
    TEMPLATE_GRAPHS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.contains(&graph))
}

/// Graphs and execs a handoff copied into a second session's map. The parent
/// is not necessarily frozen (a golden's reconnect, a forked guest process),
/// so the owner (see `owned_graph_reals`) must not free one of these while the
/// other session can still launch it: they are never freed, like templates.
/// Mirrors `HANDED_OFF` in `host::gpu` for the library-handle map.
///
/// Also holds every exec in [`REPLAYED_EXECS`]: each session of a clone worker
/// that launches the inherited vhandle adopts that one exec.
static HANDED_OFF_GRAPHS: std::sync::Mutex<Option<std::collections::HashSet<u64>>> =
    std::sync::Mutex::new(None);

fn graph_handed_off(real: u64) -> bool {
    HANDED_OFF_GRAPHS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.contains(&real))
}

/// `sess` destroyed for good an exec that went by `names`, so no clone can
/// inherit it any more: release what `GraphInstantiate` recorded under them to
/// rebuild it.
fn forget_destroyed_exec(sess: &Session, names: &[u64]) {
    let mut layout = sess.golden_layout.lock().unwrap();
    let mut changed = false;
    for &vh in names {
        changed |= layout.forget_exec(vh);
    }
    if changed {
        layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
    }
}

/// Copy `resume_token`'s captured-graph map into `dst`, then register `dst`
/// under `my_token` (the same token the backend minted for cuBLAS handoff, so
/// both handle families share one lineage). The reals are context-scoped host
/// handles valid in the shared primary context, so copying vh→(kind, real) is enough;
/// they are marked [`HANDED_OFF_GRAPHS`] under the parent's map lock (which
/// its destroys take before deciding to free) so the parent stops freeing them.
fn graph_handoff_register(dst: &std::sync::Arc<GraphVhMap>, resume_token: u64, my_token: u64) {
    let mut reg = GRAPH_HANDOFF.lock().unwrap();
    let reg = reg.get_or_insert_with(HashMap::new);
    if resume_token != 0 {
        // A session resuming its own token (a second Init on one connection)
        // has nothing to adopt, and locking its map twice would deadlock.
        if let Some(parent) = reg
            .get(&resume_token)
            .and_then(|w| w.upgrade())
            .filter(|parent| !std::sync::Arc::ptr_eq(parent, dst))
        {
            let parent = parent.lock().unwrap();
            HANDED_OFF_GRAPHS
                .lock()
                .unwrap()
                .get_or_insert_with(std::collections::HashSet::new)
                .extend(
                    parent
                        .values()
                        .map(|&(_, real)| real)
                        .filter(|&real| real != 0),
                );
            *dst.lock().unwrap() = parent.clone();
        }
    }
    reg.retain(|_, w| w.strong_count() > 0);
    reg.insert(my_token, std::sync::Arc::downgrade(dst));
}

/// Opt-in (`SMOLVM_CUDA_FORK_ISOLATE=1`): fork clones get PRIVATE copies of the
/// golden's device memory instead of sharing it. Independent serving (two clones
/// running different requests) needs this; the default shared-memory fork is for
/// "resume the golden's exact work" (checkpoint/continue), which this would break.
fn fork_isolate_enabled() -> bool {
    std::env::var_os("SMOLVM_CUDA_FORK_ISOLATE").is_some()
}

/// Path 3 (address-preserving per-clone-process isolation) mode. When set, the
/// golden's VMM physical is created IPC-exportable so a clone worker process can
/// share/copy it at the golden's exact VA. Off = legacy shared-context path.
fn path3_enabled() -> bool {
    std::env::var_os("SMOLVM_CUDA_FORK_WORKERS").is_some()
}

/// Path 3 density: a clone worker SHARES the golden's loaded (weight) VMM
/// ranges (IPC-import without copy) instead of privately copying them — one
/// weight set in VRAM for the whole fork pool instead of one per clone.
///
/// ON by default: density is the point of a fork pool, and sharing is
/// self-limiting because only chunks that pass share verification are shared
/// (`verify_chunk_content`) — a chunk whose device bytes no longer match what
/// the H2Ds uploaded (i.e. something wrote it, like unsloth's embedding fixup
/// during the golden's warmup step) is privately copied instead. Set
/// `SMOLVM_CUDA_FORK_SHARE_WEIGHTS=0` to force the all-private behaviour.
///
/// NOTE: verification only sees writes that happened BEFORE the fork, so the
/// golden must exercise its write path (warm up) before forking — otherwise a
/// post-fork write to a shared chunk races across clones.
pub fn path3_share_weights_enabled() -> bool {
    !matches!(
        std::env::var("SMOLVM_CUDA_FORK_SHARE_WEIGHTS").as_deref(),
        Ok("0") | Ok("false") | Ok("off")
    )
}

/// P0 transport-viability instrumentation. Counts every dispatched CUDA RPC so we
/// can derive calls-per-token (the number that decides whether CUDA-over-network
/// survives WAN round-trips). `SMOLVM_CUDA_RPC_STATS=1` logs the running count with
/// a wall-clock stamp every 2000 calls; `SMOLVM_CUDA_RPC_DELAY_US=<n>` injects `n`
/// microseconds of latency per call to model network RTT. Both cached so a normal
/// run pays only one relaxed atomic add.
static RPC_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Subset of RPCs that actually block the client on a reply (non-quiet responses +
/// fences). This — not the raw RPC count — is what a network RTT multiplies, since
/// quiet/fire-and-forget requests pipeline.
static ROUNDTRIP_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn rpc_stats_enabled() -> bool {
    static S: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *S.get_or_init(|| std::env::var_os("SMOLVM_CUDA_RPC_STATS").is_some())
}
fn rpc_delay_us() -> u64 {
    static D: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *D.get_or_init(|| {
        std::env::var("SMOLVM_CUDA_RPC_DELAY_US")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    })
}
/// Models network round-trip time: `SMOLVM_CUDA_RTT_US` microseconds of latency
/// added at each BLOCKING round-trip (fence / non-quiet response) only — quiet
/// fire-and-forget requests are untouched, exactly as a real network would leave
/// pipelined sends overlapped. Lets us confirm the P0 latency model on a live
/// workload over the existing transport, without netem.
fn rtt_us() -> u64 {
    static R: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *R.get_or_init(|| {
        std::env::var("SMOLVM_CUDA_RTT_US")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    })
}

/// Let an isolating clone launch an INHERITED cudagraph by re-instantiating it and
/// translating its node pointers to the clone's private copies (Path 2). ON by
/// default: `graph_exec_patch` now translates device pointers embedded in by-value
/// kernel-arg structs (vLLM's attention/sampling kernels), not just standalone
/// 8-byte args, so graph-mode isolation is correct (verified: opt-350m, shared
/// weights, two concurrent clones on different prompts, all token-exact). Opt out
/// with `SMOLVM_CUDA_FORK_GRAPH_PATCH=0` to fall back to fail-loud (e.g. to bisect a
/// suspected regression).
fn graph_patch_enabled() -> bool {
    !matches!(
        std::env::var("SMOLVM_CUDA_FORK_GRAPH_PATCH").as_deref(),
        Ok("0")
    )
}

/// P3b capture-replay: record the golden's capture-window ops and re-capture
/// them in a clone at first launch (with an eager warmup pass so library
/// handles bind their streams/workspaces outside the capture window). ON by
/// default: a worker-process clone can never launch the golden's exec
/// verbatim (the CUgraphExec is process-local), and node rebuild can't
/// reproduce library-emitted kernels — replay is the only correct path.
/// `SMOLVM_CUDA_CLONE_GRAPH_REPLAY=0` disables (falls back to node
/// rebuild/patch, known-broken for library graphs).
fn clone_graph_replay_enabled() -> bool {
    !matches!(
        std::env::var("SMOLVM_CUDA_CLONE_GRAPH_REPLAY").as_deref(),
        Ok("0")
    )
}

/// Diagnostic: patch the golden's exec IN PLACE instead of re-instantiating, to
/// tell whether the re-instantiation or the patching is what breaks graph mode.
/// Single-clone only (mutates the shared exec).
fn graph_inplace_enabled() -> bool {
    std::env::var_os("SMOLVM_CUDA_GRAPH_INPLACE").is_some()
}

/// Registry of live sessions' allocation tables, keyed by lineage token, so an
/// isolating clone can enumerate its parent's device buffers to copy them.
/// `Weak` so a session's entry evaporates when its connection closes. Parallels
/// [`GRAPH_HANDOFF`].
/// dptr → (size, loaded). `loaded` = written via a host-to-device copy, i.e. a
/// weight/constant streamed in at load time. Such buffers are read-only during
/// inference, so clones SHARE them (M4) instead of each copying gigabytes of
/// weights; only the un-loaded buffers (KV cache, activations) get private copies.
type AllocTable = std::sync::Mutex<HashMap<u64, (u64, bool)>>;
/// VMM-mapped ranges (mapped-va → size), handed off to fork clones. Parallels
/// [`AllocTable`] but for the CUDA VMM path (see [`Session::vmm_ranges`]).
type VmmRanges = std::sync::Mutex<HashMap<u64, u64>>;
/// Path 3: the golden's VMM layout, handed off (via [`LAYOUT_HANDOFF`]) so a clone
/// worker process reconstructs memory at the golden's EXACT VAs (M2). Reservations
/// (va→size) it re-reserves; maps (va→(size, physical handle)) whose handle the
/// daemon exports to an fd for the clone to IPC-import/copy at that VA.
/// Per-chunk H2D upload record for the share-safety verdict (see
/// `GoldenLayout::maps`). `segs` = sorted, disjoint, chunk-relative
/// `(start, end, crc)` of every uploaded range (`crc == 0` marks a segment
/// whose bytes weren't dispatch-visible — shm/GPA H2D — and therefore can
/// never be verified). `verified` caches the fork-time content check.
#[derive(Default, Clone)]
struct ChunkCover {
    size: u64,
    handle: u64,
    /// The GUEST-visible handle value for this chunk (differs from `handle`
    /// when the guest created it under a burst virtual handle): what the
    /// clone's inherited MemMap/MemRelease carry, so the worker's translation
    /// table must be keyed by it.
    ghandle: u64,
    segs: Vec<(u64, u64, u64)>,
    verified: Option<bool>,
}

impl ChunkCover {
    /// Upload segments tile the chunk exactly and every segment is verifiable.
    fn covered_exactly(&self) -> bool {
        let mut expect = 0;
        for &(s, e, crc) in &self.segs {
            if s != expect || crc == 0 {
                return false;
            }
            expect = e;
        }
        expect == self.size
    }
}

#[derive(Default)]
struct GoldenLayout {
    /// Monotonic version of state serialized into a clone worker handoff.
    handoff_revision: u64,
    reservations: HashMap<u64, u64>,
    /// va → per-chunk H2D coverage + share verdict. A chunk is a share
    /// CANDIDATE only if its recorded upload segments tile it exactly; it is
    /// share-SAFE only once the daemon verifies (at fork time) that its device
    /// content still equals what the H2Ds uploaded, byte for byte. Coverage
    /// alone is NOT enough: under `expandable_segments` torch frees weight
    /// bytes and reuses them for MUTABLE tensors (proven: LoRA adapters inside
    /// fully H2D-covered chunks — the bitsandbytes optimizer then writes the
    /// shared physical and the update leaks into every later fork; also RMS
    /// LayerNorm activations packed into partial chunks). A kernel write
    /// changes content → CRC mismatch → the chunk degrades to private.
    maps: HashMap<u64, ChunkCover>,
    /// M3a: golden module handle → immutable module image (to reload in the
    /// worker). Shared with the process-wide content cache and handoff snapshots
    /// so preparing a clone never deep-copies multi-gigabyte module state.
    modules: HashMap<u64, std::sync::Arc<[u8]>>,
    /// Linux keeps a second, append-only representation of module images in an
    /// unlinked regular file while the golden loads. Clone handoffs can then
    /// serialize only handle metadata and map these already-materialized bytes
    /// instead of rewriting every image at first fork.
    #[cfg(target_os = "linux")]
    module_image_store: Option<ModuleImageStore>,
    /// A store write failure permanently selects the existing owned-image
    /// fallback for this layout; repeatedly retrying could mix partial stores.
    #[cfg(target_os = "linux")]
    module_image_store_failed: bool,
    /// M3a: golden function handle → (module handle, name) — the worker re-resolves
    /// it in its reloaded module and remaps the inherited raw CUfunction handle.
    functions: HashMap<u64, (u64, String)>,
    /// Function attributes the golden set (`cuFuncSetAttribute`) — chiefly
    /// FlashAttention's MaxDynamicSharedMemorySize opt-in, applied once at
    /// library import. Per-context state: a worker's re-resolved function
    /// reverts to the 48KB default and every large-smem launch fails with
    /// "invalid argument" until these are replayed.
    func_attrs: HashMap<u64, Vec<(i32, i32)>>,
    /// M3a: golden stream handle → create flags (the worker recreates + remaps).
    streams: HashMap<u64, u32>,
    /// M3a: golden event handle → create flags (the worker recreates + remaps).
    events: HashMap<u64, u32>,
    /// M3b: captured CUDA graphs to rebuild in a clone worker. Each entry is
    /// `(guest virtual graph handle, guest virtual exec handle, portable graph)`,
    /// recorded at the golden's `GraphInstantiate` under Path 3. The worker
    /// rebuilds the graph in its own context and maps both virtual handles to
    /// its rebuilt reals, so the clone's inherited `GraphLaunch` resolves.
    /// An entry is dropped when its exec is destroyed (see
    /// [`GoldenLayout::forget_exec`]), and execs of one template share its
    /// snapshot: the guest sizes a graph once, at capture, but can instantiate
    /// it with a few bytes any number of times.
    graphs: Vec<(u64, u64, std::sync::Arc<GraphSer>)>,
    /// P3b: capture-replay op-logs, `(graph_vh, exec_vh, ordered op payloads)`.
    /// The worker re-captures the recorded ops in its own context instead of
    /// rebuilding nodes — the only path that reproduces cuBLAS-kernel and
    /// non-kernel graph nodes. Preferred over `graphs` when present for an exec.
    /// Dropped with the exec, like `graphs`.
    graph_oplogs: Vec<(u64, u64, Vec<Vec<u8>>)>,
    /// P3b: capture recordings finished (EndCapture) but not yet instantiated,
    /// keyed by graph_vh; moved into `graph_oplogs` with the exec_vh at
    /// GraphInstantiate.
    pending_oplogs: HashMap<u64, Vec<Vec<u8>>>,
    /// Top-level library handles (cuBLAS/cuBLASLt/cuDNN contexts) the golden
    /// created, as `(lib, func, guest handle value, create args)`. Library
    /// handles are process-local; a clone worker replays each create in ITS
    /// process and maps the inherited value to its own handle — otherwise the
    /// clone's first post-fork cuBLASLt call on a pre-fork handle fails
    /// CUBLAS_STATUS_NOT_INITIALIZED (or worse, dereferences a foreign
    /// pointer). Only context-level creates are recorded; descriptors are
    /// transient and recreated by the workload itself. Maintained by
    /// [`record_lib_handle`]: live contexts only, and only the bytes the
    /// create reads.
    lib_handles: Vec<(u8, u16, u64, Vec<u8>)>,
    /// Host GPU the golden is pinned to — clones must reconstruct on it.
    device_base: i32,
}

impl GoldenLayout {
    /// Record the portable form of the graph `exec_vh` was instantiated from.
    /// Instantiating a template again yields the same nodes, so the new exec
    /// shares the snapshot its template's last exec recorded.
    fn record_graph(&mut self, graph: u64, exec_vh: u64, ser: GraphSer) {
        let ser = self
            .graphs
            .iter()
            .rev()
            .find(|(g, _, _)| *g == graph)
            .filter(|(_, _, known)| **known == ser)
            .map(|(_, _, known)| known.clone())
            .unwrap_or_else(|| std::sync::Arc::new(ser));
        self.graphs.push((graph, exec_vh, ser));
    }

    /// Drop what `GraphInstantiate` recorded for `exec_vh`: the exec was
    /// destroyed, or its handle now names a new exec, so no clone can inherit
    /// it. Returns whether the state serialized into a handoff changed.
    fn forget_exec(&mut self, exec_vh: u64) -> bool {
        let recorded = self.graphs.len() + self.graph_oplogs.len();
        self.graphs.retain(|(_, exec, _)| *exec != exec_vh);
        self.graph_oplogs.retain(|(_, exec, _)| *exec != exec_vh);
        self.graphs.len() + self.graph_oplogs.len() != recorded
    }
}

#[cfg(target_os = "linux")]
struct ModuleImageStore {
    writable: std::fs::File,
    bytes: u64,
    ranges: HashMap<u64, (u64, u64)>,
    /// `(fnv64, length)` → offset of every image already appended, so loading
    /// the same bytes again (a reload by hash, a re-upload, an unload/reload
    /// cycle) reuses them instead of growing the file.
    images: HashMap<(u64, u64), u64>,
    /// Most bytes the file may hold. Nothing in it is reclaimed while the
    /// layout lives, so past this the layout takes the owned-image fallback
    /// instead of letting one connection fill the host's temp directory.
    budget: u64,
}
type LayoutCell = std::sync::Mutex<GoldenLayout>;
static DPTR_HANDOFF: std::sync::Mutex<Option<HashMap<u64, std::sync::Weak<AllocTable>>>> =
    std::sync::Mutex::new(None);

fn dptr_handoff_register(table: &std::sync::Arc<AllocTable>, my_token: u64) {
    let mut reg = DPTR_HANDOFF.lock().unwrap();
    let reg = reg.get_or_insert_with(HashMap::new);
    reg.retain(|_, w| w.strong_count() > 0);
    reg.insert(my_token, std::sync::Arc::downgrade(table));
}

/// Snapshot of `token`'s current `(dptr, size, loaded)` allocations, or `None`
/// if that lineage is gone.
/// Worker-mode handoff: the golden's live non-VMM (`cudaMalloc`) allocations,
/// read from the daemon-process registry. The daemon stages private copies of
/// these for a clone worker — a plain-torch golden (no expandable_segments)
/// keeps ALL its tensors here, and without the staging a worker-mode clone
/// faults on its first touch of any pre-fork buffer.
pub fn alloc_handoff_snapshot(token: u64) -> Option<Vec<(u64, u64, bool)>> {
    dptr_handoff_snapshot(token)
}

fn dptr_handoff_snapshot(token: u64) -> Option<Vec<(u64, u64, bool)>> {
    let reg = DPTR_HANDOFF.lock().unwrap();
    if std::env::var_os("SMOLVM_CUDA_FORK_DEBUG").is_some() {
        // Show which tokens hold how many live allocations — reveals whether the
        // weight-bearing session's token differs from the one the clone resumes.
        let dump: Vec<(u64, usize)> = reg
            .as_ref()
            .map(|m| {
                m.iter()
                    .map(|(&t, w)| (t, w.upgrade().map(|a| a.lock().unwrap().len()).unwrap_or(0)))
                    .collect()
            })
            .unwrap_or_default();
        eprintln!("[fork-debug] snapshot(token={token}) registry tokens->allocs = {dump:?}");
    }
    let table = reg.as_ref()?.get(&token)?.upgrade()?;
    let snap = table
        .lock()
        .unwrap()
        .iter()
        .map(|(&d, &(s, l))| (d, s, l))
        .collect();
    Some(snap)
}

/// Registry of live sessions' VMM-mapped ranges, keyed by lineage token — the
/// VMM counterpart of [`DPTR_HANDOFF`]. Torch/Unsloth `expandable_segments`
/// memory lives here (never in `alloc_table`), so a fork clone must copy these
/// too or it inherits the golden's raw VMM addresses untranslated.
static VMM_HANDOFF: std::sync::Mutex<Option<HashMap<u64, std::sync::Weak<VmmRanges>>>> =
    std::sync::Mutex::new(None);

fn vmm_handoff_register(ranges: &std::sync::Arc<VmmRanges>, my_token: u64) {
    let mut reg = VMM_HANDOFF.lock().unwrap();
    let reg = reg.get_or_insert_with(HashMap::new);
    reg.retain(|_, w| w.strong_count() > 0);
    reg.insert(my_token, std::sync::Arc::downgrade(ranges));
}

/// Snapshot of `token`'s VMM-mapped `(va, size)` ranges, or `None` if gone.
fn vmm_handoff_snapshot(token: u64) -> Option<Vec<(u64, u64)>> {
    let reg = VMM_HANDOFF.lock().unwrap();
    let ranges = reg.as_ref()?.get(&token)?.upgrade()?;
    let snap = ranges
        .lock()
        .unwrap()
        .iter()
        .map(|(&v, &s)| (v, s))
        .collect();
    Some(snap)
}

/// Path 3 (M2): the golden's VMM layout, keyed by lineage token, so the daemon
/// can gather it (reservations + maps→handle) when spawning a clone worker.
static LAYOUT_HANDOFF: std::sync::Mutex<Option<HashMap<u64, std::sync::Weak<LayoutCell>>>> =
    std::sync::Mutex::new(None);

/// Frozen process layouts that carry reconstruction metadata but no device
/// memory. Keeping these layouts alive lets a late clone process reconstruct
/// its CUDA modules after the golden VM has exited, without eagerly creating a
/// CUDA context for that process during clone startup.
static METADATA_LAYOUT_HANDOFF: std::sync::Mutex<Option<HashMap<u64, std::sync::Arc<LayoutCell>>>> =
    std::sync::Mutex::new(None);

fn layout_handoff_register(l: &std::sync::Arc<LayoutCell>, my_token: u64) {
    if let Some(cache) = METADATA_LAYOUT_HANDOFF.lock().unwrap().as_mut() {
        cache.remove(&my_token);
    }
    let mut reg = LAYOUT_HANDOFF.lock().unwrap();
    let reg = reg.get_or_insert_with(HashMap::new);
    reg.retain(|_, w| w.strong_count() > 0);
    reg.insert(my_token, std::sync::Arc::downgrade(l));
}

fn layout_handoff_lookup(token: u64) -> Option<std::sync::Arc<LayoutCell>> {
    if let Some(layout) = LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|reg| reg.get(&token))
        .and_then(std::sync::Weak::upgrade)
    {
        return Some(layout);
    }
    METADATA_LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()?
        .get(&token)
        .cloned()
}

/// Return whether reconstruction metadata for `token` is still live or retained.
pub fn layout_handoff_present(token: u64) -> bool {
    layout_handoff_lookup(token).is_some()
}

/// Retain a frozen layout only when it has no device-memory dependency.
///
/// The daemon calls this while the golden is frozen. A metadata-only helper
/// process can then start lazily after the golden exits, while memory-bearing
/// layouts continue to require the live golden for handle export and staging.
pub fn cache_metadata_only_layout(token: u64) -> bool {
    if dptr_handoff_snapshot(token).is_some_and(|allocs| !allocs.is_empty())
        || vmm_handoff_snapshot(token).is_some_and(|ranges| !ranges.is_empty())
    {
        return false;
    }

    let Some(layout) = LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|reg| reg.get(&token))
        .and_then(std::sync::Weak::upgrade)
    else {
        return false;
    };
    {
        let golden = layout.lock().unwrap();
        if !golden.reservations.is_empty() || !golden.maps.is_empty() {
            return false;
        }
    }

    // Preserve every channel token registered to this process-scoped layout,
    // not just the canonical token returned by layout_tokens().
    let aliases: Vec<u64> = LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()
        .map(|reg| {
            reg.iter()
                .filter_map(|(&alias, weak)| {
                    weak.upgrade()
                        .is_some_and(|candidate| std::sync::Arc::ptr_eq(&candidate, &layout))
                        .then_some(alias)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut cache = METADATA_LAYOUT_HANDOFF.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    for alias in aliases {
        cache.insert(alias, layout.clone());
    }
    true
}

/// Retain a frozen process layout after its live golden CUDA sessions exit.
///
/// The daemon separately snapshots every private device-memory range to host
/// storage before calling this. Keeping the layout alive preserves module,
/// function, stream, event, graph, and handle metadata for later pool
/// replenishment without retaining the golden's CUDA context or VRAM.
pub fn cache_frozen_layout(token: u64) -> bool {
    let Some(layout) = LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|reg| reg.get(&token))
        .and_then(std::sync::Weak::upgrade)
    else {
        return false;
    };
    let aliases: Vec<u64> = LAYOUT_HANDOFF
        .lock()
        .unwrap()
        .as_ref()
        .map(|reg| {
            reg.iter()
                .filter_map(|(&alias, weak)| {
                    weak.upgrade()
                        .is_some_and(|candidate| std::sync::Arc::ptr_eq(&candidate, &layout))
                        .then_some(alias)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut cache = METADATA_LAYOUT_HANDOFF.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    for alias in aliases {
        cache.insert(alias, layout.clone());
    }
    true
}

/// Release a retained metadata-only process layout and all of its channel-token
/// aliases. Live golden sessions remain discoverable through the weak registry;
/// this only drops the durable reference used after golden exit.
pub fn release_metadata_only_layout(token: u64) -> bool {
    let mut cache = METADATA_LAYOUT_HANDOFF.lock().unwrap();
    let Some(cache) = cache.as_mut() else {
        return false;
    };
    let Some(layout) = cache.get(&token).cloned() else {
        return false;
    };
    cache.retain(|_, candidate| !std::sync::Arc::ptr_eq(candidate, &layout));
    true
}

/// The live layout registered under `token`, for a resuming sibling channel to
/// SHARE (same guest process → one layout; see the Init handler).
fn layout_handoff_adopt(token: u64) -> Option<std::sync::Arc<LayoutCell>> {
    layout_handoff_lookup(token)
}

/// One VMM chunk in the fork handoff (see [`layout_handoff_snapshot`]).
pub struct HandoffChunk {
    pub va: u64,
    pub size: u64,
    pub handle: u64,
    /// Guest-visible handle value (a burst virtual handle, or `handle` when
    /// the guest created it synchronously) — the clone's inherited ops carry
    /// this, so the worker's translation table is keyed by it.
    pub ghandle: u64,
    /// Upload segments tile the chunk exactly (share CANDIDATE — safe to share
    /// only after fork-time content verification against `segs`).
    pub candidate: bool,
    /// Chunk-relative `(start, end, crc)` upload segments (crc from [`fnv64`]).
    pub segs: Vec<(u64, u64, u64)>,
    /// Cached fork-time content-verification verdict (golden frozen → stable).
    pub verified: Option<bool>,
}

/// `(reservations: [(va,size)], chunks)` for `token`'s golden.
#[allow(clippy::type_complexity)]
pub fn layout_handoff_snapshot(token: u64) -> Option<(Vec<(u64, u64)>, Vec<HandoffChunk>, i32)> {
    let l = layout_handoff_lookup(token)?;
    let g = l.lock().unwrap();
    let resvs = g.reservations.iter().map(|(&v, &s)| (v, s)).collect();
    let maps = g
        .maps
        .iter()
        .map(|(&va, c)| HandoffChunk {
            va,
            size: c.size,
            handle: c.handle,
            ghandle: c.ghandle,
            candidate: c.covered_exactly(),
            segs: c.segs.clone(),
            verified: c.verified,
        })
        .collect();
    Some((resvs, maps, g.device_base))
}

/// Cache the fork-time content-verification verdict for `va` in `token`'s
/// golden layout, so later forks of the (frozen) golden skip the D2H+CRC pass.
pub fn layout_set_share_verdict(token: u64, va: u64, ok: bool) {
    let reg = LAYOUT_HANDOFF.lock().unwrap();
    let Some(l) = reg
        .as_ref()
        .and_then(|r| r.get(&token))
        .and_then(|w| w.upgrade())
    else {
        return;
    };
    let mut g = l.lock().unwrap();
    if let Some(c) = g.maps.get_mut(&va) {
        c.verified = Some(ok);
    }
}

/// M3a: golden handle-reconstruction snapshot for `token`'s golden —
/// `(modules: [(handle, image)], functions: [(handle, module, name)],
///   streams: [(handle, flags)], events: [(handle, flags)])`. The worker
/// reloads modules / re-resolves functions / recreates streams+events, then
/// remaps the clone's inherited raw handles to its own.
#[allow(clippy::type_complexity)]
pub fn module_handoff_snapshot(
    token: u64,
) -> Option<(
    Vec<(u64, std::sync::Arc<[u8]>)>,
    Vec<FuncMeta>,
    Vec<(u64, u32)>,
    Vec<(u64, u32)>,
    Vec<(u64, u64, GraphSer)>,
    Vec<(u8, u16, u64, Vec<u8>)>,
)> {
    let l = layout_handoff_lookup(token)?;
    let g = l.lock().unwrap();
    let modules = g.modules.iter().map(|(&h, i)| (h, i.clone())).collect();
    let funcs = g
        .functions
        .iter()
        .map(|(&h, (m, n))| {
            (
                h,
                *m,
                n.clone(),
                g.func_attrs.get(&h).cloned().unwrap_or_default(),
            )
        })
        .collect();
    let streams = g.streams.iter().map(|(&h, &f)| (h, f)).collect();
    let events = g.events.iter().map(|(&h, &f)| (h, f)).collect();
    let graphs = g
        .graphs
        .iter()
        .map(|(graph, exec, ser)| (*graph, *exec, GraphSer::clone(ser)))
        .collect();
    let lib_handles = g.lib_handles.clone();
    Some((modules, funcs, streams, events, graphs, lib_handles))
}

/// Read-only snapshot of the append-only Linux module-image store.
///
/// The returned ranges cover every module in the same process layout or the
/// function returns `None`, allowing the daemon to retain its existing
/// self-contained handoff fallback after any store failure.
#[cfg(target_os = "linux")]
pub struct ModuleImageStoreSnapshot {
    pub file: std::fs::File,
    pub ranges: HashMap<u64, (u64, u64)>,
    pub bytes: u64,
}

#[cfg(target_os = "linux")]
pub fn module_image_store_snapshot(
    token: u64,
) -> std::io::Result<Option<ModuleImageStoreSnapshot>> {
    use std::os::fd::AsRawFd;

    let Some(layout) = layout_handoff_lookup(token) else {
        return Ok(None);
    };
    let golden = layout.lock().unwrap();
    let Some(store) = golden.module_image_store.as_ref() else {
        return Ok(None);
    };
    if golden.modules.len() != store.ranges.len()
        || golden
            .modules
            .keys()
            .any(|handle| !store.ranges.contains_key(handle))
        || store.ranges.values().any(|(offset, length)| {
            offset
                .checked_add(*length)
                .is_none_or(|end| end > store.bytes)
        })
    {
        return Ok(None);
    }
    let path = format!("/proc/self/fd/{}", store.writable.as_raw_fd());
    let file = std::fs::OpenOptions::new().read(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.len() < store.bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "CUDA module image store is truncated or not a regular file",
        ));
    }
    Ok(Some(ModuleImageStoreSnapshot {
        file,
        ranges: store.ranges.clone(),
        bytes: store.bytes,
    }))
}

/// Current version of the module/handle state serialized for clone workers.
pub fn module_handoff_revision(token: u64) -> Option<u64> {
    Some(
        layout_handoff_lookup(token)?
            .lock()
            .unwrap()
            .handoff_revision,
    )
}

/// P3b: capture-replay op-logs, `(graph_vh, exec_vh, ordered op payloads)`.
type GraphOplogs = Vec<(u64, u64, Vec<Vec<u8>>)>;

/// Live golden-layout tokens WITH fork content (staged modules / VMM maps /
/// library handles). Every guest channel's session registers a layout, but
/// only the golden's real one carries content — filtering to those makes the
/// eager warm-dial token inference unambiguous in the single-golden case.
pub fn layout_tokens() -> Vec<u64> {
    let reg = LAYOUT_HANDOFF.lock().unwrap();
    let Some(r) = reg.as_ref() else {
        return Vec::new();
    };
    // One golden's layout Arc is registered under EVERY channel token that
    // shares it — dedupe by Arc identity, keeping the smallest token per
    // distinct layout so the result is deterministic.
    let mut seen: Vec<(*const std::sync::Mutex<GoldenLayout>, u64)> = Vec::new();
    for (&t, w) in r.iter() {
        let Some(l) = w.upgrade() else { continue };
        let has_content = {
            let g = l.lock().unwrap();
            !g.modules.is_empty() || !g.maps.is_empty() || !g.lib_handles.is_empty()
        };
        if !has_content {
            continue;
        }
        let p = std::sync::Arc::as_ptr(&l);
        match seen.iter_mut().find(|(sp, _)| *sp == p) {
            Some((_, st)) => *st = (*st).min(t),
            None => seen.push((p, t)),
        }
    }
    seen.into_iter().map(|(_, t)| t).collect()
}

/// Whether two lineage tokens belong to channels of the same guest process.
///
/// A process shares one [`GoldenLayout`] across all of its CUDA connections.
/// Distinct processes in the same VM (for example an SFT preprocessing child
/// and the trainer) register distinct layouts and must never share one clone
/// worker/context.
pub fn layout_handoff_same_process(a: u64, b: u64) -> bool {
    let Some(a) = layout_handoff_lookup(a) else {
        return false;
    };
    let Some(b) = layout_handoff_lookup(b) else {
        return false;
    };
    std::sync::Arc::ptr_eq(&a, &b)
}

/// P3b: snapshot the golden's capture-replay op-logs for a clone worker,
/// `(graph_vh, exec_vh, ordered op payloads)`. Separate from
/// [`module_handoff_snapshot`] so its 6-tuple stays stable.
pub fn graph_oplogs_snapshot(token: u64) -> GraphOplogs {
    match layout_handoff_lookup(token) {
        Some(l) => l.lock().unwrap().graph_oplogs.clone(),
        None => Vec::new(),
    }
}

/// Install inherited capture-replay logs for this clone. The logs remain
/// process-global and immutable so every late-attached CUDA channel can lazily
/// rebuild a graph the first channel has not used yet.
pub fn set_worker_graph_oplogs(v: GraphOplogs) {
    *WORKER_GRAPH_OPLOGS.lock().unwrap() = Some(std::sync::Arc::new(v));
}

static WORKER_GRAPH_OPLOGS: std::sync::Mutex<Option<std::sync::Arc<GraphOplogs>>> =
    std::sync::Mutex::new(None);

fn worker_graph_oplog(exec_vh: u64) -> Option<Vec<Vec<u8>>> {
    WORKER_GRAPH_OPLOGS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|logs| {
            logs.iter()
                .find(|(_, exec, _)| *exec == exec_vh)
                .map(|(_, _, ops)| ops.clone())
        })
}

fn worker_graph_oplogs_peek() -> GraphOplogs {
    WORKER_GRAPH_OPLOGS
        .lock()
        .unwrap()
        .as_ref()
        .map(|logs| logs.as_ref().clone())
        .unwrap_or_default()
}

fn worker_graph_oplogs_len() -> usize {
    WORKER_GRAPH_OPLOGS
        .lock()
        .unwrap()
        .as_ref()
        .map_or(0, |logs| logs.len())
}

fn prereplay_setting(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1" | "true" | "on" | "yes"))
}

fn prereplay_enabled() -> bool {
    prereplay_setting(std::env::var("SMOLVM_CUDA_PREREPLAY").ok().as_deref())
}

fn module_preload_enabled() -> bool {
    prereplay_setting(std::env::var("SMOLVM_CUDA_PRELOAD_MODULES").ok().as_deref())
}

/// Pre-warm a clone worker at spawn, before any guest channel attaches —
/// eagerly reload every staged golden module and re-capture every inherited
/// graph into the process-wide registries. Serving sessions then ADOPT the
/// results at resume instead of paying reload/re-capture on the guest's first
/// CUDA call. Must run on the worker main thread AFTER module staging and
/// lib-handle replay (their thread-locals seed the scratch session).
/// `SMOLVM_CUDA_PRELOAD_MODULES=1` performs module loading only, while the
/// separate diagnostic `SMOLVM_CUDA_PREREPLAY=1` also replays captured graphs.
/// Replaying every captured shape can execute stale or unneeded buffers and
/// poison the context, so graph replay remains explicitly opt-in.
pub fn prewarm_clone_worker(b: &mut dyn Backend) {
    let replay_graphs = prereplay_enabled();
    if !replay_graphs && !module_preload_enabled() {
        return;
    }
    let t0 = std::time::Instant::now();
    let mods = staged_module_handles();
    let nmods = mods.len();
    for g in mods {
        let _ = xlat_mod(b, g);
    }
    let t_mods = t0.elapsed().as_millis();
    // Scratch session: replay dispatch needs pointer translation for
    // alloc-table clones (VMM clones are address-preserved / identity).
    let mut sess = Session {
        dptr_trans: worker_alloc_trans_snapshot(),
        ..Session::default()
    };
    gpu::set_lib_trans(&sess.dptr_trans);
    let oplogs = if replay_graphs {
        worker_graph_oplogs_peek()
    } else {
        Vec::new()
    };
    let (mut ok, mut failed) = (0u32, 0u32);
    for (_graph_vh, exec_vh, ops) in oplogs {
        if replayed_exec_get(exec_vh).is_some() {
            continue;
        }
        sess.clone_graph_oplogs.insert(exec_vh, ops);
        match replay_capture_graph(&mut sess, b, exec_vh) {
            Ok(exec) => {
                replayed_exec_put(exec_vh, exec);
                ok += 1;
            }
            Err(e) => {
                eprintln!("clone pre-replay exec {exec_vh:#x} failed st={e}");
                failed += 1;
            }
        }
    }
    eprintln!(
        "clone pre-warm: {nmods} module(s) in {t_mods} ms, {ok} graph(s) re-captured \
         ({failed} deferred) in {} ms total",
        t0.elapsed().as_millis()
    );
}

/// Upper bound on [`GoldenLayout::lib_handles`]. A process holds a handful of
/// library contexts (one per library, device and thread); every entry costs
/// each clone worker one library create, so the list must not grow with the
/// number of creates a guest cares to send.
const MAX_LIB_HANDLES: usize = 1024;

/// Path 3 bookkeeping for one successful library call: keep
/// [`GoldenLayout::lib_handles`] equal to the guest's live top-level library
/// contexts. The guest value is the minted vhandle id (cuBLAS/cuDNN pass it in
/// args) or the returned raw pointer (cuBLASLt returns it in the output).
///
/// Only what the replay needs is kept — the 8-byte id the cuBLAS/cuDNN create
/// reads, nothing for cuBLASLt — never the request's argument blob, whose
/// length is the guest's choice up to the frame limit. A destroy drops the
/// entry again, and a re-create under the same guest value replaces it, as it
/// replaces the id's mapping.
fn record_lib_handle(layout: &LayoutCell, lib: u8, func: u16, args: &[u8], out: &[u8]) {
    let lead = |b: &[u8]| Some(u64::from_le_bytes(b.get(..8)?.try_into().unwrap()));
    let (guest, create) = match (lib, func) {
        // cublasCreate_v2 / cudnnCreate: guest-minted id leads args.
        (1, 0) | (2, 0) => (lead(args), true),
        // cublasLtCreate: raw host pointer returned to the guest.
        (4, 11) => (lead(out), true),
        // cublasDestroy_v2 / cudnnDestroy / cublasLtDestroy: the guest value
        // recorded at create leads args.
        (1, 1) | (2, 1) | (4, 12) => (lead(args), false),
        _ => return,
    };
    let Some(h) = guest else { return };
    let mut layout = layout.lock().unwrap();
    let before = layout.lib_handles.len();
    layout
        .lib_handles
        .retain(|&(l, _, g, _)| !(l == lib && g == h));
    let mut changed = layout.lib_handles.len() != before;
    if create && layout.lib_handles.len() < MAX_LIB_HANDLES {
        if std::env::var_os("SMOLVM_CUDA_LIB_SEED_DEBUG").is_some() {
            eprintln!("[lib-rec] lib={lib} func={func} h={h:#x}");
        }
        let create_args = if lib == 4 {
            Vec::new()
        } else {
            h.to_le_bytes().to_vec()
        };
        layout.lib_handles.push((lib, func, h, create_args));
        changed = true;
    }
    if changed {
        layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
    }
}

/// Replay the golden's top-level library-handle creates in THIS worker's
/// process. cuBLAS/cuDNN creates carry the guest-minted id in their args, so
/// the generated dispatch installs id→worker-handle itself; cuBLASLt returns a
/// raw pointer, so the golden's value is aliased to the worker's new handle
/// via [`Backend::lib_handle_alias`]. Returns how many creates succeeded.
pub fn replay_lib_handles(b: &mut dyn Backend, handles: &[(u8, u16, u64, Vec<u8>)]) -> usize {
    let empty = HashMap::new();
    let mut n = 0;
    for (lib, func, golden, args) in handles {
        match b.lib_call(*lib, *func, args, &empty) {
            Ok((0, out)) => {
                if *lib == 4 && out.len() >= 8 {
                    let real = u64::from_le_bytes(out[..8].try_into().unwrap());
                    b.lib_handle_alias(*golden, real);
                }
                n += 1;
            }
            Ok((st, _)) => {
                eprintln!("[lib-seed] create lib={lib} func={func} failed: status={st}")
            }
            Err(e) => eprintln!("[lib-seed] create lib={lib} func={func} failed: e={e}"),
        }
    }
    n
}

// M3a: per-worker (thread-local) translation of the golden's inherited raw
// module/function handles → this worker's reloaded ones. LAZY: a real model has
// ~400 modules; reloading them ALL synchronously before serving stalls the clone
// worker ~2s, and the clone's connection breaks during that silent window. So we
// hold the source images/metadata here and reload each module (and re-resolve
// each function) on FIRST USE at the raw_module/raw_fn_h choke points. Empty
// (identity) unless a Path-3 clone worker installed it via `set_handle_trans`.
type HandleMap = std::cell::RefCell<HashMap<u64, u64>>;
type ImageMap = std::cell::RefCell<HashMap<u64, ModuleHandoffBytes>>;
type MetaMap = std::cell::RefCell<HashMap<u64, (u64, String, Vec<(i32, i32)>)>>;

/// Immutable bytes backing a clone worker's CUDA module handoff.
///
/// Owned inputs use one reference-counted allocation. Linux clone workers map
/// the daemon's read-only handoff descriptor instead, and each module is a
/// cheap range into that mapping. Keeping the mapping alive here is required:
/// modules are deliberately loaded lazily, after worker startup.
#[derive(Clone)]
pub struct ModuleHandoffBytes {
    storage: std::sync::Arc<ModuleHandoffStorage>,
    start: usize,
    len: usize,
}

enum ModuleHandoffStorage {
    Owned(Box<[u8]>),
    #[cfg(target_os = "linux")]
    Mapped(ReadOnlyModuleMapping),
}

#[cfg(target_os = "linux")]
struct ReadOnlyModuleMapping {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping is immutable (`PROT_READ`) and remains valid until the
// last Arc-backed ModuleHandoffBytes is dropped. Sharing read-only slices across
// worker serving threads cannot introduce aliasing writes.
#[cfg(target_os = "linux")]
unsafe impl Send for ReadOnlyModuleMapping {}
// SAFETY: see the Send justification above; no API exposes a mutable pointer.
#[cfg(target_os = "linux")]
unsafe impl Sync for ReadOnlyModuleMapping {}

#[cfg(target_os = "linux")]
impl Drop for ReadOnlyModuleMapping {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` are exactly the successful mmap result and
        // are unmapped once, when the final Arc owner is released.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

impl ModuleHandoffBytes {
    pub fn from_owned(bytes: Vec<u8>) -> Self {
        let bytes = bytes.into_boxed_slice();
        let len = bytes.len();
        Self {
            storage: std::sync::Arc::new(ModuleHandoffStorage::Owned(bytes)),
            start: 0,
            len,
        }
    }

    /// Map an immutable regular file read-only. The file descriptor may be
    /// closed after this returns; the mapping owns the kernel reference.
    ///
    /// # Safety
    ///
    /// The file must not be truncated or modified for the lifetime of this
    /// value or any slices cloned from it.
    #[cfg(target_os = "linux")]
    pub unsafe fn map_read_only(file: &std::fs::File, len: usize) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;

        let metadata = file.metadata()?;
        if !metadata.file_type().is_file()
            || len == 0
            || len > isize::MAX as usize
            || metadata.len() < len as u64
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CUDA module handoff mapping has invalid size",
            ));
        }
        // SAFETY: the descriptor is a validated regular file at least `len`
        // bytes long. The mapping is read-only/private and checked for failure.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        let Some(ptr) = std::ptr::NonNull::new(ptr.cast::<u8>()) else {
            // SAFETY: mmap reported success, so release its exact result before
            // rejecting an address that cannot back a NonNull slice.
            unsafe { libc::munmap(ptr, len) };
            return Err(std::io::Error::other(
                "CUDA module handoff mmap returned null",
            ));
        };
        Ok(Self {
            storage: std::sync::Arc::new(ModuleHandoffStorage::Mapped(ReadOnlyModuleMapping {
                ptr,
                len,
            })),
            start: 0,
            len,
        })
    }

    /// Return a cheap, bounds-checked view into the same immutable storage.
    pub fn slice(&self, start: usize, len: usize) -> Option<Self> {
        let end = start.checked_add(len)?;
        if end > self.len {
            return None;
        }
        Some(Self {
            storage: self.storage.clone(),
            start: self.start.checked_add(start)?,
            len,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        #[cfg(target_os = "linux")]
        let all: &[u8] = match self.storage.as_ref() {
            ModuleHandoffStorage::Owned(bytes) => bytes,
            ModuleHandoffStorage::Mapped(mapping) => {
                // SAFETY: the mapping remains live through `self.storage`, is
                // immutable, and its length was validated before construction.
                unsafe { std::slice::from_raw_parts(mapping.ptr.as_ptr(), mapping.len) }
            }
        };
        #[cfg(not(target_os = "linux"))]
        let all: &[u8] = {
            let ModuleHandoffStorage::Owned(bytes) = self.storage.as_ref();
            bytes
        };
        &all[self.start..self.start + self.len]
    }
}

impl AsRef<[u8]> for ModuleHandoffBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
thread_local! {
    static FUNC_TRANS: HandleMap = std::cell::RefCell::new(HashMap::new());
    static MOD_TRANS: HandleMap = std::cell::RefCell::new(HashMap::new());
    static STREAM_TRANS: HandleMap = std::cell::RefCell::new(HashMap::new());
    static EVENT_TRANS: HandleMap = std::cell::RefCell::new(HashMap::new());
    // Lazy sources: golden module handle → image; golden fn handle → (module, name).
    static MOD_IMAGES: ImageMap = std::cell::RefCell::new(HashMap::new());
    static FUNC_META: MetaMap = std::cell::RefCell::new(HashMap::new());
    // M3b: guest virtual graph/exec handle → THIS worker's rebuilt graph/exec,
    // with its kind. A clone forked at a graph-capture point inherits the
    // guest's virtual handles; the golden's reals are context-scoped, so
    // `raw_graph` remaps them to the worker's rebuilt reals here.
    static GRAPH_TRANS: std::cell::RefCell<HashMap<u64, (GraphKind, u64)>> =
        std::cell::RefCell::new(HashMap::new());
}

/// M2: golden VMM physical handle → THIS worker's handle backing the same VA.
/// `None` = not a clone worker (raw passthrough). The clone frees inherited
/// chunks by their GOLDEN handle values; passing one raw into cuMemRelease in
/// the worker's context SEGFAULTS the driver (SEGV_MAPERR inside cuMemRelease).
/// Process-global: the worker holds each of these allocations once, and a
/// release consumes its entry for every channel. This was a thread_local
/// copied into each attached channel, so a clone with two channels could
/// release (or map after releasing) the same worker handle once per channel.
static VMM_TRANS: std::sync::Mutex<Option<HashMap<u64, u64>>> = std::sync::Mutex::new(None);

/// Install a clone worker's golden→worker VMM physical-handle map (M2), once,
/// for every channel the process serves. Until installed, MemMap/MemRelease
/// pass handles through raw (daemon/golden path).
pub fn set_vmm_trans(map: HashMap<u64, u64>) {
    // Live like a handle this worker created, until a channel releases it.
    for &handle in map.values() {
        worker_handle_register(&WORKER_VMM_HANDLES, handle, 0);
    }
    *VMM_TRANS.lock().unwrap() = Some(map);
}

/// Address ranges whose reconstructed physical allocation is shared with the
/// frozen golden. Clone resume can replay the golden allocator's original
/// `cuMemSetAccess(...READWRITE)` calls after reconstruction; those replays
/// must not silently undo the read-only mapping installed by the worker.
static WORKER_SHARED_VMM_RANGES: std::sync::Mutex<Vec<(u64, u64)>> =
    std::sync::Mutex::new(Vec::new());

pub fn set_worker_shared_vmm_ranges(ranges: Vec<(u64, u64)>) {
    *WORKER_SHARED_VMM_RANGES.lock().unwrap() = ranges;
}

fn vmm_access_partitions(va: u64, size: u64, shared: &[(u64, u64)]) -> Vec<(u64, u64, bool)> {
    let Some(end) = va.checked_add(size) else {
        return vec![(va, size, false)];
    };
    let mut intersections: Vec<(u64, u64)> = shared
        .iter()
        .filter_map(|&(base, len)| {
            let shared_end = base.checked_add(len)?;
            let start = va.max(base);
            let stop = end.min(shared_end);
            (start < stop).then_some((start, stop))
        })
        .collect();
    intersections.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, stop) in intersections {
        if let Some(last) = merged.last_mut().filter(|last| start <= last.1) {
            last.1 = last.1.max(stop);
        } else {
            merged.push((start, stop));
        }
    }
    let mut result = Vec::new();
    let mut cursor = va;
    for (start, stop) in merged {
        if cursor < start {
            result.push((cursor, start - cursor, false));
        }
        result.push((start, stop - start, true));
        cursor = stop;
    }
    if cursor < end {
        result.push((cursor, end - cursor, false));
    }
    result
}

fn forget_worker_shared_vmm_range(va: u64, size: u64) {
    let Some(end) = va.checked_add(size) else {
        return;
    };
    let mut ranges = WORKER_SHARED_VMM_RANGES.lock().unwrap();
    let mut retained = Vec::with_capacity(ranges.len() + 1);
    for &(base, len) in ranges.iter() {
        let Some(shared_end) = base.checked_add(len) else {
            continue;
        };
        if shared_end <= va || base >= end {
            retained.push((base, len));
            continue;
        }
        if base < va {
            retained.push((base, va - base));
        }
        if shared_end > end {
            retained.push((end, shared_end - end));
        }
    }
    *ranges = retained;
}

/// Worker-mode: private copies of the golden's non-VMM (`cudaMalloc`)
/// allocations, made during reconstruction — `(golden_dptr, size, copy)`.
/// Process-global and NON-draining: every serving thread's isolate session
/// adopts the same translations at clone resume. This was a drained
/// thread_local, which made clone survival a scheduling lottery — a channel
/// served on any thread other than the one that staged the copies (or after
/// the spawn pre-warm's scratch session drained them) resumed with ZERO
/// translations, and its first kernel launch dereferenced untranslated golden
/// addresses (the intermittent one-dead-clone-per-fork bug: "unknown error"
/// or a worker SIGSEGV). No session takes ownership of the copies — they must
/// outlive every channel and are reclaimed when the worker process exits.
static WORKER_ALLOC_TRANS: std::sync::Mutex<Vec<(u64, u64, u64)>> =
    std::sync::Mutex::new(Vec::new());

pub fn set_worker_alloc_trans(v: Vec<(u64, u64, u64)>) {
    *WORKER_ALLOC_TRANS.lock().unwrap() = v;
}

/// Non-draining copy of the worker's staged alloc translations; used both to
/// seed late-attached channels and by every isolate session at clone resume.
pub fn worker_alloc_trans_snapshot() -> Vec<(u64, u64, u64)> {
    WORKER_ALLOC_TRANS.lock().unwrap().clone()
}

fn alloc_trans_is_identity(trans: &[(u64, u64, u64)], dptr: u64) -> bool {
    trans
        .iter()
        .any(|&(golden, _, worker)| golden == dptr && worker == dptr)
}

fn worker_identity_alloc(dptr: u64) -> bool {
    alloc_trans_is_identity(&WORKER_ALLOC_TRANS.lock().unwrap(), dptr)
}

/// M3b: rebuild the golden's captured graphs in THIS worker's context and map
/// each `(graph_vh, exec_vh)` to the rebuilt reals, so the clone's inherited
/// `GraphLaunch` resolves. Kernel-node graphs only; a rebuild/instantiate
/// failure is logged and skipped (that graph's launch then fails loud). Returns
/// the number rebuilt. Call AFTER `set_handle_trans` (needs module reload) and
/// AFTER memory reconstruction (kernel-arg pointers reference golden VAs).
pub fn rebuild_clone_graphs(b: &mut dyn Backend, graphs: Vec<(u64, u64, GraphSer)>) -> usize {
    let mut n = 0;
    for (graph_vh, exec_vh, ser) in graphs {
        // Resolve each golden CUfunction to this worker's reloaded function.
        let mut funcs: HashMap<u64, u64> = HashMap::new();
        for node in &ser.nodes {
            if let std::collections::hash_map::Entry::Vacant(e) = funcs.entry(node.func) {
                let w = xlat_func(b, node.func);
                e.insert(w);
            }
        }
        // A func that resolved to 0 (reload failed) or back to its golden handle
        // (not in FUNC_META — e.g. cuBLAS kernels bound via the CUDA-12 library
        // API, which we don't track) is a FOREIGN-context handle. Passing it to
        // cuGraphAddKernelNode makes the driver dereference it -> SIGSEGV, which
        // crash-loops the worker. Skip the whole graph instead: the clone's
        // GraphLaunch then fails loud rather than taking down the process.
        let unresolved = funcs.iter().filter(|(g, w)| **w == 0 || *g == *w).count();
        if unresolved > 0 {
            eprintln!(
                "[graph-rebuild] skipping graph vh={graph_vh:#x}: {unresolved}/{} kernel funcs \
                 unresolved (not in FUNC_META); leaving inherited exec in place",
                funcs.len()
            );
            continue;
        }
        match b.graph_rebuild(&ser, &funcs) {
            Ok(wgraph) => match b.graph_instantiate(wgraph) {
                Ok(wexec) => {
                    GRAPH_TRANS.with(|m| {
                        let mut m = m.borrow_mut();
                        m.insert(graph_vh, (GraphKind::Graph, wgraph));
                        m.insert(exec_vh, (GraphKind::Exec, wexec));
                    });
                    n += 1;
                }
                Err(e) => eprintln!("[graph-rebuild] instantiate failed: e={e}"),
            },
            Err(e) => eprintln!("[graph-rebuild] rebuild failed: e={e}"),
        }
    }
    n
}

/// Install a clone worker's golden→worker handle reconstruction. Modules are
/// reloaded / functions re-resolved LAZILY from `mod_images` / `func_meta` at
/// first use; streams/events are already-recreated golden→worker maps (eager,
/// few). Clears any prior worker's caches.
/// One staged golden function: `(golden handle, golden module, name, attribute
/// replays)` — see [`module_handoff_snapshot`].
pub type FuncMeta = (u64, u64, String, Vec<(i32, i32)>);

pub fn set_handle_trans(
    mod_images: Vec<(u64, Vec<u8>)>,
    func_meta: Vec<FuncMeta>,
    streams: Vec<(u64, u64)>,
    events: Vec<(u64, u64)>,
) {
    set_shared_handle_trans(
        mod_images
            .into_iter()
            .map(|(handle, image)| (handle, ModuleHandoffBytes::from_owned(image)))
            .collect(),
        func_meta,
        streams,
        events,
    );
}

/// Install handle reconstruction without copying module images. Each image may
/// be a range of one shared read-only handoff mapping.
pub fn set_shared_handle_trans(
    mod_images: Vec<(u64, ModuleHandoffBytes)>,
    func_meta: Vec<FuncMeta>,
    streams: Vec<(u64, u64)>,
    events: Vec<(u64, u64)>,
) {
    fn put_h(cell: &'static std::thread::LocalKey<HandleMap>, v: Vec<(u64, u64)>) {
        cell.with(|m| {
            let mut m = m.borrow_mut();
            m.clear();
            m.extend(v);
        });
    }
    MOD_TRANS.with(|m| m.borrow_mut().clear());
    FUNC_TRANS.with(|m| m.borrow_mut().clear());
    // Lazy source state is immutable for the worker lifetime and can be tens
    // of megabytes. Keep one process-global copy instead of duplicating every
    // module image and function record into this thread as well; all serving
    // threads already fall back to these maps before resolving a handle.
    MOD_IMAGES.with(|m| m.borrow_mut().clear());
    FUNC_META.with(|m| m.borrow_mut().clear());
    *MOD_IMAGES_GLOBAL.lock().unwrap() = Some(mod_images.into_iter().collect());
    *FUNC_META_GLOBAL.lock().unwrap() = Some(
        func_meta
            .into_iter()
            .map(|(f, gm, n, a)| (f, (gm, n, a)))
            .collect(),
    );
    *STREAM_TRANS_GLOBAL.lock().unwrap() = Some(streams.iter().copied().collect());
    *EVENT_TRANS_GLOBAL.lock().unwrap() = Some(events.iter().copied().collect());
    put_h(&STREAM_TRANS, streams);
    put_h(&EVENT_TRANS, events);
}

fn staged_module_handles() -> Vec<u64> {
    let local: Vec<u64> = MOD_IMAGES.with(|m| m.borrow().keys().copied().collect());
    if !local.is_empty() {
        return local;
    }
    MOD_IMAGES_GLOBAL
        .lock()
        .unwrap()
        .as_ref()
        .map(|images| images.keys().copied().collect())
        .unwrap_or_default()
}

/// Lazily reload the golden module `golden` in THIS worker's context (once),
/// caching golden→worker. Identity for a non-clone / unknown handle.
fn xlat_mod(b: &mut dyn Backend, golden: u64) -> u64 {
    if let Some(w) = MOD_TRANS.with(|m| m.borrow().get(&golden).copied()) {
        return w;
    }
    // Process-global registry: a module some OTHER thread already reloaded
    // (pre-warm on the resume thread, or a sibling channel's lazy load) is
    // reused, not loaded again — CUmodule handles are context-wide; only the
    // mapping was thread-local, which silently duplicated every module per
    // serve thread that touched it.
    if let Some(w) = MOD_TRANS_GLOBAL
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&golden).copied())
    {
        MOD_TRANS.with(|m| {
            m.borrow_mut().insert(golden, w);
        });
        return w;
    }
    let image = MOD_IMAGES
        .with(|m| m.borrow().get(&golden).cloned())
        .or_else(|| {
            // Unseeded thread: fall back to the process-global copy rather
            // than returning the golden handle (foreign-handle deref hazard).
            MOD_IMAGES_GLOBAL
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|m| m.get(&golden).cloned())
        });
    let Some(image) = image else {
        return golden;
    };
    // Binary images (ELF cubin / fatbin) must reload BYTE-IDENTICAL to what the
    // golden loaded — appending anything diverges from the proven-loadable bytes
    // (sm90 fatbins failed 209 with a spurious trailing byte). Only PTX, which
    // cuModuleLoadData reads as a C string, needs a trailing NUL.
    let bytes = image.as_slice();
    let is_elf = bytes.starts_with(&[0x7f, b'E', b'L', b'F']);
    let is_fatbin = bytes.len() >= 4
        && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == 0xba55ed50;
    let nul_terminated;
    let load_bytes = if !is_elf && !is_fatbin && bytes.last() != Some(&0) {
        nul_terminated = {
            let mut copy = Vec::with_capacity(bytes.len() + 1);
            copy.extend_from_slice(bytes);
            copy.push(0);
            copy
        };
        nul_terminated.as_slice()
    } else {
        bytes
    };
    match b.module_load_data(load_bytes) {
        Ok(w) => {
            MOD_TRANS.with(|m| {
                m.borrow_mut().insert(golden, w);
            });
            MOD_TRANS_GLOBAL
                .lock()
                .unwrap()
                .get_or_insert_with(HashMap::new)
                .insert(golden, w);
            worker_module_register(w, b.ctx_get_current());
            w
        }
        Err(e) => {
            static RELOAD_FAILS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let n = RELOAD_FAILS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n < 8 {
                let head: Vec<String> = load_bytes
                    .iter()
                    .take(12)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                eprintln!(
                    "[M3a-lazy] module reload failed: e={e} len={} elf={is_elf} fatbin={is_fatbin} head={}",
                    load_bytes.len(),
                    head.join("")
                );
                if std::env::var_os("SMOLVM_CUDA_DUMP_FAILMOD").is_some() {
                    let p = format!("/tmp/smolvm/failmod-{golden:x}.bin");
                    let _ = std::fs::write(&p, load_bytes);
                    // Context health right after the failed load: a poisoned
                    // (sticky-fault) context errors on sync/alloc too; a healthy
                    // one pins the failure on cuModuleLoadData itself.
                    let sync = b.ctx_synchronize().err();
                    let alloc = match b.mem_alloc(1 << 20) {
                        Ok(d) => {
                            let _ = b.mem_free(d);
                            None
                        }
                        Err(e) => Some(e),
                    };
                    eprintln!(
                        "[M3a-lazy] dumped {p}; post-fail probes: sync_err={sync:?} alloc_err={alloc:?}"
                    );
                }
            } else if n == 8 {
                eprintln!("[M3a-lazy] module reload failing repeatedly (e={e}); further reports suppressed");
            }
            // NULL, not the golden handle: the driver rejects a NULL module with
            // a clean error, but DEREFERENCES a foreign-context handle (SIGSEGV
            // in cuModuleGetFunction — seen when a sticky fault poisoned reloads).
            0
        }
    }
}

/// Lazily re-resolve the golden function `golden` (loading its module first if
/// needed), caching golden→worker. Identity for a non-clone / unknown handle.
fn xlat_func(b: &mut dyn Backend, golden: u64) -> u64 {
    if let Some(w) = FUNC_TRANS.with(|m| m.borrow().get(&golden).copied()) {
        return w;
    }
    let meta = FUNC_META
        .with(|m| m.borrow().get(&golden).cloned())
        .or_else(|| {
            // Unseeded thread: process-global fallback (see MOD_IMAGES_GLOBAL) —
            // returning the golden handle here launched foreign functions
            // ("invalid argument") on channels served by unseeded threads.
            FUNC_META_GLOBAL
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|m| m.get(&golden).cloned())
        });
    let Some((gm, name, attrs)) = meta else {
        return golden;
    };
    let wm = xlat_mod(b, gm);
    if !module_is_live(wm) {
        return 0; // reload failed or module unloaded; a NULL function errors cleanly
    }
    match b.module_get_function(wm, &name) {
        Ok(w) => {
            // Re-apply the golden's per-function attributes in THIS context —
            // without FlashAttention's MaxDynamicSharedMemorySize opt-in, its
            // decode kernels launch with >48KB smem and fail "invalid argument".
            for &(a, v) in &attrs {
                if let Err(e) = b.func_set_attribute(w, a, v) {
                    eprintln!("[M3a-lazy] func attr replay failed: name={name} attr={a} e={e}");
                }
            }
            FUNC_TRANS.with(|m| {
                m.borrow_mut().insert(golden, w);
            });
            w
        }
        Err(e) => {
            eprintln!("[M3a-lazy] function re-resolve failed: name={name} e={e}");
            // NULL, not the golden handle (see xlat_mod): fail with a clean
            // driver error rather than a foreign-handle dereference.
            0
        }
    }
}
// Per-connection host ring directory for file-backed rings, advertised by
// the per-VM proxy at connect (SMVRDIR1 preamble) and installed by the
// serving thread before entering `serve`. Thread-local: one serve thread per
// connection.
thread_local! {
    static RING_DIR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

thread_local! {
    static RING_OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Install (or clear) the file-ring host directory for THIS serve thread.
pub fn ring_dir_set(dir: Option<String>) {
    RING_DIR.with(|r| *r.borrow_mut() = dir);
}

/// Install (or clear) the only user whose ring files THIS serve thread opens:
/// the connection's peer, when a root daemon serves an unprivileged VMM. The
/// ring directory and the names in it come from that VMM, so a ring file it
/// does not own (one it named through a link or a directory it does not
/// control) is never opened read-write by root.
pub fn ring_owner_set(owner: Option<u32>) {
    RING_OWNER.with(|r| r.set(owner));
}

#[cfg(unix)]
fn ring_dir_get() -> Option<String> {
    RING_DIR.with(|r| r.borrow().clone())
}

#[cfg(unix)]
pub(crate) fn open_ring_file(fname: &[u8], minimum_len: usize) -> Result<std::fs::File, i32> {
    use std::os::unix::fs::OpenOptionsExt;

    let Some(dir) = ring_dir_get() else {
        return Err(CUDA_ERROR_NOT_SUPPORTED);
    };
    let name = std::str::from_utf8(fname).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let path = std::path::Path::new(&dir).join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        // A guest controls this private directory. Never follow a final
        // symlink into an unrelated host path, even if the name passed the
        // traversal check above.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
    let metadata = file.metadata().map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
    if !metadata.file_type().is_file() || metadata.len() < minimum_len as u64 {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    if !ring_file_owner_allowed(&metadata, RING_OWNER.with(|r| r.get())) {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    Ok(file)
}

/// Whether an opened ring file may be used by a thread whose ring files must
/// belong to `owner` (when set).
#[cfg(unix)]
fn ring_file_owner_allowed(metadata: &std::fs::Metadata, owner: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    owner.is_none_or(|owner| metadata.uid() == owner)
}

fn xlat_stream(h: u64) -> u64 {
    // Thread-local first (P3b replay overrides are deliberately per-thread),
    // then the process-global map for channels served on unseeded threads.
    if let Some(w) = STREAM_TRANS.with(|m| m.borrow().get(&h).copied()) {
        return w;
    }
    STREAM_TRANS_GLOBAL
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&h).copied())
        .unwrap_or(h)
}
/// P3b: temporarily redirect a golden stream to a private replay stream.
/// Returns the previous mapping so the caller can restore it.
fn stream_trans_override(golden: u64, private: u64) -> Option<u64> {
    STREAM_TRANS.with(|m| m.borrow_mut().insert(golden, private))
}
fn stream_trans_restore(golden: u64, prev: Option<u64>) {
    STREAM_TRANS.with(|m| {
        let mut b = m.borrow_mut();
        match prev {
            Some(p) => {
                b.insert(golden, p);
            }
            None => {
                b.remove(&golden);
            }
        }
    });
}
fn xlat_event(h: u64) -> u64 {
    if let Some(w) = EVENT_TRANS.with(|m| m.borrow().get(&h).copied()) {
        return w;
    }
    EVENT_TRANS_GLOBAL
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&h).copied())
        .unwrap_or(h)
}

/// Path 3: record this H2D's coverage (+ content CRC) into every golden VMM
/// chunk it overlaps (see `GoldenLayout.maps`). No-op unless Path 3 is
/// tracking a golden layout.
fn mark_loaded_vmm(layout: &LayoutCell, dptr: u64, nbytes: u64, data: Option<&[u8]>) {
    mark_loaded_vmm_with(layout, dptr, nbytes, |s, e| {
        data.map_or(0, |d| fnv64(&d[s as usize..e as usize]))
    })
}

/// [`mark_loaded_vmm`] for sources the dispatch loop cannot slice directly.
///
/// `crc_of(start, end)` hashes the payload subrange `[start, end)` — offsets
/// relative to the H2D's first byte — and returns 0 when the bytes are
/// unreachable. The zero-copy paths (shared region / guest RAM) never put the
/// payload on the socket, but the daemon still READS it to run the DMA, so it
/// can hash it there. Without this, every zero-copy-uploaded chunk records
/// crc 0, fails share verification, and gets privately copied into each clone —
/// silently defeating fork weight sharing (and `SMOLVM_CUDA_ZEROCOPY` is on by
/// default, so that was every weight chunk of every golden).
fn mark_loaded_vmm_with(
    layout: &LayoutCell,
    dptr: u64,
    nbytes: u64,
    mut crc_of: impl FnMut(u64, u64) -> u64,
) {
    let end = dptr.saturating_add(nbytes);
    let mut g = layout.lock().unwrap();
    for (&base, c) in g.maps.iter_mut() {
        let (abs_s, abs_e) = (dptr.max(base), end.min(base + c.size));
        if abs_s >= abs_e {
            continue;
        }
        // CRC the PER-CHUNK SLICE of the payload: one H2D spans many chunks,
        // and each chunk must record the hash of its own bytes (crc 0 =
        // unverifiable → never shared).
        let crc = crc_of(abs_s - dptr, abs_e - dptr);
        let (s, e) = (abs_s - base, abs_e - base);
        // An overlapping re-upload invalidates the prior segment's CRC for its
        // surviving bytes, so overlapped segments are dropped whole
        // (conservative: lost coverage → the chunk stays private).
        c.segs.retain(|&(a, b, _)| b <= s || a >= e);
        c.segs.push((s, e, crc));
        c.segs.sort_unstable();
        c.verified = None;
    }
}

/// FNV-1a 64-bit content hash (0 remapped to 1 — segment CRC 0 means
/// "unverifiable", reserved for uploads whose bytes dispatch can't see).
/// Process-wide module-image cache key: content hash + length + first/last
/// bytes (the extra fields guard fnv collisions — a wrong module would be a
/// silent catastrophe).
#[derive(PartialEq, Eq, Hash, Clone)]
struct ModuleCacheKey {
    fnv: u64,
    len: u64,
    head: [u8; 8],
    tail: [u8; 8],
}

fn module_cache() -> &'static std::sync::Mutex<HashMap<ModuleCacheKey, std::sync::Arc<[u8]>>> {
    static C: std::sync::OnceLock<std::sync::Mutex<HashMap<ModuleCacheKey, std::sync::Arc<[u8]>>>> =
        std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn module_cache_budget() -> u64 {
    static B: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *B.get_or_init(|| {
        std::env::var("SMOLVM_CUDA_MODCACHE_MB")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2048u64)
            * 1024
            * 1024
    })
}

fn module_cache_put(image: std::sync::Arc<[u8]>) {
    if image.len() < 64 {
        return;
    }
    let mut c = module_cache().lock().unwrap();
    let used: u64 = c.values().map(|v| v.len() as u64).sum();
    if used + image.len() as u64 > module_cache_budget() {
        return; // over budget: first-come wins; the big early fatbins matter most
    }
    let key = ModuleCacheKey {
        fnv: fnv64(&image),
        len: image.len() as u64,
        head: image[..8].try_into().unwrap(),
        tail: image[image.len() - 8..].try_into().unwrap(),
    };
    c.entry(key).or_insert(image);
}

fn module_cache_get(key: &ModuleCacheKey) -> Option<std::sync::Arc<[u8]>> {
    module_cache().lock().unwrap().get(key).cloned()
}

#[cfg(target_os = "linux")]
fn create_module_image_store() -> std::io::Result<ModuleImageStore> {
    use std::os::unix::fs::OpenOptionsExt;

    static NEXT_STORE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let directory = std::env::temp_dir().join("smolvm");
    std::fs::create_dir_all(&directory)?;
    for _ in 0..16 {
        let sequence = NEXT_STORE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = directory.join(format!(
            "cuda-module-images-{}-{sequence:016x}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                if let Err(error) = std::fs::remove_file(&path) {
                    drop(file);
                    let _ = std::fs::remove_file(path);
                    return Err(error);
                }
                return Ok(ModuleImageStore {
                    writable: file,
                    bytes: 0,
                    ranges: HashMap::new(),
                    images: HashMap::new(),
                    budget: module_cache_budget(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique CUDA module image store",
    ))
}

#[cfg(target_os = "linux")]
fn retain_module_image(layout: &mut GoldenLayout, handle: u64, image: &[u8]) {
    if layout.module_image_store_failed {
        return;
    }
    if layout.module_image_store.is_none() {
        match create_module_image_store() {
            Ok(store) => layout.module_image_store = Some(store),
            Err(error) => {
                layout.module_image_store_failed = true;
                eprintln!("[cuda-module-store] disabled after create failure: {error}");
                return;
            }
        }
    }
    let store = layout.module_image_store.as_mut().unwrap();
    let length = image.len() as u64;
    // The same bytes are loaded repeatedly (a reload by hash costs the guest
    // 50 bytes, a re-upload its length): point the new handle at the copy the
    // store already holds instead of appending it again.
    let key = (fnv64(image), length);
    if let Some(&offset) = store.images.get(&key) {
        if module_image_store_holds(&store.writable, offset, image) {
            store.ranges.insert(handle, (offset, length));
            return;
        }
    }
    let offset = store.bytes;
    let budget = store.budget;
    if offset.saturating_add(length) > budget {
        layout.module_image_store = None;
        layout.module_image_store_failed = true;
        eprintln!(
            "[cuda-module-store] disabled: {length} more bytes would exceed its {budget} byte budget"
        );
        return;
    }
    if let Err(error) = store.writable.write_all(image) {
        layout.module_image_store = None;
        layout.module_image_store_failed = true;
        eprintln!("[cuda-module-store] disabled after append failure: {error}");
        return;
    }
    store.ranges.insert(handle, (offset, length));
    store.images.insert(key, offset);
    store.bytes = store.bytes.saturating_add(length);
}

/// Remember the value the golden set for `attrib` on `function`, for a clone
/// worker to replay on its re-resolved function. An attribute holds one value,
/// so a repeated set replaces the earlier one instead of appending: the record
/// stays bounded by functions × attributes however often a guest sets them.
fn record_func_attr(layout: &mut GoldenLayout, function: u64, attrib: i32, value: i32) {
    let attrs = layout.func_attrs.entry(function).or_default();
    match attrs.iter_mut().find(|(recorded, _)| *recorded == attrib) {
        Some(slot) => slot.1 = value,
        None => attrs.push((attrib, value)),
    }
}

/// Whether the store already holds exactly `image` at `offset`. The
/// `(fnv64, length)` index is only a hint: a clone must never be handed
/// different bytes than the golden loaded.
#[cfg(target_os = "linux")]
fn module_image_store_holds(file: &std::fs::File, offset: u64, image: &[u8]) -> bool {
    use std::os::unix::fs::FileExt as _;

    let mut held = vec![0; image.len().clamp(1, 1 << 20)];
    let mut at = offset;
    for chunk in image.chunks(held.len()) {
        let held = &mut held[..chunk.len()];
        if file.read_exact_at(held, at).is_err() || *held != *chunk {
            return false;
        }
        at += chunk.len() as u64;
    }
    true
}

/// Path 3: drop an unloaded module from the handoff layout — its image, its
/// store range and the functions resolved in it — so clones are not handed a
/// dead module and the layout does not keep every image ever loaded.
fn forget_module(layout: &mut GoldenLayout, module: u64) {
    if layout.modules.remove(&module).is_none() {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Some(store) = layout.module_image_store.as_mut() {
        store.ranges.remove(&module);
    }
    let func_attrs = &mut layout.func_attrs;
    layout.functions.retain(|function, (owner, _)| {
        let keep = *owner != module;
        if !keep {
            func_attrs.remove(function);
        }
        keep
    });
    layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
}

/// Mark the allocation containing `dptr` as loaded (H2D-written → read-only
/// weight). Called on every host-to-device copy on the golden.
fn mark_loaded(table: &AllocTable, dptr: u64) {
    let mut t = table.lock().unwrap();
    if let Some(v) = t.get_mut(&dptr) {
        v.1 = true;
        return;
    }
    for (&base, v) in t.iter_mut() {
        if dptr >= base && dptr < base + v.0 {
            v.1 = true;
            return;
        }
    }
}

/// Copy-on-write a shared (inherited read-only) buffer that this clone is about
/// to WRITE, so the write hits a private copy instead of the parent's buffer.
/// Moves it from `shared_ranges` into `dptr_trans`. No-op if `dptr` isn't shared.
fn cow_one(sess: &mut Session, b: &mut dyn Backend, dptr: u64) {
    let Some(i) = sess
        .shared_ranges
        .iter()
        .position(|&(base, size)| dptr >= base && dptr < base + size)
    else {
        return;
    };
    let (base, size) = sess.shared_ranges.swap_remove(i);
    if let Ok(cdptr) = b.mem_alloc(size) {
        let _ = b.memcpy_dtod(cdptr, base, size);
        sess.dptr_trans.push((base, size, cdptr));
        sort_trans(&mut sess.dptr_trans); // xlat binary-searches by base
        own_allocation(sess, cdptr, size);
        sess.alloc_table
            .lock()
            .unwrap()
            .insert(cdptr, (size, false));
        gpu::set_lib_trans(&sess.dptr_trans); // keep the cuBLAS/cuDNN map current
    }
}

/// COW any shared buffer this request WRITES (host-to-device copies, memset,
/// device-to-device destination). Kernel outputs are undetectable, but the only
/// shared buffers are H2D-loaded weights, which kernels only read.
fn cow_written(sess: &mut Session, b: &mut dyn Backend, req: &Request) {
    if sess.shared_ranges.is_empty() {
        return;
    }
    match req {
        Request::MemcpyHtoD { dptr, .. }
        | Request::MemsetD8 { dptr, .. }
        | Request::MemsetD8Async { dptr, .. }
        | Request::MemcpyShmHtoD { dptr, .. }
        | Request::MemcpyGpaHtoD { dptr, .. } => cow_one(sess, b, *dptr),
        Request::MemcpyDtoD { dst, .. }
        | Request::MemcpyDtoDAsync { dst, .. }
        | Request::MemcpyPeerAsync { dst, .. } => cow_one(sess, b, *dst),
        _ => {}
    }
}

/// Address-preserving COW for shared VMM chunks in a clone worker. An
/// expandable-segment chunk can be reused for mutable training data after the
/// snapshot, so its first explicit write must replace the shared mapping with
/// private physical memory at the same virtual address.
fn cow_worker_vmm_range(
    sess: &Session,
    b: &mut dyn Backend,
    dptr: u64,
    bytes: u64,
) -> CuResult<()> {
    if bytes == 0 {
        return Ok(());
    }
    let write_end = dptr.saturating_add(bytes);
    let mut ranges = WORKER_SHARED_VMM_RANGES.lock().unwrap();
    let device = if sess.device_pinned {
        sess.device_base
    } else {
        0
    };
    while let Some(index) = ranges.iter().position(|&(base, size)| {
        let end = base.saturating_add(size);
        dptr < end && base < write_end
    }) {
        let (base, size) = ranges[index];
        let private = b.mem_create(size, device)?;
        let snapshot = match b.memcpy_dtoh(base, size, 0) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let _ = b.mem_release(private);
                return Err(error);
            }
        };
        if let Err(error) = b.ctx_synchronize() {
            let _ = b.mem_release(private);
            return Err(error);
        }
        if let Err(error) = b.mem_unmap(base, size) {
            let _ = b.mem_release(private);
            return Err(error);
        }
        if let Err(error) = b.mem_map(base, size, 0, private) {
            let _ = b.mem_release(private);
            return Err(error);
        }
        if let Err(error) = b.mem_set_access(base, size, device) {
            let _ = b.mem_release(private);
            return Err(error);
        }
        // The mapping retains the allocation. The old imported handle remains
        // in VMM_TRANS so the guest can release its inherited handle normally.
        let _ = b.mem_release(private);
        b.memcpy_htod(base, &snapshot, 0)?;
        b.ctx_synchronize()?;
        ranges.swap_remove(index);
    }
    Ok(())
}

fn cow_worker_vmm_written(sess: &Session, b: &mut dyn Backend, req: &Request) -> CuResult<()> {
    let written = match req {
        Request::MemcpyHtoD { dptr, data, .. } => Some((*dptr, data.len() as u64)),
        Request::MemsetD8 { dptr, bytes, .. } | Request::MemsetD8Async { dptr, bytes, .. } => {
            Some((*dptr, *bytes))
        }
        Request::MemcpyShmHtoD { dptr, size, .. } => Some((*dptr, *size)),
        Request::MemcpyGpaHtoD { dptr, segments, .. } => {
            let bytes = segments
                .iter()
                .fold(0_u64, |total, (_, len)| total.saturating_add(*len));
            Some((*dptr, bytes))
        }
        Request::MemcpyDtoD { dst, bytes, .. }
        | Request::MemcpyDtoDAsync { dst, bytes, .. }
        | Request::MemcpyPeerAsync { dst, bytes, .. } => Some((*dst, *bytes)),
        _ => None,
    };
    match written {
        Some((dptr, bytes)) => cow_worker_vmm_range(sess, b, dptr, bytes),
        None => Ok(()),
    }
}

/// Rewrite a guest device pointer through the clone's private-copy ranges. A
/// pointer inside an inherited allocation `[base, base+size)` maps to the same
/// offset in the clone's copy; everything else (fresh post-fork allocations,
/// non-isolating sessions) passes through untouched.
/// Translate one inherited device pointer through the (base-sorted) table.
/// Binary search: this runs per 8-byte window of every kernel-param blob on
/// the serve thread — a linear scan here was O(windows x table) per launch,
/// a tax only clones paid (goldens have an empty table).
fn xlat(trans: &[(u64, u64, u64)], p: u64) -> u64 {
    if p == 0 || trans.is_empty() {
        return p;
    }
    let i = trans.partition_point(|&(base, _, _)| base <= p);
    if i > 0 {
        let (base, size, copy) = trans[i - 1];
        if p < base + size {
            return copy + (p - base);
        }
    }
    p
}

/// Keep `dptr_trans` base-sorted (see [`xlat`]). Call after any append.
fn sort_trans(trans: &mut [(u64, u64, u64)]) {
    trans.sort_unstable_by_key(|t| t.0);
}

/// Rewrite every inherited device pointer in a memory-op request to the clone's
/// private copy. No-op when `trans` is empty (the common, non-isolating path).
fn translate_dptrs(trans: &[(u64, u64, u64)], req: Request) -> Request {
    if trans.is_empty() {
        return req;
    }
    match req {
        Request::MemcpyHtoD { dptr, stream, data } => Request::MemcpyHtoD {
            dptr: xlat(trans, dptr),
            stream,
            data,
        },
        Request::MemcpyDtoH {
            dptr,
            bytes,
            stream,
        } => Request::MemcpyDtoH {
            dptr: xlat(trans, dptr),
            bytes,
            stream,
        },
        Request::MemcpyDtoD { dst, src, bytes } => Request::MemcpyDtoD {
            dst: xlat(trans, dst),
            src: xlat(trans, src),
            bytes,
        },
        Request::MemcpyDtoDAsync {
            dst,
            src,
            bytes,
            stream,
        } => Request::MemcpyDtoDAsync {
            dst: xlat(trans, dst),
            src: xlat(trans, src),
            bytes,
            stream,
        },
        Request::MemcpyPeerAsync {
            dst,
            dst_device,
            src,
            src_device,
            bytes,
            stream,
        } => Request::MemcpyPeerAsync {
            dst: xlat(trans, dst),
            dst_device,
            src: xlat(trans, src),
            src_device,
            bytes,
            stream,
        },
        Request::IpcGetMemHandle { dptr } => Request::IpcGetMemHandle {
            dptr: xlat(trans, dptr),
        },
        Request::MemsetD8 { dptr, value, bytes } => Request::MemsetD8 {
            dptr: xlat(trans, dptr),
            value,
            bytes,
        },
        Request::MemsetD8Async {
            dptr,
            value,
            bytes,
            stream,
        } => Request::MemsetD8Async {
            dptr: xlat(trans, dptr),
            value,
            bytes,
            stream,
        },
        Request::MemcpyShmHtoD {
            dptr,
            offset,
            size,
            stream,
        } => Request::MemcpyShmHtoD {
            dptr: xlat(trans, dptr),
            offset,
            size,
            stream,
        },
        Request::MemcpyShmDtoH {
            offset,
            dptr,
            size,
            stream,
        } => Request::MemcpyShmDtoH {
            offset,
            dptr: xlat(trans, dptr),
            size,
            stream,
        },
        Request::MemcpyGpaHtoD {
            dptr,
            segments,
            stream,
        } => Request::MemcpyGpaHtoD {
            dptr: xlat(trans, dptr),
            segments,
            stream,
        },
        Request::MemcpyGpaDtoH {
            dptr,
            segments,
            stream,
        } => Request::MemcpyGpaDtoH {
            dptr: xlat(trans, dptr),
            segments,
            stream,
        },
        Request::MemFree { dptr } => Request::MemFree {
            dptr: xlat(trans, dptr),
        },
        Request::MemFreeAsync { dptr, stream } => Request::MemFreeAsync {
            dptr: xlat(trans, dptr),
            stream,
        },
        Request::LaunchKernel {
            function,
            grid,
            block,
            shared_bytes,
            stream,
            mut params,
        } => {
            // A kernel's pointer arguments are device addresses embedded in the
            // per-arg byte buffers. CUDA doesn't tell us which args are pointers,
            // so scan each arg's 8-byte-aligned windows and remap any value that
            // lands inside an inherited allocation. Each arg is its own buffer, so
            // a standalone pointer arg is a clean 8-byte read; non-pointer scalars
            // essentially never fall inside a live device-address range.
            for p in params.iter_mut() {
                let mut off = 0;
                while off + 8 <= p.len() {
                    let v = u64::from_le_bytes(p[off..off + 8].try_into().unwrap());
                    let t = xlat(trans, v);
                    if t != v {
                        p[off..off + 8].copy_from_slice(&t.to_le_bytes());
                    }
                    off += 8;
                }
            }
            Request::LaunchKernel {
                function,
                grid,
                block,
                shared_bytes,
                stream,
                params,
            }
        }
        Request::LaunchKernelPacked {
            function,
            grid,
            block,
            shared_bytes,
            stream,
            mut args,
        } => {
            // Packed launch buffers preserve compiler-selected padding. CUDA
            // provides no pointer metadata, so apply the same conservative
            // live-range translation used for individual argument blobs.
            let mut off = 0;
            while off + 8 <= args.len() {
                let value = u64::from_le_bytes(args[off..off + 8].try_into().unwrap());
                let translated = xlat(trans, value);
                if translated != value {
                    args[off..off + 8].copy_from_slice(&translated.to_le_bytes());
                }
                off += 8;
            }
            Request::LaunchKernelPacked {
                function,
                grid,
                block,
                shared_bytes,
                stream,
                args,
            }
        }
        Request::CublasSgemm {
            handle,
            transa,
            transb,
            m,
            n,
            k,
            alpha_bits,
            a,
            lda,
            b,
            ldb,
            beta_bits,
            c,
            ldc,
        } => Request::CublasSgemm {
            handle,
            transa,
            transb,
            m,
            n,
            k,
            alpha_bits,
            a: xlat(trans, a),
            lda,
            b: xlat(trans, b),
            ldb,
            beta_bits,
            c: xlat(trans, c),
            ldc,
        },
        Request::PublishTensorBundle {
            manifest,
            mut tensors,
        } => {
            for (dptr, _) in &mut tensors {
                *dptr = xlat(trans, *dptr);
            }
            Request::PublishTensorBundle { manifest, tensors }
        }
        // LibCall (cuBLAS/cuDNN) device-pointer args are translated TYPED in the
        // generated dispatch via `gpu::dptr_resolve` (a byte-scan of the packed,
        // mixed-width arg buffer would mis-align and corrupt scalars), driven by
        // the thread-local map that `dispatch` keeps in sync — see `set_lib_trans`.
        other => other,
    }
}

/// Oplog helper: for LibCall payloads, decode "(lib,func)" for attribution.
fn libcall_tag(p: &[u8]) -> String {
    if p.first() == Some(&0xA0) && p.len() >= 4 {
        let lib = p[1];
        let func = u16::from_le_bytes([p[2], p[3]]);
        format!(" lib={lib} func={func}")
    } else {
        String::new()
    }
}

/// Host-assigned capacity policy for one CUDA-RPC connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServeOptions {
    /// Exact logical device-memory limit. Takes precedence over pool sizing.
    pub vram_limit_bytes: Option<u64>,
    /// Number of runnable fork clones expected from this golden.
    pub fork_pool_size: Option<u32>,
    /// Whether this connection belongs to a fork clone.
    pub fork_clone: bool,
}

impl ServeOptions {
    /// Read the process-local policy used by an in-process server or clone
    /// worker. Shared daemons receive the same values in a proxy preamble.
    pub fn from_env() -> Self {
        let vram_limit_bytes = std::env::var("SMOLVM_CUDA_VRAM_LIMIT_BYTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| {
                std::env::var("SMOLVM_CUDA_VRAM_LIMIT_MB")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|mb| mb.saturating_mul(1024 * 1024))
            })
            .filter(|&v| v > 0);
        let fork_pool_size = std::env::var("SMOLVM_CUDA_FORK_POOL_SIZE")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v > 0);
        let fork_clone = std::env::var_os("SMOLVM_CUDA_CLONE_LAYOUT").is_some();
        Self {
            vram_limit_bytes,
            fork_pool_size,
            fork_clone,
        }
    }
}

/// Serve one CUDA-RPC connection to completion (until the peer closes). Each
/// request is dispatched to `backend`; returns on clean EOF.
pub fn serve<S: Read + Write>(stream: S, backend: &mut dyn Backend) -> std::io::Result<()> {
    serve_with_options(stream, backend, ServeOptions::from_env())
}

/// Serve one connection with a policy supplied by the per-VM host proxy.
pub fn serve_with_options<S: Read + Write>(
    stream: S,
    backend: &mut dyn Backend,
    options: ServeOptions,
) -> std::io::Result<()> {
    begin_connection();
    let mut sess = Session {
        vram_limit_bytes: options.vram_limit_bytes,
        fork_pool_size: options.fork_pool_size,
        fork_clone: options.fork_clone,
        ..Session::default()
    };
    // A panic while serving ends the connection like any other failure, and
    // must not unwind past the reclaim below: the session's device memory and
    // context retains would stay with this process, which outlives the
    // connection. The session and backend are only used to free what the
    // session recorded, and the panic resumes once that is done.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serve_inner(stream, backend, &mut sess)
    }));
    // The connection is over (guest exit, crash, or transport error): free
    // everything it still owns so a dead client can't hold GPU memory.
    reclaim_session(&mut sess, backend);
    let r = match r {
        Ok(r) => r,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    // Module staging and NCCL initialization transiently allocate large host
    // buffers on short-lived serving threads. glibc otherwise keeps those
    // freed arenas resident indefinitely; repeated process groups grew daemon
    // RSS even though every CUDA allocation and handle was reclaimed. Trimming
    // at connection teardown returns completely free pages without touching
    // the live process-wide module cache.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
    r
}

/// Execute one fire-and-forget request unless an earlier request in the same
/// deferred batch already failed. Continuing after a failed handle create can
/// feed its never-created virtual handle into a dependent driver call before
/// the next fence reports the sticky error; libcuda may dereference such an
/// opaque handle instead of returning a second clean error.
fn dispatch_quiet(
    sess: &mut Session,
    backend: &mut dyn Backend,
    req: Request,
    quiet_sticky: &mut i32,
) -> (i32, Response) {
    if *quiet_sticky != 0 {
        return (*quiet_sticky, Response::Ok);
    }
    let result = dispatch(sess, backend, req);
    if result.0 != 0 {
        *quiet_sticky = result.0;
    }
    result
}

fn serve_inner<S: Read + Write>(
    mut stream: S,
    backend: &mut dyn Backend,
    sess: &mut Session,
) -> std::io::Result<()> {
    // First failure among quiet (fire-and-forget) requests since the last
    // fence. Quiet requests get no response at all — the client collects
    // failures with one Fence round-trip instead of reading N per-op replies,
    // which on vsock cost a guest wake-up each.
    let mut quiet_sticky: i32 = 0;
    while let Some(payload) = read_msg(&mut stream)? {
        match payload.first() {
            // Quiet wrapper: execute the inner request, reply with nothing.
            Some(&crate::proto::QUIET_PREFIX) => {
                let req = decode_request(&payload[1..])?;
                if std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                    eprintln!(
                        "[op~] p{} 0x{:02x} len={}{}",
                        std::process::id(),
                        payload[1],
                        payload.len(),
                        libcall_tag(&payload[1..])
                    );
                }
                let (status, _) = dispatch_quiet(sess, backend, req, &mut quiet_sticky);
                if status != 0 && std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                    eprintln!("[op~!] status={status}");
                }
            }
            // Fence: report (and clear) the sticky quiet failure.
            Some(&crate::proto::FENCE_OP) if payload.len() == 1 => {
                ROUNDTRIP_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let rtt = rtt_us();
                if rtt > 0 {
                    std::thread::sleep(std::time::Duration::from_micros(rtt));
                }
                let st = std::mem::take(&mut quiet_sticky);
                write_msg(&mut stream, &encode_response(st, &Response::Ok))?;
            }
            _ => {
                let req = decode_request(&payload)?;
                if std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                    eprintln!(
                        "[op] p{} 0x{:02x} len={}{}",
                        std::process::id(),
                        payload[0],
                        payload.len(),
                        libcall_tag(&payload)
                    );
                }
                // Transport upgrade: switch this connection to shared-memory
                // rings and never return to socket framing (the socket then
                // carries only doorbell bytes).
                if let Request::RingSetup {
                    page_size,
                    req_pages,
                    resp_pages,
                    bounce_pages,
                } = req
                {
                    match HostRings::map(backend, page_size, &req_pages, &resp_pages, &bounce_pages)
                    {
                        Ok(rings) => {
                            write_msg(&mut stream, &encode_response(0, &Response::Ok))?;
                            return serve_rings(stream, backend, sess, quiet_sticky, rings);
                            // (session reclaimed by `serve` on return)
                        }
                        Err(code) => {
                            write_msg(&mut stream, &encode_response(code, &Response::Ok))?;
                            continue;
                        }
                    }
                }
                // File-backed rings (DAX clone transport): the rings live in a
                // file inside the host dir the per-VM proxy advertised; guest
                // and host mmap the same page-cache pages (coherent), which is
                // how a COW clone gets ring speed without guest-RAM visibility.
                if let Request::RingSetupFile {
                    page_size,
                    req_n,
                    resp_n,
                    bounce_n,
                    fname,
                } = req
                {
                    #[cfg(unix)]
                    let mapped = HostRings::map_file(page_size, req_n, resp_n, bounce_n, &fname);
                    #[cfg(not(unix))]
                    let mapped: Result<HostRings, i32> = {
                        let _ = (page_size, req_n, resp_n, bounce_n, &fname);
                        Err(801)
                    };
                    match mapped {
                        Ok(rings) => {
                            write_msg(&mut stream, &encode_response(0, &Response::Ok))?;
                            eprintln!(
                                "[ring-file] file rings active ({req_n}/{resp_n}/{bounce_n} pages)"
                            );
                            return serve_rings(stream, backend, sess, quiet_sticky, rings);
                        }
                        Err(code) => {
                            eprintln!("[ring-file] setup rejected code={code}");
                            write_msg(&mut stream, &encode_response(code, &Response::Ok))?;
                            continue;
                        }
                    }
                }
                ROUNDTRIP_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let rtt = rtt_us();
                if rtt > 0 {
                    std::thread::sleep(std::time::Duration::from_micros(rtt));
                }
                let (status, resp) = dispatch(sess, backend, req);
                if status != 0 && std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some() {
                    eprintln!("[op!] status={status}");
                }
                let out = encode_response(status, &resp);
                write_msg(&mut stream, &out)?;
            }
        }
    }
    Ok(())
}

/// Host mappings of the guest's rings + bounce buffer.
struct HostRings {
    req: crate::ring::Ring,
    resp: crate::ring::Ring,
    /// Bounce pages (host VAs) for responses too large for an inline record.
    bounce: Vec<*mut u8>,
    page_size: usize,
    /// Owns an mmap created for file-backed rings. GPA-backed rings point into
    /// guest RAM and therefore carry no mapping here.
    file_mapping: Option<RingFileMapping>,
}

#[cfg(unix)]
struct RingFileMapping {
    base: *mut libc::c_void,
    len: usize,
    /// Registry entry the SIGBUS handler consults (see `GuestFileMap`).
    entry: &'static GuestFileMap,
}

#[cfg(not(unix))]
struct RingFileMapping;

#[cfg(not(unix))]
impl RingFileMapping {
    fn lost(&self) -> bool {
        false
    }
}

#[cfg(unix)]
impl RingFileMapping {
    fn lost(&self) -> bool {
        self.entry.lost()
    }
}

#[cfg(unix)]
impl Drop for RingFileMapping {
    fn drop(&mut self) {
        // Forget the range BEFORE unmapping it: once the VA is free another
        // mapping can land there, and a fault in that one must not be taken
        // for ours.
        self.entry.release();
        // SAFETY: base/len are the exact successful mmap result retained by
        // HostRings, and this owner is constructed only once for that mapping.
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

/// The largest ring page a guest may declare (a 2 MiB huge page), and the
/// most pages each ring may have: ring capacity and sizes are computed from
/// these, so a guest's values must stay where that arithmetic is exact.
const MAX_RING_PAGE: usize = 2 * 1024 * 1024;
const MAX_RING_PAGES: usize = 1024;
const MAX_BOUNCE_PAGES: usize = 4096;

/// Whether a guest's ring layout is one the host will map.
fn ring_layout_ok(page_size: usize, req_n: usize, resp_n: usize, bounce_n: usize) -> bool {
    (crate::ring::HEADER_SIZE + crate::ring::RECORD_SIZE..=MAX_RING_PAGE).contains(&page_size)
        && (1..=MAX_RING_PAGES).contains(&req_n)
        && (1..=MAX_RING_PAGES).contains(&resp_n)
        && bounce_n <= MAX_BOUNCE_PAGES
}

/// A host mapping of a file the guest can resize.
///
/// Ring files (and the host-file registrations in `gpu.rs`) are regular
/// tmpfs files in a directory the guest writes to, mapped MAP_SHARED by the
/// host. The length is checked at open, but a tmpfs file cannot be sealed and
/// nothing stops the guest from truncating it afterwards: every host access to
/// a page past the new end of file then raises SIGBUS in the serving process —
/// the shared daemon, which serves every machine, or the VMM when serving
/// in-process. Since the shrink cannot be prevented, the fault is made
/// survivable the way libwayland-server survives a client truncating a wl_shm
/// pool: each such mapping is registered here, and a SIGBUS whose address
/// falls inside one is answered by mapping anonymous zero pages over it and
/// marking it lost. The faulting access retries against private memory, and
/// the serve loop ends that one connection with an error.
///
/// Nodes are never freed (a released one is reused by the next mapping), so
/// the handler can walk the list without locking.
#[cfg(unix)]
pub(crate) struct GuestFileMap {
    /// Mapping base; 0 while the node is free, `CLAIMED` while being filled.
    base: std::sync::atomic::AtomicUsize,
    len: std::sync::atomic::AtomicUsize,
    lost: std::sync::atomic::AtomicBool,
    next: std::sync::atomic::AtomicPtr<GuestFileMap>,
}

#[cfg(unix)]
static GUEST_FILE_MAPS: std::sync::atomic::AtomicPtr<GuestFileMap> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

#[cfg(unix)]
impl GuestFileMap {
    const CLAIMED: usize = usize::MAX;

    /// Register `[base, base + len)` as guest-resizable; installs the SIGBUS
    /// handler the first time. Call right after a successful mmap.
    pub(crate) fn register(base: usize, len: usize) -> &'static GuestFileMap {
        use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

        install_sigbus_handler();
        let mut p = GUEST_FILE_MAPS.load(Ordering::Acquire);
        // SAFETY: nodes are leaked Boxes, so every published pointer stays
        // valid for the process lifetime.
        while let Some(node) = unsafe { p.as_ref() } {
            if node
                .base
                .compare_exchange(0, Self::CLAIMED, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                node.len.store(len, Ordering::Relaxed);
                node.lost.store(false, Ordering::Relaxed);
                node.base.store(base, Ordering::Release);
                return node;
            }
            p = node.next.load(Ordering::Acquire);
        }
        let node: &'static GuestFileMap = Box::leak(Box::new(GuestFileMap {
            base: AtomicUsize::new(base),
            len: AtomicUsize::new(len),
            lost: AtomicBool::new(false),
            next: AtomicPtr::new(std::ptr::null_mut()),
        }));
        let mut head = GUEST_FILE_MAPS.load(Ordering::Relaxed);
        loop {
            node.next.store(head, Ordering::Relaxed);
            match GUEST_FILE_MAPS.compare_exchange_weak(
                head,
                node as *const GuestFileMap as *mut GuestFileMap,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => return node,
                Err(current) => head = current,
            }
        }
    }

    /// Did the guest shrink the file under this mapping? Once true, the
    /// mapping is anonymous zero memory and no longer shared with the guest.
    fn lost(&self) -> bool {
        self.lost.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Forget the mapping. Must precede the munmap of its range.
    fn release(&self) {
        self.base.store(0, std::sync::atomic::Ordering::Release);
    }

    /// `release` for an owner that kept only the base (gpu.rs host files).
    pub(crate) fn release_at(base: usize) {
        if let Some(node) = Self::find(base) {
            node.release();
        }
    }

    /// The registered mapping containing `addr`, if any. Async-signal-safe:
    /// atomics only, no allocation, no locks.
    fn find(addr: usize) -> Option<&'static GuestFileMap> {
        use std::sync::atomic::Ordering;

        let mut p = GUEST_FILE_MAPS.load(Ordering::Acquire);
        // SAFETY: see `register`.
        while let Some(node) = unsafe { p.as_ref() } {
            let base = node.base.load(Ordering::Acquire);
            if base != 0 && base != Self::CLAIMED {
                let len = node.len.load(Ordering::Relaxed);
                if addr >= base && addr - base < len {
                    return Some(node);
                }
            }
            p = node.next.load(Ordering::Acquire);
        }
        None
    }
}

/// The SIGBUS disposition that was in place before `on_sigbus`, chained to
/// for faults outside a registered mapping (the daemon's crash handler, or
/// the runtime's stack-overflow handler).
#[cfg(unix)]
static PREVIOUS_SIGBUS: std::sync::OnceLock<libc::sigaction> = std::sync::OnceLock::new();

#[cfg(unix)]
fn install_sigbus_handler() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        // SAFETY: reads the current disposition, then installs a handler
        // that touches atomics and calls mmap/sigaction only.
        unsafe {
            let mut prev: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGBUS, std::ptr::null(), &mut prev);
            let _ = PREVIOUS_SIGBUS.set(prev);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_sigbus as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
        }
    });
}

#[cfg(target_os = "linux")]
unsafe fn si_addr(info: &libc::siginfo_t) -> usize {
    info.si_addr() as usize
}

#[cfg(all(unix, not(target_os = "linux")))]
unsafe fn si_addr(info: &libc::siginfo_t) -> usize {
    info.si_addr as usize
}

/// SIGBUS inside a registered guest-file mapping: replace the mapping with
/// anonymous zero pages, mark it lost and return so the faulting instruction
/// retries. Anything else goes to the previous handler.
#[cfg(unix)]
unsafe extern "C" fn on_sigbus(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    use std::sync::atomic::Ordering;

    if let Some(map) = info
        .as_ref()
        .and_then(|info| GuestFileMap::find(si_addr(info)))
    {
        let base = map.base.load(Ordering::Relaxed) as *mut libc::c_void;
        let len = map.len.load(Ordering::Relaxed);
        let replaced = libc::mmap(
            base,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
        if replaced == base {
            map.lost.store(true, Ordering::Release);
            return;
        }
    }
    match PREVIOUS_SIGBUS.get().copied() {
        Some(prev) if prev.sa_flags & libc::SA_SIGINFO != 0 => {
            let handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                std::mem::transmute(prev.sa_sigaction);
            handler(sig, info, ctx);
        }
        Some(prev) if prev.sa_sigaction != libc::SIG_DFL && prev.sa_sigaction != libc::SIG_IGN => {
            let handler: extern "C" fn(libc::c_int) = std::mem::transmute(prev.sa_sigaction);
            handler(sig);
        }
        // Default action: restore it and return; the access re-faults and the
        // process dies exactly as it did before this handler existed.
        _ => {
            libc::signal(sig, libc::SIG_DFL);
        }
    }
}

impl HostRings {
    fn map(
        backend: &mut dyn Backend,
        page_size: u32,
        req_pages: &[u64],
        resp_pages: &[u64],
        bounce_pages: &[u64],
    ) -> Result<HostRings, i32> {
        let ps = page_size as usize;
        if !ring_layout_ok(ps, req_pages.len(), resp_pages.len(), bounce_pages.len()) {
            return Err(1); // CUDA_ERROR_INVALID_VALUE
        }
        let mut map_all = |gpas: &[u64]| -> Result<Vec<*mut u8>, i32> {
            gpas.iter()
                .map(|&gpa| {
                    backend
                        .gpa_to_hva(gpa, page_size as u64)
                        .map(|hva| hva as *mut u8)
                        .ok_or(CUDA_ERROR_NOT_SUPPORTED)
                })
                .collect()
        };
        let req = map_all(req_pages)?;
        let resp = map_all(resp_pages)?;
        let bounce = map_all(bounce_pages)?;
        // SAFETY: pages are backed by mapped guest RAM for the VM's lifetime.
        Ok(HostRings {
            req: unsafe { crate::ring::Ring::from_pages(req, ps) },
            resp: unsafe { crate::ring::Ring::from_pages(resp, ps) },
            bounce,
            page_size: ps,
            file_mapping: None,
        })
    }

    /// File-backed variant (DAX clone rings): mmap `fname` (a bare name inside
    /// the per-connection advertised ring dir) MAP_SHARED and slice it into
    /// req/resp/bounce page lists. The guest mmaps the SAME file through its
    /// dax mount, so both sides touch the same host page-cache pages.
    #[cfg(unix)]
    fn map_file(
        page_size: u32,
        req_n: u32,
        resp_n: u32,
        bounce_n: u32,
        fname: &[u8],
    ) -> Result<HostRings, i32> {
        let ps = page_size as usize;
        if !ring_layout_ok(ps, req_n as usize, resp_n as usize, bounce_n as usize) {
            return Err(1);
        }
        let total = (req_n + resp_n + bounce_n) as usize * ps;
        let f = open_ring_file(fname, total)?;
        // SAFETY: mapping a regular file we just validated, MAP_SHARED so the
        // guest's dax view and ours are the same physical pages.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                std::os::unix::io::AsRawFd::as_raw_fd(&f),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(1);
        }
        // The guest can still shrink the file: register the range so a SIGBUS
        // in it ends this connection instead of the process.
        let entry = GuestFileMap::register(base as usize, total);
        let pages = |start: usize, n: usize| -> Vec<*mut u8> {
            (0..n)
                .map(|i| (base as usize + (start + i) * ps) as *mut u8)
                .collect()
        };
        let req = pages(0, req_n as usize);
        let resp = pages(req_n as usize, resp_n as usize);
        let bounce = pages((req_n + resp_n) as usize, bounce_n as usize);
        // Keep one owner so the mapping is released as soon as the connection
        // exits. Without this, every short-lived clone leaked one mapping and
        // its tmpfs pages in the long-lived shared CUDA daemon.
        // SAFETY: pages remain backed by this owner for the connection lifetime.
        Ok(HostRings {
            req: unsafe { crate::ring::Ring::from_pages(req, ps) },
            resp: unsafe { crate::ring::Ring::from_pages(resp, ps) },
            bounce,
            page_size: ps,
            file_mapping: Some(RingFileMapping {
                base,
                len: total,
                entry,
            }),
        })
    }

    /// File-backed rings only: the guest shrank the ring file and the pages
    /// now hold private zero memory, so nothing read from or written to them
    /// reaches the guest any more.
    fn lost(&self) -> bool {
        self.file_mapping
            .as_ref()
            .is_some_and(RingFileMapping::lost)
    }

    /// Copy an oversized response into the bounce buffer. Returns false when
    /// it doesn't fit (protocol error surfaced to the guest as a status).
    fn write_bounce(&self, bytes: &[u8]) -> bool {
        if bytes.len() > self.bounce.len() * self.page_size {
            return false;
        }
        for (i, chunk) in bytes.chunks(self.page_size).enumerate() {
            // SAFETY: chunk fits within bounce page i (checked above).
            unsafe {
                std::ptr::copy_nonoverlapping(chunk.as_ptr(), self.bounce[i], chunk.len());
            }
        }
        true
    }
}

/// Consecutive times the request ring may claim a record it never publishes
/// (the guest moved the head, not the slot) before the wait sleeps on the
/// doorbell anyway. A real producer finishes publishing within one spin round.
const STALLED_PARKS: u32 = 64;

/// The guest's next request record: spin briefly, then park and sleep on its
/// doorbell. The ring header is guest memory, so a guest can make it claim a
/// record forever; past [`STALLED_PARKS`] such claims the wait sleeps on the
/// doorbell with the parked flag left set, so a real publish still kicks and a
/// guest that has gone is noticed. `None` when the guest closed the socket. An
/// error when the ring's memory is `lost` (see [`HostRings::lost`]): nothing
/// the guest publishes can arrive there any more.
fn next_request<S: Read>(
    ring: &crate::ring::Ring,
    lost: impl Fn() -> bool,
    stream: &mut S,
) -> std::io::Result<Option<(Vec<u8>, u32)>> {
    let mut stalled = 0u32;
    loop {
        for _ in 0..20_000 {
            if let Some(rec) = ring.try_pop() {
                return Ok(Some(rec));
            }
            std::hint::spin_loop();
        }
        if ring.park() {
            stalled += 1;
            if stalled < STALLED_PARKS {
                continue;
            }
            ring.park_regardless();
        }
        if lost() {
            return Err(ring_file_lost());
        }
        stalled = 0;
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(e),
        }
        ring.unpark();
    }
}

/// Why a connection ends whose ring file the guest shrank.
fn ring_file_lost() -> std::io::Error {
    eprintln!("[ring-file] guest shrank the ring file; closing the connection");
    std::io::Error::other("ring: file rings lost (guest shrank the ring file)")
}

/// How long a response waits for the guest to make room for it.
const RESPONSE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Wait until `attempt` succeeds, for what the guest does to the rings without
/// a doorbell while a response is sent: draining the completion ring, posting
/// the continue record of a chunked one. Polls briefly hot, then backs off to
/// short sleeps, and gives up after [`RESPONSE_DEADLINE`] rather than holding
/// a thread for a guest that stopped or went away.
fn wait_on_guest<T>(mut attempt: impl FnMut() -> std::io::Result<Option<T>>) -> std::io::Result<T> {
    for _ in 0..20_000 {
        if let Some(done) = attempt()? {
            return Ok(done);
        }
        std::hint::spin_loop();
    }
    let started = std::time::Instant::now();
    let mut nap = std::time::Duration::from_micros(10);
    loop {
        if let Some(done) = attempt()? {
            return Ok(done);
        }
        if started.elapsed() >= RESPONSE_DEADLINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "ring: the guest stopped taking a response",
            ));
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(std::time::Duration::from_millis(1));
    }
}

/// Ring-mode serve loop: requests pop from the guest's request ring,
/// responses push to the completion ring; the socket carries doorbells only.
fn serve_rings<S: Read + Write>(
    mut stream: S,
    backend: &mut dyn Backend,
    sess: &mut Session,
    mut quiet_sticky: i32,
    rings: HostRings,
) -> std::io::Result<()> {
    use crate::ring::LEN_INDIRECT;
    let oplog = std::env::var_os("SMOLVM_CUDA_HOST_OPLOG").is_some();
    // Phase profiler (SMOLVM_CUDA_HOST_PROF=1): where the serve thread's wall
    // time goes — idle (waiting on the guest), frame decode, dispatch (the
    // CUDA call), respond. Dumped every 8192 ops so the per-learner gap can
    // be attributed to guest-bound vs host-bound vs GPU-bound time.
    struct Prof {
        on: bool,
        idle: u128,
        decode: u128,
        exec: u128,
        resp: u128,
        ops: u64,
        op_counts: [u64; 256],
        op_exec_us: [u128; 256],
    }
    impl Prof {
        fn note(&mut self, op: u8) {
            if self.on {
                self.op_counts[op as usize] += 1;
            }
        }

        fn note_exec(&mut self, op: u8, elapsed_us: u128) {
            if self.on {
                self.op_exec_us[op as usize] += elapsed_us;
            }
        }

        fn dump_maybe(&mut self) {
            if self.on && self.ops.is_multiple_of(8192) && self.ops > 0 {
                eprintln!(
                    "[serve-prof] ops={} idle={}ms decode={}ms exec={}ms respond={}ms",
                    self.ops,
                    self.idle / 1000,
                    self.decode / 1000,
                    self.exec / 1000,
                    self.resp / 1000
                );
                let mut top: Vec<(u8, u64)> = self
                    .op_counts
                    .iter()
                    .enumerate()
                    .filter_map(|(op, &count)| (count > 0).then_some((op as u8, count)))
                    .collect();
                top.sort_unstable_by_key(|&(_, count)| std::cmp::Reverse(count));
                let summary = top
                    .into_iter()
                    .take(12)
                    .map(|(op, count)| match crate::proto::Op::from_u8(op) {
                        Some(name) => format!("{name:?}={count}"),
                        None => format!("0x{op:02x}={count}"),
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                eprintln!("[serve-prof-ops] {summary}");
                let mut by_time: Vec<(u8, u128)> = self
                    .op_exec_us
                    .iter()
                    .enumerate()
                    .filter_map(|(op, &elapsed)| (elapsed > 0).then_some((op as u8, elapsed)))
                    .collect();
                by_time.sort_unstable_by_key(|&(_, elapsed)| std::cmp::Reverse(elapsed));
                let summary = by_time
                    .into_iter()
                    .take(12)
                    .map(|(op, elapsed)| {
                        let count = self.op_counts[op as usize].max(1);
                        let name = crate::proto::Op::from_u8(op)
                            .map_or_else(|| format!("0x{op:02x}"), |name| format!("{name:?}"));
                        format!(
                            "{name}={}ms/{:.1}us",
                            elapsed / 1000,
                            elapsed as f64 / count as f64
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                eprintln!("[serve-prof-exec] {summary}");
            }
        }
    }
    let mut prof = Prof {
        on: std::env::var_os("SMOLVM_CUDA_HOST_PROF").is_some(),
        idle: 0,
        decode: 0,
        exec: 0,
        resp: 0,
        ops: 0,
        op_counts: [0; 256],
        op_exec_us: [0; 256],
    };
    // Reassembly buffer for oversized frames arriving as bounce chunks.
    let mut pending: Vec<u8> = Vec::new();
    // The size the frame being chunked in declared with its first chunk.
    let mut pending_total = 0usize;
    // Push one response. Oversized ones chunk through the bounce pages: the
    // guest posts a continue record (16×0xFF, LEN_INDIRECT) on the request
    // ring after copying each non-final chunk out — unambiguous because a
    // blocked guest can't send anything else. Doorbell on park either way.
    fn respond<S: Read + Write>(
        rings: &HostRings,
        stream: &mut S,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let kick = |stream: &mut S| -> std::io::Result<()> {
            if rings_take_parked(rings) {
                stream.write_all(&[1u8])?;
                stream.flush()?;
            }
            Ok(())
        };
        fn rings_take_parked(rings: &HostRings) -> bool {
            rings.resp.take_parked()
        }
        // A step that is still waiting ends when the ring file is lost.
        fn or_lost<T>(rings: &HostRings, step: Option<T>) -> std::io::Result<Option<T>> {
            if step.is_none() && rings.lost() {
                return Err(ring_file_lost());
            }
            Ok(step)
        }
        if bytes.len() <= crate::ring::INLINE_MAX {
            wait_on_guest(|| or_lost(rings, rings.resp.try_push(bytes, 0).then_some(())))?;
            return kick(stream);
        }
        let cap = rings.bounce.len() * rings.page_size;
        let total = bytes.len();
        let mut off = 0;
        while off < total {
            let chunk = (total - off).min(cap);
            if !rings.write_bounce(&bytes[off..off + chunk]) {
                return Err(std::io::Error::other("ring: bounce write failed"));
            }
            let mut hdr = [0u8; 16];
            hdr[..8].copy_from_slice(&(total as u64).to_le_bytes());
            hdr[8..].copy_from_slice(&(chunk as u64).to_le_bytes());
            wait_on_guest(|| {
                or_lost(rings, rings.resp.try_push(&hdr, LEN_INDIRECT).then_some(()))
            })?;
            kick(stream)?;
            off += chunk;
            if off < total {
                // Await the guest's continue record before refilling.
                let (p, f) = wait_on_guest(|| or_lost(rings, rings.req.try_pop()))?;
                if f & LEN_INDIRECT == 0 || p != [0xFF; 16] {
                    return Err(std::io::Error::other("ring: expected continue"));
                }
            }
        }
        Ok(())
    }
    loop {
        let t_idle = std::time::Instant::now();
        let (payload, flags) = match rings.req.try_pop() {
            Some(rec) => rec,
            // Adaptive wait: spin briefly, then park and block on a doorbell
            // byte from the guest.
            None => match next_request(&rings.req, || rings.lost(), &mut stream)? {
                Some(rec) => rec,
                None => return Ok(()), // guest closed
            },
        };
        if prof.on {
            prof.idle += t_idle.elapsed().as_micros();
        }
        let t_dec = std::time::Instant::now();
        // Oversized frame: chunks arrive through the bounce pages. Every
        // non-final chunk is acked (so the guest can refill the pages); the
        // final chunk completes the frame, which dispatches below and whose
        // own response closes the exchange.
        let frame: Vec<u8> = if flags & LEN_INDIRECT != 0 {
            if payload.len() < 16 {
                return Err(std::io::Error::other("ring: short chunk record"));
            }
            let total = u64::from_le_bytes(payload[..8].try_into().unwrap()) as usize;
            let chunk = u64::from_le_bytes(payload[8..16].try_into().unwrap()) as usize;
            // Bound what is copied, not only what is declared: the chunk must
            // fit the bounce pages and what is left of the frame, so `pending`
            // never grows past `total` (and thus MAX_MSG). The bounce area is
            // guest-sized, so it is no cap on its own.
            if total > crate::proto::MAX_MSG
                || chunk > rings.bounce.len() * rings.page_size
                || chunk > total.saturating_sub(pending.len())
            {
                return Err(std::io::Error::other("ring: oversized chunk"));
            }
            // Every chunk of a frame names the size the first one declared, and
            // together they may not run past it: the frame stays within
            // MAX_MSG however the guest splits it.
            if pending.is_empty() {
                pending_total = total;
            }
            if total != pending_total || pending.len() + chunk > total {
                return Err(std::io::Error::other("ring: chunk past its frame"));
            }
            let mut left = chunk;
            for &page in &rings.bounce {
                if left == 0 {
                    break;
                }
                let take = left.min(rings.page_size);
                // SAFETY: bounce pages are mapped guest RAM.
                unsafe {
                    pending.extend_from_slice(std::slice::from_raw_parts(page, take));
                }
                left -= take;
            }
            if pending.len() < total {
                // Ack the chunk so the guest may refill the bounce pages.
                respond(&rings, &mut stream, &encode_response(0, &Response::Ok))?;
                continue;
            }
            std::mem::take(&mut pending)
        } else {
            payload
        };
        match frame.first() {
            Some(&crate::proto::QUIET_PREFIX) => {
                let req = match decode_request(&frame[1..]) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!(
                            "[ring-dbg] malformed QUIET frame len={} head={:02x?}",
                            frame.len(),
                            &frame[..frame.len().min(12)]
                        );
                        return Err(e);
                    }
                };
                if oplog {
                    eprintln!(
                        "[op~] p{} 0x{:02x} len={}{}",
                        std::process::id(),
                        frame[1],
                        frame.len(),
                        libcall_tag(&frame[1..])
                    );
                }
                if prof.on {
                    prof.decode += t_dec.elapsed().as_micros();
                    prof.note(frame[1]);
                }
                let t_exec = std::time::Instant::now();
                let (status, _) = dispatch_quiet(sess, backend, req, &mut quiet_sticky);
                if prof.on {
                    let elapsed = t_exec.elapsed().as_micros();
                    prof.exec += elapsed;
                    prof.note_exec(frame[1], elapsed);
                    prof.ops += 1;
                    prof.dump_maybe();
                }
                if status != 0 && oplog {
                    eprintln!("[op~!] status={status}");
                }
            }
            Some(&crate::proto::FENCE_OP) if frame.len() == 1 => {
                let st = std::mem::take(&mut quiet_sticky);
                respond(&rings, &mut stream, &encode_response(st, &Response::Ok))?;
            }
            _ => {
                let req = match decode_request(&frame) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!(
                            "[ring-dbg] malformed frame len={} head={:02x?}",
                            frame.len(),
                            &frame[..frame.len().min(12)]
                        );
                        return Err(e);
                    }
                };
                if oplog {
                    eprintln!(
                        "[op] p{} 0x{:02x} len={}{}",
                        std::process::id(),
                        frame[0],
                        frame.len(),
                        libcall_tag(&frame)
                    );
                }
                if prof.on {
                    prof.decode += t_dec.elapsed().as_micros();
                    prof.note(frame[0]);
                }
                let t_exec = std::time::Instant::now();
                let (status, resp) = dispatch(sess, backend, req);
                if prof.on {
                    let elapsed = t_exec.elapsed().as_micros();
                    prof.exec += elapsed;
                    prof.note_exec(frame[0], elapsed);
                }
                if status != 0 && oplog {
                    eprintln!("[op!] status={status}");
                }
                let t_resp = std::time::Instant::now();
                respond(&rings, &mut stream, &encode_response(status, &resp))?;
                if prof.on {
                    prof.resp += t_resp.elapsed().as_micros();
                    prof.ops += 1;
                    prof.dump_maybe();
                }
            }
        }
    }
}

/// Legacy process-wide VRAM budget used when a connection has no host-assigned
/// policy. New proxy and in-process paths snapshot this value in `ServeOptions`.
fn env_vram_limit() -> u64 {
    std::env::var("SMOLVM_CUDA_VRAM_LIMIT_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|mb| mb * 1024 * 1024)
        .unwrap_or(u64::MAX)
}

const FORK_POOL_HEADROOM_PERCENT: u64 = 10;
const DEFAULT_FORK_DENSITY_SLOTS: u64 = 8;

fn pool_vram_limit(total: u64, fork_pool_size: u32, fork_clone: bool) -> u64 {
    let density_limit = total / DEFAULT_FORK_DENSITY_SLOTS;
    if !fork_clone {
        // The golden must first load the complete shareable base model. Its
        // resident allocation is frozen and shared rather than multiplied by
        // the number of workers, so dividing it by the pool size is incorrect.
        return density_limit;
    }
    let sessions = u64::from(fork_pool_size).saturating_add(1);
    let fair_share = total
        .saturating_mul(100 - FORK_POOL_HEADROOM_PERCENT)
        .checked_div(100)
        .unwrap_or(0)
        .checked_div(sessions)
        .unwrap_or(0);
    // A small initial pool must not let vLLM build a near-single-worker cache
    // and graph set that later becomes expensive or unreliable to reconstruct.
    // Preserve the validated density-oriented default while still shrinking
    // further when the requested pool itself needs a smaller fair share.
    fair_share.min(density_limit)
}

fn session_vram_limit(sess: &Session, physical_total: u64) -> u64 {
    sess.vram_limit_bytes
        .or_else(|| {
            sess.fork_pool_size
                .filter(|&n| n > 0)
                .map(|n| pool_vram_limit(physical_total, n, sess.fork_clone))
        })
        .unwrap_or_else(env_vram_limit)
}

fn allocation_vram_limit(sess: &Session, b: &mut dyn Backend) -> CuResult<u64> {
    if sess.vram_limit_bytes.is_some() || sess.fork_pool_size.is_none() {
        return Ok(session_vram_limit(sess, u64::MAX));
    }
    let device = if sess.device_pinned {
        sess.device_base
    } else {
        0
    };
    b.device_total_mem(device)
        .map(|total| session_vram_limit(sess, total))
}

fn session_vram_used(sess: &Session) -> u64 {
    sess.owned_dptrs.values().sum::<u64>() + sess.owned_vmm_handles.values().sum::<u64>()
}

fn virtual_memory_info(sess: &Session, free: u64, total: u64) -> (u64, u64) {
    let total = total.min(session_vram_limit(sess, total));
    let free = free.min(total.saturating_sub(session_vram_used(sess)));
    (free, total)
}

/// Debug op trace (`SMOLVM_CUDA_OPTRACE=<path>`): appends one line per traced
/// memory/launch op with pid + post-translation params + status, so a fork
/// investigation can see exactly which PROCESS executed which op on which
/// address. Off (None) unless the env var is set.
fn optrace_summary(req: &Request) -> Option<String> {
    static PATH: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| std::env::var_os("SMOLVM_CUDA_OPTRACE").map(Into::into))
        .as_ref()?;
    Some(match req {
        Request::MemAlloc { bytes } => format!("MemAlloc bytes={bytes:#x}"),
        Request::MemFree { dptr } => format!("MemFree dptr={dptr:#x}"),
        Request::MemcpyHtoD { dptr, data, .. } => {
            format!("HtoD dptr={dptr:#x} len={:#x}", data.len())
        }
        Request::MemcpyDtoH { dptr, bytes, .. } => format!("DtoH dptr={dptr:#x} len={bytes:#x}"),
        Request::MemcpyShmHtoD { dptr, size, .. } => {
            format!("ShmHtoD dptr={dptr:#x} len={size:#x}")
        }
        Request::MemcpyShmDtoH { dptr, size, .. } => {
            format!("ShmDtoH dptr={dptr:#x} len={size:#x}")
        }
        Request::MemcpyGpaHtoD { dptr, segments, .. } => {
            let len: u64 = segments.iter().map(|(_, l)| l).sum();
            format!("GpaHtoD dptr={dptr:#x} len={len:#x}")
        }
        Request::MemcpyGpaDtoH { dptr, segments, .. } => {
            let len: u64 = segments.iter().map(|(_, l)| l).sum();
            format!("GpaDtoH dptr={dptr:#x} len={len:#x}")
        }
        Request::MemcpyDtoD { dst, src, bytes } => {
            format!("DtoD dst={dst:#x} src={src:#x} len={bytes:#x}")
        }
        Request::MemcpyDtoDAsync {
            dst, src, bytes, ..
        } => format!("DtoDAsync dst={dst:#x} src={src:#x} len={bytes:#x}"),
        Request::MemsetD8 { dptr, value, bytes } => {
            format!("MemsetD8 dptr={dptr:#x} v={value} len={bytes:#x}")
        }
        Request::MemsetD8Async {
            dptr, value, bytes, ..
        } => format!("MemsetD8Async dptr={dptr:#x} v={value} len={bytes:#x}"),
        Request::LaunchKernel {
            function,
            grid,
            block,
            shared_bytes,
            params,
            ..
        } => {
            let args: Vec<String> = params
                .iter()
                .take(10)
                .map(|a| {
                    if a.len() >= 8 {
                        format!("{:#x}", u64::from_le_bytes(a[..8].try_into().unwrap()))
                    } else {
                        format!("<{}b>", a.len())
                    }
                })
                .collect();
            format!(
                "Launch fn={function:#x} grid={grid:?} block={block:?} smem={shared_bytes:#x} np={} args=[{}]",
                params.len(),
                args.join(" ")
            )
        }
        Request::LaunchKernelPacked {
            function,
            grid,
            block,
            shared_bytes,
            args,
            ..
        } => format!(
            "LaunchPacked fn={function:#x} grid={grid:?} block={block:?} smem={shared_bytes:#x} args={:#x}",
            args.len()
        ),
        Request::GraphLaunch { graph_exec, .. } => format!("GraphLaunch exec={graph_exec:#x}"),
        Request::LibCall { lib, func, args } => {
            format!("LibCall lib={lib} func={func} alen={}", args.len())
        }
        Request::MemAddressReserve { size, .. } => format!("VmmReserve size={size:#x}"),
        Request::MemCreate { size, .. } => format!("VmmCreate size={size:#x}"),
        Request::MemCreateVh {
            size, handle_vh, ..
        } => {
            format!("VmmCreateVh size={size:#x} vh={handle_vh:#x}")
        }
        Request::MemMap {
            va, size, handle, ..
        } => {
            format!("VmmMap va={va:#x} size={size:#x} h={handle:#x}")
        }
        Request::MemSetAccess { va, size, .. } => format!("VmmAccess va={va:#x} size={size:#x}"),
        Request::MemUnmap { va, size } => format!("VmmUnmap va={va:#x} size={size:#x}"),
        Request::MemRelease { handle } => format!("VmmRelease h={handle:#x}"),
        Request::ModuleLoadData { image } => {
            let n = image.len();
            let head: Vec<String> = image.iter().take(4).map(|b| format!("{b:02x}")).collect();
            format!("ModuleLoadData len={n:#x} head={}", head.join(""))
        }
        // Catch-all: op byte only (re-encoding is debug-run-only cost), so a
        // failing op outside the detailed set above still shows up.
        other => format!(
            "Op0x{:02x}",
            encode_request(other).first().copied().unwrap_or(0)
        ),
    })
}

fn op_ring() -> &'static std::sync::Mutex<std::collections::VecDeque<String>> {
    static R: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<String>>> =
        std::sync::OnceLock::new();
    R.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::with_capacity(80)))
}

fn op_ring_push(line: String) {
    if let Ok(mut r) = op_ring().try_lock() {
        if r.len() >= 64 {
            r.pop_front();
        }
        r.push_back(line);
    }
}

pub fn op_ring_dump() {
    if let Ok(r) = op_ring().try_lock() {
        eprintln!(
            "[op-ring] last {} ops before crash (oldest first):",
            r.len()
        );
        for (i, l) in r.iter().enumerate() {
            eprintln!("  [{i:02}] {l}");
        }
    }
}

fn optrace_write(line: &str, status: i32) {
    if std::env::var_os("SMOLVM_CUDA_OPTRACE").is_some() {
        op_ring_push(format!("{line} st={status}"));
    }
}

/// P3b: what one recorded op costs the host: its wire bytes plus the `Vec`
/// that owns them, so a flood of tiny ops is charged for what it really holds.
fn replay_op_bytes(op: &[u8]) -> usize {
    op.len() + std::mem::size_of::<Vec<u8>>()
}

/// P3b: park a finished capture's replay log under `graph_vh` until
/// GraphInstantiate pairs it with an exec. A layout retains at most
/// [`CAPTURE_REPLAY_MAX_BYTES`] of logs, parked and promoted together, or a
/// guest reaches with many small captures what one large capture may not
/// hold. Returns false, dropping the log, when it does not fit.
fn park_capture_oplog(layout: &mut GoldenLayout, graph_vh: u64, log: Vec<Vec<u8>>) -> bool {
    let retained: usize = layout
        .pending_oplogs
        .values()
        .chain(layout.graph_oplogs.iter().map(|(_, _, ops)| ops))
        .chain(std::iter::once(&log))
        .flatten()
        .map(|op| replay_op_bytes(op))
        .sum();
    if retained > CAPTURE_REPLAY_MAX_BYTES {
        return false;
    }
    layout.pending_oplogs.insert(graph_vh, log);
    layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
    true
}

/// P3b: which requests belong INSIDE a capture window and must be recorded for
/// clone re-capture. Work-issuing ops only — handle bookkeeping (create/destroy)
/// and queries stay out of the graph. `CublasSetStream` is included so a
/// replayed GEMM lands on the re-capture stream.
fn is_capturable(req: &Request) -> bool {
    matches!(
        req,
        Request::LaunchKernel { .. }
            | Request::LaunchKernelPacked { .. }
            | Request::LibCall { .. }
            | Request::MemsetD8Async { .. }
            | Request::MemcpyDtoDAsync { .. }
            | Request::EventRecord { .. }
            | Request::StreamWaitEvent { .. }
    )
}

fn auto_graph_capturable(req: &Request) -> bool {
    // Transparent segments deliberately stop at event records/waits. Those
    // are safe in an application-coordinated explicit capture, but silently
    // replaying a framework's synchronization events can violate NCCL/DDP's
    // cross-process ordering even when CUDA accepts the graph itself.
    matches!(
        req,
        Request::LaunchKernel { .. }
            | Request::LaunchKernelPacked { .. }
            | Request::LibCall { .. }
            | Request::MemsetD8Async { .. }
            | Request::MemcpyDtoDAsync { .. }
    )
}

fn auto_graph_trace(phase: &str, signature: &[u8], ops: usize, status: i32) {
    if std::env::var_os("SMOLVM_CUDA_AUTO_GRAPH_TRACE").is_some() {
        eprintln!(
            "[auto-graph] phase={phase} key={:#x} ops={ops} status={status}",
            fnv64(signature)
        );
    }
}

fn normalized_id(map: &mut HashMap<u64, u32>, value: u64) -> u32 {
    let next = map.len() as u32;
    *map.entry(value).or_insert(next)
}

/// Shape key for graph-update compatibility. Dynamic kernel arguments,
/// device pointers, scalar values, event handles, and concrete stream handles
/// are deliberately omitted or normalized; CUDA validates the final update.
fn auto_graph_signature(reqs: &[Request]) -> Vec<u8> {
    let mut signature = Vec::with_capacity(reqs.len() * 32);
    let mut streams = HashMap::new();
    let mut events = HashMap::new();
    for req in reqs {
        match req {
            Request::LaunchKernel {
                function,
                grid,
                block,
                shared_bytes,
                stream,
                params,
            } => {
                signature.push(1);
                signature.extend_from_slice(&function.to_le_bytes());
                for value in grid.iter().chain(block) {
                    signature.extend_from_slice(&value.to_le_bytes());
                }
                signature.extend_from_slice(&shared_bytes.to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
                signature.extend_from_slice(&(params.len() as u32).to_le_bytes());
                for param in params {
                    signature.extend_from_slice(&(param.len() as u32).to_le_bytes());
                }
            }
            Request::LaunchKernelPacked {
                function,
                grid,
                block,
                shared_bytes,
                stream,
                args,
            } => {
                signature.push(7);
                signature.extend_from_slice(&function.to_le_bytes());
                for value in grid.iter().chain(block) {
                    signature.extend_from_slice(&value.to_le_bytes());
                }
                signature.extend_from_slice(&shared_bytes.to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
                signature.extend_from_slice(&(args.len() as u32).to_le_bytes());
            }
            Request::LibCall { lib, func, args } => {
                signature.push(2);
                signature.push(*lib);
                signature.extend_from_slice(&func.to_le_bytes());
                signature.extend_from_slice(&(args.len() as u32).to_le_bytes());
            }
            Request::MemsetD8Async { bytes, stream, .. } => {
                signature.push(3);
                signature.extend_from_slice(&bytes.to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
            }
            Request::MemcpyDtoDAsync { bytes, stream, .. } => {
                signature.push(4);
                signature.extend_from_slice(&bytes.to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
            }
            Request::EventRecord { event, stream } => {
                signature.push(5);
                signature.extend_from_slice(&normalized_id(&mut events, *event).to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
            }
            Request::StreamWaitEvent {
                stream,
                event,
                flags,
            } => {
                signature.push(6);
                signature.extend_from_slice(&normalized_id(&mut streams, *stream).to_le_bytes());
                signature.extend_from_slice(&normalized_id(&mut events, *event).to_le_bytes());
                signature.extend_from_slice(&flags.to_le_bytes());
            }
            _ => signature.push(0xff),
        }
    }
    signature
}

fn request_stream(req: &Request) -> Option<u64> {
    match req {
        Request::LaunchKernel { stream, .. }
        | Request::LaunchKernelPacked { stream, .. }
        | Request::MemsetD8Async { stream, .. }
        | Request::MemcpyDtoDAsync { stream, .. }
        | Request::EventRecord { stream, .. }
        | Request::StreamWaitEvent { stream, .. } => Some(*stream),
        _ => None,
    }
}

fn segment_stream(sess: &Session, stream: u64) -> CuResult<u64> {
    live_stream(sess.streams.get(&stream).copied().unwrap_or(stream))
}

fn execute_auto_graph_eager(
    sess: &mut Session,
    b: &mut dyn Backend,
    reqs: &[Request],
) -> CuResult<()> {
    for req in reqs {
        let (status, _) = dispatch(sess, b, req.clone());
        if status != 0 {
            return Err(status);
        }
    }
    Ok(())
}

/// Capture one segment on a private stream. Redirecting every known stream,
/// including stream zero, prevents concurrent framework traffic from entering
/// the capture and safely linearizes multi-stream event DAGs.
fn capture_auto_graph(sess: &mut Session, b: &mut dyn Backend, reqs: &[Request]) -> CuResult<u64> {
    let private = b.stream_create(1)?; // CU_STREAM_NON_BLOCKING
    let mut names = vec![0u64];
    for req in reqs {
        if let Some(stream) = request_stream(req) {
            names.push(stream);
            names.push(sess.streams.get(&stream).copied().unwrap_or(stream));
        }
    }
    names.extend(sess.streams.keys().copied());
    names.extend(sess.streams.values().copied());
    names.extend(sess.owned_streams.iter().copied());
    names.sort_unstable();
    names.dedup();
    let saved: Vec<(u64, Option<u64>)> = names
        .into_iter()
        .map(|stream| (stream, stream_trans_override(stream, private)))
        .collect();
    let restore = |saved: &[(u64, Option<u64>)]| {
        for &(stream, previous) in saved {
            stream_trans_restore(stream, previous);
        }
    };

    if let Err(error) = b.stream_begin_capture(private, 2) {
        restore(&saved);
        let _ = b.stream_destroy(private);
        return Err(error);
    }
    let mut op_error = None;
    for req in reqs {
        let (status, _) = dispatch(sess, b, req.clone());
        if status != 0 {
            op_error = Some(status);
            break;
        }
    }
    let ended = b.stream_end_capture(private);
    restore(&saved);
    let _ = b.stream_destroy(private);
    if let Some(error) = op_error {
        if let Ok(graph) = ended {
            let _ = b.graph_destroy(graph);
        }
        return Err(error);
    }
    ended
}

fn insert_auto_graph_entry(
    sess: &mut Session,
    b: &mut dyn Backend,
    signature: Vec<u8>,
    entry: AutoGraphEntry,
) {
    if sess.auto_graphs.len() >= AUTO_GRAPH_CACHE_ENTRIES {
        if let Some(oldest) = sess
            .auto_graphs
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
        {
            if let Some(evicted) = sess.auto_graphs.remove(&oldest) {
                if let Some(exec) = evicted.exec {
                    let _ = b.graph_exec_destroy(exec);
                }
            }
        }
    }
    sess.auto_graphs.insert(signature, entry);
}

fn record_auto_graph_measurement(
    sess: &mut Session,
    signature: Vec<u8>,
    stream: u64,
    started: std::time::Instant,
    mode: AutoGraphMeasureMode,
    result: CuResult<()>,
) -> CuResult<()> {
    if result.is_ok() {
        // One fence-delimited segment per stream is the normal client shape.
        // Replace an unfinished sample rather than growing without bound when
        // an application never synchronizes that stream.
        sess.auto_graph_measurements
            .retain(|measurement| measurement.stream != stream);
        sess.auto_graph_measurements.push(AutoGraphMeasurement {
            signature,
            stream,
            started,
            mode,
        });
    }
    result
}

fn complete_auto_graph_measurements(sess: &mut Session, stream: Option<u64>) {
    let mut completed = Vec::new();
    let mut pending = Vec::new();
    for measurement in std::mem::take(&mut sess.auto_graph_measurements) {
        if stream.is_none_or(|stream| stream == measurement.stream) {
            completed.push(measurement);
        } else {
            pending.push(measurement);
        }
    }
    sess.auto_graph_measurements = pending;
    for measurement in completed {
        let Some(entry) = sess.auto_graphs.get_mut(&measurement.signature) else {
            continue;
        };
        let elapsed = measurement.started.elapsed().as_nanos();
        match measurement.mode {
            AutoGraphMeasureMode::Eager => {
                entry.eager_time_ns = entry.eager_time_ns.saturating_add(elapsed);
                entry.eager_samples = entry.eager_samples.saturating_add(1);
            }
            AutoGraphMeasureMode::Exact => {
                entry.exact_time_ns = entry.exact_time_ns.saturating_add(elapsed);
                entry.exact_samples = entry.exact_samples.saturating_add(1);
            }
            AutoGraphMeasureMode::Update => {
                entry.update_time_ns = entry.update_time_ns.saturating_add(elapsed);
                entry.update_samples = entry.update_samples.saturating_add(1);
            }
        }
        if entry.eager_samples >= 3 && entry.exact_samples >= 3 {
            let eager = entry.eager_time_ns / u128::from(entry.eager_samples);
            let exact = entry.exact_time_ns / u128::from(entry.exact_samples);
            entry.exact_disabled = exact > eager.saturating_mul(105) / 100;
        }
        if entry.eager_samples >= 3 && entry.update_samples >= 3 {
            let eager = entry.eager_time_ns / u128::from(entry.eager_samples);
            let update = entry.update_time_ns / u128::from(entry.update_samples);
            entry.update_disabled = update > eager.saturating_mul(105) / 100;
        }
    }
}

fn execute_auto_graph_segment(
    sess: &mut Session,
    b: &mut dyn Backend,
    ops: Vec<Vec<u8>>,
) -> CuResult<()> {
    let started = std::time::Instant::now();
    if ops.len() < 2 || ops.len() > AUTO_GRAPH_MAX_OPS {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let bytes = ops
        .iter()
        .try_fold(0usize, |total, op| total.checked_add(op.len()));
    if bytes.is_none_or(|bytes| bytes > AUTO_GRAPH_MAX_BYTES) {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let reqs: Vec<Request> = ops
        .iter()
        .map(|op| decode_request(op).map_err(|_| CUDA_ERROR_INVALID_VALUE))
        .collect::<CuResult<_>>()?;
    if reqs.iter().any(|req| !auto_graph_capturable(req)) {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    // A library call works through an opaque handle whose stream the capture
    // redirect cannot reach: its work would escape the graph, and a set-stream
    // call would leave the handle on the private capture stream after it is
    // destroyed. Keep such segments, and library-only sequences that expose no
    // launch stream, eager instead of guessing at library handle state.
    let has_lib_call = reqs
        .iter()
        .any(|req| matches!(req, Request::LibCall { .. }));
    let Some(root) = reqs
        .iter()
        .find_map(request_stream)
        .filter(|_| !has_lib_call)
    else {
        return execute_auto_graph_eager(sess, b, &reqs);
    };
    let launch_stream = segment_stream(sess, root)?;
    let signature = auto_graph_signature(&reqs);
    sess.auto_graph_clock = sess.auto_graph_clock.wrapping_add(1);
    let mut entry = sess.auto_graphs.remove(&signature).unwrap_or_default();
    entry.last_used = sess.auto_graph_clock;

    if entry.seen < 3 {
        entry.seen = entry.seen.saturating_add(1);
        let result = execute_auto_graph_eager(sess, b, &reqs);
        insert_auto_graph_entry(sess, b, signature, entry);
        return record_auto_graph_measurement(
            sess,
            auto_graph_signature(&reqs),
            launch_stream,
            started,
            AutoGraphMeasureMode::Eager,
            result,
        );
    }
    if let Some(exec) = entry.exec {
        if entry.last_ops == ops {
            let (mode, result) = if entry.exact_disabled {
                (
                    AutoGraphMeasureMode::Eager,
                    execute_auto_graph_eager(sess, b, &reqs),
                )
            } else {
                (
                    AutoGraphMeasureMode::Exact,
                    b.graph_launch(exec, launch_stream),
                )
            };
            auto_graph_trace(
                if entry.exact_disabled {
                    "exact-disabled-eager"
                } else {
                    "exact-launch"
                },
                &signature,
                reqs.len(),
                result.as_ref().err().copied().unwrap_or(0),
            );
            insert_auto_graph_entry(sess, b, signature, entry);
            return record_auto_graph_measurement(
                sess,
                auto_graph_signature(&reqs),
                launch_stream,
                started,
                mode,
                result,
            );
        }
    }
    if entry.failures >= 3 || (entry.exec.is_some() && entry.update_disabled) {
        let result = execute_auto_graph_eager(sess, b, &reqs);
        insert_auto_graph_entry(sess, b, signature, entry);
        return record_auto_graph_measurement(
            sess,
            auto_graph_signature(&reqs),
            launch_stream,
            started,
            AutoGraphMeasureMode::Eager,
            result,
        );
    }

    let updating_existing = entry.exec.is_some();
    let graph = match capture_auto_graph(sess, b, &reqs) {
        Ok(graph) => graph,
        Err(error) => {
            auto_graph_trace("capture-failed", &signature, reqs.len(), error);
            entry.failures = entry.failures.saturating_add(1);
            let result = execute_auto_graph_eager(sess, b, &reqs);
            insert_auto_graph_entry(sess, b, signature, entry);
            return record_auto_graph_measurement(
                sess,
                auto_graph_signature(&reqs),
                launch_stream,
                started,
                AutoGraphMeasureMode::Eager,
                result,
            );
        }
    };
    if b.graph_get_node_count(graph).unwrap_or(0) == 0 {
        auto_graph_trace("capture-empty", &signature, reqs.len(), 0);
        let _ = b.graph_destroy(graph);
        entry.failures = 3;
        let result = execute_auto_graph_eager(sess, b, &reqs);
        insert_auto_graph_entry(sess, b, signature, entry);
        return record_auto_graph_measurement(
            sess,
            auto_graph_signature(&reqs),
            launch_stream,
            started,
            AutoGraphMeasureMode::Eager,
            result,
        );
    }

    let mut replaced = None;
    let exec = if let Some(exec) = entry.exec {
        match b.graph_exec_update(exec, graph) {
            Ok(0) => exec,
            _ => match b.graph_instantiate(graph) {
                Ok(new_exec) => {
                    replaced = Some(exec);
                    new_exec
                }
                Err(_) => {
                    let _ = b.graph_destroy(graph);
                    entry.failures = entry.failures.saturating_add(1);
                    let result = execute_auto_graph_eager(sess, b, &reqs);
                    insert_auto_graph_entry(sess, b, signature, entry);
                    return record_auto_graph_measurement(
                        sess,
                        auto_graph_signature(&reqs),
                        launch_stream,
                        started,
                        AutoGraphMeasureMode::Eager,
                        result,
                    );
                }
            },
        }
    } else {
        match b.graph_instantiate(graph) {
            Ok(exec) => exec,
            Err(_) => {
                let _ = b.graph_destroy(graph);
                entry.failures = entry.failures.saturating_add(1);
                let result = execute_auto_graph_eager(sess, b, &reqs);
                insert_auto_graph_entry(sess, b, signature, entry);
                return record_auto_graph_measurement(
                    sess,
                    auto_graph_signature(&reqs),
                    launch_stream,
                    started,
                    AutoGraphMeasureMode::Eager,
                    result,
                );
            }
        }
    };
    let _ = b.graph_destroy(graph);
    if let Some(old_exec) = replaced {
        let _ = b.graph_exec_destroy(old_exec);
    }
    entry.exec = Some(exec);
    entry.last_ops = ops;
    entry.failures = 0;
    let result = b.graph_launch(exec, launch_stream);
    auto_graph_trace(
        if updating_existing {
            "update-launch"
        } else {
            "capture-launch"
        },
        &signature,
        reqs.len(),
        result.as_ref().err().copied().unwrap_or(0),
    );
    insert_auto_graph_entry(sess, b, signature, entry);
    // The first capture/instantiate is promotion overhead, not representative
    // replay cost. It remains unscored; subsequent exact/update executions are
    // compared against the eager observations above.
    if updating_existing {
        record_auto_graph_measurement(
            sess,
            auto_graph_signature(&reqs),
            launch_stream,
            started,
            AutoGraphMeasureMode::Update,
            result,
        )
    } else {
        result
    }
}

fn retain_primary_context(sess: &mut Session, b: &mut dyn Backend, device: i32) -> CuResult<u64> {
    let raw = {
        // Never between the release and the question in
        // `release_primary_context`.
        let mut primary = PRIMARY_CONTEXTS.lock().unwrap();
        let raw = b.primary_ctx_retain(device)?;
        let entry = primary
            .get_or_insert_with(HashMap::new)
            .entry(device)
            .or_insert((raw, 0));
        entry.0 = raw;
        entry.1 += 1;
        raw
    };
    sess.primary_contexts.insert(device, raw);
    sess.context_devices.insert(raw, device);
    *sess.primary_retains.entry(device).or_insert(0) += 1;
    sess.current_context = raw;
    Ok(raw)
}

/// Destroy a context a session created, and with it every handle of it.
fn destroy_context(b: &mut dyn Backend, ctx: u64) -> CuResult<()> {
    let handles = RetiredContext::retire(ctx);
    let destroyed = b.ctx_destroy(ctx);
    if destroyed.is_err() {
        handles.kept();
    }
    destroyed
}

/// Drop one reference on `device`'s primary context. The context is shared by
/// every session of the process and the driver destroys it with the last
/// reference, whichever session held it, so ask the driver whether it is
/// still there rather than count this session's own references. A retain on
/// another connection between the release and that question would bring up a
/// new primary context and hide that the old one is gone, so
/// `PRIMARY_CONTEXTS` stays locked across both, as it is across a retain.
fn release_primary_context(b: &mut dyn Backend, device: i32) -> CuResult<()> {
    let mut primary = PRIMARY_CONTEXTS.lock().unwrap();
    let contexts = primary.get_or_insert_with(HashMap::new);
    // The driver cannot destroy it while another session holds a reference, so
    // only what may be the last one takes the handles out of use.
    let last = match contexts.get_mut(&device) {
        Some((ctx, references)) => {
            *references = references.saturating_sub(1);
            (*references == 0).then_some(*ctx)
        }
        None => None,
    };
    let handles = RetiredContext::retire(last.unwrap_or(0));
    let released = b.primary_ctx_release(device);
    if last.is_some() && !b.primary_ctx_active(device) {
        contexts.remove(&device);
    } else {
        handles.kept();
    }
    released
}

/// Return a retained primary context without changing its reference count when
/// this session already owns one. Newly retaining a peer makes it current, so
/// restore the caller's context before issuing work.
fn ensure_primary_context(sess: &mut Session, b: &mut dyn Backend, device: i32) -> CuResult<u64> {
    if let Some(&ctx) = sess.primary_contexts.get(&device) {
        return Ok(ctx);
    }
    let previous = sess.current_context;
    let ctx = retain_primary_context(sess, b, device)?;
    if previous != 0 {
        b.ctx_set_current(previous)?;
        sess.current_context = previous;
    }
    Ok(ctx)
}

/// P3b: execs this worker process has already re-captured, keyed by the
/// inherited exec vhandle. Clone workers serve several sessions (one per
/// guest channel) that each adopt the same oplogs at resume — the registry
/// makes the re-capture happen once per process, with later sessions just
/// adopting the finished exec. An entry is never removed, so the exec it names
/// belongs to the process and no adopting session may free it (see
/// `replayed_exec_put`).
static REPLAYED_EXECS: std::sync::Mutex<Option<HashMap<u64, u64>>> = std::sync::Mutex::new(None);

/// Process-global golden-module → reloaded-module map (see `xlat_mod`). Safe
/// as a process global: golden handles are raw host pointers (unique), and a
/// clone worker owns exactly one CUDA context.
static MOD_TRANS_GLOBAL: std::sync::Mutex<Option<HashMap<u64, u64>>> = std::sync::Mutex::new(None);

/// One kind of raw handle this worker created in its own context: every live
/// handle, with the number of requests in flight that resolved it. A handle
/// is a host pointer the driver dereferences, and each connection is served
/// on its own thread, so "live" has to hold from the check to the end of the
/// driver call: a request counts as a user of what it resolves until it is
/// done ([`HandleUses`]), and a destroy waits for the other users to finish
/// ([`worker_handle_take`], [`RetiredContext`]).
struct WorkerHandles {
    live: std::sync::Mutex<std::collections::BTreeMap<u64, HandleUse>>,
    /// Signalled when a request lets go of a handle a destroy is waiting for.
    unused: std::sync::Condvar,
}

#[derive(Default)]
struct HandleUse {
    /// The context the handle was created in ([`Backend::ctx_get_current`] at
    /// the time), which the driver frees it with: it stops being live when
    /// that context is destroyed. 0 is a handle that is not freed with one.
    owner: u64,
    /// Requests in flight that resolved the handle for a driver call.
    users: usize,
    /// Claimed by a destroy: refused to new requests, freed once unused.
    retired: bool,
    /// The connection that created the handle (see [`CONNECTION`]). Any one may
    /// destroy it by name; a connection's own cleanup frees only what is still
    /// its own, as the driver reuses the address of a destroyed handle.
    creator: u64,
}

impl WorkerHandles {
    const fn new() -> Self {
        Self {
            live: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            unused: std::sync::Condvar::new(),
        }
    }
}

/// Handles of modules THIS worker process loaded into ITS OWN context, across
/// every channel. A `ModuleUnload` whose resolved handle is NOT in here is a
/// module the worker never created — a golden-/foreign-context module the clone
/// inherited via COW guest RAM (or one already freed) — and `cuModuleUnload`
/// would deref a pointer valid only in another context, SIGSEGV-ing the driver.
/// Process-global (not per-session) so a module loaded on one channel unloads
/// correctly from another (no leak) while foreign handles are never touched.
static WORKER_MODULES: WorkerHandles = WorkerHandles::new();
/// Streams and events this worker created in its OWN context — same rationale as
/// WORKER_MODULES: `cuStreamDestroy`/`cuEventDestroy` on a golden-/foreign-context
/// handle the clone inherited via COW would deref a pointer valid only in another
/// context. Process-global so a create on one channel destroys correctly from
/// another (no leak) while foreign handles are skipped.
static WORKER_STREAMS: WorkerHandles = WorkerHandles::new();
static WORKER_EVENTS: WorkerHandles = WorkerHandles::new();
/// Physical VMM allocations (`cuMemCreate` handles) this worker created, same
/// rationale and scope as WORKER_STREAMS: a raw handle on the wire is valid on
/// every channel of the process, never outside it.
static WORKER_VMM_HANDLES: WorkerHandles = WorkerHandles::new();
/// Modules `cuLibraryGetModule` handed out (see `host/gpu.rs`): usable like a
/// module this worker loaded, but owned by their library, so kept out of
/// WORKER_MODULES — a `ModuleUnload` must not `cuModuleUnload` them.
static LIBRARY_MODULES: WorkerHandles = WorkerHandles::new();
/// Memory pools this worker created, and the devices' default pools, which the
/// driver never frees. A device's current pool is process-wide state, so a
/// session can hold an id for a pool another one created.
static WORKER_MEM_POOLS: WorkerHandles = WorkerHandles::new();
/// Libraries this worker loaded and not yet unloaded (see `host/gpu.rs`): a
/// kernel is freed with its library, so launching one uses the library.
static WORKER_LIBRARIES: WorkerHandles = WorkerHandles::new();

/// The primary context last retained on each device and the references this
/// process's sessions hold on it, for [`release_primary_context`] to retire
/// its handles when the driver destroys it.
static PRIMARY_CONTEXTS: std::sync::Mutex<Option<HashMap<i32, (u64, u64)>>> =
    std::sync::Mutex::new(None);

/// What a guest names by device address, kept apart in [`DEVICE_RANGES`]: the
/// driver puts a mapping at the address of its reservation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RangeKind {
    Allocation,
    Mapping,
    Reservation,
}

/// The device memory sessions of this process hold, with the connection that
/// got each. One connection may free what another allocated, and the driver
/// hands the address out again, so a session's own record of an address does
/// not say that what is there now is still its own.
#[allow(clippy::type_complexity)]
static DEVICE_RANGES: std::sync::Mutex<Option<HashMap<(RangeKind, u64), u64>>> =
    std::sync::Mutex::new(None);

/// Record what this thread's connection just got from the driver at `address`.
fn device_range_register(kind: RangeKind, address: u64) {
    let creator = CONNECTION.with(|connection| connection.get());
    DEVICE_RANGES
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert((kind, address), creator);
}

/// Forget what is at `address`. Called ahead of the driver call that frees it:
/// from then on the address may be another connection's.
fn device_range_forget(kind: RangeKind, address: u64) {
    if let Some(ranges) = DEVICE_RANGES.lock().unwrap().as_mut() {
        ranges.remove(&(kind, address));
    }
}

/// [`device_range_forget`] for a connection's cleanup: true iff what is at
/// `address` is still what this connection got there.
fn device_range_take_own(kind: RangeKind, address: u64) -> bool {
    let creator = CONNECTION.with(|connection| connection.get());
    let mut ranges = DEVICE_RANGES.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ranges) = ranges.as_mut() else {
        return false;
    };
    let own = ranges.get(&(kind, address)) == Some(&creator);
    if own {
        ranges.remove(&(kind, address));
    }
    own
}

/// Record a device allocation the session made, to be freed with it.
fn own_allocation(sess: &mut Session, dptr: u64, bytes: u64) {
    device_range_register(RangeKind::Allocation, dptr);
    sess.owned_dptrs.insert(dptr, bytes);
}

thread_local! {
    /// The connection this thread serves, from its first request to the end of
    /// its cleanup. Never reused; 0 outside of one.
    static CONNECTION: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Make this thread serve a connection of its own.
fn begin_connection() {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    CONNECTION.with(|connection| connection.set(id));
}

thread_local! {
    /// How deep `dispatch` is nested on this thread.
    static DISPATCH_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The handles this thread's requests have resolved so far, each with the
    /// depth it was resolved at (see [`HandleUses`]).
    static HANDLE_USES: std::cell::RefCell<Vec<(usize, &'static WorkerHandles, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Held by `dispatch` for the length of one request. Every raw handle the
/// request resolves ([`worker_handle_use`]) stays in use until this
/// `dispatch` returns, i.e. until every driver call made with it has
/// returned. The requests a graph segment or a capture replay dispatches end
/// only their own uses, so the stream their parent resolved before them is
/// still held when the graph is launched on it after them.
struct HandleUses;

impl HandleUses {
    fn begin() -> Self {
        DISPATCH_DEPTH.with(|depth| depth.set(depth.get() + 1));
        HandleUses
    }
}

impl Drop for HandleUses {
    fn drop(&mut self) {
        let depth = DISPATCH_DEPTH.with(|depth| depth.replace(depth.get() - 1));
        let done = HANDLE_USES.with(|uses| {
            let mut uses = uses.borrow_mut();
            let own = uses.partition_point(|&(at, ..)| at < depth);
            uses.split_off(own)
        });
        for (_, reg, h) in done {
            if let Some(handle) = reg.live.lock().unwrap().get_mut(&h) {
                handle.users -= 1;
                if handle.retired {
                    reg.unused.notify_all();
                }
            }
        }
    }
}

/// Record a handle this worker just created in its own context `ctx`.
fn worker_handle_register(reg: &'static WorkerHandles, h: u64, ctx: u64) {
    let creator = CONNECTION.with(|connection| connection.get());
    // A default pool is recorded again each time a guest asks for it.
    reg.live
        .lock()
        .unwrap()
        .entry(h)
        .or_insert_with(|| HandleUse {
            creator,
            ..HandleUse::default()
        })
        .owner = ctx;
}

/// True iff this worker created `h` and has not destroyed it since. Raw
/// handles on the wire are host pointers, and the driver dereferences rather
/// than validates them, so a guest value must pass this before it is handed
/// to libcuda: a forged or already-freed value is refused as INVALID_HANDLE.
/// The request being dispatched becomes a user of the handle, which keeps a
/// destroy on another connection from freeing it under the driver call. A
/// call made outside a request (worker start-up) is only checked: nothing
/// would end its use.
fn worker_handle_use(reg: &'static WorkerHandles, h: u64) -> bool {
    let mut live = reg.live.lock().unwrap();
    let Some(handle) = live.get_mut(&h).filter(|handle| !handle.retired) else {
        return false;
    };
    let depth = DISPATCH_DEPTH.with(|depth| depth.get());
    if depth > 0 {
        handle.users += 1;
        HANDLE_USES.with(|uses| uses.borrow_mut().push((depth, reg, h)));
    }
    true
}

/// Resolve a wire stream to the raw stream the driver may be handed: the
/// default stream and the `CU_STREAM_LEGACY` / `CU_STREAM_PER_THREAD`
/// constants, a stream this worker created, or a clone's translation of an
/// inherited golden stream (`xlat_stream`). Anything else never came from
/// this process and is refused.
fn live_stream(h: u64) -> CuResult<u64> {
    let raw = xlat_stream(h);
    if raw <= 2 || raw != h || worker_handle_use(&WORKER_STREAMS, raw) {
        Ok(raw)
    } else {
        Err(CUDA_ERROR_INVALID_HANDLE)
    }
}

/// [`live_stream`] for events.
fn live_event(h: u64) -> CuResult<u64> {
    let raw = xlat_event(h);
    if raw != h || worker_handle_use(&WORKER_EVENTS, raw) {
        Ok(raw)
    } else {
        Err(CUDA_ERROR_INVALID_HANDLE)
    }
}

/// Claim `h` for destroy: true (and forgets it, so a double-destroy is a safe
/// no-op) iff this worker created it; false for a foreign/inherited/already-freed
/// handle, which must NOT be passed to the driver's destroy call. The handle
/// is refused to new requests at once, and the claim returns only when no
/// request on another connection is still using it: the caller frees it next.
///
/// The waits cannot form a cycle. A request that destroys a handle uses
/// nothing else, except a library unload inside a graph segment or a capture
/// replay, which holds at most its parent's streams while it waits for the
/// library's module; and no request waits for a stream while it uses a module.
fn worker_handle_take(reg: &'static WorkerHandles, h: u64) -> bool {
    worker_handle_take_if(reg, h, |_| true)
}

/// [`worker_handle_take`] for a connection's cleanup: true only for a handle
/// this connection created. The one it recorded may be gone, destroyed by
/// another connection or with its context, and its address in use again.
fn worker_handle_take_own(reg: &'static WorkerHandles, h: u64) -> bool {
    let creator = CONNECTION.with(|connection| connection.get());
    worker_handle_take_if(reg, h, |handle| handle.creator == creator)
}

fn worker_handle_take_if(
    reg: &'static WorkerHandles,
    h: u64,
    wanted: impl Fn(&HandleUse) -> bool,
) -> bool {
    let mut live = reg.live.lock().unwrap();
    let Some(handle) = live
        .get_mut(&h)
        .filter(|handle| !handle.retired && wanted(handle))
    else {
        return false;
    };
    retire_handle(reg, h, handle);
    while live.get(&h).is_some_and(|handle| handle.users > 0) {
        live = reg.unused.wait(live).unwrap();
    }
    live.remove(&h);
    true
}

/// Refuse `handle` to new requests, and end the uses the request doing so has
/// of it itself, or it would wait for its own.
fn retire_handle(reg: &'static WorkerHandles, h: u64, handle: &mut HandleUse) {
    handle.retired = true;
    // `try_with`: a backend dropped as its thread exits has no request.
    handle.users -= HANDLE_USES
        .try_with(|uses| {
            let mut uses = uses.borrow_mut();
            let before = uses.len();
            uses.retain(|&(_, kind, used)| !(std::ptr::eq(kind, reg) && used == h));
            before - uses.len()
        })
        .unwrap_or(0);
}

/// The handles created in a context that is about to be destroyed, which the
/// driver frees with it: claimed as [`worker_handle_take`] claims one, so none
/// reaches libcuda again, neither for use nor for a second destroy, and no
/// request on another connection is still using one when the driver frees it.
///
/// They leave the registries before the driver call, not after it: the driver
/// may hand a freed address out again at once, and what another connection
/// records there must not be mistaken for the handle that is gone.
struct RetiredContext {
    handles: Vec<(&'static WorkerHandles, u64, HandleUse)>,
    functions: gpu::RetiredFunctions,
}

impl RetiredContext {
    fn retire(ctx: u64) -> Self {
        let mut retired = Self {
            handles: Vec::new(),
            functions: gpu::RetiredFunctions::default(),
        };
        if ctx == 0 {
            return retired;
        }
        let registries = [
            &WORKER_STREAMS,
            &WORKER_EVENTS,
            &WORKER_MODULES,
            &LIBRARY_MODULES,
        ];
        let mut claimed = Vec::new();
        for reg in registries {
            for (&h, handle) in reg.live.lock().unwrap().iter_mut() {
                if handle.owner == ctx && !handle.retired {
                    retire_handle(reg, h, handle);
                    claimed.push((reg, h));
                }
            }
        }
        for (reg, h) in claimed {
            let mut live = reg.live.lock().unwrap();
            while live.get(&h).is_some_and(|handle| handle.users > 0) {
                live = reg.unused.wait(live).unwrap();
            }
            if let Some(handle) = live.remove(&h) {
                retired.handles.push((reg, h, handle));
            }
        }
        retired.functions = gpu::RetiredFunctions::of_context(ctx);
        retired
    }

    /// The context is still there after all: its handles are usable again.
    fn kept(self) {
        for (reg, h, handle) in self.handles {
            reg.live.lock().unwrap().insert(
                h,
                HandleUse {
                    retired: false,
                    ..handle
                },
            );
        }
        self.functions.kept();
    }
}

/// Export the physical behind a fork-layout chunk to a POSIX fd
/// (`Backend::mem_export_handle`), provided this process created `handle` and
/// still holds it. A layout is snapshotted without stopping the sessions that
/// record into it, and lists a chunk until it is unmapped, so its handle may
/// have been released since — and the driver dereferences an allocation handle
/// rather than validate it. The export uses the handle like a request does, so
/// none can free it mid-export.
pub fn export_live_vmm_handle(b: &mut dyn Backend, handle: u64) -> CuResult<i32> {
    let _uses = HandleUses::begin();
    if !worker_handle_use(&WORKER_VMM_HANDLES, handle) {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    b.mem_export_handle(handle)
}

fn worker_module_register(raw: u64, ctx: u64) {
    worker_handle_register(&WORKER_MODULES, raw, ctx);
}
fn worker_module_take(raw: u64) -> bool {
    worker_handle_take(&WORKER_MODULES, raw)
}
/// True iff `raw` is a module this process holds: loaded by this worker or
/// handed out by one of its live libraries. Counts as a use of it, like
/// [`live_stream`].
fn module_is_live(raw: u64) -> bool {
    worker_handle_use(&WORKER_MODULES, raw) || worker_handle_use(&LIBRARY_MODULES, raw)
}
/// The context the live module `raw` belongs to, which is also the one its
/// functions are freed with.
fn module_context(raw: u64) -> u64 {
    [&WORKER_MODULES, &LIBRARY_MODULES]
        .into_iter()
        .find_map(|reg| reg.live.lock().unwrap().get(&raw).map(|h| h.owner))
        .unwrap_or(0)
}

/// Process-global copies of the lazy-resolve INPUTS (module images + function
/// metadata). The thread-local copies are seeded per serving thread; a channel
/// served on an unseeded thread previously fell through the lazy paths and
/// passed RAW GOLDEN HANDLES to the driver — launch-time "invalid argument"
/// at best, a SIGSEGV inside `cuModuleGetFunction` (foreign-handle deref) at
/// worst: the intermittent per-clone worker crash loop.
static MOD_IMAGES_GLOBAL: std::sync::Mutex<Option<HashMap<u64, ModuleHandoffBytes>>> =
    std::sync::Mutex::new(None);
#[allow(clippy::type_complexity)]
static FUNC_META_GLOBAL: std::sync::Mutex<Option<HashMap<u64, (u64, String, Vec<(i32, i32)>)>>> =
    std::sync::Mutex::new(None);
/// Golden→worker stream/event maps, process-global fallbacks for unseeded
/// serving threads (thread-locals stay authoritative — P3b replay overrides
/// stream mappings per-thread on purpose).
static STREAM_TRANS_GLOBAL: std::sync::Mutex<Option<HashMap<u64, u64>>> =
    std::sync::Mutex::new(None);
static EVENT_TRANS_GLOBAL: std::sync::Mutex<Option<HashMap<u64, u64>>> =
    std::sync::Mutex::new(None);

fn replayed_exec_get(exec_vh: u64) -> Option<u64> {
    REPLAYED_EXECS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(&exec_vh).copied())
}

fn replayed_exec_put(exec_vh: u64, exec: u64) {
    // Every session that launches `exec_vh` adopts this one exec, and the
    // entry outlives them all. Mark it handed off before anyone can adopt it:
    // otherwise an adopter's GraphExecDestroy or teardown frees the exec the
    // registry and the other adopters still launch.
    HANDED_OFF_GRAPHS
        .lock()
        .unwrap()
        .get_or_insert_with(std::collections::HashSet::new)
        .insert(exec);
    REPLAYED_EXECS
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(exec_vh, exec);
}

/// P3b: adopt a finished re-capture into this session so `raw_graph` resolves
/// the inherited vhandle to the clone-owned exec from now on. "Owned" here
/// only marks it launchable as-is in this context; the exec stays handed off
/// (see `replayed_exec_put`), so the session never frees it.
fn adopt_replayed_exec(sess: &mut Session, exec_vh: u64, exec: u64) {
    sess.graph_vhandles
        .lock()
        .unwrap()
        .insert(exec_vh, (GraphKind::Exec, exec));
    sess.owned_graph_reals.insert(exec, GraphKind::Exec);
}

static REPLAY_CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// P3b: rebuild an inherited graph by RE-CAPTURING its recorded op sequence in
/// this clone's context. Begins capture on the clone's remapped copy of the
/// golden's capture stream, re-dispatches each recorded op (so `dispatch`'s
/// pointer/handle translation applies verbatim), ends capture, and instantiates.
/// Returns the clone-owned exec. Errors bubble so the caller can fall back.
fn replay_capture_graph(sess: &mut Session, b: &mut dyn Backend, exec_vh: u64) -> CuResult<u64> {
    fn op_tag(req: &Request) -> &'static str {
        match req {
            Request::LaunchKernel { .. } => "LaunchKernel",
            Request::LaunchKernelPacked { .. } => "LaunchKernelPacked",
            Request::LibCall { .. } => "LibCall",
            Request::MemsetD8Async { .. } => "MemsetD8Async",
            Request::MemcpyDtoDAsync { .. } => "MemcpyDtoDAsync",
            Request::EventRecord { .. } => "EventRecord",
            Request::StreamWaitEvent { .. } => "StreamWaitEvent",
            _ => "other",
        }
    }
    fn op_stream(req: &Request) -> Option<u64> {
        match req {
            Request::LaunchKernel { stream, .. }
            | Request::LaunchKernelPacked { stream, .. }
            | Request::MemsetD8Async { stream, .. }
            | Request::MemcpyDtoDAsync { stream, .. }
            | Request::EventRecord { stream, .. }
            | Request::StreamWaitEvent { stream, .. } => Some(*stream),
            _ => None,
        }
    }
    let ops = sess
        .clone_graph_oplogs
        .get(&exec_vh)
        .cloned()
        .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
    // Collect every stream the recorded ops touch (as GOLDEN raw values — the
    // same key both raw_stream and the lib-arg stream_resolve translate by).
    let mut kinds: HashMap<&'static str, u32> = HashMap::new();
    let mut golden_streams: Vec<u64> = Vec::new();
    for op in &ops {
        if let Ok(req) = crate::proto::decode_request(op) {
            *kinds.entry(op_tag(&req)).or_insert(0) += 1;
            if let Some(s) = op_stream(&req) {
                if s != 0 {
                    let g = sess.streams.get(&s).copied().unwrap_or(s);
                    if !golden_streams.contains(&g) {
                        golden_streams.push(g);
                    }
                }
            }
        }
    }
    // PRIVATE replay stream: capturing on the clone's live remapped stream
    // races the guest's own traffic arriving on other channels — concurrent
    // guest ops get absorbed into (or collide with) the capture, corrupting
    // both. All recorded streams are redirected onto one private stream for
    // the replay (linearizing a multi-stream DAG is dependency-safe, it only
    // serializes intra-graph parallelism), then the overrides are restored.
    let private = b.stream_create(0)?;
    let saved: Vec<(u64, Option<u64>)> = golden_streams
        .iter()
        .map(|&g| (g, stream_trans_override(g, private)))
        .collect();
    eprintln!(
        "[p3b] replay exec {exec_vh:#x}: {} ops {kinds:?}, {} stream(s) -> private {private:#x}",
        ops.len(),
        golden_streams.len()
    );
    let restore = |saved: &[(u64, Option<u64>)]| {
        for &(g, prev) in saved {
            stream_trans_restore(g, prev);
        }
    };
    // WARMUP eager pass (on the private stream): binds every library handle's
    // stream/workspace outside the capture window (cuBLAS workspace cudaMalloc
    // during capture is the classic NOT_INITIALIZED source). Results land in
    // the clone's own buffers, which the guest overwrites before real use.
    if std::env::var("SMOLVM_CUDA_P3B_WARMUP").as_deref() != Ok("0") {
        for (i, op) in ops.iter().enumerate() {
            let req = match crate::proto::decode_request(op) {
                Ok(r) => r,
                Err(_) => {
                    restore(&saved);
                    let _ = b.stream_destroy(private);
                    return Err(CUDA_ERROR_INVALID_HANDLE);
                }
            };
            let tag = op_tag(&req);
            let (st, _) = dispatch(sess, b, req);
            if st != 0 {
                eprintln!("[p3b] WARMUP op {i}/{} {tag} failed st={st}", ops.len());
                restore(&saved);
                let _ = b.stream_destroy(private);
                return Err(st);
            }
        }
        if let Err(e) = b.ctx_synchronize() {
            eprintln!("[p3b] WARMUP ctx_synchronize failed st={e}");
            restore(&saved);
            let _ = b.stream_destroy(private);
            return Err(e);
        }
    }
    // RELAXED (2): the re-issued library calls may touch capture-unsafe APIs.
    if let Err(e) = b.stream_begin_capture(private, 2) {
        eprintln!("[p3b] begin_capture(private={private:#x}) failed st={e}");
        restore(&saved);
        let _ = b.stream_destroy(private);
        return Err(e);
    }
    for (i, op) in ops.iter().enumerate() {
        let req = match crate::proto::decode_request(op) {
            Ok(r) => r,
            Err(_) => {
                let _ = b.stream_end_capture(private);
                restore(&saved);
                let _ = b.stream_destroy(private);
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
        };
        let tag = op_tag(&req);
        let (st, _) = dispatch(sess, b, req);
        if st != 0 {
            eprintln!("[p3b] CAPTURE op {i}/{} {tag} failed st={st}", ops.len());
            // Abort the capture cleanly before bubbling — a dangling capture
            // poisons the stream for every later op.
            let _ = b.stream_end_capture(private);
            restore(&saved);
            let _ = b.stream_destroy(private);
            return Err(st);
        }
    }
    let ended = b.stream_end_capture(private);
    restore(&saved);
    let graph = match ended {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[p3b] end_capture failed st={e}");
            let _ = b.stream_destroy(private);
            return Err(e);
        }
    };
    let _ = b.stream_destroy(private);
    let exec = match b.graph_instantiate(graph) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[p3b] instantiate failed st={e}");
            let _ = b.graph_destroy(graph);
            return Err(e);
        }
    };
    let _ = b.graph_destroy(graph); // the exec is what we launch; graph is scratch
    eprintln!("[p3b] replay exec {exec_vh:#x}: re-captured OK -> new exec {exec:#x}");
    Ok(exec)
}

fn dispatch(sess: &mut Session, b: &mut dyn Backend, req: Request) -> (i32, Response) {
    // Every raw handle this request resolves stays in use until it returns.
    let _handle_uses = HandleUses::begin();
    // P3b capture-replay recording: while a capture is active on this session,
    // append each capturable op's wire bytes so a clone can re-capture the same
    // sequence in its own context (see StreamBeginCapture / GraphInstantiate).
    if sess.capture_rec.is_some() && is_capturable(&req) {
        let bytes = crate::proto::encode_request(&req);
        sess.capture_rec_bytes = sess
            .capture_rec_bytes
            .saturating_add(replay_op_bytes(&bytes));
        if sess.capture_rec_bytes > CAPTURE_REPLAY_MAX_BYTES {
            // The capture itself goes on; only its replay log is given up.
            sess.capture_rec = None;
            eprintln!(
                "[cuda-graph] capture exceeds the {} MiB clone replay budget; disabling its replay log",
                CAPTURE_REPLAY_MAX_BYTES >> 20
            );
        } else if let Some((_, log)) = sess.capture_rec.as_mut() {
            log.push(bytes);
        }
    }
    // P0 transport-viability: count every RPC; optionally inject per-call latency
    // to model network RTT, and periodically log the count vs wall-clock so
    // calls/sec (and thus calls-per-token) can be derived.
    let rpc_n = RPC_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let delay = rpc_delay_us();
    if delay > 0 {
        std::thread::sleep(std::time::Duration::from_micros(delay));
    }
    if rpc_stats_enabled() && rpc_n.is_multiple_of(2000) {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let rt = ROUNDTRIP_COUNT.load(std::sync::atomic::Ordering::Relaxed);
        eprintln!("[rpc-stats] count={rpc_n} roundtrips={rt} wall={wall:.6}");
    }
    // Map a guest device index through the session's pin (guest 0 → host N).
    fn dev(sess: &Session, device: i32) -> i32 {
        if sess.device_pinned {
            sess.device_base + device
        } else {
            device
        }
    }
    // Translate an opaque id to the backend's raw handle, or error.
    fn raw(map: &HashMap<u64, u64>, id: u64) -> CuResult<u64> {
        map.get(&id).copied().ok_or(CUDA_ERROR_INVALID_HANDLE)
    }
    // Translate an opaque stream id: 0 is the default stream (passes through),
    // anything else must be a stream this process created.
    fn raw_stream(sess: &Session, stream: u64) -> CuResult<u64> {
        // Streams are raw host pointers on the wire (see StreamCreate below);
        // the table only translates ids minted by pre-raw-stream guests.
        // The translation is normally identity, including for stream 0. Auto
        // graph capture temporarily redirects all streams to one private root.
        segment_stream(sess, stream)
    }
    // Modules and functions are raw host handles on the wire (like streams):
    // the real CUmodule/CUfunction is context-scoped and every connection
    // retains the same device primary context, so a handle minted on one
    // connection stays valid on another (this is what lets a forked VM clone
    // reconnect and keep using its parent's loaded modules). The tables only
    // translate ids minted by pre-raw guests; a raw value passes through
    // when this process holds it (`module_is_live`) — `cuModuleGetFunction`
    // dereferences a foreign handle instead of rejecting it.
    fn raw_module(sess: &Session, b: &mut dyn Backend, m: u64) -> CuResult<u64> {
        // Path 3 (M3a): a clone worker lazily reloads + translates the golden's
        // inherited raw module handle to its own; identity otherwise.
        let raw = xlat_mod(b, sess.modules.get(&m).copied().unwrap_or(m));
        if module_is_live(raw) {
            Ok(raw)
        } else {
            Err(CUDA_ERROR_INVALID_HANDLE)
        }
    }
    fn raw_fn_h(sess: &Session, b: &mut dyn Backend, f: u64) -> u64 {
        xlat_func(b, sess.functions.get(&f).copied().unwrap_or(f))
    }
    fn raw_graph(sess: &Session, h: u64, kind: GraphKind) -> u64 {
        // Virtual graph/exec handle → real, for a call that takes a `kind`.
        // An untagged value is a real handle a pre-vhandle guest got back
        // from this session; like an unmapped virtual id, one this session
        // never created resolves to 0. So does a handle naming an object of
        // the other kind (see `GraphKind`).
        if h & VHANDLE_TAG == 0 {
            return if sess.owned_graph_reals.get(&h) == Some(&kind) {
                h
            } else {
                0
            };
        }
        // M3b (Path 3): a clone worker rebuilds inherited graphs in ITS OWN
        // context; GRAPH_TRANS holds those worker-local reals. It must win over
        // the session map, which — via the handoff registry — still carries the
        // GOLDEN's real handles for the same virtual handle (a foreign-context
        // exec that silently no-ops or faults if launched here).
        let entry = GRAPH_TRANS
            .with(|m| m.borrow().get(&h).copied())
            .or_else(|| sess.graph_vhandles.lock().unwrap().get(&h).copied());
        match entry {
            Some((k, real)) if k == kind => real,
            _ => 0,
        }
    }
    // Resolve the handle a destroy of kind `kind` is about to free and retire
    // it: neither `h` nor any other virtual id of the object resolves
    // afterwards, when the address may be free or hold an object of the other
    // kind. A handle naming an object of the other kind is left alone.
    // Returns the real handle with every name it went by.
    fn retire_graph(sess: &mut Session, h: u64, kind: GraphKind) -> (u64, Vec<u64>) {
        let real = raw_graph(sess, h, kind);
        let mut names = vec![h];
        if real != 0 {
            sess.graph_vhandles
                .lock()
                .unwrap()
                .retain(|&vh, &mut (_, r)| {
                    if r == real && vh != h {
                        names.push(vh);
                    }
                    vh != h && r != real
                });
            // A clone's patched exec is also reached through the inherited
            // exec it stands in for.
            sess.clone_graph_execs
                .retain(|_, &mut patched| patched != real);
        }
        (real, names)
    }
    fn raw_pool(sess: &Session, pool: u64) -> CuResult<u64> {
        let pool = raw(&sess.mem_pools, pool)?;
        worker_handle_use(&WORKER_MEM_POOLS, pool)
            .then_some(pool)
            .ok_or(CUDA_ERROR_INVALID_HANDLE)
    }
    fn raw_event(sess: &Session, event: u64) -> CuResult<u64> {
        // Same raw-on-the-wire convention as streams. The table holds the
        // events this session imported with IpcOpenEventHandle. An id in it
        // is a second name for an event that is destroyed by its raw pointer
        // (a same-context open borrows the producer's event), so it goes
        // through the same liveness check as the pointer itself.
        match sess.events.get(&event) {
            Some(&raw) => live_event(raw),
            None => live_event(event),
        }
    }
    // Copy-on-write any shared weight buffer this request writes, then rewrite
    // inherited device pointers to this clone's private copies (both no-ops
    // unless this is an isolating clone).
    if let Err(code) = cow_worker_vmm_written(sess, b, &req) {
        return (code, Response::Ok);
    }
    cow_written(sess, b, &req);
    let req = translate_dptrs(&sess.dptr_trans, req);
    let trace = optrace_summary(&req);
    if let Some(_l) = &trace {
        optrace_write(&format!("BEGIN {_l}"), -999);
    }
    let r: CuResult<Response> = (|| match req {
        Request::Init {
            proto_hash,
            resume_token,
        } => {
            if proto_hash != crate::PROTO_HASH {
                eprintln!(
                    "[smolvm-cuda] PROTOCOL MISMATCH: client wire hash {:016x} != server {:016x} \
                     — the guest shim and host server were built from different source. \
                     Rebuild and restage both. Refusing the connection to avoid corruption.",
                    proto_hash,
                    crate::PROTO_HASH
                );
                // CUDA_ERROR_NOT_SUPPORTED — surfaced at cuInit, loud and early.
                Err(CUDA_ERROR_NOT_SUPPORTED)
            } else {
                // Adopt the parent's handle map if resuming, and hand back this
                // session's token so a later fork-clone can resume from us. The
                // backend hands off its cuBLAS/cuDNN descriptors; mirror that for
                // the session-level captured-graph map under the same token.
                let token = b.begin_session(resume_token);
                graph_handoff_register(&sess.graph_vhandles, resume_token, token);
                dptr_handoff_register(&sess.alloc_table, token);
                vmm_handoff_register(&sess.vmm_ranges, token);
                // A resuming channel belongs to the SAME guest process as its
                // parent, and GoldenLayout is process-scoped fork-handoff
                // metadata (modules, upload coverage, library-handle creates).
                // SHARE the parent's layout instead of registering a fresh one,
                // or records split across channels: a cuBLAS handle created on
                // one channel is then missing from the layout the fork stages,
                // and every clone's replay lacks it (vh-miss →
                // NOT_INITIALIZED on the clone's first GEMM).
                if resume_token != 0 {
                    if let Some(parent) = layout_handoff_adopt(resume_token) {
                        sess.golden_layout = parent;
                    }
                }
                layout_handoff_register(&sess.golden_layout, token);
                // Isolation-mode clone: defer copying the parent's buffers until
                // the first PrimaryCtxRetain, when a context is actually current.
                if resume_token != 0 && fork_isolate_enabled() {
                    sess.pending_isolate = resume_token;
                }
                b.init()?;
                // Resolve an automatic pool share once, after CUDA is
                // initialized, and reuse that exact byte limit for every
                // later allocation on this connection. This keeps one
                // session's advertised and enforced capacity stable while
                // removing a driver query from the allocation hot path.
                if sess.vram_limit_bytes.is_none() {
                    if let Some(pool_size) = sess.fork_pool_size.filter(|&n| n > 0) {
                        let device = if sess.device_pinned {
                            sess.device_base
                        } else {
                            0
                        };
                        let total = b.device_total_mem(device)?;
                        sess.vram_limit_bytes =
                            Some(pool_vram_limit(total, pool_size, sess.fork_clone));
                    }
                }
                Ok(Response::Handle(token))
            }
        }
        Request::DeviceGetCount => {
            if sess.device_pinned {
                // Pinned sessions see exactly one device (their pin).
                return Ok(Response::Count(1));
            }
            b.device_get_count().map(Response::Count)
        }
        Request::DeviceGetName { device } => {
            b.device_get_name(dev(sess, device)).map(Response::Name)
        }
        Request::DeviceTotalMem { device } => b
            .device_total_mem(dev(sess, device))
            .map(|total| Response::Bytes(total.min(session_vram_limit(sess, total)))),
        Request::DriverGetVersion => b.driver_get_version().map(Response::Count),
        Request::DeviceGetAttribute { attrib, device } => b
            .device_get_attribute(attrib, dev(sess, device))
            .map(Response::Count),
        Request::DeviceGetUuid { device } => b
            .device_get_uuid(dev(sess, device))
            .map(|u| Response::Data(u.to_vec())),
        Request::DeviceGetPciBusId { device } => b
            .device_get_pci_bus_id(dev(sess, device))
            .map(Response::Name),
        Request::DeviceGetByPciBusId { pci_bus_id } => {
            let physical = b.device_get_by_pci_bus_id(&pci_bus_id)?;
            if sess.device_pinned {
                if physical != sess.device_base {
                    return Err(101); // CUDA_ERROR_INVALID_DEVICE
                }
                Ok(Response::Count(0))
            } else {
                Ok(Response::Count(physical))
            }
        }
        Request::DeviceCanAccessPeer { device, peer } => b
            .device_can_access_peer(dev(sess, device), dev(sess, peer))
            .map(Response::Count),
        Request::DeviceEnablePeerAccess { peer, flags } => {
            if flags != 0 {
                return Err(CUDA_ERROR_INVALID_VALUE);
            }
            if sess.current_context == 0 {
                return Err(201); // CUDA_ERROR_INVALID_CONTEXT
            }
            let peer = dev(sess, peer);
            let peer_ctx = ensure_primary_context(sess, b, peer)?;
            b.ctx_enable_peer_access(peer_ctx, flags)?;
            sess.peer_contexts.insert(peer, peer_ctx);
            Ok(Response::Ok)
        }
        Request::DeviceDisablePeerAccess { peer } => {
            let peer = dev(sess, peer);
            let peer_ctx = sess
                .peer_contexts
                .remove(&peer)
                .or_else(|| sess.primary_contexts.get(&peer).copied())
                .ok_or(CUDA_ERROR_INVALID_VALUE)?;
            b.ctx_disable_peer_access(peer_ctx)?;
            Ok(Response::Ok)
        }
        Request::CtxCreate { device } => {
            let device = dev(sess, device);
            let raw = b.ctx_create(device)?;
            let id = sess.mint();
            sess.contexts.insert(id, raw);
            sess.owned_contexts.insert(raw);
            sess.context_devices.insert(raw, device);
            sess.current_context = raw;
            Ok(Response::Handle(id))
        }
        Request::CtxDestroy { ctx } => {
            let raw = raw(&sess.contexts, ctx)?;
            // Only what `CtxCreate` made: a primary context is every session's,
            // and trying would take all of their handles out of use meanwhile.
            if !sess.owned_contexts.contains(&raw) {
                return Err(CUDA_ERROR_INVALID_CONTEXT);
            }
            destroy_context(b, raw)?;
            sess.contexts.remove(&ctx);
            sess.owned_contexts.remove(&raw);
            sess.context_devices.remove(&raw);
            if sess.current_context == raw {
                sess.current_context = 0;
            }
            Ok(Response::Ok)
        }
        Request::CtxSetCurrent { ctx } => {
            let raw_ctx = if ctx == 0 {
                0
            } else {
                raw(&sess.contexts, ctx)?
            };
            b.ctx_set_current(raw_ctx)?;
            sess.current_context = raw_ctx;
            Ok(Response::Ok)
        }
        Request::CtxGetStreamPriorityRange => b
            .ctx_get_stream_priority_range()
            .map(|(least, greatest)| Response::Pair(least as i64 as u64, greatest as i64 as u64)),
        Request::PrimaryCtxRetain { device } => {
            let device = dev(sess, device);
            let raw = retain_primary_context(sess, b, device)?;
            let id = sess.mint();
            sess.contexts.insert(id, raw);
            // Copy-on-fork (isolation mode): now that the primary context is
            // current on this thread, give this clone private copies of the
            // parent's device buffers and record the pointer translation, so its
            // inherited dptrs resolve to disjoint VRAM from sibling clones.
            if sess.pending_isolate != 0 {
                let parent = std::mem::take(&mut sess.pending_isolate);
                // SMOLVM_CUDA_FORK_COPY_ALL forces every buffer private (weights
                // too) — maximal isolation at N× the VRAM. Default shares the
                // read-only weights (copy-on-write) so clones fit alongside the golden.
                let copy_all = std::env::var_os("SMOLVM_CUDA_FORK_COPY_ALL").is_some();
                // In a clone WORKER (layout env set), reconstruction already
                // placed/copied everything; the in-daemon copy branches below
                // must not run. They originally no-op'd because the worker's
                // handoff registries were empty — but a LATE-ATTACHED channel
                // Inits after the primary session re-registered the clone's
                // own ranges under the same token, and copying those would
                // snapshot live clone state into stale "private copies"
                // (VMM ranges are address-preserved in workers: translating
                // them is wrong even when the copy succeeds).
                let in_worker = std::env::var_os("SMOLVM_CUDA_CLONE_LAYOUT").is_some();
                let (mut copied, mut shared, mut cbytes, mut sbytes) = (0u64, 0u64, 0u64, 0u64);
                if let Some(allocs) = dptr_handoff_snapshot(parent).filter(|_| !in_worker) {
                    for (gdptr, size, loaded) in allocs {
                        if loaded && !copy_all {
                            // Weight/constant: share the parent's copy (read in
                            // place, no translation). Copied-on-write only if the
                            // clone actually writes it (see `cow_written`).
                            sess.shared_ranges.push((gdptr, size));
                            shared += 1;
                            sbytes += size;
                            continue;
                        }
                        if let Ok(cdptr) = b.mem_alloc(size) {
                            let _ = b.memcpy_dtod(cdptr, gdptr, size);
                            sess.dptr_trans.push((gdptr, size, cdptr));
                            own_allocation(sess, cdptr, size);
                            sess.alloc_table
                                .lock()
                                .unwrap()
                                .insert(cdptr, (size, false));
                            copied += 1;
                            cbytes += size;
                        }
                    }
                }
                // VMM-mapped ranges (torch's expandable_segments pool) never
                // enter alloc_table, so copy each privately here — ALWAYS, since
                // an expandable segment mixes weights + activations and can't be
                // shared read-only. Without this a clone inherits the golden's
                // raw VMM addresses untranslated (the 0-copies bug).
                if let Some(vmm) = vmm_handoff_snapshot(parent).filter(|_| !in_worker) {
                    for (gva, size) in vmm {
                        if let Ok(cdptr) = b.mem_alloc(size) {
                            let _ = b.memcpy_dtod(cdptr, gva, size);
                            sess.dptr_trans.push((gva, size, cdptr));
                            own_allocation(sess, cdptr, size);
                            sess.alloc_table
                                .lock()
                                .unwrap()
                                .insert(cdptr, (size, false));
                            copied += 1;
                            cbytes += size;
                        }
                    }
                }
                // Worker-mode: reconstruction already made private copies of the
                // golden's non-VMM allocations (the daemon-process registries
                // above are empty in a worker) — adopt them into this session's
                // translation exactly like the copies made in-daemon. Adoption
                // is non-draining and ownerless: every channel's session needs
                // the same translations (the guest launches kernels on more
                // than one channel), and no session may free the copies on
                // close — they live until the worker process exits.
                for (gdptr, size, cdptr) in worker_alloc_trans_snapshot() {
                    sess.dptr_trans.push((gdptr, size, cdptr));
                    sess.alloc_table
                        .lock()
                        .unwrap()
                        .insert(cdptr, (size, false));
                    copied += 1;
                    cbytes += size;
                }
                // Pointer translation uses a binary search over allocation bases.
                sort_trans(&mut sess.dptr_trans);
                // Forwarded CUDA libraries use the same pointer map.
                gpu::set_lib_trans(&sess.dptr_trans);
                // Capture-replay logs remain process-global so late-attached channels can
                // fetch unseen graphs on demand instead of inheriting an empty thread-local.
                let inherited_graphs = worker_graph_oplogs_len();
                eprintln!(
                    "[cuda-fork-isolate] clone resumed token {parent}: {copied} private copies \
                     ({cbytes} B), {shared} shared read-only ({sbytes} B), \
                     {inherited_graphs} inherited graph logs"
                );
                // Pre-warming is explicitly enabled with SMOLVM_CUDA_PREREPLAY=1. Two stages
                // move one-time clone costs off the first-request path:
                // (1) eagerly reload every staged golden module — first-touch
                // kernel launches (prefill, eager ops) stop paying per-module
                // reload stalls; (2) re-capture every inherited graph now
                // rather than lazily at first launch. Failures are left for
                // the lazy paths to retry; later sessions adopt from the
                // registry.
                if prereplay_enabled() {
                    let mods = staged_module_handles();
                    if !mods.is_empty() {
                        let t0 = std::time::Instant::now();
                        let mut loaded = 0u32;
                        for g in mods {
                            if xlat_mod(b, g) != g {
                                loaded += 1;
                            }
                        }
                        eprintln!(
                            "[p3b] pre-warm: {loaded} module(s) ready in {} ms",
                            t0.elapsed().as_millis()
                        );
                    }
                }
                if prereplay_enabled() {
                    for (_, exec_vh, ops) in worker_graph_oplogs_peek() {
                        sess.clone_graph_oplogs.entry(exec_vh).or_insert(ops);
                    }
                }
                if !sess.clone_graph_oplogs.is_empty() && prereplay_enabled() {
                    let t0 = std::time::Instant::now();
                    let execs: Vec<u64> = sess.clone_graph_oplogs.keys().copied().collect();
                    let (mut fresh, mut adopted, mut deferred) = (0u32, 0u32, 0u32);
                    for exec_vh in execs {
                        if let Some(exec) = replayed_exec_get(exec_vh) {
                            adopt_replayed_exec(sess, exec_vh, exec);
                            adopted += 1;
                            continue;
                        }
                        match replay_capture_graph(sess, b, exec_vh) {
                            Ok(exec) => {
                                replayed_exec_put(exec_vh, exec);
                                adopt_replayed_exec(sess, exec_vh, exec);
                                fresh += 1;
                            }
                            Err(e) => {
                                eprintln!(
                                    "[p3b] pre-replay exec {exec_vh:#x} failed st={e}; \
                                     left for lazy retry"
                                );
                                deferred += 1;
                            }
                        }
                    }
                    eprintln!(
                        "[p3b] pre-replay: {fresh} re-captured, {adopted} adopted, \
                         {deferred} deferred in {} ms",
                        t0.elapsed().as_millis()
                    );
                }
                if std::env::var_os("SMOLVM_CUDA_GRAPH_DEBUG").is_some() {
                    // Scan the copied buffers for 8-byte values that fall inside a
                    // golden allocation range: those are DEVICE-STORED POINTERS that
                    // node-arg translation can't reach. fp16/fp32 data almost never
                    // forms a 0x7f..-class address, so any hits are real.
                    let mut ranges: Vec<(u64, u64)> = sess
                        .dptr_trans
                        .iter()
                        .map(|&(b, s, _)| (b, b + s))
                        .collect();
                    ranges.extend(sess.shared_ranges.iter().map(|&(b, s)| (b, b + s)));
                    let copies: Vec<(u64, u64)> =
                        sess.dptr_trans.iter().map(|&(_, s, c)| (c, s)).collect();
                    let (mut found, mut sample) = (0u64, Vec::new());
                    for (cptr, size) in copies {
                        if let Ok(bytes) = b.memcpy_dtoh(cptr, size, 0) {
                            for ch in bytes.as_chunks::<8>().0 {
                                let v = u64::from_ne_bytes(*ch);
                                if ranges.iter().any(|&(lo, hi)| v >= lo && v < hi) {
                                    found += 1;
                                    if sample.len() < 6 {
                                        sample.push(v);
                                    }
                                }
                            }
                        }
                    }
                    eprintln!(
                        "[cuda-fork-isolate] DEVICE-STORED golden pointers in copies: {found} (e.g. {sample:#x?})"
                    );
                }
            }
            Ok(Response::Handle(id))
        }
        Request::PrimaryCtxRelease { device } => {
            let device = dev(sess, device);
            // The driver counts primary-context references per process, so
            // every session served by one daemon draws on the same count. A
            // release this session holds no retain for would give up another
            // session's reference and, at zero, reset the context under it:
            // refuse it here, as the driver does when nothing is retained.
            let Some(count) = sess.primary_retains.get_mut(&device) else {
                return Err(CUDA_ERROR_INVALID_CONTEXT);
            };
            *count = count.saturating_sub(1);
            if *count == 0 {
                sess.primary_retains.remove(&device);
                if let Some(ctx) = sess.primary_contexts.remove(&device) {
                    sess.context_devices.remove(&ctx);
                }
            }
            release_primary_context(b, device).map(|_| Response::Ok)
        }
        Request::ModuleLoadData { image } => {
            // Return the raw CUmodule as the wire handle (context-scoped, so it
            // survives a fork-clone reconnect). Still tracked for reclaim.
            if let Some(p) = std::env::var_os("SMOLVM_CUDA_DUMP_LOADING") {
                let _ = std::fs::write(&p, &image);
            }
            let raw = b.module_load_data(&image)?;
            worker_module_register(raw, b.ctx_get_current());
            sess.owned_modules.insert(raw);
            let image: std::sync::Arc<[u8]> = image.into();
            // Feed the process-wide image cache so later replicas can load by
            // hash without re-shipping the bytes (LibCall 6/1).
            module_cache_put(image.clone());
            // M3a: keep the image so a Path-3 clone worker can reload the module in
            // its own context and remap this inherited handle.
            if path3_enabled() {
                let mut layout = sess.golden_layout.lock().unwrap();
                #[cfg(target_os = "linux")]
                retain_module_image(&mut layout, raw, &image);
                layout.modules.insert(raw, image);
                layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
            }
            Ok(Response::Handle(raw))
        }
        Request::ModuleGetFunction { module, name } => {
            let raw_mod = raw_module(sess, b, module)?;
            // Raw CUfunction on the wire: valid across connections in the shared
            // primary context, so a forked clone keeps its parent's functions.
            let raw_fn = b.module_get_function(raw_mod, &name)?;
            if path3_enabled() {
                let mut layout = sess.golden_layout.lock().unwrap();
                layout.functions.insert(raw_fn, (raw_mod, name.clone()));
                layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
            }
            Ok(Response::Handle(raw_fn))
        }
        Request::ModuleGetGlobal { module, name } => {
            let raw_mod = raw_module(sess, b, module)?;
            let (dptr, bytes) = b.module_get_global(raw_mod, &name)?;
            let mut out = Vec::with_capacity(16);
            out.extend_from_slice(&dptr.to_le_bytes());
            out.extend_from_slice(&bytes.to_le_bytes());
            Ok(Response::Data(out))
        }
        Request::ModuleUnload { module } => {
            // Only unload a module THIS worker created (WORKER_MODULES). A handle
            // it doesn't own is a foreign/golden-context module inherited via COW
            // (or already freed); cuModuleUnload would deref it in the wrong
            // context and SIGSEGV the driver. Skipping is correct — the worker
            // never allocated it, and its own modules are freed on ctx teardown.
            if let Ok(raw_mod) = raw_module(sess, b, module) {
                if worker_module_take(raw_mod) {
                    b.module_unload(raw_mod)?;
                    // A clone has nothing to reload for an unloaded module, and
                    // keeping its image would let upload/unload cycles grow the
                    // layout and its store by the guest's traffic.
                    if path3_enabled() {
                        forget_module(&mut sess.golden_layout.lock().unwrap(), raw_mod);
                    }
                }
                sess.owned_modules.remove(&raw_mod);
            }
            sess.modules.remove(&module);
            Ok(Response::Ok)
        }
        Request::FuncGetParamInfo { function } => {
            let raw_fn = raw_fn_h(sess, b, function);
            let sizes = b.func_get_param_info(raw_fn)?;
            let mut out = Vec::with_capacity(sizes.len() * 4);
            for s in sizes {
                out.extend_from_slice(&s.to_le_bytes());
            }
            Ok(Response::Data(out))
        }
        Request::FuncSetAttribute {
            function,
            attrib,
            value,
        } => {
            let raw_fn = raw_fn_h(sess, b, function);
            b.func_set_attribute(raw_fn, attrib, value)?;
            // Record for clone replay only what the backend accepted: a
            // refused request (forged handle, unknown attribute) changed
            // nothing in the golden and must not grow its layout.
            if path3_enabled() {
                let mut layout = sess.golden_layout.lock().unwrap();
                record_func_attr(&mut layout, raw_fn, attrib, value);
                layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
            }
            Ok(Response::Ok)
        }
        Request::HostGetDevicePointer { source, address } => b
            .host_get_device_pointer(source, address)
            .map(Response::Handle),
        Request::FuncGetAttribute { function, attrib } => {
            let raw_fn = raw_fn_h(sess, b, function);
            b.func_get_attribute(raw_fn, attrib).map(Response::Count)
        }
        Request::MemAlloc { bytes } => {
            // Per-connection VRAM quota, assigned by the host proxy or the
            // legacy process environment: a guest may not allocate past its
            // budget, and CUDA's native out-of-memory status reaches the app.
            let limit = allocation_vram_limit(sess, b)?;
            let used: u64 = sess.owned_dptrs.values().sum::<u64>()
                + sess.owned_vmm_handles.values().sum::<u64>();
            if used.saturating_add(bytes) > limit {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
            }
            b.mem_alloc(bytes).map(|d| {
                own_allocation(sess, d, bytes);
                sess.alloc_table.lock().unwrap().insert(d, (bytes, false));
                Response::Dptr(d)
            })
        }
        Request::MemFree { dptr } => {
            // `dptr` is already translated to the clone's copy (if inherited).
            sess.owned_dptrs.remove(&dptr);
            device_range_forget(RangeKind::Allocation, dptr);
            withdraw_ipc_handle(&mut sess.ipc_exported_mem, dptr);
            sess.alloc_table.lock().unwrap().remove(&dptr);
            // (removal returns the freed size to the quota ledger)
            if sess.fork_clone && worker_identity_alloc(dptr) {
                // Address-preserved ordinary allocations are subranges of
                // larger VMM-backed regions. They cannot be individually
                // cuMemFree'd; keep the region until worker teardown and make
                // the inherited cudaFree report success to the guest.
                Ok(Response::Ok)
            } else {
                b.mem_free(dptr).map(|_| Response::Ok)
            }
        }
        Request::MemPoolCreate {
            alloc_type,
            handle_types,
            location_type,
            location_id,
            max_size,
            usage,
        } => {
            let location_id = if location_type == 1 {
                dev(sess, location_id)
            } else {
                location_id
            };
            let pool = b.mem_pool_create(
                alloc_type,
                handle_types,
                location_type,
                location_id,
                max_size,
                usage,
            )?;
            let id = sess.mint();
            worker_handle_register(&WORKER_MEM_POOLS, pool, 0);
            sess.mem_pools.insert(id, pool);
            sess.owned_mem_pools.insert(pool);
            Ok(Response::Handle(id))
        }
        Request::MemPoolDestroy { pool } => {
            let pool = raw(&sess.mem_pools, pool)?;
            // Only its creator destroys a pool; a default pool is the driver's.
            if !sess.owned_mem_pools.contains(&pool) || !worker_handle_take(&WORKER_MEM_POOLS, pool)
            {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            if let Err(code) = b.mem_pool_destroy(pool) {
                worker_handle_register(&WORKER_MEM_POOLS, pool, 0);
                return Err(code);
            }
            // Every id for the pool goes with it, not only the one named:
            // DeviceGetMemPool mints another whenever it is the current pool.
            sess.mem_pools.retain(|_, live| *live != pool);
            sess.owned_mem_pools.remove(&pool);
            Ok(Response::Ok)
        }
        Request::MemPoolSetAttribute { pool, attr, value } => {
            let raw_pool = raw_pool(sess, pool)?;
            b.mem_pool_set_attribute(raw_pool, attr, value)
                .map(|_| Response::Ok)
        }
        Request::MemPoolGetAttribute { pool, attr } => {
            let raw_pool = raw_pool(sess, pool)?;
            b.mem_pool_get_attribute(raw_pool, attr)
                .map(Response::Bytes)
        }
        Request::MemPoolSetAccess {
            pool,
            mut descriptors,
        } => {
            let raw_pool = raw_pool(sess, pool)?;
            for (location_type, location_id, _) in &mut descriptors {
                if *location_type == 1 {
                    *location_id = dev(sess, *location_id);
                }
            }
            b.mem_pool_set_access(raw_pool, &descriptors)
                .map(|_| Response::Ok)
        }
        Request::MemPoolGetAccess {
            pool,
            location_type,
            location_id,
        } => {
            let raw_pool = raw_pool(sess, pool)?;
            let location_id = if location_type == 1 {
                dev(sess, location_id)
            } else {
                location_id
            };
            b.mem_pool_get_access(raw_pool, location_type, location_id)
                .map(Response::Bytes)
        }
        Request::MemPoolTrimTo { pool, min_bytes } => {
            let raw_pool = raw_pool(sess, pool)?;
            b.mem_pool_trim_to(raw_pool, min_bytes)
                .map(|_| Response::Ok)
        }
        Request::MemAllocFromPoolAsync {
            bytes,
            pool,
            stream,
        } => {
            let limit = allocation_vram_limit(sess, b)?;
            let used: u64 = sess.owned_dptrs.values().sum::<u64>()
                + sess.owned_vmm_handles.values().sum::<u64>();
            if used.saturating_add(bytes) > limit {
                return Err(2);
            }
            let raw_pool = raw_pool(sess, pool)?;
            let dptr = b.mem_alloc_from_pool_async(bytes, raw_pool, raw_stream(sess, stream)?)?;
            own_allocation(sess, dptr, bytes);
            sess.alloc_table
                .lock()
                .unwrap()
                .insert(dptr, (bytes, false));
            Ok(Response::Dptr(dptr))
        }
        Request::MemAllocAsync { bytes, stream } => {
            let limit = allocation_vram_limit(sess, b)?;
            let used: u64 = sess.owned_dptrs.values().sum::<u64>()
                + sess.owned_vmm_handles.values().sum::<u64>();
            if used.saturating_add(bytes) > limit {
                return Err(2);
            }
            let dptr = b.mem_alloc_async(bytes, raw_stream(sess, stream)?)?;
            own_allocation(sess, dptr, bytes);
            sess.alloc_table
                .lock()
                .unwrap()
                .insert(dptr, (bytes, false));
            Ok(Response::Dptr(dptr))
        }
        Request::MemFreeAsync { dptr, stream } => {
            let stream = raw_stream(sess, stream)?;
            device_range_forget(RangeKind::Allocation, dptr);
            if let Err(code) = b.mem_free_async(dptr, stream) {
                if sess.owned_dptrs.contains_key(&dptr) {
                    device_range_register(RangeKind::Allocation, dptr);
                }
                return Err(code);
            }
            sess.owned_dptrs.remove(&dptr);
            withdraw_ipc_handle(&mut sess.ipc_exported_mem, dptr);
            sess.alloc_table.lock().unwrap().remove(&dptr);
            Ok(Response::Ok)
        }
        Request::DeviceGetDefaultMemPool { device } => {
            let pool = b.device_get_default_mem_pool(dev(sess, device))?;
            worker_handle_register(&WORKER_MEM_POOLS, pool, 0);
            let id = sess.mint();
            sess.mem_pools.insert(id, pool);
            Ok(Response::Handle(id))
        }
        Request::DeviceGetMemPool { device } => {
            let device = dev(sess, device);
            let pool = b.device_get_mem_pool(device)?;
            // Another connection may destroy the pool at any time, so it gets an
            // id only while it is live, and each use of the id asks again.
            if !worker_handle_use(&WORKER_MEM_POOLS, pool) {
                if b.device_get_default_mem_pool(device)? != pool {
                    return Err(CUDA_ERROR_INVALID_HANDLE);
                }
                worker_handle_register(&WORKER_MEM_POOLS, pool, 0);
            }
            let id = sess.mint();
            sess.mem_pools.insert(id, pool);
            Ok(Response::Handle(id))
        }
        Request::DeviceSetMemPool { device, pool } => {
            let raw_pool = raw_pool(sess, pool)?;
            b.device_set_mem_pool(dev(sess, device), raw_pool)
                .map(|_| Response::Ok)
        }
        Request::MemcpyHtoD { dptr, stream, data } => {
            mark_loaded(&sess.alloc_table, dptr); // H2D write → weight/read-only
            if path3_enabled() {
                mark_loaded_vmm(&sess.golden_layout, dptr, data.len() as u64, Some(&data));
            }
            b.memcpy_htod(dptr, &data, raw_stream(sess, stream)?)
                .map(|_| Response::Ok)
        }
        Request::MemcpyDtoH {
            dptr,
            bytes,
            stream,
        } => {
            // Bound the count before a backend sizes its reply buffer from
            // it: the reply has to fit one frame (`write_msg` refuses more)
            // and the guest client reads in 64 MiB chunks, so a larger count
            // is never a legitimate request, only an allocation the host
            // cannot satisfy (which would abort the serving process).
            if bytes > crate::proto::MAX_MSG as u64 {
                return Err(CUDA_ERROR_INVALID_VALUE);
            }
            let raw = raw_stream(sess, stream)?;
            let data = b.memcpy_dtoh(dptr, bytes, raw)?;
            complete_auto_graph_measurements(sess, Some(raw));
            Ok(Response::Data(data))
        }
        Request::MemcpyDtoD { dst, src, bytes } => {
            b.memcpy_dtod(dst, src, bytes).map(|_| Response::Ok)
        }
        Request::MemcpyPeerAsync {
            dst,
            dst_device,
            src,
            src_device,
            bytes,
            stream,
        } => {
            let dst_device = dev(sess, dst_device);
            let src_device = dev(sess, src_device);
            let dst_ctx = ensure_primary_context(sess, b, dst_device)?;
            let src_ctx = ensure_primary_context(sess, b, src_device)?;
            let raw_stream = raw_stream(sess, stream)?;
            b.memcpy_peer_async(dst, dst_ctx, src, src_ctx, bytes, raw_stream)?;
            Ok(Response::Ok)
        }
        Request::IpcGetMemHandle { dptr } => {
            let Some(&bytes) = sess.owned_dptrs.get(&dptr) else {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            };
            if sess.current_context == 0 {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            let device = sess
                .context_devices
                .get(&sess.current_context)
                .copied()
                .ok_or(CUDA_ERROR_INVALID_CONTEXT)?;
            let handle = b.ipc_get_mem_handle(dptr)?;
            let token = publish_ipc_handle(
                &mut sess.ipc_exported_mem,
                dptr,
                IpcExport::Memory {
                    dptr,
                    handle,
                    bytes,
                    context: sess.current_context,
                    device,
                },
            )?;
            Ok(Response::Data(token.to_vec()))
        }
        Request::IpcOpenMemHandle { handle, flags } => {
            if flags & !1 != 0 || sess.current_context == 0 {
                return Err(CUDA_ERROR_INVALID_VALUE);
            }
            let IpcExport::Memory {
                dptr: producer_dptr,
                handle,
                bytes,
                context,
                device,
            } = resolve_ipc_handle(&handle)?
            else {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            };
            let current_device = sess
                .context_devices
                .get(&sess.current_context)
                .copied()
                .ok_or(CUDA_ERROR_INVALID_CONTEXT)?;
            let (dptr, needs_close) = if sess.current_context == context {
                (producer_dptr, false)
            } else {
                match b.ipc_open_mem_handle(handle, flags) {
                    Ok(imported) => (imported, true),
                    // All sessions live in one daemon process, while CUDA IPC
                    // rejects importing a handle into its exporting process.
                    // UVA peer access is the in-process equivalent and keeps
                    // the producer allocation at the same address.
                    Err(201) if current_device != device => {
                        match b.ctx_enable_peer_access(context, 0) {
                            Ok(()) | Err(704) => {}
                            Err(code) => return Err(code),
                        }
                        (producer_dptr, false)
                    }
                    Err(code) => return Err(code),
                }
            };
            sess.ipc_opened_mem.insert(dptr, (bytes, needs_close));
            Ok(Response::Dptr(dptr))
        }
        Request::IpcCloseMemHandle { dptr } => {
            let Some((_, needs_close)) = sess.ipc_opened_mem.remove(&dptr) else {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            };
            if needs_close {
                b.ipc_close_mem_handle(dptr)?;
            }
            Ok(Response::Ok)
        }
        Request::IpcGetEventHandle { event } => {
            let event = raw_event(sess, event)?;
            if !sess.owned_events.contains(&event) {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            let handle = b.ipc_get_event_handle(event)?;
            let token = publish_ipc_handle(
                &mut sess.ipc_exported_events,
                event,
                IpcExport::Event {
                    event,
                    handle,
                    context: sess.current_context,
                },
            )?;
            Ok(Response::Data(token.to_vec()))
        }
        Request::IpcOpenEventHandle { handle } => {
            let IpcExport::Event {
                event: producer_event,
                handle,
                context,
            } = resolve_ipc_handle(&handle)?
            else {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            };
            // The token outlives the event (it lasts until the exporter
            // disconnects): never open one whose event is already destroyed.
            live_event(producer_event)?;
            let (event, needs_destroy) = if sess.current_context == context {
                (producer_event, false)
            } else {
                match b.ipc_open_event_handle(handle) {
                    Ok(imported) => {
                        // Live like an event this worker created, so that
                        // `raw_event` admits it until it is destroyed.
                        worker_handle_register(&WORKER_EVENTS, imported, b.ctx_get_current());
                        (imported, true)
                    }
                    Err(201) => (producer_event, false),
                    Err(code) => return Err(code),
                }
            };
            let id = sess.mint();
            sess.events.insert(id, event);
            sess.ipc_opened_events.insert(id, needs_destroy);
            Ok(Response::Handle(id))
        }
        Request::MemsetD8 { dptr, value, bytes } => {
            b.memset_d8(dptr, value, bytes).map(|_| Response::Ok)
        }
        Request::MemGetInfo => b
            .mem_get_info()
            .map(|(free, total)| virtual_memory_info(sess, free, total))
            .map(|(free, total)| Response::Pair(free, total)),
        Request::LaunchKernel {
            function,
            grid,
            block,
            shared_bytes,
            stream,
            params,
        } => {
            let raw_fn = raw_fn_h(sess, b, function);
            let raw_str = raw_stream(sess, stream)?;
            b.launch_kernel(raw_fn, grid, block, shared_bytes, raw_str, &params)
                .map(|_| Response::Ok)
        }
        Request::LaunchKernelPacked {
            function,
            grid,
            block,
            shared_bytes,
            stream,
            args,
        } => {
            let raw_fn = raw_fn_h(sess, b, function);
            let raw_str = raw_stream(sess, stream)?;
            b.launch_kernel_packed(raw_fn, grid, block, shared_bytes, raw_str, &args)
                .map(|_| Response::Ok)
        }
        Request::CtxSynchronize => {
            b.ctx_synchronize()?;
            complete_auto_graph_measurements(sess, None);
            Ok(Response::Ok)
        }
        // Streams hand back the RAW host pointer, not a session-minted id.
        // Streams are context-scoped and every connection retains the same
        // device primary context — but one guest process holds SEPARATE
        // connections (runtime shim + driver shim), so a per-session id minted
        // on one is garbage on the other: torch's capture stream (runtime)
        // fed to a Triton kernel launch (driver) came back INVALID_HANDLE.
        // Raw pointers are valid on every connection, like device pointers.
        Request::StreamCreate { flags } => {
            if sess.owned_streams.len() >= MAX_SESSION_STREAMS {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
            }
            b.stream_create(flags).map(|st| {
                sess.owned_streams.insert(st);
                worker_handle_register(&WORKER_STREAMS, st, b.ctx_get_current());
                if path3_enabled() {
                    let mut layout = sess.golden_layout.lock().unwrap();
                    layout.streams.insert(st, flags);
                    layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
                }
                Response::Handle(st)
            })
        }
        Request::StreamBeginCapture { stream, mode } => {
            let raw = raw_stream(sess, stream)?;
            b.stream_begin_capture(raw, mode)?;
            // Start recording capturable ops for clone re-capture. Only the
            // golden records (path3 enabled, not itself a clone); a clone that
            // captures its own graph needs no replay log.
            if clone_graph_replay_enabled() && path3_enabled() && sess.dptr_trans.is_empty() {
                sess.capture_rec_roots.insert(stream);
                if sess.capture_rec_roots.len() == 1 && !sess.capture_rec_ambiguous {
                    sess.capture_rec = Some((stream, Vec::new()));
                    sess.capture_rec_bytes = 0;
                } else {
                    // A LibCall carries an opaque library handle rather than a
                    // directly attributable stream. Never publish a mixed log
                    // for concurrent captures: kernel-only node rebuild remains
                    // available, and library graphs fail loudly in a clone.
                    sess.capture_rec = None;
                    sess.capture_rec_ambiguous = true;
                    eprintln!(
                        "[cuda-graph] concurrent captures detected; disabling ambiguous clone replay logs"
                    );
                }
            }
            Ok(Response::Ok)
        }
        Request::ThreadExchangeCaptureMode { mode } => {
            b.thread_exchange_capture_mode(mode).map(Response::Count)
        }
        Request::StreamEndCapture { stream, graph_vh } => {
            let raw = raw_stream(sess, stream)?;
            let ended = b.stream_end_capture(raw);
            let was_recording = sess.capture_rec_roots.remove(&stream);
            if sess.capture_rec_roots.is_empty() {
                sess.capture_rec_ambiguous = false;
            }
            let g = match ended {
                Ok(graph) => graph,
                Err(error) => {
                    if was_recording {
                        sess.capture_rec = None;
                    }
                    return Err(error);
                }
            };
            let node_count = match b.graph_get_node_count(g) {
                Ok(count) => count,
                Err(error) => {
                    let _ = b.graph_destroy(g);
                    sess.capture_rec = None;
                    return Err(error);
                }
            };
            if graph_vh & VHANDLE_TAG != 0 {
                sess.graph_vhandles
                    .lock()
                    .unwrap()
                    .insert(graph_vh, (GraphKind::Graph, g));
            }
            sess.owned_graph_reals.insert(g, GraphKind::Graph);
            // Park the recorded op-log under graph_vh until GraphInstantiate
            // associates it with an exec_vh (what the clone launches).
            if let Some((recorded_stream, log)) = sess.capture_rec.take() {
                if recorded_stream != stream {
                    // An unmatched end must not publish another capture's log.
                    sess.capture_rec = Some((recorded_stream, log));
                    return Ok(Response::Pair(g, node_count));
                }
                if !log.is_empty() {
                    let ops = log.len();
                    let mut layout = sess.golden_layout.lock().unwrap();
                    if park_capture_oplog(&mut layout, graph_vh, log) {
                        eprintln!("[p3b] golden recorded {ops} ops for graph {graph_vh:#x}");
                    } else {
                        eprintln!(
                            "[cuda-graph] replay logs exceed the {} MiB clone replay budget; \
                             not keeping one for graph {graph_vh:#x}",
                            CAPTURE_REPLAY_MAX_BYTES >> 20
                        );
                    }
                }
            }
            Ok(Response::Pair(g, node_count))
        }
        Request::StreamCaptureInfo { stream } => {
            let raw = raw_stream(sess, stream)?;
            b.stream_capture_info(raw)
                .map(|(st, id)| Response::Pair(st, id))
        }
        Request::GraphInstantiate { graph, exec_vh } => {
            let real_graph = raw_graph(sess, graph, GraphKind::Graph);
            if real_graph == 0 {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            let e = b.graph_instantiate(real_graph)?;
            exec_template_register(e, real_graph); // for Path 2 clone re-instantiation
            if fork_isolate_enabled() {
                template_graph_mark(real_graph); // keep it alive for clones
            }
            // M3b (Path 3): record the graph in portable form so a clone worker
            // can rebuild it in its own context (the golden's CUgraph/exec are
            // context-scoped). Only kernel-node graphs serialize; anything else
            // returns None and simply isn't recorded (the clone then fails loud
            // on launch rather than mis-executing an unsupported graph).
            // Keyed by the exec's virtual handle: it is what a clone launches
            // and what GraphExecDestroy retires the record by. An untagged
            // exec_vh is neither (see `raw_graph`), so nothing is recorded.
            if path3_enabled() && exec_vh & VHANDLE_TAG != 0 {
                let mut layout = sess.golden_layout.lock().unwrap();
                // A reused exec_vh names the new exec from here on.
                let mut changed = layout.forget_exec(exec_vh);
                // P3b preferred: promote the parked capture-replay log (keyed by
                // graph_vh) to a `(graph_vh, exec_vh, log)` entry.
                if let Some(log) = layout.pending_oplogs.remove(&graph) {
                    eprintln!(
                        "[p3b] promoted oplog: graph {graph:#x} -> exec {exec_vh:#x} ({} ops)",
                        log.len()
                    );
                    layout.graph_oplogs.push((graph, exec_vh, log));
                    changed = true;
                }
                // Node-rebuild fallback (kernel-only graphs): kept for clones
                // whose exec has no oplog.
                if let Ok(Some(ser)) = b.graph_introspect(real_graph) {
                    layout.record_graph(graph, exec_vh, ser);
                    changed = true;
                }
                if changed {
                    layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
                }
            }
            if exec_vh & VHANDLE_TAG != 0 {
                sess.graph_vhandles
                    .lock()
                    .unwrap()
                    .insert(exec_vh, (GraphKind::Exec, e));
            }
            sess.owned_graph_reals.insert(e, GraphKind::Exec);
            Ok(Response::Handle(e))
        }
        Request::GraphLaunch { graph_exec, stream } => {
            // P3b: an inherited exec with a capture-replay log re-captures the
            // recorded ops in THIS clone's context (translating every pointer /
            // handle through the normal dispatch path) instead of rebuilding
            // nodes — the only path that reproduces cuBLAS-kernel and non-kernel
            // graph nodes. Built once, then launched like a clone-owned graph.
            // Normally satisfied by pre-replay at resume; this is the lazy
            // fallback (and retry path for deferred pre-replays).
            if clone_graph_replay_enabled()
                && !sess.owned_graph_reals.contains_key(&raw_graph(
                    sess,
                    graph_exec,
                    GraphKind::Exec,
                ))
            {
                // Registry FIRST, independent of this session's oplog stash:
                // spawn pre-warm re-captures on the worker main thread, while
                // the resumed session may serve on an attached channel whose
                // thread-local oplogs were never seeded — the registry is the
                // process-wide truth. Empty outside clone workers, so this is
                // a no-op for golden/daemon sessions.
                if let Some(exec) = replayed_exec_get(graph_exec) {
                    adopt_replayed_exec(sess, graph_exec, exec);
                    let raw = raw_stream(sess, stream)?;
                    return b.graph_launch(exec, raw).map(|_| Response::Ok);
                }
            }
            if clone_graph_replay_enabled()
                && !sess.owned_graph_reals.contains_key(&raw_graph(
                    sess,
                    graph_exec,
                    GraphKind::Exec,
                ))
            {
                // Only one channel may capture an inherited exec at a time.
                // Re-check the process registry after acquiring the lock: a
                // sibling channel may have completed this graph while we
                // waited. Fetch only this graph's immutable global log, so a
                // late channel does not duplicate every inherited shape log.
                let _capture_guard = REPLAY_CAPTURE_LOCK.lock().unwrap();
                if let Some(exec) = replayed_exec_get(graph_exec) {
                    adopt_replayed_exec(sess, graph_exec, exec);
                    let raw = raw_stream(sess, stream)?;
                    return b.graph_launch(exec, raw).map(|_| Response::Ok);
                }
                if let Entry::Vacant(entry) = sess.clone_graph_oplogs.entry(graph_exec) {
                    if let Some(ops) = worker_graph_oplog(graph_exec) {
                        entry.insert(ops);
                    }
                }
                if !sess.clone_graph_oplogs.contains_key(&graph_exec) {
                    let real = raw_graph(sess, graph_exec, GraphKind::Exec);
                    if real == 0 {
                        return Err(CUDA_ERROR_INVALID_HANDLE);
                    }
                } else {
                    match replay_capture_graph(sess, b, graph_exec) {
                        Ok(exec) => {
                            replayed_exec_put(graph_exec, exec);
                            adopt_replayed_exec(sess, graph_exec, exec);
                            let raw = raw_stream(sess, stream)?;
                            return b.graph_launch(exec, raw).map(|_| Response::Ok);
                        }
                        Err(e) => {
                            eprintln!(
                                "[p3b] capture-replay failed for exec {graph_exec:#x}: e={e}; \
                                   falling back to node rebuild"
                            );
                            // fall through to the node-rebuild / patch paths below
                        }
                    }
                }
            }
            let real = raw_graph(sess, graph_exec, GraphKind::Exec);
            if real == 0 {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            // Fork isolation + an INHERITED cudagraph: the graph baked in the
            // golden's device addresses at capture time, so replaying it verbatim
            // would write the golden's / a sibling's memory. A graph the clone
            // captured itself (owned_graph_reals) is already correct; eager mode
            // has no graphs, so this branch never fires there.
            let inherited_isolated =
                !sess.dptr_trans.is_empty() && !sess.owned_graph_reals.contains_key(&real);
            if inherited_isolated && !graph_patch_enabled() {
                // Only when explicitly disabled (SMOLVM_CUDA_FORK_GRAPH_PATCH=0):
                // fail loud rather than launch an inherited graph verbatim.
                eprintln!(
                    "[cuda-fork-isolate] graph patch disabled (SMOLVM_CUDA_FORK_GRAPH_PATCH=0); \
                     refusing to launch an inherited CUDA graph in an isolated clone. \
                     Unset the var to use the graph-patch path, or run with enforce_eager."
                );
                return Err(CUDA_ERROR_NOT_SUPPORTED);
            }
            // Diagnostic: patch the golden's exec IN PLACE (no re-instantiate).
            if inherited_isolated && graph_inplace_enabled() {
                if let Some(template) = exec_template_lookup(real) {
                    if !sess.clone_graph_execs.contains_key(&real) {
                        b.graph_exec_patch(real, template, &sess.dptr_trans)?;
                        sess.clone_graph_execs.insert(real, real); // patch once
                    }
                }
                let raw = raw_stream(sess, stream)?;
                return b.graph_launch(real, raw).map(|_| Response::Ok);
            }
            // Path 2: re-instantiate the template and translate its node pointers
            // (including those embedded in by-value kernel-arg structs) to this
            // clone's private copies.
            let launch = if inherited_isolated {
                match sess.clone_graph_execs.get(&real).copied() {
                    Some(patched) => patched,
                    None => {
                        let template = exec_template_lookup(real).ok_or_else(|| {
                            eprintln!(
                                "[cuda-fork-isolate] inherited graph exec {real:#x} has no known \
                                 template; refusing to launch (would corrupt across clones)"
                            );
                            CUDA_ERROR_NOT_SUPPORTED
                        })?;
                        let dbg = std::env::var_os("SMOLVM_CUDA_GRAPH_DEBUG").is_some();
                        let patched = b.graph_instantiate(template).inspect_err(|e| {
                            if dbg {
                                eprintln!(
                                    "[gpatch] reinstantiate template {template:#x} FAILED: {e}"
                                )
                            }
                        })?;
                        b.graph_exec_patch(patched, template, &sess.dptr_trans)
                            .inspect_err(|e| {
                                if dbg {
                                    eprintln!("[gpatch] patch exec {patched:#x} FAILED: {e}")
                                }
                            })?;
                        sess.clone_graph_execs.insert(real, patched);
                        sess.owned_graph_reals.insert(patched, GraphKind::Exec);
                        patched
                    }
                }
            } else {
                real
            };
            let raw = raw_stream(sess, stream)?;
            b.graph_launch(launch, raw).map(|_| Response::Ok)
        }
        Request::GraphExecUpdate { graph_exec, graph } => {
            let real_exec = raw_graph(sess, graph_exec, GraphKind::Exec);
            let real_graph = raw_graph(sess, graph, GraphKind::Graph);
            if real_exec == 0 || real_graph == 0 {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            b.graph_exec_update(real_exec, real_graph)
                .map(Response::Count)
        }
        Request::AutoGraphSegment { ops } => {
            execute_auto_graph_segment(sess, b, ops).map(|_| Response::Ok)
        }
        Request::GraphExecDestroy { graph_exec } => {
            let (real, names) = retire_graph(sess, graph_exec, GraphKind::Exec);
            // Only free if we created it; an inherited exec belongs to the
            // still-live parent (or a sibling clone) and must not be freed here,
            // and one we handed off is still launchable by the session we gave it to.
            if sess.owned_graph_reals.remove(&real).is_some() && !graph_handed_off(real) {
                forget_destroyed_exec(sess, &names);
                b.graph_exec_destroy(real).map(|_| Response::Ok)
            } else {
                Ok(Response::Ok)
            }
        }
        Request::GraphDestroy { graph } => {
            let (real, names) = retire_graph(sess, graph, GraphKind::Graph);
            let owned = sess.owned_graph_reals.remove(&real).is_some() && !graph_handed_off(real);
            if owned {
                // No GraphInstantiate can name it any more, so an op-log
                // StreamEndCapture parked for its first exec has no taker.
                let mut layout = sess.golden_layout.lock().unwrap();
                for name in &names {
                    layout.pending_oplogs.remove(name);
                }
            }
            if template_graph_is(real) {
                // Keep the template alive so isolating clones can still
                // re-instantiate + patch it (Path 2). Leaks the cuGraph.
                Ok(Response::Ok)
            } else if owned {
                b.graph_destroy(real).map(|_| Response::Ok)
            } else {
                Ok(Response::Ok)
            }
        }
        Request::GraphGetNodes { graph } => {
            let real = raw_graph(sess, graph, GraphKind::Graph);
            if real == 0 {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            b.graph_get_node_count(real).map(Response::Bytes)
        }
        Request::MemsetD8Async {
            dptr,
            value,
            bytes,
            stream,
        } => {
            let raw = raw_stream(sess, stream)?;
            b.memset_d8_async(dptr, value, bytes, raw)
                .map(|_| Response::Ok)
        }
        Request::MemcpyDtoDAsync {
            dst,
            src,
            bytes,
            stream,
        } => {
            let raw = raw_stream(sess, stream)?;
            b.memcpy_dtod_async(dst, src, bytes, raw)
                .map(|_| Response::Ok)
        }
        Request::StreamDestroy { stream } => {
            let raw = raw_stream(sess, stream)?;
            // Only destroy a stream THIS worker created; a foreign/inherited handle
            // would SIGSEGV cuStreamDestroy in the wrong context (see WORKER_MODULES).
            if worker_handle_take(&WORKER_STREAMS, raw) {
                b.stream_destroy(raw)?;
            }
            sess.owned_streams.remove(&raw);
            sess.streams.remove(&stream);
            Ok(Response::Ok)
        }
        Request::StreamSynchronize { stream } => {
            let raw = raw_stream(sess, stream)?;
            b.stream_synchronize(raw)?;
            complete_auto_graph_measurements(sess, Some(raw));
            Ok(Response::Ok)
        }
        Request::StreamQuery { stream } => {
            let raw = raw_stream(sess, stream)?;
            b.stream_query(raw).map(Response::Count)
        }
        Request::StreamWaitEvent {
            stream,
            event,
            flags,
        } => {
            let raw_s = raw_stream(sess, stream)?;
            let raw_e = raw_event(sess, event)?;
            b.stream_wait_event(raw_s, raw_e, flags)
                .map(|_| Response::Ok)
        }
        // Events are raw host pointers on the wire, same as streams (see
        // StreamCreate): context-scoped, and one guest process talks over
        // several connections that must all understand the same handle.
        Request::EventCreate { flags } => {
            if sess.owned_events.len() >= MAX_SESSION_EVENTS {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
            }
            b.event_create(flags).map(|e| {
                sess.owned_events.insert(e);
                worker_handle_register(&WORKER_EVENTS, e, b.ctx_get_current());
                if path3_enabled() {
                    let mut layout = sess.golden_layout.lock().unwrap();
                    layout.events.insert(e, flags);
                    layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
                }
                Response::Handle(e)
            })
        }
        Request::EventCreateBatch { flags, count } => {
            // Bound one request even though the wire frame is already bounded:
            // this is control-plane amortization, not an unbounded allocation
            // API. A partial driver failure must leave no hidden live events.
            if count == 0 || count > 256 {
                return Err(CUDA_ERROR_INVALID_VALUE);
            }
            // The request bound alone lets a guest repeat the request: the
            // session's live events are bounded too, before any is created.
            if sess.owned_events.len() + count as usize > MAX_SESSION_EVENTS {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
            }
            let mut events = Vec::with_capacity(count as usize);
            for _ in 0..count {
                match b.event_create(flags) {
                    Ok(event) => events.push(event),
                    Err(code) => {
                        for event in events {
                            let _ = b.event_destroy(event);
                        }
                        return Err(code);
                    }
                }
            }

            let ctx = b.ctx_get_current();
            for &event in &events {
                sess.owned_events.insert(event);
                worker_handle_register(&WORKER_EVENTS, event, ctx);
            }
            if path3_enabled() {
                let mut layout = sess.golden_layout.lock().unwrap();
                for &event in &events {
                    layout.events.insert(event, flags);
                }
                layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
            }

            let mut encoded = Vec::with_capacity(events.len() * 8);
            for event in events {
                encoded.extend_from_slice(&event.to_le_bytes());
            }
            Ok(Response::Data(encoded))
        }
        Request::EventDestroy { event } => {
            if let Some(needs_destroy) = sess.ipc_opened_events.remove(&event) {
                let raw = sess
                    .events
                    .remove(&event)
                    .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
                if needs_destroy && worker_handle_take(&WORKER_EVENTS, raw) {
                    b.event_destroy(raw)?;
                }
                return Ok(Response::Ok);
            }
            let raw = raw_event(sess, event)?;
            if worker_handle_take(&WORKER_EVENTS, raw) {
                b.event_destroy(raw)?;
            }
            sess.owned_events.remove(&raw);
            withdraw_ipc_handle(&mut sess.ipc_exported_events, raw);
            sess.events.remove(&event);
            Ok(Response::Ok)
        }
        Request::EventRecord { event, stream } => {
            let raw_ev = raw_event(sess, event)?;
            let raw_str = raw_stream(sess, stream)?;
            b.event_record(raw_ev, raw_str).map(|_| Response::Ok)
        }
        Request::EventSynchronize { event } => {
            let raw_ev = raw_event(sess, event)?;
            b.event_synchronize(raw_ev).map(|_| Response::Ok)
        }
        Request::EventQuery { event } => {
            let raw_ev = raw_event(sess, event)?;
            b.event_query(raw_ev).map(Response::Count)
        }
        Request::EventElapsedTime { start, end } => {
            let raw_start = raw_event(sess, start)?;
            let raw_end = raw_event(sess, end)?;
            b.event_elapsed_time(raw_start, raw_end)
                .map(Response::Millis)
        }
        Request::NvcompDeflateTempSize {
            num_chunks,
            max_uncompressed_chunk_bytes,
            max_total_uncompressed_bytes,
        } => b
            .nvcomp_deflate_temp_size(
                num_chunks,
                max_uncompressed_chunk_bytes,
                max_total_uncompressed_bytes,
            )
            .map(|(st, tb)| Response::Pair(st as u64, tb)),
        Request::NvcompDeflateDecompress {
            device_compressed_ptrs,
            device_compressed_bytes,
            device_uncompressed_bytes,
            device_actual_uncompressed_bytes,
            batch_size,
            device_temp,
            temp_bytes,
            device_uncompressed_ptrs,
            device_statuses,
            stream,
        } => {
            let raw_str = raw_stream(sess, stream)?;
            b.nvcomp_deflate_decompress(
                device_compressed_ptrs,
                device_compressed_bytes,
                device_uncompressed_bytes,
                device_actual_uncompressed_bytes,
                batch_size,
                device_temp,
                temp_bytes,
                device_uncompressed_ptrs,
                device_statuses,
                raw_str,
            )
            .map(Response::Count)
        }
        Request::CublasCreate => {
            let raw = b.cublas_create()?;
            let id = sess.mint();
            sess.cublas_handles.insert(id, raw);
            Ok(Response::Handle(id))
        }
        Request::CublasDestroy { handle } => {
            let raw = raw(&sess.cublas_handles, handle)?;
            b.cublas_destroy(raw)?;
            sess.cublas_handles.remove(&handle);
            Ok(Response::Ok)
        }
        Request::CublasSetStream { handle, stream } => {
            let raw_h = raw(&sess.cublas_handles, handle)?;
            let raw_s = raw_stream(sess, stream)?;
            b.cublas_set_stream(raw_h, raw_s).map(|_| Response::Ok)
        }
        Request::CublasSgemm {
            handle,
            transa,
            transb,
            m,
            n,
            k,
            alpha_bits,
            a,
            lda,
            b: bmat,
            ldb,
            beta_bits,
            c,
            ldc,
        } => {
            let raw_h = raw(&sess.cublas_handles, handle)?;
            b.cublas_sgemm(
                raw_h,
                transa,
                transb,
                m,
                n,
                k,
                f32::from_bits(alpha_bits),
                a,
                lda,
                bmat,
                ldb,
                f32::from_bits(beta_bits),
                c,
                ldc,
            )
            .map(|_| Response::Ok)
        }
        Request::LibCall { lib, func, args } => {
            // lib 6 / func 1: module load BY CONTENT HASH — served here (needs
            // session state), not in the backend. Blob:
            // [u64 fnv][u64 len][first 8 bytes][last 8 bytes]. HIT → load the
            // cached image (same bookkeeping as ModuleLoadData) and return the
            // 8-byte handle; MISS → (0, empty) and the client falls back to a
            // full ModuleLoadData. Engine loads re-ship hundreds of MB of
            // identical fatbins per replica without this.
            if lib == 6 && func == 1 && args.len() >= 32 {
                let key = ModuleCacheKey {
                    fnv: u64::from_le_bytes(args[0..8].try_into().unwrap()),
                    len: u64::from_le_bytes(args[8..16].try_into().unwrap()),
                    head: args[16..24].try_into().unwrap(),
                    tail: args[24..32].try_into().unwrap(),
                };
                if let Some(image) = module_cache_get(&key) {
                    let raw = b.module_load_data(&image)?;
                    worker_module_register(raw, b.ctx_get_current());
                    sess.owned_modules.insert(raw);
                    if path3_enabled() {
                        let mut layout = sess.golden_layout.lock().unwrap();
                        #[cfg(target_os = "linux")]
                        retain_module_image(&mut layout, raw, &image);
                        layout.modules.insert(raw, image.clone());
                        layout.handoff_revision = layout.handoff_revision.wrapping_add(1);
                    }
                    return Ok(Response::LibResult(0, raw.to_le_bytes().to_vec()));
                }
                return Ok(Response::LibResult(0, Vec::new()));
            }
            // lib 6 / func 2: classify a pointer — reply [2] iff the session
            // knows it as device memory (cudaMalloc table, VMM ranges, clone
            // translations/shared ranges). The guest cudart shim can't see
            // driver-VMM allocations (torch expandable_segments), so its
            // cudaPointerGetAttributes mis-reported them as unregistered and
            // vLLM's CUDA-graph capture (`weak_ref_tensor`) refused them.
            if lib == 6 && func == 2 && args.len() >= 8 {
                let p = u64::from_le_bytes(args[0..8].try_into().unwrap());
                let in_alloc = sess
                    .alloc_table
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(&b0, &(sz, _))| p >= b0 && p < b0 + sz);
                let dev = in_alloc
                    || sess
                        .owned_dptrs
                        .iter()
                        .any(|(&b0, &sz)| p >= b0 && p < b0 + sz)
                    || sess
                        .ipc_opened_mem
                        .iter()
                        .any(|(&b0, &(sz, _))| p >= b0 && p < b0.saturating_add(sz))
                    || sess
                        .vmm_ranges
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(&b0, &sz)| p >= b0 && p < b0 + sz)
                    || sess
                        .dptr_trans
                        .iter()
                        .any(|&(b0, sz, _)| p >= b0 && p < b0 + sz)
                    || sess
                        .shared_ranges
                        .iter()
                        .any(|&(b0, sz)| p >= b0 && p < b0 + sz);
                return Ok(Response::LibResult(0, vec![if dev { 2 } else { 0 }]));
            }
            let r = b.lib_call(lib, func, &args, &sess.streams);
            // Path 3: record top-level library-context creates, and forget
            // them at their destroy, so a clone worker can replay the live
            // ones in ITS process (library handles are process-local; see
            // GoldenLayout::lib_handles).
            if path3_enabled() {
                if let Ok((0, ref out)) = r {
                    record_lib_handle(&sess.golden_layout, lib, func, &args, out);
                }
            }
            r.map(|(status, out)| Response::LibResult(status, out))
        }
        Request::MemcpyShmHtoD {
            dptr,
            offset,
            size,
            stream,
        } => {
            mark_loaded(&sess.alloc_table, dptr);
            if path3_enabled() {
                // The payload never crosses the socket, but it IS readable in
                // the shared region — hash it there so the chunk stays
                // shareable (crc 0 would pin every clone to a private copy).
                mark_loaded_vmm_with(&sess.golden_layout, dptr, size, |s, e| {
                    b.hash_shm_range(offset, s, e).unwrap_or(0)
                });
            }
            b.memcpy_shm_htod(dptr, offset, size, raw_stream(sess, stream)?)
                .map(|_| Response::Ok)
        }
        Request::MemcpyShmDtoH {
            offset,
            dptr,
            size,
            stream,
        } => b
            .memcpy_shm_dtoh(offset, dptr, size, raw_stream(sess, stream)?)
            .map(|_| Response::Ok),
        Request::MemcpyGpaHtoD {
            dptr,
            stream,
            segments,
        } => {
            mark_loaded(&sess.alloc_table, dptr);
            if path3_enabled() {
                let n: u64 = segments.iter().map(|&(_, len)| len).sum();
                // Readable through the guest-RAM mapping the DMA itself uses.
                mark_loaded_vmm_with(&sess.golden_layout, dptr, n, |s, e| {
                    b.hash_gpa_range(&segments, s, e).unwrap_or(0)
                });
            }
            b.memcpy_gpa_htod(dptr, &segments, raw_stream(sess, stream)?)
                .map(|_| Response::Ok)
        }
        Request::MemcpyGpaDtoH {
            dptr,
            stream,
            segments,
        } => b
            .memcpy_gpa_dtoh(dptr, &segments, raw_stream(sess, stream)?)
            .map(|_| Response::Ok),
        // Handled by the serve loop (transport concern, not a backend op);
        // reaching dispatch means the transport doesn't support rings.
        Request::RingSetup { .. } | Request::RingSetupFile { .. } => Err(CUDA_ERROR_NOT_SUPPORTED),
        Request::MemAddressReserve { size, align } => {
            b.mem_address_reserve(size, align).map(|va| {
                device_range_register(RangeKind::Reservation, va);
                sess.owned_vmm_reservations.insert(va, size);
                sess.golden_layout
                    .lock()
                    .unwrap()
                    .reservations
                    .insert(va, size);
                Response::Dptr(va)
            })
        }
        Request::MemCreate { size, device } => {
            let limit = allocation_vram_limit(sess, b)?;
            let used: u64 = sess.owned_dptrs.values().sum::<u64>()
                + sess.owned_vmm_handles.values().sum::<u64>();
            if used.saturating_add(size) > limit {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
            }
            // Path 3: create the physical IPC-exportable so a clone worker process
            // can import it and place it at the golden's exact VA (M2).
            let device = dev(sess, device);
            let created = if path3_enabled() {
                b.mem_create_exportable(size, device)
            } else {
                b.mem_create(size, device)
            };
            created.map(|h| {
                sess.owned_vmm_handles.insert(h, size);
                worker_handle_register(&WORKER_VMM_HANDLES, h, 0);
                Response::Handle(h)
            })
        }
        Request::MemCreateVh {
            size,
            device,
            handle_vh,
        } => {
            let limit = allocation_vram_limit(sess, b)?;
            let used: u64 = sess.owned_dptrs.values().sum::<u64>()
                + sess.owned_vmm_handles.values().sum::<u64>();
            if used.saturating_add(size) > limit {
                return Err(2); // CUDA_ERROR_OUT_OF_MEMORY (surfaces via sticky)
            }
            let device = dev(sess, device);
            let created = if path3_enabled() {
                b.mem_create_exportable(size, device)
            } else {
                b.mem_create(size, device)
            };
            created.map(|h| {
                sess.owned_vmm_handles.insert(h, size);
                worker_handle_register(&WORKER_VMM_HANDLES, h, 0);
                sess.vmm_vhandles.insert(handle_vh, h);
                Response::Ok
            })
        }
        Request::MemMap {
            va,
            size,
            offset,
            handle,
        } => {
            // The guest-visible value: a burst virtual handle, or (legacy) the
            // raw real. Recorded as the chunk's ghandle so a clone's inherited
            // ops (which carry this value) translate in the worker.
            let ghandle = handle;
            // Burst create: resolve the session's minted virtual handle. In a
            // clone worker, an inherited golden handle instead resolves through
            // the reconstructed worker map. A tagged handle found in neither
            // table was never created (commonly because the preceding deferred
            // MemCreateVh returned OOM), and a raw one must be a handle this
            // process created (WORKER_VMM_HANDLES); never pass either into
            // libcuda, which dereferences allocation handles.
            // The names in both tables can outlast the allocation, so whichever
            // one it came from, it must still be live.
            let inherited = || VMM_TRANS.lock().unwrap().as_ref()?.get(&handle).copied();
            let handle = sess
                .vmm_vhandles
                .get(&handle)
                .copied()
                .or_else(inherited)
                .unwrap_or(handle);
            if !worker_handle_use(&WORKER_VMM_HANDLES, handle) {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            b.mem_map(va, size, offset, handle).map(|_| {
                device_range_register(RangeKind::Mapping, va);
                sess.owned_vmm_maps.insert(va, size);
                sess.vmm_ranges.lock().unwrap().insert(va, size);
                // Path 3 (M2): record va→(size, physical handle) so the daemon can
                // export this physical to an fd for a clone worker to import at `va`.
                // coverage starts at 0 bytes; H2Ds accumulate it (see mark_loaded_vmm).
                sess.golden_layout.lock().unwrap().maps.insert(
                    va,
                    ChunkCover {
                        size,
                        handle,
                        ghandle,
                        ..ChunkCover::default()
                    },
                );
                Response::Ok
            })
        }
        Request::MemSetAccess { va, size, device } => {
            let partitions =
                vmm_access_partitions(va, size, &WORKER_SHARED_VMM_RANGES.lock().unwrap());
            for (part_va, part_size, read_only) in partitions {
                if read_only {
                    b.mem_set_access_ro(part_va, part_size, dev(sess, device))?;
                } else {
                    b.mem_set_access(part_va, part_size, dev(sess, device))?;
                }
            }
            Ok(Response::Ok)
        }
        Request::MemUnmap { va, size } => {
            sess.owned_vmm_maps.remove(&va);
            device_range_forget(RangeKind::Mapping, va);
            sess.vmm_ranges.lock().unwrap().remove(&va);
            sess.golden_layout.lock().unwrap().maps.remove(&va);
            b.mem_unmap(va, size).map(|_| {
                forget_worker_shared_vmm_range(va, size);
                Response::Ok
            })
        }
        Request::MemRelease { handle } => {
            // Burst create: resolve (and retire) the session's virtual handle.
            let session_handle = sess.vmm_vhandles.remove(&handle);
            let handle = session_handle.unwrap_or(handle);
            sess.vmm_vhandles.retain(|_, real| *real != handle);
            let created_here = sess.owned_vmm_handles.remove(&handle).is_some();
            // Path 3 worker: translate an inherited golden handle to the worker
            // handle backing that chunk (consumed process-wide: releasing twice,
            // on this or any other channel, is a no-op).
            // A handle neither translated nor created in this process is a stale
            // golden value we can't resolve — dropped, NOT passed to the driver
            // (cuMemRelease on a foreign-context handle segfaults, not errors).
            let resolved = match VMM_TRANS.lock().unwrap().as_mut() {
                Some(t) => match t.remove(&handle) {
                    Some(w) => Some(Some(w)),
                    None if created_here => Some(Some(handle)),
                    None => Some(None),
                },
                None => None,
            };
            match resolved {
                Some(Some(h)) => {
                    if !worker_handle_take(&WORKER_VMM_HANDLES, h) {
                        return Err(CUDA_ERROR_INVALID_HANDLE);
                    }
                    b.mem_release(h).map(|_| Response::Ok)
                }
                Some(None) => {
                    eprintln!("[M2] MemRelease: unknown inherited handle {handle:#x} → no-op");
                    Ok(Response::Ok)
                }
                // Not a worker: release only a handle this process created and
                // still holds (a raw value on any channel, like streams). An
                // unknown tagged id or a forged/freed raw value stays out of
                // `cuMemRelease`, which segfaults on a foreign handle.
                None => {
                    if !worker_handle_take(&WORKER_VMM_HANDLES, handle) {
                        return Err(CUDA_ERROR_INVALID_HANDLE);
                    }
                    b.mem_release(handle).map(|_| Response::Ok)
                }
            }
        }
        Request::SetDeviceBase { device } => {
            sess.device_base = device;
            sess.device_pinned = true;
            sess.golden_layout.lock().unwrap().device_base = device;
            Ok(Response::Ok)
        }
        Request::MemAddressFree { va, size } => {
            sess.owned_vmm_reservations.remove(&va);
            device_range_forget(RangeKind::Reservation, va);
            sess.golden_layout.lock().unwrap().reservations.remove(&va);
            b.mem_address_free(va, size).map(|_| Response::Ok)
        }
        Request::MemGetAllocationGranularity { device, flags } => b
            .mem_get_allocation_granularity(dev(sess, device), flags)
            .map(Response::Bytes),
        Request::PublishTensorBundle { manifest, tensors } => {
            #[cfg(unix)]
            {
                publish_tensor_bundle(b, sess.device_base, manifest, tensors).map(Response::Data)
            }
            #[cfg(not(unix))]
            {
                let _ = (manifest, tensors);
                Err(CUDA_ERROR_NOT_SUPPORTED)
            }
        }
    })();
    let (status, resp) = match r {
        Ok(resp) => (0, resp),
        Err(code) => (code, Response::Ok),
    };
    if let Some(mut line) = trace {
        if let Response::LibResult(lst, _) = &resp {
            line.push_str(&format!(" lib_st={lst}"));
        }
        optrace_write(&line, status);
    }
    (status, resp)
}

// ===========================================================================
// CPU emulation backend (for GPU-less verification of the full RPC path)
// ===========================================================================

/// Emulates a small, known set of kernels so the protocol + transport can be
/// exercised end-to-end without an NVIDIA GPU. Device memory is a bump-allocated
/// host buffer keyed by fake `CUdeviceptr`. Recognizes the `vecadd(a,b,c,n)`
/// test kernel by name; unknown kernels return `CUDA_ERROR_NOT_FOUND`.
pub struct CpuBackend {
    next_dptr: u64,
    mem: HashMap<u64, Vec<u8>>,
    fn_names: HashMap<u64, String>,
    next_handle: u64,
    /// The current context and, per device, the primary context with the
    /// references held on it: contexts come and go as the driver's do.
    current_ctx: u64,
    primary_ctxs: HashMap<i32, (u64, u32)>,
    /// The pool `device_set_mem_pool` made current, until it is destroyed:
    /// like the driver's, one slot every connection reads.
    current_mem_pool: Option<u64>,
    /// Guest-RAM mappings, same shape as the GPU backend's — lets the ring
    /// transport (and its tests) run without a GPU.
    guest_ram: Vec<(u64, u64, u64)>,
    /// Graphs and execs a destroy call named. The emulation has none to free;
    /// this lets a test see which ones `reclaim_session` asks for.
    #[cfg(test)]
    graph_destroys: Vec<u64>,
    /// Contexts `ctx_create` made that `ctx_destroy` has not destroyed yet.
    live_contexts: std::collections::HashSet<u64>,
}

impl Default for CpuBackend {
    fn default() -> Self {
        // Each backend allocates in 4 GiB of its own, clear of small handle ids:
        // a driver never has one address in use by two connections at once, and
        // `DEVICE_RANGES` relies on that across the whole process.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 32);
        CpuBackend {
            next_dptr: NEXT.fetch_add(1 << 32, std::sync::atomic::Ordering::Relaxed),
            mem: HashMap::new(),
            fn_names: HashMap::new(),
            next_handle: 1,
            current_ctx: 0,
            primary_ctxs: HashMap::new(),
            current_mem_pool: None,
            guest_ram: Vec::new(),
            #[cfg(test)]
            graph_destroys: Vec::new(),
            live_contexts: std::collections::HashSet::new(),
        }
    }
}

impl CpuBackend {
    fn handle(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }
}

fn read_u64(p: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(p.get(..8)?.try_into().ok()?))
}
fn read_u32(p: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(p.get(..4)?.try_into().ok()?))
}

impl Backend for CpuBackend {
    fn init(&mut self) -> CuResult<()> {
        Ok(())
    }
    fn set_guest_ram(&mut self, regions: Vec<(u64, u64, u64)>) {
        self.guest_ram = regions;
    }
    fn gpa_to_hva(&mut self, gpa: u64, len: u64) -> Option<u64> {
        self.guest_ram.iter().find_map(|&(gs, hva, rlen)| {
            (gpa >= gs && gpa.checked_add(len)? <= gs + rlen).then(|| hva + (gpa - gs))
        })
    }
    fn device_get_count(&mut self) -> CuResult<i32> {
        Ok(1)
    }
    fn device_get_name(&mut self, _device: i32) -> CuResult<String> {
        Ok("smolvm CPU emulation device".into())
    }
    fn device_total_mem(&mut self, _device: i32) -> CuResult<u64> {
        Ok(1 << 30)
    }
    fn driver_get_version(&mut self) -> CuResult<i32> {
        Ok(13000)
    }
    fn device_get_attribute(&mut self, attrib: i32, _device: i32) -> CuResult<i32> {
        // Plausible values for the attributes real programs commonly probe
        // (CUdevice_attribute numeric ids from cuda.h).
        Ok(match attrib {
            1 => 1024,       // MAX_THREADS_PER_BLOCK
            2..=4 => 1024,   // MAX_BLOCK_DIM_X/Y/Z
            5 => 2147483647, // MAX_GRID_DIM_X
            6 | 7 => 65535,  // MAX_GRID_DIM_Y/Z
            8 => 49152,      // MAX_SHARED_MEMORY_PER_BLOCK
            10 => 32,        // WARP_SIZE
            16 => 1,         // MULTIPROCESSOR_COUNT
            75 => 8,         // COMPUTE_CAPABILITY_MAJOR
            76 => 6,         // COMPUTE_CAPABILITY_MINOR
            _ => 1,
        })
    }
    fn device_get_uuid(&mut self, _device: i32) -> CuResult<[u8; 16]> {
        Ok(*b"smolvm-cpu-emul\0")
    }
    fn device_get_pci_bus_id(&mut self, _device: i32) -> CuResult<String> {
        Ok("0000:00:00.0".to_string())
    }
    fn device_get_by_pci_bus_id(&mut self, pci_bus_id: &str) -> CuResult<i32> {
        (pci_bus_id == "0000:00:00.0").then_some(0).ok_or(101)
    }
    fn ctx_create(&mut self, _device: i32) -> CuResult<u64> {
        self.current_ctx = self.handle();
        self.live_contexts.insert(self.current_ctx);
        Ok(self.current_ctx)
    }
    fn ctx_destroy(&mut self, ctx: u64) -> CuResult<()> {
        self.live_contexts.remove(&ctx);
        if self.current_ctx == ctx {
            self.current_ctx = 0;
        }
        Ok(())
    }
    fn ctx_set_current(&mut self, ctx: u64) -> CuResult<()> {
        self.current_ctx = ctx;
        Ok(())
    }
    fn ctx_get_current(&mut self) -> u64 {
        self.current_ctx
    }
    fn ctx_get_stream_priority_range(&mut self) -> CuResult<(i32, i32)> {
        Ok((0, 0))
    }
    fn primary_ctx_retain(&mut self, device: i32) -> CuResult<u64> {
        let ctx = match self.primary_ctxs.get_mut(&device) {
            Some((ctx, refs)) => {
                *refs = refs.saturating_add(1);
                *ctx
            }
            None => {
                let ctx = self.handle();
                self.primary_ctxs.insert(device, (ctx, 1));
                ctx
            }
        };
        self.current_ctx = ctx;
        Ok(ctx)
    }
    fn primary_ctx_release(&mut self, device: i32) -> CuResult<()> {
        if let Some((_, refs)) = self.primary_ctxs.get_mut(&device) {
            *refs -= 1;
            if *refs == 0 {
                self.primary_ctxs.remove(&device);
            }
        }
        Ok(())
    }
    fn primary_ctx_active(&mut self, device: i32) -> bool {
        self.primary_ctxs.contains_key(&device)
    }
    fn module_load_data(&mut self, _image: &[u8]) -> CuResult<u64> {
        Ok(self.handle())
    }
    fn module_get_function(&mut self, _module: u64, name: &str) -> CuResult<u64> {
        let h = self.handle();
        self.fn_names.insert(h, name.to_string());
        Ok(h)
    }
    fn module_unload(&mut self, _module: u64) -> CuResult<()> {
        Ok(())
    }
    fn func_get_param_info(&mut self, function: u64) -> CuResult<Vec<u32>> {
        let name = self
            .fn_names
            .get(&function)
            .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        match name.as_str() {
            // vecadd(const float* a, const float* b, float* c, int n)
            "vecadd" => Ok(vec![8, 8, 8, 4]),
            _ => Err(CUDA_ERROR_NOT_FOUND),
        }
    }
    fn func_set_attribute(&mut self, _function: u64, _attrib: i32, _value: i32) -> CuResult<()> {
        // CPU emulation has no shared-memory limits to raise.
        Ok(())
    }
    fn mem_alloc(&mut self, bytes: u64) -> CuResult<u64> {
        // Emulated device memory is host heap: hold the guest to the device
        // size this backend reports, as a real driver would, instead of
        // letting the allocator abort the process on a count it cannot meet.
        let used: u64 = self.mem.values().map(|buf| buf.len() as u64).sum();
        if bytes > self.device_total_mem(0)?.saturating_sub(used) {
            return Err(2); // CUDA_ERROR_OUT_OF_MEMORY
        }
        let dptr = self.next_dptr;
        self.next_dptr += bytes.max(1);
        self.mem.insert(dptr, vec![0u8; bytes as usize]);
        Ok(dptr)
    }
    fn mem_free(&mut self, dptr: u64) -> CuResult<()> {
        self.mem
            .remove(&dptr)
            .map(|_| ())
            .ok_or(CUDA_ERROR_INVALID_HANDLE)
    }
    fn mem_pool_create(
        &mut self,
        _alloc_type: i32,
        _handle_types: u32,
        _location_type: i32,
        _location_id: i32,
        _max_size: u64,
        _usage: u16,
    ) -> CuResult<u64> {
        Ok(self.handle())
    }
    fn mem_pool_destroy(&mut self, pool: u64) -> CuResult<()> {
        if self.current_mem_pool == Some(pool) {
            self.current_mem_pool = None;
        }
        Ok(())
    }
    fn mem_pool_set_attribute(&mut self, _pool: u64, _attr: i32, _value: u64) -> CuResult<()> {
        Ok(())
    }
    fn mem_pool_get_attribute(&mut self, _pool: u64, _attr: i32) -> CuResult<u64> {
        Ok(0)
    }
    fn mem_pool_set_access(
        &mut self,
        _pool: u64,
        _descriptors: &[(i32, i32, u64)],
    ) -> CuResult<()> {
        Ok(())
    }
    fn mem_pool_get_access(
        &mut self,
        _pool: u64,
        _location_type: i32,
        _location_id: i32,
    ) -> CuResult<u64> {
        Ok(3)
    }
    fn mem_pool_trim_to(&mut self, _pool: u64, _min_bytes: u64) -> CuResult<()> {
        Ok(())
    }
    fn mem_alloc_from_pool_async(&mut self, bytes: u64, _pool: u64, _stream: u64) -> CuResult<u64> {
        self.mem_alloc(bytes)
    }
    fn mem_alloc_async(&mut self, bytes: u64, _stream: u64) -> CuResult<u64> {
        self.mem_alloc(bytes)
    }
    fn mem_free_async(&mut self, dptr: u64, _stream: u64) -> CuResult<()> {
        self.mem_free(dptr)
    }
    fn device_get_default_mem_pool(&mut self, _device: i32) -> CuResult<u64> {
        Ok(1)
    }
    fn device_get_mem_pool(&mut self, _device: i32) -> CuResult<u64> {
        Ok(self.current_mem_pool.unwrap_or(1))
    }
    fn device_set_mem_pool(&mut self, _device: i32, pool: u64) -> CuResult<()> {
        self.current_mem_pool = Some(pool);
        Ok(())
    }
    fn memcpy_htod(&mut self, dptr: u64, data: &[u8], _stream: u64) -> CuResult<()> {
        let buf = self.mem.get_mut(&dptr).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        if data.len() > buf.len() {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        buf[..data.len()].copy_from_slice(data);
        Ok(())
    }
    fn memcpy_dtoh(&mut self, dptr: u64, bytes: u64, _stream: u64) -> CuResult<Vec<u8>> {
        let buf = self.mem.get(&dptr).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        let n = bytes as usize;
        if n > buf.len() {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        Ok(buf[..n].to_vec())
    }
    fn memcpy_dtod(&mut self, dst: u64, src: u64, bytes: u64) -> CuResult<()> {
        let n = bytes as usize;
        let data = {
            let s = self.mem.get(&src).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
            if n > s.len() {
                return Err(CUDA_ERROR_INVALID_HANDLE);
            }
            s[..n].to_vec()
        };
        let d = self.mem.get_mut(&dst).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        if n > d.len() {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        d[..n].copy_from_slice(&data);
        Ok(())
    }
    fn memset_d8(&mut self, dptr: u64, value: u8, bytes: u64) -> CuResult<()> {
        let buf = self.mem.get_mut(&dptr).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        let n = bytes as usize;
        if n > buf.len() {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        buf[..n].fill(value);
        Ok(())
    }
    fn mem_get_info(&mut self) -> CuResult<(u64, u64)> {
        Ok((1 << 29, 1 << 30))
    }
    fn launch_kernel(
        &mut self,
        function: u64,
        _grid: [u32; 3],
        _block: [u32; 3],
        _shared_bytes: u32,
        _stream: u64,
        params: &[Vec<u8>],
    ) -> CuResult<()> {
        let name = self
            .fn_names
            .get(&function)
            .cloned()
            .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        match name.as_str() {
            // vecadd(const float* a, const float* b, float* c, int n): c[i]=a[i]+b[i]
            "vecadd" => {
                if params.len() != 4 {
                    return Err(CUDA_ERROR_NOT_FOUND);
                }
                let a = read_u64(&params[0]).ok_or(CUDA_ERROR_NOT_FOUND)?;
                let b = read_u64(&params[1]).ok_or(CUDA_ERROR_NOT_FOUND)?;
                let c = read_u64(&params[2]).ok_or(CUDA_ERROR_NOT_FOUND)?;
                let n = read_u32(&params[3]).ok_or(CUDA_ERROR_NOT_FOUND)? as usize;
                let av = self.mem.get(&a).ok_or(CUDA_ERROR_INVALID_HANDLE)?.clone();
                let bv = self.mem.get(&b).ok_or(CUDA_ERROR_INVALID_HANDLE)?.clone();
                let out = self.mem.get_mut(&c).ok_or(CUDA_ERROR_INVALID_HANDLE)?;
                for i in 0..n {
                    let x = f32::from_le_bytes(av[i * 4..i * 4 + 4].try_into().unwrap());
                    let y = f32::from_le_bytes(bv[i * 4..i * 4 + 4].try_into().unwrap());
                    out[i * 4..i * 4 + 4].copy_from_slice(&(x + y).to_le_bytes());
                }
                Ok(())
            }
            _ => Err(CUDA_ERROR_NOT_FOUND),
        }
    }
    fn ctx_synchronize(&mut self) -> CuResult<()> {
        Ok(())
    }
    // Streams and events are inert in emulation: every operation completes
    // synchronously, so create/destroy mint handles and the rest are no-ops.
    fn stream_create(&mut self, _flags: u32) -> CuResult<u64> {
        Ok(self.handle())
    }
    fn stream_begin_capture(&mut self, _stream: u64, _mode: i32) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn thread_exchange_capture_mode(&mut self, mode: i32) -> CuResult<i32> {
        // No capture machinery in CPU emulation; echo the mode back.
        Ok(mode)
    }
    fn stream_query(&mut self, _stream: u64) -> CuResult<i32> {
        Ok(0) // everything executes synchronously
    }
    fn stream_wait_event(&mut self, _stream: u64, _event: u64, _flags: u32) -> CuResult<()> {
        Ok(()) // in-order execution: the dependency already holds
    }
    fn event_query(&mut self, _event: u64) -> CuResult<i32> {
        Ok(0)
    }
    fn stream_end_capture(&mut self, _stream: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn stream_capture_info(&mut self, _stream: u64) -> CuResult<(u64, u64)> {
        Ok((0, 0)) // cudaStreamCaptureStatusNone
    }
    fn graph_instantiate(&mut self, _graph: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn graph_launch(&mut self, _graph_exec: u64, _stream: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn graph_exec_update(&mut self, _graph_exec: u64, _graph: u64) -> CuResult<i32> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn graph_exec_destroy(&mut self, _graph_exec: u64) -> CuResult<()> {
        #[cfg(test)]
        self.graph_destroys.push(_graph_exec);
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn graph_destroy(&mut self, _graph: u64) -> CuResult<()> {
        #[cfg(test)]
        self.graph_destroys.push(_graph);
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn graph_get_node_count(&mut self, _graph: u64) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_SUPPORTED)
    }
    fn memset_d8_async(&mut self, dptr: u64, value: u8, bytes: u64, _stream: u64) -> CuResult<()> {
        self.memset_d8(dptr, value, bytes)
    }
    fn memcpy_dtod_async(&mut self, dst: u64, src: u64, bytes: u64, _stream: u64) -> CuResult<()> {
        self.memcpy_dtod(dst, src, bytes)
    }
    fn stream_destroy(&mut self, _stream: u64) -> CuResult<()> {
        Ok(())
    }
    fn stream_synchronize(&mut self, _stream: u64) -> CuResult<()> {
        Ok(())
    }
    fn event_create(&mut self, _flags: u32) -> CuResult<u64> {
        Ok(self.handle())
    }
    fn event_destroy(&mut self, _event: u64) -> CuResult<()> {
        Ok(())
    }
    fn event_record(&mut self, _event: u64, _stream: u64) -> CuResult<()> {
        Ok(())
    }
    fn event_synchronize(&mut self, _event: u64) -> CuResult<()> {
        Ok(())
    }
    fn event_elapsed_time(&mut self, _start: u64, _end: u64) -> CuResult<f32> {
        Ok(0.0)
    }
    fn nvcomp_deflate_temp_size(&mut self, _n: u64, _m: u64, _t: u64) -> CuResult<(i32, u64)> {
        Err(CUDA_ERROR_NOT_FOUND) // no nvcomp under CPU emulation
    }
    fn nvcomp_deflate_decompress(
        &mut self,
        _a: u64,
        _b: u64,
        _c: u64,
        _d: u64,
        _e: u64,
        _f: u64,
        _g: u64,
        _h: u64,
        _i: u64,
        _j: u64,
    ) -> CuResult<i32> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    fn cublas_create(&mut self) -> CuResult<u64> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    fn cublas_destroy(&mut self, _handle: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    fn cublas_set_stream(&mut self, _handle: u64, _stream: u64) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
    fn cublas_sgemm(
        &mut self,
        _handle: u64,
        _transa: u32,
        _transb: u32,
        _m: i32,
        _n: i32,
        _k: i32,
        _alpha: f32,
        _a: u64,
        _lda: i32,
        _b: u64,
        _ldb: i32,
        _beta: f32,
        _c: u64,
        _ldc: i32,
    ) -> CuResult<()> {
        Err(CUDA_ERROR_NOT_FOUND)
    }
}

#[cfg(feature = "gpu")]
mod gpu;
#[cfg(feature = "gpu")]
pub use gpu::GpuBackend;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use std::io::{Read, Write};

    #[cfg(unix)]
    #[test]
    fn ring_files_reject_traversal_and_final_symlinks() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "smolvm-ring-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("ring.bin"), [0_u8; 64]).unwrap();
        symlink(dir.join("ring.bin"), dir.join("link.bin")).unwrap();
        ring_dir_set(Some(dir.to_string_lossy().into_owned()));
        assert!(open_ring_file(b"ring.bin", 64).is_ok());
        assert!(open_ring_file(b"link.bin", 64).is_err());
        assert!(open_ring_file(b"../ring.bin", 64).is_err());
        // A thread bound to its peer's user opens only that user's ring files.
        use std::os::unix::fs::MetadataExt;
        let mine = std::fs::metadata(dir.join("ring.bin")).unwrap().uid();
        ring_owner_set(Some(mine));
        assert!(open_ring_file(b"ring.bin", 64).is_ok());
        ring_owner_set(Some(mine.wrapping_add(1)));
        assert!(
            open_ring_file(b"ring.bin", 64).is_err(),
            "a ring file another user owns is refused"
        );
        ring_owner_set(None);
        ring_dir_set(None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn file_ring_mapping_is_unmapped_when_connection_rings_drop() {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        const PAGE: usize = 4096;
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "smolvm-ring-unmap-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("ring.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.set_len((3 * PAGE) as u64).unwrap();
        ring_dir_set(Some(dir.to_string_lossy().into_owned()));
        let rings = HostRings::map_file(PAGE as u32, 1, 1, 1, b"ring.bin").unwrap();
        ring_dir_set(None);

        let canonical = path.canonicalize().unwrap();
        let mapping_is_listed = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .filter_map(|line| line.split_whitespace().last())
                .any(|mapped| mapped == canonical.to_string_lossy())
        };
        assert!(rings.file_mapping.is_some());
        assert!(mapping_is_listed());
        drop(rings);
        // Do not query the stale address with mincore: another parallel test
        // can immediately reuse that VA and make the mapping appear live. The
        // unique backing path proves this owner's mapping itself was removed.
        assert!(!mapping_is_listed());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mapped_module_ranges_keep_the_read_only_mapping_alive() {
        use std::io::Write as _;
        use std::os::fd::FromRawFd as _;

        let name = std::ffi::CString::new("smolvm-module-mapping-test").unwrap();
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(b"0123456789").unwrap();
        let range = {
            // SAFETY: the test never changes the memfd after mapping it.
            let mapping = unsafe { ModuleHandoffBytes::map_read_only(&file, 10) }.unwrap();
            assert!(matches!(
                mapping.storage.as_ref(),
                ModuleHandoffStorage::Mapped(_)
            ));
            mapping.slice(3, 4).unwrap()
        };
        drop(file);
        assert_eq!(range.as_slice(), b"3456");
        assert!(range.slice(4, 1).is_none());
    }

    #[test]
    fn repeated_func_attribute_sets_hand_a_clone_one_value_per_attribute() {
        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        {
            let mut golden = layout.lock().unwrap();
            golden.functions.insert(0x10, (0x1, "attention".into()));
            golden.functions.insert(0x20, (0x1, "decode".into()));
            for value in 0..1000 {
                record_func_attr(&mut golden, 0x10, 8, value);
            }
            record_func_attr(&mut golden, 0x10, 9, 50);
            record_func_attr(&mut golden, 0x10, 8, 65536);
            record_func_attr(&mut golden, 0x20, 8, 7);
        }
        let token = 0xA7A7_0000_0000_0001;
        layout_handoff_register(&layout, token);

        let (_, functions, ..) = module_handoff_snapshot(token).unwrap();
        let replayed: HashMap<u64, Vec<(i32, i32)>> = functions
            .into_iter()
            .map(|(function, _, _, attrs)| (function, attrs))
            .collect();
        assert_eq!(replayed[&0x10], [(8, 65536), (9, 50)]);
        assert_eq!(replayed[&0x20], [(8, 7)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn module_image_store_snapshot_covers_every_retained_module() {
        use std::os::unix::fs::FileExt as _;

        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        let first: Arc<[u8]> = b"first-module-image".as_slice().into();
        let second: Arc<[u8]> = b"second-module-image".as_slice().into();
        {
            let mut golden = layout.lock().unwrap();
            retain_module_image(&mut golden, 0x10, &first);
            retain_module_image(&mut golden, 0x20, &second);
            golden.modules.insert(0x10, first.clone());
            golden.modules.insert(0x20, second.clone());
        }
        let token = 0xA6A6_0000_0000_0001;
        layout_handoff_register(&layout, token);

        let snapshot = module_image_store_snapshot(token).unwrap().unwrap();
        assert_eq!(snapshot.bytes, (first.len() + second.len()) as u64);
        let mut actual = vec![0; snapshot.bytes as usize];
        snapshot.file.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, [first.as_ref(), second.as_ref()].concat());
        assert_eq!(snapshot.ranges.get(&0x10), Some(&(0, first.len() as u64)));
        assert_eq!(
            snapshot.ranges.get(&0x20),
            Some(&(first.len() as u64, second.len() as u64))
        );

        layout
            .lock()
            .unwrap()
            .modules
            .insert(0x30, b"not-in-store".as_slice().into());
        assert!(module_image_store_snapshot(token).unwrap().is_none());
    }

    #[test]
    fn replayed_vmm_access_preserves_only_shared_intersections() {
        assert_eq!(
            vmm_access_partitions(0x1000, 0x5000, &[(0x2000, 0x1000), (0x4000, 0x1000)]),
            vec![
                (0x1000, 0x1000, false),
                (0x2000, 0x1000, true),
                (0x3000, 0x1000, false),
                (0x4000, 0x1000, true),
                (0x5000, 0x1000, false),
            ]
        );
        assert_eq!(
            vmm_access_partitions(0x2000, 0x2000, &[(0x1000, 0x4000)]),
            vec![(0x2000, 0x2000, true)]
        );
    }

    #[test]
    fn golden_capacity_can_load_the_shared_model_at_high_fanout() {
        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(pool_vram_limit(80 * gib, 2, false), 10 * gib);
        assert_eq!(pool_vram_limit(80 * gib, 24, false), 10 * gib);
    }

    #[test]
    fn clone_capacity_reserves_pool_headroom() {
        let gib = 1024_u64 * 1024 * 1024;
        assert_eq!(pool_vram_limit(80 * gib, 2, true), 10 * gib);
        assert_eq!(pool_vram_limit(80 * gib, 7, true), 9 * gib);
        assert_eq!(pool_vram_limit(80 * gib, 24, true), 72 * gib / 25);
    }

    #[test]
    fn explicit_vram_limit_precedes_pool_budget() {
        let gib = 1024_u64 * 1024 * 1024;
        let sess = Session {
            vram_limit_bytes: Some(10 * gib),
            fork_pool_size: Some(24),
            fork_clone: true,
            ..Session::default()
        };
        assert_eq!(session_vram_limit(&sess, 80 * gib), 10 * gib);
    }

    #[test]
    fn identity_allocations_are_distinct_from_translated_copies() {
        let trans = [(0x1000, 0x400, 0x1000), (0x2000, 0x400, 0x9000)];
        assert!(alloc_trans_is_identity(&trans, 0x1000));
        assert!(!alloc_trans_is_identity(&trans, 0x2000));
        assert!(!alloc_trans_is_identity(&trans, 0x3000));
    }

    #[test]
    fn fork_pool_budget_resolves_once_at_session_init() {
        let mut sess = Session {
            fork_pool_size: Some(2),
            ..Session::default()
        };
        let mut backend = CpuBackend::default();
        let physical_total = backend.device_total_mem(0).unwrap();
        let expected = pool_vram_limit(physical_total, 2, false);

        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::Init {
                proto_hash: crate::PROTO_HASH,
                resume_token: 0,
            },
        );
        assert_eq!(status, 0);
        assert_eq!(sess.vram_limit_bytes, Some(expected));
        assert_eq!(
            session_vram_limit(&sess, physical_total.saturating_mul(2)),
            expected,
            "the automatic limit must not change across later driver queries"
        );
    }

    #[test]
    fn fork_pool_budget_is_advertised_and_enforced() {
        let mut sess = Session {
            fork_pool_size: Some(2),
            fork_clone: true,
            ..Session::default()
        };
        let mut backend = CpuBackend::default();
        let physical_total = backend.device_total_mem(0).unwrap();
        let expected = pool_vram_limit(physical_total, 2, true);

        let (status, response) = dispatch(
            &mut sess,
            &mut backend,
            Request::DeviceTotalMem { device: 0 },
        );
        assert_eq!(status, 0);
        assert!(matches!(response, Response::Bytes(total) if total == expected));

        let (status, response) = dispatch(&mut sess, &mut backend, Request::MemGetInfo);
        assert_eq!(status, 0);
        assert!(
            matches!(response, Response::Pair(free, total) if free == expected && total == expected)
        );

        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemAlloc {
                bytes: expected.saturating_add(1),
            },
        );
        assert_eq!(
            status, 2,
            "an allocation above the advertised budget must fail"
        );
    }

    fn layout_with_chunk(va: u64, size: u64) -> LayoutCell {
        let mut g = GoldenLayout::default();
        g.maps.insert(
            va,
            ChunkCover {
                size,
                ..ChunkCover::default()
            },
        );
        std::sync::Mutex::new(g)
    }

    /// A weight chunk uploaded with VERIFIABLE bytes tiles exactly and so is a
    /// share candidate — this is what lets fork clones import one copy of the
    /// weights instead of each privately copying them.
    #[test]
    fn covered_chunk_with_crc_is_share_candidate() {
        let layout = layout_with_chunk(0x1000, 4096);
        mark_loaded_vmm_with(&layout, 0x1000, 4096, |s, e| {
            fnv64(&vec![7u8; (e - s) as usize])
        });
        let g = layout.lock().unwrap();
        assert!(g.maps[&0x1000].covered_exactly());
    }

    /// REGRESSION (silent fork-density loss): the zero-copy H2D paths
    /// (shared region / guest RAM) do not put the payload on the socket. They
    /// used to record coverage with crc 0, and `covered_exactly` rejects ANY
    /// zero-crc segment — so every weight chunk of every golden failed share
    /// verification and was privately copied into each clone, making the fork
    /// pool use MORE VRAM than running N independent processes. The backends
    /// now hash the source in place, so this only happens when the bytes are
    /// genuinely unreachable.
    #[test]
    fn chunk_without_crc_is_never_shared() {
        let layout = layout_with_chunk(0x1000, 4096);
        mark_loaded_vmm_with(&layout, 0x1000, 4096, |_, _| 0);
        let g = layout.lock().unwrap();
        assert!(
            !g.maps[&0x1000].covered_exactly(),
            "an unverifiable chunk must stay private"
        );
    }

    #[test]
    fn eager_graph_prereplay_requires_explicit_opt_in() {
        assert!(!prereplay_setting(None));
        assert!(!prereplay_setting(Some("0")));
        assert!(!prereplay_setting(Some("false")));
        assert!(prereplay_setting(Some("1")));
        assert!(prereplay_setting(Some(" on ")));
    }

    #[test]
    fn inherited_graph_logs_are_visible_to_late_channels() {
        let exec = 0x8000_0000_0000_f123;
        set_worker_graph_oplogs(vec![(7, exec, vec![vec![1, 2, 3]])]);
        assert_eq!(worker_graph_oplog(exec), Some(vec![vec![1, 2, 3]]));
        assert_eq!(worker_graph_oplogs_len(), 1);
    }

    #[test]
    fn golden_layout_keeps_graph_records_only_for_live_execs() {
        let ser = |arg: u8| GraphSer {
            nodes: vec![GraphKernelNode {
                func: 0x20,
                grid: [1; 3],
                block: [1; 3],
                shared_mem: 0,
                params: vec![vec![arg; 64]],
            }],
            edges: Vec::new(),
        };
        let (graph, exec) = (VHANDLE_TAG | 1, VHANDLE_TAG | 2);
        let mut layout = GoldenLayout::default();

        // Execs of one template share its snapshot instead of copying it.
        layout.record_graph(graph, exec, ser(7));
        layout.record_graph(graph, exec + 1, ser(7));
        assert!(Arc::ptr_eq(&layout.graphs[0].2, &layout.graphs[1].2));
        // A handle reused for another capture does not inherit the old nodes.
        layout.record_graph(graph, exec + 2, ser(9));
        assert!(*layout.graphs[2].2 == ser(9));

        // Destroying an exec releases its record and op-log, and only those.
        layout.graph_oplogs.push((graph, exec, vec![vec![1, 2, 3]]));
        assert!(layout.forget_exec(exec));
        assert!(!layout.forget_exec(exec));
        assert!(layout.graph_oplogs.is_empty());
        let left: Vec<u64> = layout.graphs.iter().map(|(_, e, _)| *e).collect();
        assert_eq!(left, [exec + 1, exec + 2]);
        assert!(layout.forget_exec(exec + 1) && layout.forget_exec(exec + 2));
        assert!(layout.graphs.is_empty());
    }

    #[test]
    fn destroyed_exec_is_retired_under_either_handle_spelling() {
        let (graph, exec, other) = (VHANDLE_TAG | 1, VHANDLE_TAG | 2, VHANDLE_TAG | 3);
        let (real, other_real) = (0x7000_u64, 0x7100_u64);
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        let instantiate = |sess: &mut Session, vh: u64, real: u64| {
            sess.graph_vhandles
                .lock()
                .unwrap()
                .insert(vh, (GraphKind::Exec, real));
            sess.owned_graph_reals.insert(real, GraphKind::Exec);
            let mut layout = sess.golden_layout.lock().unwrap();
            layout.record_graph(graph, vh, GraphSer::default());
            layout.graph_oplogs.push((graph, vh, vec![vec![1]]));
        };
        let recorded = |sess: &Session| -> Vec<u64> {
            let layout = sess.golden_layout.lock().unwrap();
            assert_eq!(layout.graphs.len(), layout.graph_oplogs.len());
            layout.graphs.iter().map(|(_, e, _)| *e).collect()
        };
        let revision = |sess: &Session| sess.golden_layout.lock().unwrap().handoff_revision;
        instantiate(&mut sess, other, other_real);

        // Destroyed by the virtual handle, then by the real one: either way
        // the virtual handle goes with its record.
        for (destroys, graph_exec) in [(1, exec), (2, real)] {
            instantiate(&mut sess, exec, real);
            dispatch(
                &mut sess,
                &mut backend,
                Request::GraphExecDestroy { graph_exec },
            );
            assert_eq!(recorded(&sess), [other]);
            assert_eq!(
                revision(&sess),
                destroys,
                "a cached clone handoff must be rebuilt"
            );
        }
        let vhandles = sess.graph_vhandles.lock().unwrap();
        assert_eq!(vhandles.get(&exec), None);
        assert_eq!(vhandles.get(&other), Some(&(GraphKind::Exec, other_real)));
    }

    #[test]
    fn deferred_failure_skips_dependent_ops_until_fence() {
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        let mut sticky = 0;
        let unknown = VHANDLE_TAG | 0x53;

        let (status, _) = dispatch_quiet(
            &mut sess,
            &mut backend,
            Request::MemMap {
                va: 0x20_0000,
                size: 0x20_0000,
                offset: 0,
                handle: unknown,
            },
            &mut sticky,
        );
        assert_eq!(status, CUDA_ERROR_INVALID_HANDLE);
        assert_eq!(sticky, CUDA_ERROR_INVALID_HANDLE);

        let (status, _) = dispatch_quiet(
            &mut sess,
            &mut backend,
            Request::MemAlloc { bytes: 16 },
            &mut sticky,
        );
        assert_eq!(status, CUDA_ERROR_INVALID_HANDLE);
        assert!(sess.owned_dptrs.is_empty());

        sticky = 0;
        let (status, _) = dispatch_quiet(
            &mut sess,
            &mut backend,
            Request::MemAlloc { bytes: 16 },
            &mut sticky,
        );
        assert_eq!(status, 0);
        assert_eq!(sess.owned_dptrs.len(), 1);
    }

    /// Coverage is recorded per overlapped chunk, each hashing only its own
    /// slice of the payload, so one H2D spanning several chunks leaves every
    /// chunk independently verifiable.
    #[test]
    fn multi_chunk_upload_hashes_each_chunk_slice() {
        let mut g = GoldenLayout::default();
        for va in [0x1000u64, 0x2000] {
            g.maps.insert(
                va,
                ChunkCover {
                    size: 4096,
                    ..ChunkCover::default()
                },
            );
        }
        let layout = std::sync::Mutex::new(g);
        let mut seen = Vec::new();
        mark_loaded_vmm_with(&layout, 0x1000, 8192, |s, e| {
            seen.push((s, e));
            fnv64(&vec![3u8; (e - s) as usize])
        });
        seen.sort_unstable();
        assert_eq!(seen, vec![(0, 4096), (4096, 8192)]);
        let g = layout.lock().unwrap();
        assert!(g.maps[&0x1000].covered_exactly() && g.maps[&0x2000].covered_exactly());
    }

    /// Sharing is the default (density is the point of a fork pool); only an
    /// explicit off-switch disables it.
    #[test]
    fn weight_sharing_defaults_on() {
        // Not asserting on a set var: the process env is shared across tests.
        assert!(matches!(
            std::env::var("SMOLVM_CUDA_FORK_SHARE_WEIGHTS").as_deref(),
            Err(_) | Ok(_)
        ));
        std::env::remove_var("SMOLVM_CUDA_FORK_SHARE_WEIGHTS");
        assert!(path3_share_weights_enabled());
        std::env::set_var("SMOLVM_CUDA_FORK_SHARE_WEIGHTS", "0");
        assert!(!path3_share_weights_enabled());
        std::env::remove_var("SMOLVM_CUDA_FORK_SHARE_WEIGHTS");
    }

    // Drive the CPU backend through the full encode→dispatch→decode path.
    #[test]
    fn cpu_backend_vecadd_via_dispatch() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        // module + function
        let (_, m) = dispatch(&mut sess, &mut b, Request::ModuleLoadData { image: vec![] });
        let module = match m {
            Response::Handle(h) => h,
            _ => panic!(),
        };
        let (_, f) = dispatch(
            &mut sess,
            &mut b,
            Request::ModuleGetFunction {
                module,
                name: "vecadd".into(),
            },
        );
        let function = match f {
            Response::Handle(h) => h,
            _ => panic!(),
        };
        // alloc a, b, c (4 floats)
        let alloc = |sess: &mut Session, b: &mut CpuBackend| -> u64 {
            match dispatch(sess, b, Request::MemAlloc { bytes: 16 }).1 {
                Response::Dptr(d) => d,
                _ => panic!(),
            }
        };
        let da = alloc(&mut sess, &mut b);
        let db = alloc(&mut sess, &mut b);
        let dc = alloc(&mut sess, &mut b);
        let a: Vec<u8> = [1f32, 2., 3., 4.]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let bb: Vec<u8> = [10f32, 20., 30., 40.]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        dispatch(
            &mut sess,
            &mut b,
            Request::MemcpyHtoD {
                dptr: da,
                stream: 0,
                data: a,
            },
        );
        dispatch(
            &mut sess,
            &mut b,
            Request::MemcpyHtoD {
                dptr: db,
                stream: 0,
                data: bb,
            },
        );
        let params = vec![
            da.to_le_bytes().to_vec(),
            db.to_le_bytes().to_vec(),
            dc.to_le_bytes().to_vec(),
            4u32.to_le_bytes().to_vec(),
        ];
        let (st, _) = dispatch(
            &mut sess,
            &mut b,
            Request::LaunchKernel {
                function,
                grid: [1, 1, 1],
                block: [4, 1, 1],
                shared_bytes: 0,
                stream: 0,
                params,
            },
        );
        assert_eq!(st, 0);
        let out = match dispatch(
            &mut sess,
            &mut b,
            Request::MemcpyDtoH {
                dptr: dc,
                bytes: 16,
                stream: 0,
            },
        )
        .1
        {
            Response::Data(d) => d,
            _ => panic!(),
        };
        let c: Vec<f32> = out
            .chunks(4)
            .map(|p| f32::from_le_bytes(p.try_into().unwrap()))
            .collect();
        assert_eq!(c, vec![11., 22., 33., 44.]);
    }

    #[test]
    fn auto_graph_signature_ignores_dynamic_parameters_not_shape() {
        let launch = |pointer: u64, scalar: u32, block_x: u32| Request::LaunchKernel {
            function: 0x1234,
            grid: [8, 1, 1],
            block: [block_x, 1, 1],
            shared_bytes: 0,
            stream: pointer + 0x100,
            params: vec![
                pointer.to_le_bytes().to_vec(),
                scalar.to_le_bytes().to_vec(),
            ],
        };
        let a = vec![
            launch(0x1000, 7, 32),
            Request::EventRecord {
                event: 9,
                stream: 0x1100,
            },
        ];
        let b = vec![
            launch(0x9000, 11, 32),
            Request::EventRecord {
                event: 77,
                stream: 0x9100,
            },
        ];
        let changed_shape = vec![launch(0x9000, 11, 64), b[1].clone()];
        assert_eq!(auto_graph_signature(&a), auto_graph_signature(&b));
        assert_ne!(
            auto_graph_signature(&a),
            auto_graph_signature(&changed_shape)
        );
    }

    #[test]
    fn auto_graph_capture_failure_falls_back_to_eager() {
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        let first = match dispatch(&mut sess, &mut backend, Request::MemAlloc { bytes: 8 }).1 {
            Response::Dptr(dptr) => dptr,
            other => panic!("unexpected allocation response: {other:?}"),
        };
        let second = match dispatch(&mut sess, &mut backend, Request::MemAlloc { bytes: 8 }).1 {
            Response::Dptr(dptr) => dptr,
            other => panic!("unexpected allocation response: {other:?}"),
        };
        let segment = |a, b| Request::AutoGraphSegment {
            ops: vec![
                encode_request(&Request::MemsetD8Async {
                    dptr: first,
                    value: a,
                    bytes: 8,
                    stream: 0,
                }),
                encode_request(&Request::MemsetD8Async {
                    dptr: second,
                    value: b,
                    bytes: 8,
                    stream: 0,
                }),
            ],
        };
        assert_eq!(dispatch(&mut sess, &mut backend, segment(3, 5)).0, 0);
        assert_eq!(dispatch(&mut sess, &mut backend, segment(4, 6)).0, 0);
        assert_eq!(dispatch(&mut sess, &mut backend, segment(5, 7)).0, 0);
        assert_eq!(dispatch(&mut sess, &mut backend, segment(7, 9)).0, 0);
        let read = |sess: &mut Session, backend: &mut CpuBackend, dptr| match dispatch(
            sess,
            backend,
            Request::MemcpyDtoH {
                dptr,
                bytes: 8,
                stream: 0,
            },
        )
        .1
        {
            Response::Data(data) => data,
            other => panic!("unexpected copy response: {other:?}"),
        };
        assert_eq!(read(&mut sess, &mut backend, first), vec![7; 8]);
        assert_eq!(read(&mut sess, &mut backend, second), vec![9; 8]);
    }

    #[test]
    fn auto_graph_segment_with_library_call_is_never_captured() {
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        let dptr = match dispatch(&mut sess, &mut backend, Request::MemAlloc { bytes: 8 }).1 {
            Response::Dptr(dptr) => dptr,
            other => panic!("unexpected allocation response: {other:?}"),
        };
        // cudnnSetStream(handle, stream 0) beside stream work. Under capture
        // the handle would be pointed at the private capture stream and keep
        // it after that stream is destroyed.
        let segment = Request::AutoGraphSegment {
            ops: vec![
                encode_request(&Request::MemsetD8Async {
                    dptr,
                    value: 1,
                    bytes: 8,
                    stream: 0,
                }),
                encode_request(&Request::LibCall {
                    lib: 2,
                    func: 2,
                    args: vec![0; 16],
                }),
            ],
        };
        let handles_minted = backend.next_handle;
        for _ in 0..4 {
            // Run request by request every time: the CPU backend has no
            // libraries, so the library call itself reports NOT_FOUND.
            assert_eq!(
                dispatch(&mut sess, &mut backend, segment.clone()).0,
                CUDA_ERROR_NOT_FOUND
            );
        }
        // Never counted towards promotion, and no capture stream was created.
        assert!(sess.auto_graphs.is_empty());
        assert_eq!(backend.next_handle, handles_minted);
    }

    #[test]
    fn unknown_handle_rejected() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        // function id 999 was never minted
        let (st, _) = dispatch(
            &mut sess,
            &mut b,
            Request::LaunchKernel {
                function: 999,
                grid: [1, 1, 1],
                block: [1, 1, 1],
                shared_bytes: 0,
                stream: 0,
                params: vec![],
            },
        );
        assert_eq!(st, CUDA_ERROR_INVALID_HANDLE);
    }

    // Streams, events, modules, graphs and VMM handles are raw host pointers
    // on the wire. A value the host never handed out — or has destroyed
    // since — must be refused by `dispatch` before the backend sees it: the
    // CPU backend accepts any handle, so INVALID_HANDLE here proves the call
    // never reached it (the real driver would have dereferenced the value).
    #[test]
    fn forged_and_destroyed_raw_handles_never_reach_the_backend() {
        let _daemon_rules = VMM_TRANS_RULES.lock().unwrap();
        let mut sess = Session::default();
        // Keep this test's handles distinct from every other test's: the
        // live-handle registries are process-wide.
        let mut b = CpuBackend {
            next_handle: 0x5100_0000,
            ..Default::default()
        };
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;

        // Forged handles of every raw kind.
        let forged = [
            Request::StreamSynchronize {
                stream: 0xdead_0001,
            },
            Request::EventSynchronize { event: 0xdead_0002 },
            Request::EventRecord {
                event: 0xdead_0003,
                stream: 0xdead_0004,
            },
            Request::ModuleGetFunction {
                module: 0xdead_0005,
                name: "kern".into(),
            },
            Request::GraphLaunch {
                graph_exec: 0xdead_0006,
                stream: 0,
            },
            Request::GraphGetNodes { graph: 0xdead_0006 },
            Request::MemRelease {
                handle: 0xdead_0007,
            },
            Request::MemMap {
                va: 0x7000_0000,
                size: 4096,
                offset: 0,
                handle: 0xdead_0008,
            },
            Request::AutoGraphSegment {
                ops: vec![
                    encode_request(&Request::MemsetD8Async {
                        dptr: 0,
                        value: 0,
                        bytes: 0,
                        stream: 0xdead_0009,
                    });
                    2
                ],
            },
        ];
        for req in forged {
            let label = format!("{req:?}");
            assert_eq!(
                status(&mut sess, &mut b, req),
                CUDA_ERROR_INVALID_HANDLE,
                "{label} must be refused"
            );
        }
        // The default stream and the legacy CU_STREAM_LEGACY / PER_THREAD
        // constants are not pointers and keep passing.
        for stream in [0, 1, 2] {
            assert_eq!(
                status(&mut sess, &mut b, Request::StreamSynchronize { stream }),
                0
            );
        }

        // A stream the host really created works until it is destroyed, on
        // this session and on another (raw handles are process-wide), and is
        // refused afterwards instead of being used after free.
        let stream = match dispatch(&mut sess, &mut b, Request::StreamCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected StreamCreate response: {other:?}"),
        };
        let event = match dispatch(&mut sess, &mut b, Request::EventCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected EventCreate response: {other:?}"),
        };
        let mut other = Session::default();
        for sess in [&mut sess, &mut other] {
            assert_eq!(
                status(sess, &mut b, Request::StreamSynchronize { stream }),
                0
            );
            assert_eq!(
                status(sess, &mut b, Request::EventRecord { event, stream }),
                0
            );
        }
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamDestroy { stream }),
            0
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::EventDestroy { event }),
            0
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamSynchronize { stream }),
            CUDA_ERROR_INVALID_HANDLE,
            "a destroyed stream is a dangling pointer"
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::EventSynchronize { event }),
            CUDA_ERROR_INVALID_HANDLE,
            "a destroyed event is a dangling pointer"
        );

        // Same for a module: usable from any session, refused once unloaded.
        let module = match dispatch(&mut sess, &mut b, Request::ModuleLoadData { image: vec![] }).1
        {
            Response::Handle(h) => h,
            other => panic!("unexpected ModuleLoadData response: {other:?}"),
        };
        let get_function = |module| Request::ModuleGetFunction {
            module,
            name: "vecadd".into(),
        };
        assert_eq!(status(&mut other, &mut b, get_function(module)), 0);
        assert_eq!(
            status(&mut sess, &mut b, Request::ModuleUnload { module }),
            0
        );
        assert_eq!(
            status(&mut sess, &mut b, get_function(module)),
            CUDA_ERROR_INVALID_HANDLE,
            "an unloaded module is a dangling pointer"
        );
    }

    // The driver frees a context's streams, events and modules with the
    // context: when it is destroyed, or when the last reference on a primary
    // context is released, whichever session held it. They are dangling from
    // then on, like the ones the guest destroyed one by one, while those of a
    // context that lives on keep working.
    #[test]
    fn handles_of_a_destroyed_context_never_reach_the_backend() {
        // Handles, and a device, distinct from every other test's: the
        // registries are process-wide.
        const DEVICE: i32 = 0x52;
        let mut b = CpuBackend {
            next_handle: 0x5200_0000,
            ..Default::default()
        };
        let (mut sess, mut other) = (Session::default(), Session::default());
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;
        let handle = |sess: &mut Session, b: &mut CpuBackend, req| match dispatch(sess, b, req).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected response: {other:?}"),
        };
        // A stream, an event and a module in the current context.
        let create = |sess: &mut Session, b: &mut CpuBackend| {
            (
                handle(sess, b, Request::StreamCreate { flags: 0 }),
                handle(sess, b, Request::EventCreate { flags: 0 }),
                handle(sess, b, Request::ModuleLoadData { image: vec![] }),
            )
        };
        let uses = |(stream, event, module): (u64, u64, u64)| {
            [
                Request::StreamQuery { stream },
                Request::EventQuery { event },
                Request::EventRecord { event, stream },
                Request::ModuleGetFunction {
                    module,
                    name: "vecadd".into(),
                },
            ]
        };
        let expect = |sess: &mut Session, b: &mut CpuBackend, handles, expected, why: &str| {
            for req in uses(handles) {
                let label = format!("{req:?}");
                assert_eq!(status(sess, b, req), expected, "{label}: {why}");
            }
        };

        handle(&mut sess, &mut b, Request::CtxCreate { device: DEVICE });
        let kept = create(&mut sess, &mut b);
        let ctx = handle(&mut sess, &mut b, Request::CtxCreate { device: DEVICE });
        let gone = create(&mut sess, &mut b);
        expect(&mut sess, &mut b, gone, 0, "its context is live");
        assert_eq!(status(&mut sess, &mut b, Request::CtxDestroy { ctx }), 0);
        expect(
            &mut sess,
            &mut b,
            gone,
            CUDA_ERROR_INVALID_HANDLE,
            "its context was destroyed",
        );
        expect(&mut sess, &mut b, kept, 0, "another context was destroyed");

        // The primary context goes with the last of the references that the
        // sessions of the process hold on it, not before.
        let retain = Request::PrimaryCtxRetain { device: DEVICE };
        let release = Request::PrimaryCtxRelease { device: DEVICE };
        handle(&mut sess, &mut b, retain.clone());
        handle(&mut other, &mut b, retain);
        let gone = create(&mut sess, &mut b);
        assert_eq!(status(&mut sess, &mut b, release.clone()), 0);
        expect(&mut sess, &mut b, gone, 0, "its context is still retained");
        assert_eq!(status(&mut other, &mut b, release), 0);
        expect(
            &mut sess,
            &mut b,
            gone,
            CUDA_ERROR_INVALID_HANDLE,
            "the last reference on its context was released",
        );
        // What is left of a destroyed context is not destroyed a second time.
        let (stream, event, module) = gone;
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamDestroy { stream }),
            CUDA_ERROR_INVALID_HANDLE
        );
        assert!(!worker_handle_take(&WORKER_EVENTS, event));
        assert!(!worker_module_take(module));

        expect(&mut sess, &mut b, kept, 0, "its context is live");
        let (stream, event, module) = kept;
        for req in [
            Request::StreamDestroy { stream },
            Request::EventDestroy { event },
            Request::ModuleUnload { module },
        ] {
            assert_eq!(status(&mut sess, &mut b, req), 0);
        }
    }
    // `set_vmm_trans` puts the whole process under a clone worker's rules for
    // VMM handles. A test that installs the map and a test that relies on the
    // daemon's rules (no map) hold this so they cannot overlap.
    static VMM_TRANS_RULES: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // Full client↔serve round-trip over an in-process socketpair-like channel.
    #[test]
    fn client_serve_roundtrip() {
        use std::sync::mpsc::{Receiver, Sender};
        // A duplex stream built from two mpsc byte channels.
        struct Chan {
            tx: Sender<u8>,
            rx: Receiver<u8>,
        }
        impl Write for Chan {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                for &x in buf {
                    self.tx
                        .send(x)
                        .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for Chan {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // Block for at least one byte, then drain what's buffered.
                if buf.is_empty() {
                    return Ok(0);
                }
                let mut n = match self.rx.recv() {
                    Ok(b) => {
                        buf[0] = b;
                        1
                    }
                    Err(_) => return Ok(0), // EOF
                };
                while n < buf.len() {
                    match self.rx.try_recv() {
                        Ok(b) => {
                            buf[n] = b;
                            n += 1;
                        }
                        Err(_) => break,
                    }
                }
                Ok(n)
            }
        }
        let (c2s_tx, c2s_rx) = std::sync::mpsc::channel();
        let (s2c_tx, s2c_rx) = std::sync::mpsc::channel();
        let server_side = Chan {
            tx: s2c_tx,
            rx: c2s_rx,
        };
        let client_side = Chan {
            tx: c2s_tx,
            rx: s2c_rx,
        };

        let server = std::thread::spawn(move || {
            let mut b = CpuBackend::default();
            let _ = serve(server_side, &mut b);
        });

        let mut cli = Client::new(client_side);
        cli.init(0).unwrap();
        assert_eq!(cli.device_get_count().unwrap(), 1);
        assert_eq!(cli.device_get_pci_bus_id(0).unwrap(), "0000:00:00.0");
        assert_eq!(cli.device_get_by_pci_bus_id("0000:00:00.0").unwrap(), 0);
        let module = cli.module_load_data(b"<ptx>").unwrap();
        let func = cli.module_get_function(module, "vecadd").unwrap();
        let n = 8usize;
        let da = cli.mem_alloc((n * 4) as u64).unwrap();
        let db = cli.mem_alloc((n * 4) as u64).unwrap();
        let dc = cli.mem_alloc((n * 4) as u64).unwrap();
        let a: Vec<u8> = (0..n).flat_map(|i| (i as f32).to_le_bytes()).collect();
        let bb: Vec<u8> = (0..n)
            .flat_map(|i| ((2 * i) as f32).to_le_bytes())
            .collect();
        cli.memcpy_htod(da, &a, 0).unwrap();
        cli.memcpy_htod(db, &bb, 0).unwrap();
        cli.launch_kernel(
            func,
            [1, 1, 1],
            [n as u32, 1, 1],
            0,
            0,
            &[
                da.to_le_bytes().to_vec(),
                db.to_le_bytes().to_vec(),
                dc.to_le_bytes().to_vec(),
                (n as u32).to_le_bytes().to_vec(),
            ],
        )
        .unwrap();
        cli.ctx_synchronize().unwrap();
        let out = cli.memcpy_dtoh(dc, (n * 4) as u64, 0).unwrap();
        let c: Vec<f32> = out
            .chunks(4)
            .map(|p| f32::from_le_bytes(p.try_into().unwrap()))
            .collect();
        let expect: Vec<f32> = (0..n).map(|i| (3 * i) as f32).collect();
        assert_eq!(c, expect);
        let pool = cli.mem_pool_create(1, 0, 1, 0, 0, 0).unwrap();
        cli.mem_pool_set_attribute(pool, 4, 1 << 20).unwrap();
        assert_eq!(cli.mem_pool_get_attribute(pool, 4).unwrap(), 0);
        cli.mem_pool_set_access(pool, vec![(1, 0, 3)]).unwrap();
        assert_eq!(cli.mem_pool_get_access(pool, 1, 0).unwrap(), 3);
        let pooled = cli.mem_alloc_from_pool_async(4096, pool, 0).unwrap();
        cli.mem_free_async(pooled, 0).unwrap();
        cli.ctx_synchronize().unwrap();
        cli.mem_pool_destroy(pool).unwrap();
        drop(cli); // closes client_side → server sees EOF
        server.join().unwrap();
    }
    // Ring transport end-to-end: handshake over the socket, then requests
    // (inline quiet, indirect oversized, fence) through shared memory with
    // bounce-buffer responses — no GPU, no VM.
    #[test]
    fn ring_transport_end_to_end() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc::{Receiver, Sender};
        struct Chan {
            tx: Sender<u8>,
            rx: Receiver<u8>,
        }
        impl Write for Chan {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                for &x in buf {
                    self.tx
                        .send(x)
                        .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for Chan {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                match self.rx.recv() {
                    Ok(b) => {
                        buf[0] = b;
                        Ok(1)
                    }
                    Err(_) => Ok(0), // EOF
                }
            }
        }

        // In-process fake guest RAM: identity-mapped (GPA == host VA), so
        // any heap address — ring pages and indirect staging buffers alike —
        // resolves. The aligned ring pages are leaked so both threads may
        // hold pointers.
        const PAGES: usize = 64;
        const PAGE: usize = 4096;
        let _ = AtomicUsize::new(0); // (kept import happy on older toolchains)
        let layout = std::alloc::Layout::from_size_align(PAGES * PAGE, PAGE).unwrap();
        // SAFETY: fresh allocation, zeroed, intentionally leaked.
        let hva = unsafe {
            let p = std::alloc::alloc_zeroed(layout);
            assert!(!p.is_null());
            p as usize
        };

        let (c2s_tx, c2s_rx) = std::sync::mpsc::channel();
        let (s2c_tx, s2c_rx) = std::sync::mpsc::channel();
        let server_side = Chan {
            tx: s2c_tx,
            rx: c2s_rx,
        };
        let client_side = Chan {
            tx: c2s_tx,
            rx: s2c_rx,
        };
        let server = std::thread::spawn(move || {
            let mut b = CpuBackend::default();
            b.set_guest_ram(vec![(0, 0, u64::MAX / 2)]); // identity: hva == gpa
            let r = serve(server_side, &mut b);
            eprintln!("[test] serve exited: {r:?}");
        });

        let mut cli = Client::new(client_side);
        cli.init(0).unwrap();
        let vas = |r: std::ops::Range<usize>| -> Vec<*mut u8> {
            r.map(|i| (hva + i * PAGE) as *mut u8).collect()
        };
        let gpas = |r: std::ops::Range<usize>| -> Vec<u64> {
            r.map(|i| (hva + i * PAGE) as u64).collect()
        };
        cli.ring_setup(
            PAGE,
            (vas(0..8), gpas(0..8)),
            (vas(8..16), gpas(8..16)),
            (vas(16..24), gpas(16..24)),
        )
        .unwrap();
        assert!(cli.is_ring());

        // Sync op over the ring (inline both ways).
        assert_eq!(cli.device_get_count().unwrap(), 1);
        let d = cli.mem_alloc(8192).unwrap();
        // Deferred quiet op, inline record.
        cli.memcpy_htod(d, &[9u8; 64], 0).unwrap();
        // Fence over the ring settles it.
        cli.drain().unwrap();
        assert_eq!(cli.take_sticky(), 0);
        // Oversized write: multi-chunk through the 32 KiB bounce staging.
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let d2 = cli.mem_alloc(big.len() as u64).unwrap();
        cli.memcpy_htod(d2, &big, 0).unwrap();
        // Oversized read: response spills through the same bounce pages.
        let back = cli.memcpy_dtoh(d2, big.len() as u64, 0).unwrap();
        assert_eq!(back, big);
        drop(cli);
        server.join().unwrap();
    }
    // A chunk record whose chunk is larger than what is left of its declared
    // frame is refused before anything is copied: the frame cap applies to
    // what the host buffers, not just to the guest's declaration.
    #[test]
    fn ring_chunk_larger_than_declared_frame_is_refused() {
        use crate::ring::{Ring, LEN_INDIRECT};
        use std::sync::mpsc::{Receiver, Sender};
        struct Chan {
            tx: Sender<u8>,
            rx: Receiver<u8>,
        }
        impl Write for Chan {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                for &x in buf {
                    self.tx
                        .send(x)
                        .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for Chan {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                match self.rx.recv() {
                    Ok(b) => {
                        buf[0] = b;
                        Ok(1)
                    }
                    Err(_) => Ok(0), // EOF
                }
            }
        }

        const PAGES: usize = 24;
        const PAGE: usize = 4096;
        let layout = std::alloc::Layout::from_size_align(PAGES * PAGE, PAGE).unwrap();
        // SAFETY: fresh allocation, zeroed, intentionally leaked.
        let hva = unsafe {
            let p = std::alloc::alloc_zeroed(layout);
            assert!(!p.is_null());
            p as usize
        };

        let (c2s_tx, c2s_rx) = std::sync::mpsc::channel();
        let (s2c_tx, s2c_rx) = std::sync::mpsc::channel();
        let server_side = Chan {
            tx: s2c_tx,
            rx: c2s_rx,
        };
        let client_side = Chan {
            tx: c2s_tx,
            rx: s2c_rx,
        };
        let server = std::thread::spawn(move || {
            let mut b = CpuBackend::default();
            b.set_guest_ram(vec![(0, 0, u64::MAX / 2)]); // identity: hva == gpa
            serve(server_side, &mut b)
        });

        let mut cli = Client::new(client_side);
        cli.init(0).unwrap();
        let vas = |r: std::ops::Range<usize>| -> Vec<*mut u8> {
            r.map(|i| (hva + i * PAGE) as *mut u8).collect()
        };
        let gpas = |r: std::ops::Range<usize>| -> Vec<u64> {
            r.map(|i| (hva + i * PAGE) as u64).collect()
        };
        cli.ring_setup(
            PAGE,
            (vas(0..8), gpas(0..8)),
            (vas(8..16), gpas(8..16)),
            (vas(16..24), gpas(16..24)),
        )
        .unwrap();
        assert_eq!(cli.device_get_count().unwrap(), 1);

        // A hostile guest publishes a record declaring a 16-byte frame but a
        // chunk the size of the whole bounce area, straight onto the request
        // ring. The well-formed client only ever sends chunk <= total - off.
        // SAFETY: the same leaked, page-aligned request pages the client uses.
        let req = unsafe { Ring::from_pages(vas(0..8), PAGE) };
        let mut rec = [0u8; 16];
        rec[..8].copy_from_slice(&16u64.to_le_bytes());
        rec[8..].copy_from_slice(&((8 * PAGE) as u64).to_le_bytes());
        assert!(req.try_push(&rec, LEN_INDIRECT));
        // The next client op doorbells the host if it parked; the host pops
        // the hostile record first and must drop the connection on it.
        assert!(cli.device_get_count().is_err());
        let err = server.join().unwrap().unwrap_err();
        assert_eq!(err.to_string(), "ring: oversized chunk");
    }
    // A connection may not allocate past SMOLVM_CUDA_VRAM_LIMIT_MB; freeing
    // returns budget. (Env is process-global; restored at the end so
    // parallel tests never see the 1 MB cap on their own allocations.)
    #[test]
    fn vram_quota_enforced() {
        std::env::set_var("SMOLVM_CUDA_VRAM_LIMIT_MB", "1");
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        let mb = 1024 * 1024;
        let (st, total) = dispatch(&mut sess, &mut b, Request::DeviceTotalMem { device: 0 });
        assert_eq!(st, 0);
        assert!(matches!(total, Response::Bytes(n) if n == mb));
        let (st, info) = dispatch(&mut sess, &mut b, Request::MemGetInfo);
        assert_eq!(st, 0);
        assert!(matches!(info, Response::Pair(free, total) if free == mb && total == mb));
        let (st, r) = dispatch(&mut sess, &mut b, Request::MemAlloc { bytes: mb / 2 });
        assert_eq!(st, 0);
        let d1 = match r {
            Response::Dptr(d) => d,
            _ => unreachable!(),
        };
        let (st, info) = dispatch(&mut sess, &mut b, Request::MemGetInfo);
        assert_eq!(st, 0);
        assert!(matches!(info, Response::Pair(free, total) if free == mb / 2 && total == mb));
        // Second half-MB fits exactly; a byte more must fail with OOM(2).
        let (st, _) = dispatch(&mut sess, &mut b, Request::MemAlloc { bytes: mb / 2 });
        assert_eq!(st, 0);
        let (st, _) = dispatch(&mut sess, &mut b, Request::MemAlloc { bytes: 1 });
        assert_eq!(st, 2, "over-quota alloc must report OUT_OF_MEMORY");
        // Freeing restores budget.
        let (st, _) = dispatch(&mut sess, &mut b, Request::MemFree { dptr: d1 });
        assert_eq!(st, 0);
        let (st, _) = dispatch(&mut sess, &mut b, Request::MemAlloc { bytes: mb / 4 });
        assert_eq!(st, 0);
        std::env::remove_var("SMOLVM_CUDA_VRAM_LIMIT_MB");
    }

    // A guest may ask for the IPC handle of one allocation any number of times.
    // The daemon-wide table must hold one entry per live exported object, not
    // one per call, and give the entry up when the object is freed.
    #[test]
    fn ipc_export_keeps_one_token_per_live_object() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        let mut dptrs = [0u64; 3];
        for dptr in &mut dptrs {
            *dptr = match dispatch(&mut sess, &mut b, Request::MemAlloc { bytes: 4096 }).1 {
                Response::Dptr(d) => d,
                other => panic!("unexpected MemAlloc response: {other:?}"),
            };
        }
        let [freed, freed_async, kept] = dptrs;
        // CpuBackend has no CUDA IPC, so publish the way the IpcGet*Handle arms
        // do once the driver has returned a handle.
        let mem = |dptr, bytes| IpcExport::Memory {
            dptr,
            handle: [7; 64],
            bytes,
            context: 1,
            device: 0,
        };
        let export_mem = |sess: &mut Session, dptr, bytes| {
            publish_ipc_handle(&mut sess.ipc_exported_mem, dptr, mem(dptr, bytes)).unwrap()
        };
        let first = export_mem(&mut sess, freed, 4096);
        for _ in 0..1000 {
            assert_eq!(export_mem(&mut sess, freed, 8192), first);
        }
        assert_eq!(sess.ipc_exported_mem.len(), 1);
        // The repeated export refreshed the one entry in place.
        assert!(matches!(
            resolve_ipc_handle(&first),
            Ok(IpcExport::Memory { bytes: 8192, .. })
        ));
        let second = export_mem(&mut sess, freed_async, 4096);
        let third = export_mem(&mut sess, kept, 4096);
        assert!(first != second && second != third && first != third);

        // An event's raw handle is a separate namespace from device pointers.
        let event = 0x5200_e000;
        worker_handle_register(&WORKER_EVENTS, event, 0);
        sess.owned_events.insert(event);
        let export_event = |sess: &mut Session| {
            publish_ipc_handle(
                &mut sess.ipc_exported_events,
                event,
                IpcExport::Event {
                    event,
                    handle: [9; 64],
                    context: 1,
                },
            )
            .unwrap()
        };
        let event_token = export_event(&mut sess);
        assert_eq!(export_event(&mut sess), event_token);
        assert_eq!(sess.ipc_exported_events.len(), 1);

        // Freeing or destroying an object withdraws its token and no other.
        let gone = |token| resolve_ipc_handle(token).err() == Some(CUDA_ERROR_INVALID_HANDLE);
        let (st, _) = dispatch(&mut sess, &mut b, Request::MemFree { dptr: freed });
        assert_eq!(st, 0);
        assert!(gone(&first) && !gone(&second) && !gone(&third) && !gone(&event_token));
        let free_async = Request::MemFreeAsync {
            dptr: freed_async,
            stream: 0,
        };
        assert_eq!(dispatch(&mut sess, &mut b, free_async).0, 0);
        assert!(gone(&second) && !gone(&third) && !gone(&event_token));
        let (st, _) = dispatch(&mut sess, &mut b, Request::EventDestroy { event });
        assert_eq!(st, 0);
        assert!(gone(&event_token) && !gone(&third));
        assert!(sess.ipc_exported_events.is_empty());
        assert_eq!(sess.ipc_exported_mem.len(), 1);

        // Whatever is still exported when the connection ends goes with it.
        reclaim_session(&mut sess, &mut b);
        assert!(gone(&third));
    }

    // Modules and functions are raw host handles on the wire, so a handle minted
    // on one connection resolves on another (both retain the same primary
    // context). This is what lets a forked VM clone reconnect on a fresh session
    // and keep launching the parent's kernels instead of getting INVALID_HANDLE.
    #[test]
    fn function_handle_survives_across_sessions() {
        let mut backend = CpuBackend::default();
        // Session A loads a module and resolves a function.
        let mut sess_a = Session::default();
        let (st, r) = dispatch(
            &mut sess_a,
            &mut backend,
            Request::ModuleLoadData {
                image: vec![0u8; 8],
            },
        );
        assert_eq!(st, 0);
        let module = match r {
            Response::Handle(h) => h,
            _ => unreachable!("module load returns a handle"),
        };
        let (st, r) = dispatch(
            &mut sess_a,
            &mut backend,
            Request::ModuleGetFunction {
                module,
                name: "vecadd".into(),
            },
        );
        assert_eq!(st, 0);
        let function = match r {
            Response::Handle(h) => h,
            _ => unreachable!("get-function returns a handle"),
        };
        // Session B is a brand-new session (the clone's fresh connection). It
        // never loaded the module, yet resolving A's function must succeed —
        // pre-raw-handle code returned INVALID_HANDLE here.
        let mut sess_b = Session::default();
        assert!(
            sess_b.functions.is_empty(),
            "clone session starts with no local function ids"
        );
        let (st, r) = dispatch(
            &mut sess_b,
            &mut backend,
            Request::FuncGetParamInfo { function },
        );
        assert_eq!(
            st, 0,
            "function from another session must resolve, not fault"
        );
        match r {
            Response::Data(d) => assert_eq!(
                d,
                [8u32, 8, 8, 4]
                    .iter()
                    .flat_map(|s| s.to_le_bytes())
                    .collect::<Vec<u8>>(),
                "resolved the right function's param layout"
            ),
            other => panic!("expected param data, got {other:?}"),
        }
    }

    #[test]
    fn clone_handle_sources_are_available_to_unseeded_threads() {
        let golden_module = 0x6f00_0000_0000_0001;
        let golden_function = 0x6f00_0000_0000_0002;
        let golden_stream = 0x6f00_0000_0000_0003;
        let worker_stream = 0x6f00_0000_0000_0004;
        let golden_event = 0x6f00_0000_0000_0005;
        let worker_event = 0x6f00_0000_0000_0006;
        set_handle_trans(
            vec![(golden_module, vec![1, 2, 3, 4])],
            vec![(golden_function, golden_module, "vecadd".into(), Vec::new())],
            vec![(golden_stream, worker_stream)],
            vec![(golden_event, worker_event)],
        );

        std::thread::spawn(move || {
            assert!(MOD_IMAGES.with(|images| images.borrow().is_empty()));
            assert!(FUNC_META.with(|functions| functions.borrow().is_empty()));
            assert!(staged_module_handles().contains(&golden_module));
            assert_eq!(xlat_stream(golden_stream), worker_stream);
            assert_eq!(xlat_event(golden_event), worker_event);

            let mut backend = CpuBackend::default();
            let worker_function = xlat_func(&mut backend, golden_function);
            assert_ne!(worker_function, 0);
            assert_ne!(worker_function, golden_function);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn graph_handoff_copies_parent_captures_to_clone() {
        use std::sync::{Arc, Mutex};
        // High, distinctive tokens so this test can't collide with any token
        // minted through `dispatch` (CpuBackend hands out 0) in the shared
        // GRAPH_HANDOFF registry.
        let vh = VHANDLE_TAG | 0x0000_0000_0000_0007;
        let real_exec = 0xDEAD_BEEF_u64;

        // Parent captured a graph (vh → real) and registered under its token.
        let parent: Arc<GraphVhMap> = Arc::new(Mutex::new(HashMap::new()));
        parent
            .lock()
            .unwrap()
            .insert(vh, (GraphKind::Exec, real_exec));
        graph_handoff_register(&parent, 0, 0xA1A1_0000_0000_0001);

        // Clone resumes the parent's token: it must inherit the vh → real entry
        // so a GraphLaunch of the guest's (unchanged) virtual handle resolves.
        let clone: Arc<GraphVhMap> = Arc::new(Mutex::new(HashMap::new()));
        graph_handoff_register(&clone, 0xA1A1_0000_0000_0001, 0xA1A1_0000_0000_0002);
        assert_eq!(
            clone.lock().unwrap().get(&vh).copied(),
            Some((GraphKind::Exec, real_exec)),
            "clone must inherit the parent's captured-graph handle"
        );
        // The parent keeps running, so neither side may free it any more.
        assert!(graph_handed_off(real_exec));
        // A session resuming its own token keeps its map (and does not deadlock).
        graph_handoff_register(&clone, 0xA1A1_0000_0000_0002, 0xA1A1_0000_0000_0004);
        assert_eq!(
            clone.lock().unwrap().get(&vh).copied(),
            Some((GraphKind::Exec, real_exec))
        );

        // Resuming a token whose session is gone yields an empty map, not a fault.
        let orphan: Arc<GraphVhMap> = Arc::new(Mutex::new(HashMap::new()));
        graph_handoff_register(&orphan, 0xDEAD_0000_0000_9999, 0xA1A1_0000_0000_0003);
        assert!(
            orphan.lock().unwrap().is_empty(),
            "a dead lineage token hands off nothing"
        );
    }

    /// A re-captured exec sits in the process registry for every session of a
    /// clone worker to adopt, so no adopter's destroy may reach the driver.
    #[test]
    fn replayed_exec_is_not_freed_by_an_adopting_session() {
        // Distinct from every other test's handles: the registries are
        // process-wide.
        let exec_vh = VHANDLE_TAG | 0x0000_0000_00A4_0001;
        let exec = 0xA4A4_0000_0000_0001_u64;
        replayed_exec_put(exec_vh, exec);
        // What `reclaim_session` consults before freeing an owned real.
        assert!(graph_handed_off(exec));

        // CpuBackend refuses graph_exec_destroy, so a status of 0 means the
        // destroy never reached the backend.
        let mut backend = CpuBackend::default();
        let mut sess = Session::default();
        adopt_replayed_exec(&mut sess, exec_vh, exec);
        let destroy = Request::GraphExecDestroy {
            graph_exec: exec_vh,
        };
        let (status, _) = dispatch(&mut sess, &mut backend, destroy);
        assert_eq!(status, 0, "the destroy reached the backend");
        assert!(!sess.owned_graph_reals.contains_key(&exec));
        // The registry still names the exec for the next session to adopt.
        assert_eq!(replayed_exec_get(exec_vh), Some(exec));
    }

    #[test]
    fn layout_lineage_distinguishes_processes_in_one_vm() {
        use std::sync::{Arc, Mutex};

        let trainer: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        let preprocessing: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        let trainer_a = 0xA2A2_0000_0000_0001;
        let trainer_b = 0xA2A2_0000_0000_0002;
        let child = 0xA2A2_0000_0000_0003;

        layout_handoff_register(&trainer, trainer_a);
        layout_handoff_register(&trainer, trainer_b);
        layout_handoff_register(&preprocessing, child);

        assert!(layout_handoff_same_process(trainer_a, trainer_b));
        assert!(!layout_handoff_same_process(trainer_a, child));
        assert!(!layout_handoff_same_process(trainer_a, u64::MAX));
    }

    #[test]
    fn metadata_only_layout_survives_golden_session_exit() {
        use std::sync::{Arc, Mutex};

        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        let image: Arc<[u8]> = vec![1, 2, 3, 4].into();
        {
            let mut state = layout.lock().unwrap();
            state.modules.insert(0xCAFE, image.clone());
            state.handoff_revision = 7;
        }
        let primary = 0xA3A3_0000_0000_0001;
        let alias = 0xA3A3_0000_0000_0002;
        layout_handoff_register(&layout, primary);
        layout_handoff_register(&layout, alias);

        assert!(layout_handoff_present(primary));
        assert!(layout_handoff_present(alias));
        assert_eq!(module_handoff_revision(primary), Some(7));
        assert_eq!(module_handoff_revision(alias), Some(7));
        assert!(cache_metadata_only_layout(primary));
        drop(layout);

        for token in [primary, alias] {
            let (modules, ..) = module_handoff_snapshot(token).unwrap();
            assert_eq!(modules.len(), 1);
            assert_eq!(modules[0].0, 0xCAFE);
            assert_eq!(modules[0].1.as_ref(), &[1, 2, 3, 4]);
            assert!(Arc::ptr_eq(&modules[0].1, &image));
            assert!(layout_handoff_snapshot(token).unwrap().1.is_empty());
        }
        assert!(layout_handoff_same_process(primary, alias));
        assert!(release_metadata_only_layout(alias));
        assert!(!layout_handoff_present(primary));
        assert!(!layout_handoff_present(alias));
        assert_eq!(module_handoff_revision(primary), None);
        assert!(layout_handoff_snapshot(primary).is_none());
        assert!(layout_handoff_snapshot(alias).is_none());
    }

    #[test]
    fn memory_bearing_layout_is_not_retained_as_metadata() {
        use std::sync::{Arc, Mutex};

        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        layout.lock().unwrap().reservations.insert(0x1000, 0x2000);
        let token = 0xA4A4_0000_0000_0001;
        layout_handoff_register(&layout, token);

        assert!(!cache_metadata_only_layout(token));
        drop(layout);
        assert!(layout_handoff_snapshot(token).is_none());
    }

    #[test]
    fn frozen_memory_layout_survives_after_host_snapshot() {
        use std::sync::{Arc, Mutex};

        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        layout.lock().unwrap().reservations.insert(0x4000, 0x2000);
        layout
            .lock()
            .unwrap()
            .modules
            .insert(0xBEEF, vec![4, 3, 2, 1].into());
        let token = 0xA5A5_0000_0000_0001;
        layout_handoff_register(&layout, token);

        assert!(cache_frozen_layout(token));
        drop(layout);

        assert_eq!(
            layout_handoff_snapshot(token).unwrap().0,
            vec![(0x4000, 0x2000)]
        );
        let (modules, ..) = module_handoff_snapshot(token).unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].0, 0xBEEF);
        assert_eq!(modules[0].1.as_ref(), &[4, 3, 2, 1]);
        assert!(release_metadata_only_layout(token));
        assert!(layout_handoff_snapshot(token).is_none());
    }

    // The connect handshake rejects a client whose wire fingerprint differs
    // (stale shim/server), so protocol skew fails loudly instead of decoding
    // the wrong bytes and corrupting silently.
    #[test]
    fn init_rejects_proto_mismatch() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        let (st, _) = dispatch(
            &mut sess,
            &mut b,
            Request::Init {
                proto_hash: crate::PROTO_HASH,
                resume_token: 0,
            },
        );
        assert_eq!(st, 0, "matching proto hash must connect");
        let (st, _) = dispatch(
            &mut sess,
            &mut b,
            Request::Init {
                proto_hash: crate::PROTO_HASH ^ 0x1,
                resume_token: 0,
            },
        );
        assert_eq!(
            st, CUDA_ERROR_NOT_SUPPORTED,
            "mismatched proto hash must be rejected"
        );
    }

    // A graph, a graph exec and an imported event each have two names: the
    // virtual id the guest chose (or the id IpcOpenEventHandle minted) and
    // the raw pointer. Destroying the object by one name must retire the
    // other. The CPU backend has neither graphs nor IPC and answers
    // NOT_SUPPORTED, so that status shows a call reached it and
    // INVALID_HANDLE that `dispatch` refused it first.
    #[test]
    fn destroying_by_one_name_retires_the_other() {
        let mut sess = Session::default();
        let mut b = CpuBackend {
            next_handle: 0x5200_0000,
            ..Default::default()
        };
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;

        // What StreamEndCapture and GraphInstantiate record for a guest that
        // passed virtual ids: one pair is destroyed by its raw pointers, the
        // other by its ids.
        let launch = |graph_exec| Request::GraphLaunch {
            graph_exec,
            stream: 0,
        };
        let nodes = |graph| Request::GraphGetNodes { graph };
        for by_pointer in [true, false] {
            let graph = 0x5200_1000 + u64::from(by_pointer);
            let exec = 0x5200_2000 + u64::from(by_pointer);
            let (graph_vh, exec_vh) = (VHANDLE_TAG | graph, VHANDLE_TAG | exec);
            for (vh, real, kind) in [
                (graph_vh, graph, GraphKind::Graph),
                (exec_vh, exec, GraphKind::Exec),
            ] {
                sess.graph_vhandles.lock().unwrap().insert(vh, (kind, real));
                sess.owned_graph_reals.insert(real, kind);
            }
            // A clone's patched exec also stands in for an inherited one.
            sess.clone_graph_execs.insert(0x5200_3000, exec);
            for req in [launch(exec), launch(exec_vh), nodes(graph), nodes(graph_vh)] {
                assert_eq!(status(&mut sess, &mut b, req), CUDA_ERROR_NOT_SUPPORTED);
            }

            let (exec_name, graph_name) = if by_pointer {
                (exec, graph)
            } else {
                (exec_vh, graph_vh)
            };
            let destroys = [
                Request::GraphExecDestroy {
                    graph_exec: exec_name,
                },
                Request::GraphDestroy { graph: graph_name },
            ];
            for req in destroys {
                assert_eq!(
                    status(&mut sess, &mut b, req),
                    CUDA_ERROR_NOT_SUPPORTED,
                    "the destroy reaches the backend"
                );
            }
            let stale = [
                launch(exec),
                launch(exec_vh),
                nodes(graph),
                nodes(graph_vh),
                Request::GraphInstantiate {
                    graph: graph_vh,
                    exec_vh: 0,
                },
                Request::GraphExecUpdate {
                    graph_exec: exec_vh,
                    graph: graph_vh,
                },
            ];
            for req in stale {
                let label = format!("{req:?}");
                assert_eq!(
                    status(&mut sess, &mut b, req),
                    CUDA_ERROR_INVALID_HANDLE,
                    "{label} names a destroyed object (destroyed by pointer: {by_pointer})"
                );
            }
            assert!(sess.clone_graph_execs.is_empty());
        }

        // A same-context IpcOpenEventHandle borrows the producer's event
        // under a new id, on the exporting session and on any other.
        let event = match dispatch(&mut sess, &mut b, Request::EventCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected EventCreate response: {other:?}"),
        };
        let export = IpcExport::Event {
            event,
            handle: [0; 64],
            context: 0,
        };
        let token = publish_ipc_handle(&mut HashMap::new(), event, export).unwrap();
        let open = || Request::IpcOpenEventHandle {
            handle: token.to_vec(),
        };
        let mut other = Session::default();
        let mut ids = Vec::new();
        for sess in [&mut sess, &mut other] {
            let id = match dispatch(sess, &mut b, open()).1 {
                Response::Handle(h) => h,
                other => panic!("unexpected IpcOpenEventHandle response: {other:?}"),
            };
            assert_eq!(
                status(sess, &mut b, Request::EventSynchronize { event: id }),
                0
            );
            ids.push(id);
        }
        assert_eq!(
            status(&mut sess, &mut b, Request::EventDestroy { event }),
            0
        );
        for (sess, &id) in [&mut sess, &mut other].into_iter().zip(&ids) {
            assert_eq!(
                status(sess, &mut b, Request::EventSynchronize { event: id }),
                CUDA_ERROR_INVALID_HANDLE,
                "the id names a destroyed event"
            );
            assert_eq!(
                status(sess, &mut b, open()),
                CUDA_ERROR_INVALID_HANDLE,
                "the token names a destroyed event"
            );
            // The id itself can still be given back.
            assert_eq!(status(sess, &mut b, Request::EventDestroy { event: id }), 0);
        }
        remove_ipc_handle(&token);
    }

    // Under fork isolation a captured graph becomes the template of the exec
    // instantiated from it, and a resumed session that inherited the exec
    // re-instantiates that template on launch. The graph has no entry of its
    // own in the handed-off map when the guest named it by its raw handle, so
    // the end of its owner's connection must keep it as `GraphDestroy` does.
    #[test]
    fn reclaim_keeps_the_template_of_a_handed_off_exec() {
        // Distinct from every other test's handles and tokens: the template,
        // handoff and lineage registries are process-wide.
        let (graph, exec, unrelated) = (0x5200_0001_u64, 0x5200_0002_u64, 0x5200_0003_u64);
        let exec_vh = VHANDLE_TAG | 0x0000_0000_0000_0009;

        // What `StreamEndCapture { graph_vh: 0 }` and `GraphInstantiate` leave
        // behind: both reals owned, only the exec under a virtual name.
        let mut owner = Session::default();
        owner.owned_graph_reals.extend([
            (graph, GraphKind::Graph),
            (exec, GraphKind::Exec),
            (unrelated, GraphKind::Graph),
        ]);
        owner
            .graph_vhandles
            .lock()
            .unwrap()
            .insert(exec_vh, (GraphKind::Exec, exec));
        exec_template_register(exec, graph);
        template_graph_mark(graph);
        graph_handoff_register(&owner.graph_vhandles, 0, 0xA7A7_0000_0000_0001);

        let resumed = Session::default();
        graph_handoff_register(
            &resumed.graph_vhandles,
            0xA7A7_0000_0000_0001,
            0xA7A7_0000_0000_0002,
        );
        assert_eq!(
            resumed.graph_vhandles.lock().unwrap().get(&exec_vh),
            Some(&(GraphKind::Exec, exec))
        );

        let mut b = CpuBackend::default();
        reclaim_session(&mut owner, &mut b);
        assert!(
            !b.graph_destroys.contains(&exec),
            "the resumed session can still launch the exec"
        );
        assert!(
            !b.graph_destroys.contains(&graph),
            "and launching it re-instantiates this template"
        );
        assert_eq!(exec_template_lookup(exec), Some(graph));
        assert!(
            b.graph_destroys.contains(&unrelated),
            "a graph nobody else can reach is still freed"
        );
    }

    #[test]
    fn clone_does_not_resolve_functions_of_an_unloaded_module() {
        let golden_module = 0x6f00_0000_0000_0011;
        let used_function = 0x6f00_0000_0000_0012;
        let unused_function = 0x6f00_0000_0000_0013;
        // This thread's lazy sources only: the process-global ones belong to
        // whichever test installed them.
        MOD_IMAGES.with(|images| {
            images.borrow_mut().insert(
                golden_module,
                ModuleHandoffBytes::from_owned(vec![1, 2, 3, 4]),
            );
        });
        FUNC_META.with(|functions| {
            let mut functions = functions.borrow_mut();
            for function in [used_function, unused_function] {
                functions.insert(function, (golden_module, "vecadd".into(), Vec::new()));
            }
        });
        // Worker handles no other test mints: the live-module registry is
        // shared by every backend in the process.
        let mut backend = CpuBackend {
            next_handle: 0x6f00_0000_0000_0020,
            ..CpuBackend::default()
        };
        let mut sess = Session::default();
        assert_ne!(xlat_func(&mut backend, used_function), 0);

        let (st, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::ModuleUnload {
                module: golden_module,
            },
        );
        assert_eq!(st, 0);
        let (st, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::ModuleGetFunction {
                module: golden_module,
                name: "vecadd".into(),
            },
        );
        assert_eq!(st, CUDA_ERROR_INVALID_HANDLE);
        // The inherited function this thread never resolved names the same
        // module: it must not be looked up in the unloaded one either.
        assert_eq!(xlat_func(&mut backend, unused_function), 0);
        let (st, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::FuncGetParamInfo {
                function: unused_function,
            },
        );
        assert_eq!(
            st, CUDA_ERROR_INVALID_HANDLE,
            "a function of an unloaded module must fail, not resolve"
        );
    }

    // The driver keeps one primary-context reference count per process, and a
    // shared daemon serves every machine's session from that process. A
    // session may give back only the retains it took: the CPU backend accepts
    // any release, so INVALID_CONTEXT here proves the call never reached it
    // (the real driver would have dropped another session's reference and,
    // at zero, reset the context that session is still working in).
    #[test]
    fn primary_ctx_release_without_a_retain_never_reaches_the_backend() {
        let mut holder = Session::default();
        let mut other = Session::default();
        let mut b = CpuBackend::default();
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;
        let retain = || Request::PrimaryCtxRetain { device: 0 };
        let release = || Request::PrimaryCtxRelease { device: 0 };

        assert_eq!(status(&mut holder, &mut b, retain()), 0);
        assert_eq!(
            status(&mut other, &mut b, release()),
            CUDA_ERROR_INVALID_CONTEXT,
            "a session that retained nothing has nothing to release"
        );

        // A session's own retains are released once each, and no further.
        assert_eq!(status(&mut other, &mut b, retain()), 0);
        assert_eq!(status(&mut other, &mut b, retain()), 0);
        assert_eq!(status(&mut other, &mut b, release()), 0);
        assert_eq!(status(&mut other, &mut b, release()), 0);
        assert_eq!(
            status(&mut other, &mut b, release()),
            CUDA_ERROR_INVALID_CONTEXT,
            "a third release has no retain of this session to pair with"
        );

        // None of that touched the first session's reference.
        assert_eq!(holder.primary_retains.get(&0), Some(&1));
        assert_eq!(status(&mut holder, &mut b, release()), 0);
        assert_eq!(
            status(&mut holder, &mut b, release()),
            CUDA_ERROR_INVALID_CONTEXT
        );
    }

    /// The golden's library-handle record is guest-driven: it must hold what a
    /// clone worker has to replay — one entry per LIVE context, carrying the
    /// 8-byte id the create reads — and not the argument blobs of every create
    /// the guest ever sent.
    #[test]
    fn lib_handle_record_keeps_only_live_contexts() {
        let layout: LayoutCell = std::sync::Mutex::new(GoldenLayout::default());
        let handles = || layout.lock().unwrap().lib_handles.clone();
        let revision = || layout.lock().unwrap().handoff_revision;
        let id = VHANDLE_TAG | 7;
        let real = 0x7f00_1234_5000_u64.to_le_bytes();

        // cudnnCreate whose args carry a megabyte the create never reads.
        let mut padded = id.to_le_bytes().to_vec();
        padded.resize(8 + (1 << 20), 0xAA);
        record_lib_handle(&layout, 2, 0, &padded, &real);
        assert_eq!(handles(), vec![(2, 0, id, id.to_le_bytes().to_vec())]);
        assert_eq!(revision(), 1);

        // A re-create under the same id replaces the entry; the same id in
        // another library is a context of its own.
        record_lib_handle(&layout, 2, 0, &padded, &real);
        record_lib_handle(&layout, 1, 0, &id.to_le_bytes(), &real);
        assert_eq!(
            handles(),
            vec![
                (2, 0, id, id.to_le_bytes().to_vec()),
                (1, 0, id, id.to_le_bytes().to_vec()),
            ]
        );

        // Descriptor calls are not context-level, and a destroy of a value
        // that was never recorded changes nothing a clone has to pick up.
        let before = revision();
        record_lib_handle(&layout, 2, 3, &padded, &real);
        record_lib_handle(&layout, 2, 5, &id.to_le_bytes(), &[]);
        record_lib_handle(&layout, 2, 1, &(id + 1).to_le_bytes(), &[]);
        record_lib_handle(&layout, 2, 0, &[0; 7], &real);
        assert_eq!(handles().len(), 2);
        assert_eq!(revision(), before);

        // cudnnDestroy / cublasDestroy_v2 drop their library's entry.
        record_lib_handle(&layout, 2, 1, &id.to_le_bytes(), &[]);
        assert_eq!(handles(), vec![(1, 0, id, id.to_le_bytes().to_vec())]);
        assert_eq!(revision(), before + 1);
        record_lib_handle(&layout, 1, 1, &id.to_le_bytes(), &[]);
        assert!(handles().is_empty());

        // cuBLASLt: the guest value is the pointer the create returned, the
        // create takes no arguments, and the guest destroys by that pointer.
        record_lib_handle(&layout, 4, 11, &padded, &real);
        assert_eq!(
            handles(),
            vec![(4, 11, u64::from_le_bytes(real), Vec::new())]
        );
        record_lib_handle(&layout, 4, 12, &real, &[]);
        assert!(handles().is_empty());

        // Contexts that are never destroyed stop being recorded at the cap.
        for n in 0..MAX_LIB_HANDLES as u64 + 16 {
            record_lib_handle(&layout, 2, 0, &(VHANDLE_TAG | n).to_le_bytes(), &real);
        }
        assert_eq!(handles().len(), MAX_LIB_HANDLES);
        let kept: usize = handles().iter().map(|(.., args)| args.len()).sum();
        assert_eq!(kept, MAX_LIB_HANDLES * 8);
    }

    #[test]
    fn capture_replay_log_is_dropped_past_its_budget() {
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        // What a guest sends to inflate a log: a library call whose
        // dispatcher reads its leading fields and ignores the rest.
        let padded_call = |padding: usize| Request::LibCall {
            lib: 1,
            func: 37,
            args: vec![0; 8 + padding],
        };
        sess.capture_rec = Some((1, Vec::new()));

        let small = padded_call(0);
        let cost = replay_op_bytes(&encode_request(&small));
        dispatch(&mut sess, &mut backend, small);
        assert_eq!(sess.capture_rec.as_ref().map(|(_, log)| log.len()), Some(1));
        assert_eq!(sess.capture_rec_bytes, cost);

        dispatch(
            &mut sess,
            &mut backend,
            padded_call(CAPTURE_REPLAY_MAX_BYTES),
        );
        assert!(sess.capture_rec.is_none());
        // Nothing reopens the log until the next StreamBeginCapture.
        dispatch(&mut sess, &mut backend, padded_call(0));
        assert!(sess.capture_rec.is_none());
    }

    #[test]
    fn layout_retains_replay_logs_only_within_the_budget() {
        let mut layout = GoldenLayout::default();
        let half = || vec![vec![0u8; CAPTURE_REPLAY_MAX_BYTES / 2 - 64]];

        assert!(park_capture_oplog(&mut layout, 1, half()));
        assert!(park_capture_oplog(&mut layout, 2, half()));
        assert_eq!(layout.handoff_revision, 2);
        // Promotion to an exec (GraphInstantiate) keeps a log charged.
        let promoted = layout.pending_oplogs.remove(&1).unwrap();
        layout.graph_oplogs.push((1, 11, promoted));

        // Many small captures reach no further than one large one.
        assert!(!park_capture_oplog(&mut layout, 3, vec![vec![0u8; 128]]));
        assert!(!layout.pending_oplogs.contains_key(&3));
        assert_eq!(layout.handoff_revision, 2);
    }

    // A captured graph (`CUgraph`) and an instantiated one (`CUgraphExec`)
    // are the same `u64` on the wire and live in the same session tables. A
    // handle the host issued for one must be refused where the other is
    // expected, under its real value and under its virtual id. The CPU
    // backend answers every graph call NOT_SUPPORTED, so that status proves
    // the call reached it, and INVALID_HANDLE (or, for a destroy, an
    // untouched session) that it did not.
    #[test]
    fn graph_handles_resolve_only_as_the_kind_they_were_created_as() {
        let mut b = CpuBackend::default();
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;
        // The CPU backend cannot capture, so record by hand what
        // StreamEndCapture and GraphInstantiate do. Values no other test uses:
        // the handed-off registry is process-wide.
        let (graph, graph_vh) = (0x5200_0001_u64, VHANDLE_TAG | 0x5200_0001);
        let (exec, exec_vh) = (0x5200_0002_u64, VHANDLE_TAG | 0x5200_0002);
        let mut sess = Session::default();
        sess.owned_graph_reals.insert(graph, GraphKind::Graph);
        sess.owned_graph_reals.insert(exec, GraphKind::Exec);
        {
            let mut vhandles = sess.graph_vhandles.lock().unwrap();
            vhandles.insert(graph_vh, (GraphKind::Graph, graph));
            vhandles.insert(exec_vh, (GraphKind::Exec, exec));
        }
        let launch = |graph_exec| Request::GraphLaunch {
            graph_exec,
            stream: 0,
        };
        let instantiate = |graph| Request::GraphInstantiate { graph, exec_vh: 0 };

        for (g, x) in [(graph, exec), (graph_vh, exec_vh)] {
            let right_kind = [
                launch(x),
                instantiate(g),
                Request::GraphGetNodes { graph: g },
                Request::GraphExecUpdate {
                    graph_exec: x,
                    graph: g,
                },
            ];
            for req in right_kind {
                let label = format!("{req:?}");
                assert_eq!(
                    status(&mut sess, &mut b, req),
                    CUDA_ERROR_NOT_SUPPORTED,
                    "{label} must reach the backend"
                );
            }
            let wrong_kind = [
                launch(g),
                instantiate(x),
                Request::GraphGetNodes { graph: x },
                Request::GraphExecUpdate {
                    graph_exec: g,
                    graph: x,
                },
                Request::GraphExecUpdate {
                    graph_exec: x,
                    graph: x,
                },
                Request::GraphExecUpdate {
                    graph_exec: g,
                    graph: g,
                },
            ];
            for req in wrong_kind {
                let label = format!("{req:?}");
                assert_eq!(
                    status(&mut sess, &mut b, req),
                    CUDA_ERROR_INVALID_HANDLE,
                    "{label} must be refused"
                );
            }
            // A destroy of the other kind frees nothing and forgets nothing,
            // like one of a handle the session never had.
            assert_eq!(
                status(
                    &mut sess,
                    &mut b,
                    Request::GraphExecDestroy { graph_exec: g }
                ),
                0
            );
            assert_eq!(
                status(&mut sess, &mut b, Request::GraphDestroy { graph: x }),
                0
            );
            assert_eq!(sess.owned_graph_reals.len(), 2);
            assert_eq!(sess.graph_vhandles.lock().unwrap().len(), 2);
        }

        // The matching destroy reaches the backend and retires every name of
        // the object: destroyed by real value, its virtual id must not go on
        // naming the freed address, and the other way round.
        assert_eq!(
            status(
                &mut sess,
                &mut b,
                Request::GraphExecDestroy { graph_exec: exec }
            ),
            CUDA_ERROR_NOT_SUPPORTED
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::GraphDestroy { graph: graph_vh }),
            CUDA_ERROR_NOT_SUPPORTED
        );
        for gone in [launch(exec), launch(exec_vh)] {
            assert_eq!(
                status(&mut sess, &mut b, gone),
                CUDA_ERROR_INVALID_HANDLE,
                "a destroyed exec is a dangling pointer"
            );
        }
        for gone in [graph, graph_vh] {
            assert_eq!(
                status(&mut sess, &mut b, Request::GraphGetNodes { graph: gone }),
                CUDA_ERROR_INVALID_HANDLE,
                "a destroyed graph is a dangling pointer"
            );
        }
    }

    // Connections are served on their own threads and raw handles are valid
    // on all of them, so a destroy can arrive while a request on another
    // connection is between resolving the handle and returning from the
    // driver call it makes with it. The destroy must hide the handle from new
    // requests at once and reach the backend only after that request is done.
    #[test]
    fn destroy_waits_for_a_request_still_using_the_handle() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        let mut sess = Session::default();
        let mut b = CpuBackend {
            next_handle: 0x5200_0000,
            ..Default::default()
        };
        let stream = match dispatch(&mut sess, &mut b, Request::StreamCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected StreamCreate response: {other:?}"),
        };

        // A request on another connection: it has resolved the stream and
        // stays inside its driver call until told to return. A request
        // dispatched inside it (as a graph segment's are) ends its own use of
        // the stream, not its parent's.
        let (resolved_tx, resolved_rx) = channel();
        let (return_tx, return_rx) = channel::<()>();
        let user = std::thread::spawn(move || {
            let _request = HandleUses::begin();
            let resolved = live_stream(stream);
            let nested = dispatch(
                &mut Session::default(),
                &mut CpuBackend::default(),
                Request::StreamQuery { stream },
            );
            resolved_tx.send((resolved, nested.0)).unwrap();
            return_rx.recv().unwrap();
        });
        assert_eq!(resolved_rx.recv().unwrap(), (Ok(stream), 0));

        let (destroyed_tx, destroyed_rx) = channel();
        let destroyer = std::thread::spawn(move || {
            let status = dispatch(&mut sess, &mut b, Request::StreamDestroy { stream }).0;
            destroyed_tx.send(status).unwrap();
        });
        // The destroy has claimed the stream once new requests are refused…
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while live_stream(stream).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "destroy never started"
            );
            std::thread::yield_now();
        }
        // …and does not go on to the backend while the other request uses it.
        assert_eq!(
            destroyed_rx.recv_timeout(std::time::Duration::from_millis(200)),
            Err(RecvTimeoutError::Timeout)
        );
        return_tx.send(()).unwrap();
        assert_eq!(destroyed_rx.recv().unwrap(), 0);
        user.join().unwrap();
        destroyer.join().unwrap();
        assert_eq!(live_stream(stream), Err(CUDA_ERROR_INVALID_HANDLE));
    }

    // A process's channels share one fork layout, which lives as long as any
    // of them. What a channel still has mapped and reserved when it ends is
    // freed by the host, so it must leave the layout too: a clone spawn
    // exports the handle of every chunk the layout lists.
    #[test]
    fn ended_channel_takes_its_vmm_ranges_out_of_the_shared_layout() {
        let mut first = Session::default();
        let mut second = Session {
            golden_layout: first.golden_layout.clone(),
            ..Session::default()
        };
        let chunk = |handle| ChunkCover {
            size: 0x20_0000,
            handle,
            ghandle: handle,
            ..ChunkCover::default()
        };
        {
            let mut layout = first.golden_layout.lock().unwrap();
            layout.reservations.insert(0x1000_0000, 0x20_0000);
            layout.maps.insert(0x1000_0000, chunk(0x5300_0001));
            layout.reservations.insert(0x2000_0000, 0x20_0000);
            layout.maps.insert(0x2000_0000, chunk(0x5300_0002));
        }
        first.owned_vmm_reservations.insert(0x1000_0000, 0x20_0000);
        device_range_register(RangeKind::Reservation, 0x1000_0000);
        first.owned_vmm_maps.insert(0x1000_0000, 0x20_0000);
        device_range_register(RangeKind::Mapping, 0x1000_0000);
        second.owned_vmm_reservations.insert(0x2000_0000, 0x20_0000);
        device_range_register(RangeKind::Reservation, 0x2000_0000);
        second.owned_vmm_maps.insert(0x2000_0000, 0x20_0000);
        device_range_register(RangeKind::Mapping, 0x2000_0000);

        reclaim_session(&mut second, &mut CpuBackend::default());

        let layout = first.golden_layout.lock().unwrap();
        assert_eq!(
            layout.maps.keys().copied().collect::<Vec<_>>(),
            [0x1000_0000],
            "the live channel's chunk stays, the ended channel's is gone"
        );
        assert_eq!(
            layout.reservations.keys().copied().collect::<Vec<_>>(),
            [0x1000_0000]
        );
    }

    // The fork export hands a layout's handle to the driver on behalf of no
    // request, so it gets the request paths' check: only an allocation this
    // process created and has not released. The CPU backend has no export, so
    // NOT_SUPPORTED shows the call reached it and INVALID_HANDLE that it did
    // not.
    #[test]
    fn fork_export_refuses_a_released_vmm_handle() {
        let mut b = CpuBackend::default();
        // Distinct from every other test's (process-wide registries).
        let handle = 0x5300_0010;
        assert_eq!(
            export_live_vmm_handle(&mut b, handle),
            Err(CUDA_ERROR_INVALID_HANDLE),
            "never created"
        );
        worker_handle_register(&WORKER_VMM_HANDLES, handle, 0);
        assert_eq!(
            export_live_vmm_handle(&mut b, handle),
            Err(CUDA_ERROR_NOT_SUPPORTED)
        );
        assert!(worker_handle_take(&WORKER_VMM_HANDLES, handle));
        assert_eq!(
            export_live_vmm_handle(&mut b, handle),
            Err(CUDA_ERROR_INVALID_HANDLE),
            "released: a dangling pointer"
        );
    }

    // A clone worker holds each inherited VMM allocation once, whichever of
    // the clone's channels names it: every channel serves on its own thread
    // and resolves the golden handle through the one map the worker installed,
    // so a release on one channel retires the handle on all of them. The CPU
    // backend has no VMM entry points, so NOT_SUPPORTED proves a call reached
    // the backend and any other status that `dispatch` answered on its own.
    #[test]
    fn inherited_vmm_handle_is_released_once_across_clone_channels() {
        let _worker_rules = VMM_TRANS_RULES.lock().unwrap();
        let golden = 0x5200_0000_0000_0001;
        let worker = 0x5200_0000_0000_0002;
        // Installed once, before any channel is served (`run_clone_worker`).
        set_vmm_trans(HashMap::from([(golden, worker)]));
        // One guest channel: its own thread, session and backend handle.
        let channel = |requests: Vec<Request>| {
            std::thread::spawn(move || {
                let mut sess = Session::default();
                let mut b = CpuBackend::default();
                requests
                    .into_iter()
                    .map(|req| dispatch(&mut sess, &mut b, req).0)
                    .collect::<Vec<i32>>()
            })
            .join()
            .unwrap()
        };
        let map = Request::MemMap {
            va: 0x7200_0000,
            size: 4096,
            offset: 0,
            handle: golden,
        };
        let release = Request::MemRelease { handle: golden };

        let first = channel(vec![map.clone(), release.clone(), release.clone()]);
        let second = channel(vec![release, map]);
        *VMM_TRANS.lock().unwrap() = None;

        assert_eq!(
            first,
            [CUDA_ERROR_NOT_SUPPORTED, CUDA_ERROR_NOT_SUPPORTED, 0],
            "the inherited handle maps and is released once; a repeat is a no-op"
        );
        assert_eq!(
            second,
            [0, CUDA_ERROR_INVALID_HANDLE],
            "another channel must not release or map the handle again"
        );
    }

    // A memory pool travels as a per-session id, and the id table is all that
    // keeps a destroyed pool from the driver. `DeviceGetMemPool` hands out a
    // second id for the current pool, also on another connection: each must die
    // with the pool, which only its creator may destroy.
    #[test]
    fn mem_pool_ids_die_with_the_pool_on_every_connection() {
        fn handle(reply: (i32, Response)) -> u64 {
            match reply {
                (0, Response::Handle(id)) => id,
                other => panic!("expected a handle, got {other:?}"),
            }
        }
        // Clear of the CPU backend's default pool, which is handle 1.
        let mut b = CpuBackend {
            next_handle: 0x5200_0000,
            ..Default::default()
        };
        let mut owner = Session::default();
        let mut other = Session::default();
        let create = || Request::MemPoolCreate {
            alloc_type: 1,
            handle_types: 0,
            location_type: 1,
            location_id: 0,
            max_size: 0,
            usage: 0,
        };
        let trim = |pool| Request::MemPoolTrimTo { pool, min_bytes: 0 };
        let destroy = |pool| Request::MemPoolDestroy { pool };

        let created = handle(dispatch(&mut owner, &mut b, create()));
        let (st, _) = dispatch(
            &mut owner,
            &mut b,
            Request::DeviceSetMemPool {
                device: 0,
                pool: created,
            },
        );
        assert_eq!(st, 0);
        let queried = handle(dispatch(
            &mut owner,
            &mut b,
            Request::DeviceGetMemPool { device: 0 },
        ));
        assert_eq!(dispatch(&mut owner, &mut b, trim(queried)).0, 0);

        // The other connection sees the owner's pool as current and may use it,
        // but not destroy it.
        let borrowed = handle(dispatch(
            &mut other,
            &mut b,
            Request::DeviceGetMemPool { device: 0 },
        ));
        assert_eq!(dispatch(&mut other, &mut b, trim(borrowed)).0, 0);
        assert_eq!(
            dispatch(&mut other, &mut b, destroy(borrowed)).0,
            CUDA_ERROR_INVALID_HANDLE
        );

        // Destroying it by one id retires them all.
        assert_eq!(dispatch(&mut owner, &mut b, destroy(created)).0, 0);
        for (owned, stale) in [(true, created), (true, queried), (false, borrowed)] {
            let sess = if owned { &mut owner } else { &mut other };
            for req in [trim(stale), destroy(stale)] {
                assert_eq!(dispatch(sess, &mut b, req).0, CUDA_ERROR_INVALID_HANDLE);
            }
        }
        assert!(owner.owned_mem_pools.is_empty());

        // The default pool is current again: usable from any connection, and
        // never handed to the driver's destroy.
        let default = handle(dispatch(
            &mut other,
            &mut b,
            Request::DeviceGetMemPool { device: 0 },
        ));
        assert_eq!(dispatch(&mut other, &mut b, trim(default)).0, 0);
        assert_eq!(
            dispatch(&mut other, &mut b, destroy(default)).0,
            CUDA_ERROR_INVALID_HANDLE
        );
        assert_eq!(dispatch(&mut other, &mut b, trim(default)).0, 0);
    }

    // The driver hands a freed address out again. A connection whose record of
    // one is stale, because another connection freed what was there, must not
    // free what a third one has there now.
    #[test]
    fn reclaim_leaves_what_another_connection_has_at_a_reused_address() {
        // Distinct from every other test's (process-wide registries).
        let (event, reserved) = (0x5400_e000, 0x5400_0000_0000);
        let mut b = CpuBackend::default();
        let alloc = |sess: &mut Session, b: &mut CpuBackend| match dispatch(
            sess,
            b,
            Request::MemAlloc { bytes: 64 },
        ) {
            (0, Response::Dptr(d)) => d,
            other => panic!("unexpected response: {other:?}"),
        };
        let connection = || {
            begin_connection();
            (CONNECTION.with(|c| c.get()), Session::default())
        };

        let (stale_id, mut stale) = connection();
        let dptr = alloc(&mut stale, &mut b);
        let kept = alloc(&mut stale, &mut b);
        worker_handle_register(&WORKER_EVENTS, event, 0);
        stale.owned_events.insert(event);
        device_range_register(RangeKind::Reservation, reserved);
        stale.owned_vmm_reservations.insert(reserved, 4096);

        // Another connection frees all but `kept` and gets the addresses back.
        let (_, mut current) = connection();
        assert!(worker_handle_take(&WORKER_EVENTS, event));
        worker_handle_register(&WORKER_EVENTS, event, 0);
        device_range_register(RangeKind::Allocation, dptr);
        device_range_register(RangeKind::Reservation, reserved);
        current.owned_dptrs.insert(dptr, 64);

        CONNECTION.with(|c| c.set(stale_id));
        reclaim_session(&mut stale, &mut b);
        assert!(worker_handle_use(&WORKER_EVENTS, event));
        assert!(
            b.mem_free(kept).is_err(),
            "its own allocation was not freed"
        );
        assert_eq!(b.mem_free(dptr), Ok(()));
    }

    // Every session of the process shares the primary context. Destroying it is
    // refused outright: an attempt would take all their handles out of use.
    #[test]
    fn the_shared_primary_context_cannot_be_destroyed() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        let ctx = match dispatch(&mut sess, &mut b, Request::PrimaryCtxRetain { device: 0 }) {
            (0, Response::Handle(h)) => h,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(
            dispatch(&mut sess, &mut b, Request::CtxDestroy { ctx }).0,
            CUDA_ERROR_INVALID_CONTEXT
        );
        assert!(sess.contexts.contains_key(&ctx));
    }

    // A guest that exits or is killed sends no CtxDestroy. The contexts its
    // connection created must still die with it: once the session is gone no
    // one can name them, and each holds host and device memory for as long as
    // the serving process lives. Primary contexts are shared and only released.
    #[test]
    fn reclaim_destroys_contexts_the_session_created() {
        let mut sess = Session::default();
        let mut b = CpuBackend::default();
        let handle = |sess: &mut Session, b: &mut CpuBackend, req| match dispatch(sess, b, req) {
            (0, Response::Handle(h)) => h,
            other => panic!("unexpected response: {other:?}"),
        };
        let abandoned = handle(&mut sess, &mut b, Request::CtxCreate { device: 0 });
        let destroyed = handle(&mut sess, &mut b, Request::CtxCreate { device: 0 });
        let primary = handle(&mut sess, &mut b, Request::PrimaryCtxRetain { device: 0 });
        assert_eq!(b.live_contexts.len(), 2);
        let ctx_destroy = Request::CtxDestroy { ctx: destroyed };
        assert_eq!(dispatch(&mut sess, &mut b, ctx_destroy).0, 0);
        let primary_release = Request::PrimaryCtxRelease { device: 0 };
        assert_eq!(dispatch(&mut sess, &mut b, primary_release).0, 0);

        // Only the context nothing destroyed is left to reclaim: not the one
        // the guest destroyed itself, and not the primary context, whose id
        // stays in `contexts` after its release.
        let abandoned = sess.contexts[&abandoned];
        assert!(sess.contexts.contains_key(&primary));
        assert_eq!(
            sess.owned_contexts,
            std::collections::HashSet::from([abandoned])
        );
        assert_eq!(b.live_contexts, sess.owned_contexts);

        reclaim_session(&mut sess, &mut b);
        assert!(sess.owned_contexts.is_empty());
        assert!(
            b.live_contexts.is_empty(),
            "a created context outlived its connection"
        );
    }

    // A connection may not hold more than MAX_SESSION_EVENTS live events,
    // however it asks for them, nor more than MAX_SESSION_STREAMS live
    // streams; destroying one returns budget.
    #[test]
    fn session_event_and_stream_caps_enforced() {
        let mut sess = Session::default();
        // Own handle range: the live-handle registries are process-wide.
        let mut b = CpuBackend {
            next_handle: 0x5200_0000,
            ..Default::default()
        };
        let status = |sess: &mut Session, b: &mut CpuBackend, req| dispatch(sess, b, req).0;
        let batch = Request::EventCreateBatch {
            flags: 0,
            count: 256,
        };
        for _ in 0..MAX_SESSION_EVENTS / 256 - 1 {
            assert_eq!(status(&mut sess, &mut b, batch.clone()), 0);
        }
        let event = match dispatch(&mut sess, &mut b, Request::EventCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected EventCreate response: {other:?}"),
        };
        // 255 slots left: a whole batch no longer fits and creates nothing.
        assert_eq!(status(&mut sess, &mut b, batch.clone()), 2);
        assert_eq!(sess.owned_events.len(), MAX_SESSION_EVENTS - 255);
        let fill = Request::EventCreateBatch {
            flags: 0,
            count: 255,
        };
        assert_eq!(status(&mut sess, &mut b, fill), 0);
        assert_eq!(sess.owned_events.len(), MAX_SESSION_EVENTS);
        assert_eq!(
            status(&mut sess, &mut b, Request::EventCreate { flags: 0 }),
            2,
            "an event past the session cap must report OUT_OF_MEMORY"
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::EventDestroy { event }),
            0
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::EventCreate { flags: 0 }),
            0
        );

        let stream = match dispatch(&mut sess, &mut b, Request::StreamCreate { flags: 0 }).1 {
            Response::Handle(h) => h,
            other => panic!("unexpected StreamCreate response: {other:?}"),
        };
        for _ in 1..MAX_SESSION_STREAMS {
            assert_eq!(
                status(&mut sess, &mut b, Request::StreamCreate { flags: 0 }),
                0
            );
        }
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamCreate { flags: 0 }),
            2,
            "a stream past the session cap must report OUT_OF_MEMORY"
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamDestroy { stream }),
            0
        );
        assert_eq!(
            status(&mut sess, &mut b, Request::StreamCreate { flags: 0 }),
            0
        );

        // Another connection has its own budget.
        let mut other = Session::default();
        assert_eq!(status(&mut other, &mut b, batch), 0);
        assert_eq!(
            status(&mut other, &mut b, Request::StreamCreate { flags: 0 }),
            0
        );
        reclaim_session(&mut other, &mut b);
        reclaim_session(&mut sess, &mut b);
    }

    // A panic while a connection is served must not skip the reclaim: what the
    // connection allocated would stay with the serving process.
    #[test]
    fn session_is_reclaimed_when_serving_panics() {
        // Delivers its requests, then panics where the next one would be read,
        // standing in for a request handler that panics.
        struct PanicsWhenDrained(std::io::Cursor<Vec<u8>>);
        impl Read for PanicsWhenDrained {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.read(buf)? {
                    0 => panic!("serving panicked (as this test intends)"),
                    n => Ok(n),
                }
            }
        }
        impl Write for PanicsWhenDrained {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut requests = Vec::new();
        for _ in 0..2 {
            let alloc = encode_request(&Request::MemAlloc { bytes: 4096 });
            write_msg(&mut requests, &alloc).unwrap();
        }
        let stream = PanicsWhenDrained(std::io::Cursor::new(requests));
        let mut b = CpuBackend::default();
        let start = b.next_dptr;
        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            serve_with_options(stream, &mut b, ServeOptions::default())
        }));
        assert!(served.is_err(), "the panic still reaches the caller");
        assert_eq!(b.next_dptr, start + 2 * 4096, "both were served");
        assert!(b.mem.is_empty(), "and freed before the panic went on");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn module_image_store_reuses_images_and_forgets_unloaded_modules() {
        let layout: Arc<LayoutCell> = Arc::new(Mutex::new(GoldenLayout::default()));
        let image: Arc<[u8]> = b"repeated-module-image".as_slice().into();
        let mut golden = layout.lock().unwrap();
        for handle in [0x10, 0x20] {
            retain_module_image(&mut golden, handle, &image);
            golden.modules.insert(handle, image.clone());
        }
        golden.functions.insert(0x11, (0x10, "kernel".into()));
        golden.func_attrs.insert(0x11, vec![(8, 1)]);
        let store = golden.module_image_store.as_ref().unwrap();
        assert_eq!(store.bytes, image.len() as u64);
        assert_eq!(store.ranges.get(&0x20), store.ranges.get(&0x10));

        let revision = golden.handoff_revision;
        forget_module(&mut golden, 0x10);
        assert!(!golden.modules.contains_key(&0x10));
        assert!(golden.functions.is_empty() && golden.func_attrs.is_empty());
        assert_ne!(golden.handoff_revision, revision);
        forget_module(&mut golden, 0x20);
        assert!(golden
            .module_image_store
            .as_ref()
            .unwrap()
            .ranges
            .is_empty());

        // Loading the unloaded bytes again reuses them; other bytes append.
        retain_module_image(&mut golden, 0x30, &image);
        retain_module_image(&mut golden, 0x40, b"other-module-image");
        let store = golden.module_image_store.as_ref().unwrap();
        assert_eq!(store.ranges.get(&0x30), Some(&(0, image.len() as u64)));
        assert_eq!(
            store.bytes,
            (image.len() + b"other-module-image".len()) as u64
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn module_image_store_stops_at_its_budget() {
        let mut golden = GoldenLayout::default();
        let image = b"module-image-within-budget";
        retain_module_image(&mut golden, 0x10, image);
        let store = golden.module_image_store.as_mut().unwrap();
        assert_eq!(store.budget, module_cache_budget());
        store.budget = image.len() as u64 + 1;

        // Reusing held bytes costs nothing; one more distinct byte past the
        // budget disables the store for good and keeps the in-memory fallback.
        retain_module_image(&mut golden, 0x20, image);
        assert_eq!(
            golden.module_image_store.as_ref().unwrap().bytes,
            image.len() as u64
        );
        retain_module_image(&mut golden, 0x30, b"xy");
        assert!(golden.module_image_store.is_none());
        assert!(golden.module_image_store_failed);
        retain_module_image(&mut golden, 0x40, b"z");
        assert!(golden.module_image_store.is_none());
    }

    /// A guest frame declares the byte count the host sizes a buffer from.
    /// A count the allocator cannot satisfy must come back as a CUDA error,
    /// not abort the serving process (the VMM or the shared daemon).
    #[test]
    fn oversized_guest_byte_counts_are_refused() {
        let mut sess = Session::default();
        let mut backend = CpuBackend::default();
        let total = backend.device_total_mem(0).unwrap();

        // No session quota is configured, so the emulated device itself
        // must hold the line at the size it reports.
        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemAlloc { bytes: 1 << 60 },
        );
        assert_eq!(status, 2, "an allocation above the device size must fail");
        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemAlloc { bytes: total / 2 },
        );
        assert_eq!(status, 0);
        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemAlloc {
                bytes: total / 2 + 1,
            },
        );
        assert_eq!(status, 2, "the budget covers the sum of live allocations");

        // A D2H reply can never exceed one frame: refuse the count before any
        // backend allocates for it.
        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemcpyDtoH {
                dptr: 0,
                bytes: 1 << 60,
                stream: 0,
            },
        );
        assert_eq!(status, CUDA_ERROR_INVALID_VALUE);
        let (status, _) = dispatch(
            &mut sess,
            &mut backend,
            Request::MemcpyDtoH {
                dptr: 0,
                bytes: crate::proto::MAX_MSG as u64 + 1,
                stream: 0,
            },
        );
        assert_eq!(status, CUDA_ERROR_INVALID_VALUE);
    }

    /// The guest owns the ring file and can shrink it after the host mapped
    /// it. The host's next touch of the mapping is then a SIGBUS, which must
    /// end that connection with an error rather than the serving process.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_guest_shrinking_its_ring_file_ends_only_its_connection() {
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicU64, Ordering};

        const PAGE: usize = 4096;
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "smolvm-ring-shrink-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.join("ring.bin"))
            .unwrap();
        file.set_len((2 * PAGE) as u64).unwrap();

        let (host_end, mut guest_end) = UnixStream::pair().unwrap();
        let ring_dir = dir.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || {
            ring_dir_set(Some(ring_dir));
            let mut backend = CpuBackend::default();
            let result = serve(host_end, &mut backend);
            ring_dir_set(None);
            result
        });
        let setup = Request::RingSetupFile {
            page_size: PAGE as u32,
            req_n: 1,
            resp_n: 1,
            bounce_n: 0,
            fname: b"ring.bin".to_vec(),
        };
        write_msg(&mut guest_end, &encode_request(&setup)).unwrap();
        let reply = read_msg(&mut guest_end).unwrap().expect("setup reply");
        assert_eq!(&reply[..4], &0i32.to_le_bytes(), "file rings accepted");

        // The host is parked on (or spinning towards) the ring header. Shrink
        // the file under it and ring the doorbell so it touches the header.
        file.set_len(0).unwrap();
        guest_end.write_all(&[1u8]).unwrap();
        let err = server
            .join()
            .unwrap()
            .expect_err("serve must report the lost rings");
        assert!(err.to_string().contains("shrank"), "{err}");
        drop(guest_end);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod ring_layout_tests {
    use super::*;

    #[test]
    fn a_ring_layout_is_mapped_only_within_its_bounds() {
        assert!(ring_layout_ok(4096, 1, 1, 0));
        assert!(ring_layout_ok(
            MAX_RING_PAGE,
            MAX_RING_PAGES,
            MAX_RING_PAGES,
            MAX_BOUNCE_PAGES
        ));
        // A page too small for the header and one record, or past a huge page.
        assert!(!ring_layout_ok(crate::ring::HEADER_SIZE, 1, 1, 0));
        assert!(!ring_layout_ok(MAX_RING_PAGE + 1, 1, 1, 0));
        assert!(!ring_layout_ok(u32::MAX as usize, 1, 1, 0));
        // Empty or oversized rings.
        assert!(!ring_layout_ok(4096, 0, 1, 0));
        assert!(!ring_layout_ok(4096, 1, 0, 0));
        assert!(!ring_layout_ok(4096, MAX_RING_PAGES + 1, 1, 0));
        assert!(!ring_layout_ok(4096, 1, 1, MAX_BOUNCE_PAGES + 1));
    }

    #[test]
    fn the_largest_ring_has_a_capacity_that_fits_its_counter() {
        let capacity = crate::ring::Ring::capacity_for(MAX_RING_PAGES, MAX_RING_PAGE) as usize;
        let exact = (MAX_RING_PAGE - crate::ring::HEADER_SIZE) / crate::ring::RECORD_SIZE
            + (MAX_RING_PAGES - 1) * (MAX_RING_PAGE / crate::ring::RECORD_SIZE);
        assert_eq!(capacity, exact, "no truncation to u32 within the bounds");
    }
}

#[cfg(test)]
mod ring_wait_tests {
    use super::*;

    fn ring(backing: &mut [Vec<u8>]) -> crate::ring::Ring {
        let pages: Vec<*mut u8> = backing.iter_mut().map(|p| p.as_mut_ptr()).collect();
        // SAFETY: each test keeps `backing` alive past the ring.
        unsafe { crate::ring::Ring::from_pages(pages, 4096) }
    }

    #[test]
    fn a_ring_claiming_a_record_it_never_publishes_does_not_hold_the_wait() {
        let mut backing = vec![vec![0u8; 4096]; 2];
        let ring = ring(&mut backing);
        // The guest moves the producer head (header offset 0) without
        // publishing the slot, then goes away.
        unsafe { (backing[0].as_mut_ptr() as *mut u32).write_volatile(5) };
        let mut gone = std::io::Cursor::new(Vec::<u8>::new());
        assert!(next_request(&ring, || false, &mut gone).unwrap().is_none());
    }

    #[test]
    fn a_published_record_is_returned_and_a_doorbell_wakes_the_wait() {
        let mut backing = vec![vec![0u8; 4096]; 2];
        let ring = ring(&mut backing);
        assert!(ring.try_push(b"req", 0));
        let mut quiet = std::io::Cursor::new(Vec::<u8>::new());
        assert_eq!(
            next_request(&ring, || false, &mut quiet)
                .unwrap()
                .unwrap()
                .0,
            b"req"
        );
        // Empty ring, guest gone: the wait ends instead of spinning.
        assert!(next_request(&ring, || false, &mut quiet).unwrap().is_none());
    }

    #[test]
    fn a_continue_record_is_taken_when_it_arrives() {
        let mut backing = vec![vec![0u8; 4096]; 2];
        let ring = ring(&mut backing);
        assert!(ring.try_push(&[0xFF; 16], crate::ring::LEN_INDIRECT));
        let (payload, flags) = wait_on_guest(|| Ok(ring.try_pop())).unwrap();
        assert_eq!(payload, vec![0xFF; 16]);
        assert_ne!(flags & crate::ring::LEN_INDIRECT, 0);
    }
}
