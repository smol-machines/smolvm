# Sourced by the bundle builder and the low-level CUDA probes.
# Select the actual installed driver, never a toolkit link stub.
resolve_nvidia_driver() {
    local path=${NVIDIA_DRIVER:-}
    if [[ -z $path ]]; then
        path=$(ldconfig -p 2>/dev/null | awk '$1 == "libcuda.so.1" && /x86-64/ && !found {print $NF; found=1}') || path=
        path=${path:-/usr/lib/libcuda.so.1}
    fi
    if [[ ! -f $path || ! -r $path ]]; then
        echo "Cannot read $path. Set NVIDIA_DRIVER to the installed libcuda.so.1" >&2
        return 1
    fi
    NVIDIA_DRIVER=$(realpath "$path") || return 1
    if [[ ! ${NVIDIA_DRIVER##*/} =~ ^libcuda\.so\.([0-9]+(\.[0-9]+)+)$ ]]; then
        echo "NVIDIA_DRIVER must resolve to a versioned libcuda.so file" >&2
        return 1
    fi
    NVIDIA_DRIVER_VERSION=${BASH_REMATCH[1]}
    NVIDIA_DRIVER_MAJOR=${NVIDIA_DRIVER_VERSION%%.*}
    case "$NVIDIA_DRIVER_MAJOR" in
        570|620) ;;
        *) echo "Unsupported NVIDIA driver $NVIDIA_DRIVER_VERSION. Use R570 on H100 SXM or R620." >&2; return 1 ;;
    esac
}
