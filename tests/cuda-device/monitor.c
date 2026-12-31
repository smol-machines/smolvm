// Exercise the same stock NVML calls on a dedicated GPU in both sandboxes.
#include <nvml.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    nvmlReturn_t rc = (call);                                                  \
    if (rc != NVML_SUCCESS) {                                                  \
      fprintf(stderr, "%s failed: %s\n", #call, nvmlErrorString(rc));          \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  nvmlDevice_t gpu;
  nvmlPstates_t state;
  nvmlTemperature_t temp = {.version = nvmlTemperature_v1,
                            .sensorType = NVML_TEMPERATURE_GPU};
  nvmlUtilization_t usage;
  nvmlFieldValue_t field = {.fieldId = NVML_FI_DEV_GPU_TEMP};
  char bios[NVML_DEVICE_VBIOS_VERSION_BUFFER_SIZE] = {0};
  char rom[NVML_DEVICE_INFOROM_VERSION_BUFFER_SIZE] = {0};
  unsigned long long start_energy, end_energy;
  unsigned slowdown, adaptive;
  unsigned enforced;
  unsigned power, limit, fan, sm, mem, max_sm, max_mem, cores, bus, width, gen;
  CHECK(nvmlInit_v2());
  CHECK(nvmlDeviceGetHandleByIndex_v2(0, &gpu));
  nvmlGpuFabricInfoV_t fabric = {.version = nvmlGpuFabricInfo_v3};
  CHECK(nvmlDeviceGetGpuFabricInfoV(gpu, &fabric));
  const unsigned char empty[NVML_GPU_FABRIC_UUID_LEN] = {0};
  printf("fabric state=%u cluster=%d\n", (unsigned)fabric.state,
         memcmp(fabric.clusterUuid, empty, sizeof empty) != 0);
  nvmlPciInfo_t pci = {0};
  nvmlPciInfoExt_t ext = {.version = nvmlPciInfoExt_v1};
  CHECK(nvmlDeviceGetPciInfoExt(gpu, &ext));
  CHECK(nvmlDeviceGetPciInfo_v3(gpu, &pci));
  if (!ext.busId[0] || ext.busId[sizeof ext.busId - 1] ||
      pci.busId[sizeof pci.busId - 1] || strcmp(pci.busId, ext.busId) ||
      pci.bus != ext.bus || pci.domain != ext.domain || pci.device != ext.device ||
      pci.pciDeviceId != ext.pciDeviceId || pci.pciSubSystemId != ext.pciSubSystemId)
    return 1;
  printf("hardware pci=%s device=%08x subsystem=%08x class=%02x:%02x\n",
         ext.busId, ext.pciDeviceId, ext.pciSubSystemId, ext.baseClass, ext.subClass);
  unsigned long long supported, current;
  unsigned video;
  nvmlMarginTemperature_t margin = {.version = nvmlMarginTemperature_v1};
  char oem[NVML_DEVICE_INFOROM_VERSION_BUFFER_SIZE] = {0};
  CHECK(nvmlDeviceGetSupportedClocksEventReasons(gpu, &supported));
  CHECK(nvmlDeviceGetCurrentClocksEventReasons(gpu, &current));
  CHECK(nvmlDeviceGetClockInfo(gpu, NVML_CLOCK_VIDEO, &video));
  CHECK(nvmlDeviceGetMarginTemperature(gpu, &margin));
  CHECK(nvmlDeviceGetInforomVersion(gpu, NVML_INFOROM_OEM, oem, sizeof oem));
  if (!supported || (current & ~supported) || !video || !oem[0] ||
      oem[sizeof oem - 1] || margin.marginTemperature < -150 ||
      margin.marginTemperature > 150)
    return 1;
  printf("hardware clock_reasons=%llx oem=%s\n", supported, oem);
  printf("sample active=%llx video=%u margin=%d\n", current, video,
         margin.marginTemperature);
  nvmlReturn_t (*readers[])(nvmlDevice_t, unsigned *, unsigned *) = {
      nvmlDeviceGetEncoderUtilization, nvmlDeviceGetDecoderUtilization,
      nvmlDeviceGetJpgUtilization, nvmlDeviceGetOfaUtilization};
  for (unsigned i = 0; i < sizeof readers / sizeof *readers; i++) {
    unsigned utilization, period;
    CHECK(readers[i](gpu, &utilization, &period));
    if (utilization > 100 || !period)
      return 1;
  }
  CHECK(nvmlDeviceGetTotalEnergyConsumption(gpu, &start_energy));
  // A burst may reuse a sample. Measure it separately from paced reads.
  struct timespec start, end;
  if (clock_gettime(CLOCK_MONOTONIC, &start))
    return 1;
  for (unsigned i = 0; i < 5000; ++i) {
    CHECK(nvmlDeviceGetUtilizationRates(gpu, &usage));
    if (usage.gpu > 100 || usage.memory > 100)
      return 1;
  }
  if (clock_gettime(CLOCK_MONOTONIC, &end))
    return 1;
  printf("sample utilization_ns_per_query=%.0f\n",
         ((end.tv_sec - start.tv_sec) * 1e9 + end.tv_nsec - start.tv_nsec) / 5000);
  for (unsigned i = 0; i < 8; ++i) {
    if (nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL))
      return 1;
    CHECK(nvmlDeviceGetUtilizationRates(gpu, &usage));
    if (usage.gpu > 100 || usage.memory > 100)
      return 1;
  }
  // The P-state burst must also reuse fresh samples.
  if (clock_gettime(CLOCK_MONOTONIC, &start))
    return 1;
  for (unsigned i = 0; i < 4100; ++i) {
    CHECK(nvmlDeviceGetPerformanceState(gpu, &state));
    if (state > NVML_PSTATE_15)
      return 1;
  }
  if (clock_gettime(CLOCK_MONOTONIC, &end))
    return 1;
  printf("sample state_ns_per_query=%.0f\n",
         ((end.tv_sec - start.tv_sec) * 1e9 + end.tv_nsec - start.tv_nsec) / 4100);
  for (unsigned i = 0; i < 8; ++i) {
    if (nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL))
      return 1;
    CHECK(nvmlDeviceGetPerformanceState(gpu, &state));
    if (state > NVML_PSTATE_15)
      return 1;
  }
  // Crossing the former 4096-request limit must still reach the broker.
  // Changing the query invalidates the previous sample on every call.
  for (unsigned i = 0; i < 2050; ++i) {
    CHECK(nvmlDeviceGetUtilizationRates(gpu, &usage));
    CHECK(nvmlDeviceGetPerformanceState(gpu, &state));
    if (usage.gpu > 100 || usage.memory > 100 || state > NVML_PSTATE_15)
      return 1;
  }
  CHECK(nvmlDeviceGetPowerUsage(gpu, &power));
  CHECK(nvmlDeviceGetPowerManagementLimit(gpu, &limit));
  CHECK(nvmlDeviceGetEnforcedPowerLimit(gpu, &enforced));
  CHECK(nvmlDeviceGetFieldValues(gpu, 1, &field));
  CHECK(field.nvmlReturn);
  if (field.valueType != NVML_VALUE_TYPE_DOUBLE ||
      !(field.value.dVal >= 0 && field.value.dVal <= 150))
    return 1;
  CHECK(nvmlDeviceGetTemperatureV(gpu, &temp));
  CHECK(nvmlDeviceGetFanSpeed(gpu, &fan));
  CHECK(nvmlDeviceGetClockInfo(gpu, NVML_CLOCK_SM, &sm));
  CHECK(nvmlDeviceGetClockInfo(gpu, NVML_CLOCK_MEM, &mem));
  CHECK(nvmlDeviceGetPerformanceState(gpu, &state));
  CHECK(nvmlDeviceGetNumGpuCores(gpu, &cores));
  CHECK(nvmlDeviceGetMemoryBusWidth(gpu, &bus));
  CHECK(nvmlDeviceGetMaxClockInfo(gpu, NVML_CLOCK_SM, &max_sm));
  CHECK(nvmlDeviceGetMaxClockInfo(gpu, NVML_CLOCK_MEM, &max_mem));
  CHECK(nvmlDeviceGetCurrPcieLinkWidth(gpu, &width));
  CHECK(nvmlDeviceGetMaxPcieLinkGeneration(gpu, &gen));
  CHECK(nvmlDeviceGetTemperatureThreshold(
      gpu, NVML_TEMPERATURE_THRESHOLD_SLOWDOWN, &slowdown));
  CHECK(nvmlDeviceGetAdaptiveClockInfoStatus(gpu, &adaptive));
  CHECK(nvmlDeviceGetVbiosVersion(gpu, bios, sizeof bios));
  CHECK(nvmlDeviceGetInforomImageVersion(gpu, rom, sizeof rom));
  char serial[NVML_DEVICE_SERIAL_BUFFER_SIZE] = {0};
  nvmlReturn_t board = nvmlDeviceGetSerial(gpu, serial, sizeof serial);
  if (board == NVML_SUCCESS && (!serial[0] || serial[sizeof serial - 1]))
    return 1;
  // Compare support with nvproxy without recording the hardware identifier.
  printf("hardware serial_status=%d inforom_status=%d\n", board,
         nvmlDeviceValidateInforom(gpu));
  CHECK(nvmlDeviceGetTotalEnergyConsumption(gpu, &end_energy));
  CHECK(nvmlShutdown());
  if (!bios[0] || !rom[0] || bios[sizeof bios - 1] || rom[sizeof rom - 1] ||
      !slowdown || slowdown > 150 || adaptive > 1 || !start_energy ||
      end_energy < start_energy)
    return 1;
  printf("hardware bios=%s rom=%s slowdown=%u adaptive=%u\n", bios, rom,
         slowdown, adaptive);
  printf("sample energy_delta_mj=%llu\n", end_energy - start_energy);
  printf("hardware cores=%u bus=%u max_sm=%u max_mem=%u limit=%u enforced=%u "
         "gen=%u\n",
         cores, bus, max_sm, max_mem, limit, enforced, gen);
  printf("sample gpu=%u memory=%u power=%u temp=%d fan=%u sm=%u mem=%u "
         "state=%u width=%u\n",
         usage.gpu, usage.memory, power, temp.temperature, fan, sm, mem, state,
         width);
  return !cores || !bus || !max_sm || !max_mem || !gen || !width || !limit ||
         !enforced || !power || !sm || !mem || usage.gpu > 100 ||
         usage.memory > 100 || state > NVML_PSTATE_15 || temp.temperature < 0 ||
         temp.temperature > 150;
}
