"""Read-only sampling of the exact owned QEMU process; no scheduler changes."""
import ctypes as C
from datetime import datetime, timezone
import json
import os
import threading
import time


class FileTime(C.Structure):
    _fields_ = [('low', C.c_uint32), ('high', C.c_uint32)]

    def seconds(self):
        return ((self.high << 32) | self.low) / 10_000_000


class MemoryStatus(C.Structure):
    _fields_ = [('length', C.c_uint32), ('load', C.c_uint32)] + [
        (name, C.c_uint64) for name in ('total', 'available', 'page_total', 'page_available',
                                      'virtual_total', 'virtual_available', 'extended_available')]


class PowerThrottling(C.Structure):
    _fields_ = [('version', C.c_uint32), ('control_mask', C.c_uint32), ('state_mask', C.c_uint32)]


class QemuResourceSampler:
    def __init__(self, path):
        self.path = path
        self.samples = []
        self.errors = []
        self.stop_event = threading.Event()
        self.thread = None
        self.process = None

    def start(self, process):
        self.process = process  # The Popen instance returned by this caller's launch.
        self.thread = threading.Thread(target=self._sample, daemon=True)
        self.thread.start()

    def _sample(self):
        try:
            kernel = C.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.argtypes = [C.c_uint32, C.c_int, C.c_uint32]
            kernel.OpenProcess.restype = C.c_void_p
            kernel.CloseHandle.argtypes = [C.c_void_p]
            kernel.GetProcessTimes.argtypes = [C.c_void_p] + [C.POINTER(FileTime)] * 4
            kernel.GetProcessTimes.restype = C.c_int
            kernel.GetPriorityClass.argtypes = [C.c_void_p]
            kernel.GetPriorityClass.restype = C.c_uint32
            kernel.GetProcessAffinityMask.argtypes = [C.c_void_p, C.POINTER(C.c_size_t), C.POINTER(C.c_size_t)]
            kernel.GetProcessAffinityMask.restype = C.c_int
            kernel.GetProcessInformation.argtypes = [C.c_void_p, C.c_int, C.c_void_p, C.c_uint32]
            kernel.GetProcessInformation.restype = C.c_int
            kernel.GetTickCount64.restype = C.c_uint64
            kernel.GlobalMemoryStatusEx.argtypes = [C.POINTER(MemoryStatus)]
            kernel.GlobalMemoryStatusEx.restype = C.c_int
            handle = kernel.OpenProcess(0x1000, False, self.process.pid)
            if not handle:
                raise C.WinError(C.get_last_error())
            try:
                while True:
                    created, exited, kernel_cpu, user_cpu = (FileTime() for _ in range(4))
                    if not kernel.GetProcessTimes(handle, C.byref(created), C.byref(exited),
                                                  C.byref(kernel_cpu), C.byref(user_cpu)):
                        raise C.WinError(C.get_last_error())
                    affinity, system_affinity = C.c_size_t(), C.c_size_t()
                    affinity_ok = kernel.GetProcessAffinityMask(handle, C.byref(affinity), C.byref(system_affinity))
                    power = PowerThrottling(1, 0, 0)
                    power_ok = kernel.GetProcessInformation(handle, 4, C.byref(power), C.sizeof(power))
                    memory = MemoryStatus()
                    memory.length = C.sizeof(memory)
                    memory_ok = kernel.GlobalMemoryStatusEx(C.byref(memory))
                    self.samples.append(dict(utc=datetime.now(timezone.utc).isoformat(),
                        perf_counter=time.perf_counter(), pid=self.process.pid,
                        process_cpu_seconds=kernel_cpu.seconds() + user_cpu.seconds(),
                        priority_class=kernel.GetPriorityClass(handle),
                        processor_affinity=affinity.value if affinity_ok else None,
                        system_affinity=system_affinity.value if affinity_ok else None,
                        power_control_mask=power.control_mask if power_ok else None,
                        power_state_mask=power.state_mask if power_ok else None,
                        host_uptime_seconds=kernel.GetTickCount64() / 1000,
                        host_free_physical_bytes=memory.available if memory_ok else None,
                        host_total_physical_bytes=memory.total if memory_ok else None,
                        host_cpu_count=os.cpu_count()))
                    if self.stop_event.wait(5):
                        break
            finally:
                kernel.CloseHandle(handle)
        except Exception as error:
            self.errors.append(repr(error))

    def finish(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join()
        self.path.write_text(json.dumps(dict(samples=self.samples, errors=self.errors,
            argv=[str(argument) for argument in self.process.args] if self.process is not None else None,
            note='Read-only process queries; no affinity, priority or host setting was changed.'), indent=2))
