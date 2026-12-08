# Disposable image lifecycle

Fresh runs discard their disposable images after confirmed guest exit, including terminal failures. `--keep-images` retains them. Logs, reports, source fixtures and shared base disks remain.

| Producer | Retained handoff after success |
|---|---|
| `qemu_atomic_refusal.py` | None. The unchanged digest is recorded in JSON. |
| `qemu_indexed_unlink.py --refusal` | None. Byte preservation and application errors are recorded in JSON. |
| `qemu_indexed_unlink.py` | `fixture.vhd`, until its indexed Linux oracle consumes it. |
| `qemu_active_journal.py` | `active-journal.vhd`, needed by the independent recovery oracles. |
| `qemu_write_trace.py` | `before.vhd` and `fixture.vhd`, needed by the trace matrix verifier. |
| `qemu_namespace_trace.py` | `before.vhd` and `fixture.vhd`, needed by the namespace matrix verifier. |

Cleanup owns only exact output names in a freshly created run. Live or uncertain guests retain their images. The indexed Linux verifier removes its consumed capture only when a matching ownership receipt is inside this checkout's registered indexed-run hierarchy. Exported images and older captures remain inputs.

Runner and namespaced consumer locks protect active work from sweeping. After all handoffs are consumed, preview remaining generated images with `tools/Clear-TestImages.ps1`, then use `-Apply` to remove them.
