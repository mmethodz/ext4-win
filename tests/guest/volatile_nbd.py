"""Loopback-only disposable disk with explicit volatile sectors and power cuts.

This is a fault-model backend, never a production block server. Completed writes
remain readable in memory until a successful FLUSH commits them. A cut may let a
chosen subset of complete 512-byte sectors reach stable storage, then discards
everything else. No persistence is inferred from host page-cache behaviour.
"""
import json
import os
import socket
import struct
import threading


class VolatileDisk:
    def __init__(self, path, log, *, cut_offset, cut_occurrence=1, persist='alternating'):
        self.path, self.log = path, log
        if path.suffix != '.vhd' or path.stat().st_size != 69632512:
            raise ValueError('Only the generated disposable fixed VHD is accepted')
        self.size = path.stat().st_size - 512
        self.cut_offset, self.cut_occurrence, self.persist = cut_offset, cut_occurrence, persist
        if persist not in ('none', 'all', 'alternating'):
            raise ValueError('Unknown persistence model')
        self.pending = {}
        self.cut = threading.Event()
        self.stop = threading.Event()
        self.evidence = None
        self.error = None
        self.connection = None
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(1)
        self.port = self.listener.getsockname()[1]
        self.worker = threading.Thread(target=self._serve, daemon=True)
        self.worker.start()

    def _recv(self, connection, size):
        parts = bytearray()
        while len(parts) < size:
            chunk = connection.recv(size - len(parts))
            if not chunk:
                raise EOFError('NBD client disconnected')
            parts.extend(chunk)
        return bytes(parts)

    def _serve(self):
        try:
            while not self.stop.is_set():
                try:
                    connection, _ = self.listener.accept()
                    break
                except socket.timeout:
                    continue
            else:
                return
            self.connection = connection
            with connection, self.path.open('r+b', buffering=0) as disk, self.log.open('x') as log:
                # Oldstyle NBD, HAS_FLAGS | SEND_FLUSH | SEND_FUA. The export is
                # the raw disk address space, excluding its fixed-VHD footer.
                connection.sendall(struct.pack('>QQQI124x', 0x4e42444d41474943, 0x00420281861253,
                                               self.size, 1 | 4 | 8))
                sequence = flushes = occurrences = 0
                while not self.stop.is_set():
                    magic, command, handle, offset, length = struct.unpack('>IIQQI', self._recv(connection, 28))
                    if magic != 0x25609513:
                        raise ValueError('Bad NBD request magic')
                    kind, flags = command & 0xffff, command >> 16
                    if kind == 2:
                        return
                    if kind not in (0, 1, 3) or offset + length > self.size or offset % 512 or length % 512:
                        raise ValueError('Unsupported or unaligned disposable NBD request')
                    data = self._recv(connection, length) if kind == 1 else b''
                    sequence += 1
                    row = {'request': sequence, 'kind': kind, 'flags': flags, 'offset': offset,
                           'length': length, 'pending_sectors_before': len(self.pending)}
                    log.write(json.dumps(row) + '\n'); log.flush()
                    if kind == 1 and offset <= self.cut_offset < offset + length:
                        occurrences += 1
                        if occurrences == self.cut_occurrence:
                            sectors = sorted(self.pending)
                            selected = sectors if self.persist == 'all' else sectors[::2] if self.persist == 'alternating' else []
                            for sector in selected:
                                disk.seek(sector); disk.write(self.pending[sector])
                            os.fsync(disk.fileno())
                            self.evidence = dict(row, matching_write_occurrence=occurrences,
                                completed_flushes=flushes, persistence_policy=self.persist,
                                pending_sectors=sectors, persisted_sectors=selected,
                                discarded_sectors=[sector for sector in sectors if sector not in set(selected)],
                                targeted_request_completed=False)
                            self.pending.clear()
                            self.cut.set()
                            self.stop.wait()
                            return
                    if kind == 0:
                        disk.seek(offset); data = bytearray(disk.read(length))
                        if len(data) != length:
                            raise ValueError('Truncated backing image')
                        for position in range(offset, offset + length, 512):
                            if position in self.pending:
                                data[position-offset:position-offset+512] = self.pending[position]
                    elif kind == 1:
                        for position in range(0, length, 512):
                            self.pending[offset+position] = data[position:position+512]
                        if flags & 1:  # FUA commits this request, not unrelated cache contents.
                            disk.seek(offset); disk.write(data); os.fsync(disk.fileno())
                            for position in range(offset, offset+length, 512):
                                self.pending.pop(position, None)
                    else:
                        for position, image in sorted(self.pending.items()):
                            disk.seek(position); disk.write(image)
                        os.fsync(disk.fileno())
                        self.pending.clear(); flushes += 1
                    connection.sendall(struct.pack('>IIQ', 0x67446698, 0, handle) + (data if kind == 0 else b''))
        except (EOFError, OSError) as error:
            if not self.stop.is_set():
                self.error = str(error)
        except Exception as error:
            self.error = repr(error)

    def close(self):
        self.stop.set()
        if self.connection:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.listener.close()
        self.worker.join(timeout=10)
        if self.worker.is_alive():
            raise RuntimeError('Disposable NBD worker failed to stop')
