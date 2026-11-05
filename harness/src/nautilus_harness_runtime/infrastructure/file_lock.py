"""
platform/nautilus_harness_runtime/infrastructure/file_lock.py
"""
import os
import time
import socket
import json
from pathlib import Path

class LockTimeoutException(Exception):
    pass

class FileLock:
    def __init__(self, lock_file_path: Path, task_id: str, operation: str = "checkpoint_initialize", timeout_secs: int = 30):
        self.lock_file_path = lock_file_path
        self.task_id = task_id
        self.operation = operation
        self.timeout_secs = timeout_secs
        self.fd = None

    def _is_pid_alive(self, pid: int) -> bool:
        if pid <= 0:
            return False
        if os.name == 'nt':
            # Windows process check
            import ctypes
            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_SYNCHRONIZE = 0x0010
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, False, pid)
            if handle:
                kernel32.CloseHandle(handle)
                return True
            return False
        else:
            # Unix process check
            try:
                os.kill(pid, 0)
            except OSError:
                return False
            else:
                return True

    def acquire(self):
        start_time = time.time()
        metadata = {
            "pid": os.getpid(),
            "hostname": socket.gethostname(),
            "task_id": self.task_id,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "operation": self.operation
        }

        while True:
            try:
                # 1. Try to check if lock is stale
                if self.lock_file_path.exists():
                    try:
                        with open(self.lock_file_path, "r", encoding="utf-8") as f:
                            existing = json.load(f)
                        pid = existing.get("pid", 0)
                        if not self._is_pid_alive(pid):
                            # Stale lock: remove it safely
                            try:
                                self.lock_file_path.unlink(missing_ok=True)
                            except Exception:
                                pass
                    except Exception:
                        pass

                # 2. Try to acquire the file handle and lock it
                self.fd = os.open(str(self.lock_file_path), os.O_CREAT | os.O_RDWR)
                
                if os.name == 'nt':
                    import msvcrt
                    try:
                        msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                        # Lock acquired successfully
                        os.ftruncate(self.fd, 0)
                        os.lseek(self.fd, 0, os.SEEK_SET)
                        os.write(self.fd, json.dumps(metadata, indent=2).encode("utf-8"))
                        return
                    except IOError:
                        os.close(self.fd)
                        self.fd = None
                else:
                    import fcntl
                    try:
                        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        os.ftruncate(self.fd, 0)
                        os.lseek(self.fd, 0, os.SEEK_SET)
                        os.write(self.fd, json.dumps(metadata, indent=2).encode("utf-8"))
                        return
                    except IOError:
                        os.close(self.fd)
                        self.fd = None

            except Exception:
                if self.fd is not None:
                    try:
                        os.close(self.fd)
                    except Exception:
                        pass
                    self.fd = None

            if time.time() - start_time > self.timeout_secs:
                raise LockTimeoutException(
                    f"CHECKPOINT_LOCK_TIMEOUT: Failed to acquire lock for task {self.task_id} within {self.timeout_secs} seconds."
                )
            time.sleep(0.5)

    def release(self):
        if self.fd is not None:
            try:
                if os.name == 'nt':
                    import msvcrt
                    os.lseek(self.fd, 0, os.SEEK_SET)
                    msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)
                self.fd = None
                self.lock_file_path.unlink(missing_ok=True)
            except Exception:
                pass
