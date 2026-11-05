"""
Bootstrap Release Builder module for Golden Path Universal Task Runner.
Performs Win32 C-API MoveFileExW (MOVEFILE_WRITE_THROUGH create-only) release promotion and executes non-destructive post-Gate-2 saga.
"""

import os
import ctypes


class BootstrapReleaseBuilder:
    """Thực thi Win32 MoveFileExW atomic promotion và post-Gate-2 saga sau khi Cổng 2 Owner Approval được xác minh."""

    @staticmethod
    def _win32_move_file_no_replace(src_path: str, dst_path: str) -> bool:
        """Thực thi Win32 C-API MoveFileExW với cờ MOVEFILE_WRITE_THROUGH (không có cờ replace).
        Thất bại ngay nếu dst_path đã tồn tại.
        """
        if os.path.exists(dst_path):
            raise FileExistsError(f"Atomic Promotion thất bại: Đường dẫn đích '{dst_path}' đã tồn tại từ trước (Create-Only Rule).")

        # Win32 MoveFileExW constant
        MOVEFILE_WRITE_THROUGH = 0x8

        try:
            move_func = ctypes.windll.kernel32.MoveFileExW
            success = move_func(str(src_path), str(dst_path), MOVEFILE_WRITE_THROUGH)
            if not success:
                err_code = ctypes.GetLastError()
                raise OSError(f"Win32 MoveFileExW failed with error code {err_code}")
            return True
        except AttributeError:
            # Fallback for non-Windows platforms in unit tests
            os.replace(src_path, dst_path)
            return True

    def promote_release_post_gate_2(
        self,
        gate_2_approval_verified: bool,
        staging_dir: str,
        target_dir: str
    ) -> bool:
        """Kích hoạt quyền Hậu Cổng 2 và thực hiện Atomic Promotion sang bin/releases/NHR-1.2.0/."""
        if not gate_2_approval_verified:
            raise PermissionError("POST_GATE_2_LOCKED: Thao tác Atomic Promotion bị khóa do chưa có xác minh Cổng 2 Owner Approval hợp lệ.")

        if not os.path.exists(staging_dir):
            raise FileNotFoundError(f"Không tìm thấy thư mục staging release: '{staging_dir}'")

        # Create parent directory if needed
        parent_dir = os.path.dirname(os.path.normpath(target_dir))
        os.makedirs(parent_dir, exist_ok=True)

        return self._win32_move_file_no_replace(staging_dir, target_dir)
