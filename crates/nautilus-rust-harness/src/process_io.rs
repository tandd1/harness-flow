//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Canonical single-flow file-backed subprocess I/O runner and RAII temp-dir cleanup guard eliminating Windows inherited pipe-handle hangs
//! @q2_coupling: Upstream(mutation_freeze_gate.rs, mutation_offload_gate.rs, pg_store.rs, universal_gates.rs, learning_release.rs, runtime_soak_gate.rs) -> Downstream(std::process, std::fs, anyhow)
//! @q3_bounds: Zero unsafe code; zero external crates; zero anonymous pipes; timeout > 0 enforced fail-closed (`L5_FAIL_CLOSED`); parent stdio handles released immediately post-spawn
//! @q4_test: crates/nautilus-rust-harness/src/process_io.rs::test_wt75c_process_io_grandchild_inherited_handles_do_not_hang

use anyhow::{Context, Result};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_CAPTURE_SEQ: AtomicU64 = AtomicU64::new(1);
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Canonical RAII guard removing an ephemeral directory on drop (non-fatal warning on failure).
#[derive(Debug)]
pub struct TempDirCleanupGuard {
    path: PathBuf,
    warn_tag: Option<&'static str>,
}

impl TempDirCleanupGuard {
    /// Creates a cleanup guard for `path`, emitting `⚠️ [<warn_tag>]` if removal fails on drop.
    pub fn new(path: PathBuf, warn_tag: Option<&'static str>) -> Self {
        Self { path, warn_tag }
    }

    /// Returns the guarded directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        if self.path.exists()
            && let Err(err) = fs::remove_dir_all(&self.path)
            && let Some(tag) = self.warn_tag
        {
            eprintln!(
                "⚠️ [{tag}] Failed removing temporary dir `{}`: {err}",
                self.path.display()
            );
        }
    }
}

/// Output stream disposition for file-backed subprocess capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCapture {
    /// Redirects the stream to `Stdio::null()` (0 disk I/O, 0 inheritable file handles).
    Null,
    /// Redirects the stream to a unique per-invocation log file inside the run scratch directory.
    File,
}

/// Configuration for [`run_command_file_captured`].
#[derive(Debug, Clone, Copy)]
pub struct FileCaptureOptions<'a> {
    /// Optional caller-owned scratch directory; when `None`, an isolated OS temp dir is created and cleaned up.
    pub scratch_dir: Option<&'a Path>,
    /// Disposition for child `stdout`.
    pub stdout: StreamCapture,
    /// Disposition for child `stderr`.
    pub stderr: StreamCapture,
    /// Optional hard execution timeout; `Some(Duration::ZERO)` is rejected fail-closed.
    pub timeout: Option<Duration>,
    /// Poll interval for `try_wait()` when monitoring progress or enforcing a timeout (`Duration::ZERO` uses blocking `wait()`).
    pub poll_interval: Duration,
}

impl FileCaptureOptions<'_> {
    /// Blocking file-backed capture with no timeout, zero polling, and an isolated temp scratch dir.
    pub fn simple(stdout: StreamCapture, stderr: StreamCapture) -> Self {
        Self {
            scratch_dir: None,
            stdout,
            stderr,
            timeout: None,
            poll_interval: Duration::ZERO,
        }
    }
}

/// Captured output and terminal state from a file-backed subprocess execution.
#[derive(Debug)]
pub struct FileCapturedOutput {
    /// Direct child exit status.
    pub status: ExitStatus,
    /// Captured `stdout` bytes (empty when [`StreamCapture::Null`]).
    pub stdout: Vec<u8>,
    /// Captured `stderr` bytes (empty when [`StreamCapture::Null`]).
    pub stderr: Vec<u8>,
    /// `true` when the child exceeded `timeout` and was terminated.
    pub timed_out: bool,
}

fn prepare_capture_stream(
    dir: &Path,
    seq: u64,
    label: &str,
    mode: StreamCapture,
) -> Result<(Stdio, Option<PathBuf>)> {
    match mode {
        StreamCapture::Null => Ok((Stdio::null(), None)),
        StreamCapture::File => {
            let path = dir.join(format!("proc_{}_{seq}_{label}.log", std::process::id()));
            let file = File::create(&path).with_context(|| {
                format!(
                    "[PROCESS_IO_LOG_CREATE_FAILED] Failed creating subprocess {label} log `{}`",
                    path.display()
                )
            })?;
            Ok((Stdio::from(file), Some(path)))
        }
    }
}

/// Single canonical file-backed subprocess runner immune to Windows inherited-pipe EOF deadlocks.
///
/// Redirects configured streams to unique temporary files via `Stdio::from(File)`, releases parent
/// `OwnedHandle` copies immediately after `spawn()`, waits on the direct child process, and reads
/// captured bytes fail-closed without waiting for detached grandchildren to close inherited handles.
pub fn run_command_file_captured<F>(
    cmd: &mut Command,
    opts: FileCaptureOptions<'_>,
    mut on_tick: F,
) -> Result<FileCapturedOutput>
where
    F: FnMut(Duration),
{
    if let Some(limit) = opts.timeout
        && limit.is_zero()
    {
        anyhow::bail!(
            "[PROCESS_IO_INVALID_TIMEOUT] Subprocess timeout must be > 0 (L5_FAIL_CLOSED)."
        );
    }

    let seq = NEXT_CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let (_owned_guard, capture_dir_buf) = match opts.scratch_dir {
        Some(dir) => {
            fs::create_dir_all(dir).with_context(|| {
                format!(
                    "[PROCESS_IO_SCRATCH_CREATE_FAILED] Failed creating scratch dir `{}`",
                    dir.display()
                )
            })?;
            (None, dir.to_path_buf())
        }
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "harness_proc_io_{}_{seq}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).with_context(|| {
                format!(
                    "[PROCESS_IO_SCRATCH_CREATE_FAILED] Failed creating temp dir `{}`",
                    dir.display()
                )
            })?;
            let guard = TempDirCleanupGuard::new(dir, None);
            let path = guard.path().to_path_buf();
            (Some(guard), path)
        }
    };
    let capture_dir = capture_dir_buf.as_path();

    let (stdout_stdio, stdout_path) =
        prepare_capture_stream(capture_dir, seq, "stdout", opts.stdout)?;
    let (stderr_stdio, stderr_path) =
        prepare_capture_stream(capture_dir, seq, "stderr", opts.stderr)?;
    cmd.stdout(stdout_stdio).stderr(stderr_stdio);

    let spawn_res = cmd.spawn();
    // Immediately drop parent's OwnedHandle copies stored inside `Command` so Windows cleanup never self-locks.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = spawn_res.with_context(|| {
        format!(
            "[PROCESS_IO_SPAWN_FAILED] Failed spawning `{}`",
            cmd.get_program().to_string_lossy()
        )
    })?;

    let started = Instant::now();
    let (status, timed_out) = if opts.timeout.is_none() && opts.poll_interval.is_zero() {
        let st = child.wait().with_context(|| {
            format!(
                "[PROCESS_IO_WAIT_FAILED] Failed waiting for `{}`",
                cmd.get_program().to_string_lossy()
            )
        })?;
        (st, false)
    } else {
        let deadline = opts.timeout.map(|d| started + d);
        let sleep_step = opts.poll_interval.max(MIN_POLL_INTERVAL);
        loop {
            if let Some(st) = child.try_wait()? {
                break (st, false);
            }
            if let Some(limit_at) = deadline
                && Instant::now() >= limit_at
            {
                if let Err(kill_err) = child.kill() {
                    eprintln!(
                        "⚠️ [PROCESS_IO_TIMEOUT_KILL_WARN] Failed killing timed-out process `{}`: {kill_err}",
                        cmd.get_program().to_string_lossy()
                    );
                }
                let st = child.wait()?;
                break (st, true);
            }
            on_tick(started.elapsed());
            // Single canonical bounded sync child-process poll interval inside CLI runner (`SPEC_WT75C`).
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(sleep_step);
        }
    };

    let stdout = match stdout_path {
        Some(ref path) => fs::read(path).with_context(|| {
            format!(
                "[PROCESS_IO_READ_FAILED] Failed reading captured stdout log `{}`",
                path.display()
            )
        })?,
        None => Vec::new(),
    };
    let stderr = match stderr_path {
        Some(ref path) => fs::read(path).with_context(|| {
            format!(
                "[PROCESS_IO_READ_FAILED] Failed reading captured stderr log `{}`",
                path.display()
            )
        })?,
        None => Vec::new(),
    };

    Ok(FileCapturedOutput {
        status,
        stdout,
        stderr,
        timed_out,
    })
}

#[cfg(test)]
#[allow(clippy::let_underscore_must_use)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = NEXT_CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "harness_wt75c_{tag}_{}_{seq}_{nanos}",
            std::process::id()
        ))
    }

    fn kill_detached_pid_from_file(pid_file: &Path) {
        if let Ok(raw) = fs::read_to_string(pid_file) {
            let pid = raw.trim();
            if !pid.is_empty() {
                if cfg!(windows) {
                    let _ = Command::new("taskkill")
                        .args(["/PID", pid, "/F"])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                } else {
                    let _ = Command::new("kill")
                        .args(["-9", pid])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }

    #[test]
    fn test_wt75c_process_io_grandchild_inherited_handles_do_not_hang() -> Result<()> {
        let dir = unique_test_dir("grandchild");
        fs::create_dir_all(&dir)?;
        let _guard = TempDirCleanupGuard::new(dir.clone(), Some("TEST_CLEANUP"));
        let pid_file = dir.join("grandchild.pid");

        let mut cmd = if cfg!(windows) {
            let script = dir.join("spawn_grandchild.ps1");
            fs::write(
                &script,
                format!(
                    "Write-Output 'WT75C_STDOUT_OK'\r\n\
                     [Console]::Error.WriteLine('WT75C_STDERR_OK')\r\n\
                     $psi = New-Object System.Diagnostics.ProcessStartInfo\r\n\
                     $psi.FileName = 'ping.exe'\r\n\
                     $psi.Arguments = '-n 16 127.0.0.1'\r\n\
                     $psi.UseShellExecute = $false\r\n\
                     $p = [System.Diagnostics.Process]::Start($psi)\r\n\
                     Set-Content -Path '{}' -Value $p.Id\r\n",
                    pid_file.display()
                ),
            )?;
            let mut c = Command::new("powershell");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script);
            c
        } else {
            let mut c = Command::new("sh");
            c.args([
                "-c",
                &format!(
                    "printf 'WT75C_STDOUT_OK\\n'; printf 'WT75C_STDERR_OK\\n' >&2; sleep 15 & echo $! > '{}'",
                    pid_file.display()
                ),
            ]);
            c
        };

        let started = Instant::now();
        let out = run_command_file_captured(
            &mut cmd,
            FileCaptureOptions::simple(StreamCapture::File, StreamCapture::File),
            |_| {},
        )?;
        let elapsed = started.elapsed();
        kill_detached_pid_from_file(&pid_file);

        assert!(out.status.success());
        assert!(!out.timed_out);
        let stdout_text = String::from_utf8_lossy(&out.stdout);
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout_text.contains("WT75C_STDOUT_OK"),
            "stdout: {stdout_text}"
        );
        assert!(
            stderr_text.contains("WT75C_STDERR_OK"),
            "stderr: {stderr_text}"
        );
        assert!(
            elapsed < Duration::from_secs(9),
            "process_io blocked {elapsed:?} waiting on detached grandchild handles"
        );
        Ok(())
    }

    #[test]
    fn test_wt75c_process_io_timeout_kills_child_even_with_grandchild_and_ticks() -> Result<()> {
        let dir = unique_test_dir("timeout_tick");
        fs::create_dir_all(&dir)?;
        let _guard = TempDirCleanupGuard::new(dir.clone(), None);
        let pid_file = dir.join("grandchild.pid");

        let mut cmd = if cfg!(windows) {
            let script = dir.join("sleep_with_grandchild.ps1");
            fs::write(
                &script,
                format!(
                    "$psi = New-Object System.Diagnostics.ProcessStartInfo\r\n\
                     $psi.FileName = 'ping.exe'\r\n\
                     $psi.Arguments = '-n 16 127.0.0.1'\r\n\
                     $psi.UseShellExecute = $false\r\n\
                     $p = [System.Diagnostics.Process]::Start($psi)\r\n\
                     Set-Content -Path '{}' -Value $p.Id\r\n\
                     Start-Sleep -Seconds 20\r\n",
                    pid_file.display()
                ),
            )?;
            let mut c = Command::new("powershell");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script);
            c
        } else {
            let mut c = Command::new("sh");
            c.args([
                "-c",
                &format!("sleep 15 & echo $! > '{}'; sleep 20", pid_file.display()),
            ]);
            c
        };

        let mut ticks = 0usize;
        let started = Instant::now();
        let out = run_command_file_captured(
            &mut cmd,
            FileCaptureOptions {
                scratch_dir: Some(&dir),
                stdout: StreamCapture::File,
                stderr: StreamCapture::File,
                timeout: Some(Duration::from_millis(800)),
                poll_interval: Duration::from_millis(25),
            },
            |_| {
                ticks += 1;
            },
        )?;
        let elapsed = started.elapsed();
        kill_detached_pid_from_file(&pid_file);

        assert!(out.timed_out);
        assert!(ticks >= 1, "expected at least one poll tick before timeout");
        assert!(
            elapsed < Duration::from_secs(9),
            "timed-out command blocked {elapsed:?} waiting for grandchild EOF"
        );
        Ok(())
    }

    #[test]
    fn test_wt75c_process_io_fail_closed_bounds_null_capture_and_cleanup_guard() -> Result<()> {
        // 1. FM-2: Zero timeout must fail closed before spawning.
        let mut noop = Command::new("definitely_missing_binary_wt75c_000");
        let zero_err = run_command_file_captured(
            &mut noop,
            FileCaptureOptions {
                scratch_dir: None,
                stdout: StreamCapture::Null,
                stderr: StreamCapture::Null,
                timeout: Some(Duration::ZERO),
                poll_interval: Duration::from_millis(10),
            },
            |_| {},
        )
        .unwrap_err();
        assert!(
            zero_err
                .to_string()
                .contains("[PROCESS_IO_INVALID_TIMEOUT]")
        );

        // 2. FM-1: Missing binary fails closed with [PROCESS_IO_SPAWN_FAILED].
        let mut missing = Command::new("definitely_missing_binary_wt75c_999");
        let spawn_err = run_command_file_captured(
            &mut missing,
            FileCaptureOptions::simple(StreamCapture::File, StreamCapture::File),
            |_| {},
        )
        .unwrap_err();
        assert!(spawn_err.to_string().contains("[PROCESS_IO_SPAWN_FAILED]"));

        // 3. StreamCapture::Null produces empty Vec, zero log files inside scratch_dir, and completes within non-zero timeout.
        let scratch = unique_test_dir("null_stream");
        fs::create_dir_all(&scratch)?;
        let mut ok_cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo", "NULL_SUPPRESSED"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo NULL_SUPPRESSED"]);
            c
        };
        let null_out = run_command_file_captured(
            &mut ok_cmd,
            FileCaptureOptions {
                scratch_dir: Some(&scratch),
                stdout: StreamCapture::Null,
                stderr: StreamCapture::Null,
                timeout: Some(Duration::from_secs(10)),
                poll_interval: Duration::from_millis(10),
            },
            |_| {},
        )?;
        assert!(null_out.status.success());
        assert!(!null_out.timed_out);
        assert!(null_out.stdout.is_empty());
        assert!(null_out.stderr.is_empty());
        assert_eq!(fs::read_dir(&scratch)?.count(), 0);

        // 4. FM-3: Sequential captures in same scratch_dir get distinct log filenames.
        let mut cmd_a = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo", "RUN_A"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo RUN_A"]);
            c
        };
        let mut cmd_b = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo", "RUN_B"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo RUN_B"]);
            c
        };
        let out_a = run_command_file_captured(
            &mut cmd_a,
            FileCaptureOptions {
                scratch_dir: Some(&scratch),
                stdout: StreamCapture::File,
                stderr: StreamCapture::Null,
                timeout: None,
                poll_interval: Duration::ZERO,
            },
            |_| {},
        )?;
        let out_b = run_command_file_captured(
            &mut cmd_b,
            FileCaptureOptions {
                scratch_dir: Some(&scratch),
                stdout: StreamCapture::File,
                stderr: StreamCapture::Null,
                timeout: None,
                poll_interval: Duration::ZERO,
            },
            |_| {},
        )?;
        assert!(String::from_utf8_lossy(&out_a.stdout).contains("RUN_A"));
        assert!(String::from_utf8_lossy(&out_b.stdout).contains("RUN_B"));
        assert_eq!(fs::read_dir(&scratch)?.count(), 2);

        // 5. Polling with timeout=None and non-zero poll_interval must invoke on_tick and finish cleanly.
        let mut poll_ticks = 0usize;
        let mut poll_cmd = if cfg!(windows) {
            let mut c = Command::new("ping");
            c.args(["-n", "2", "127.0.0.1"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 0.15"]);
            c
        };
        let poll_out = run_command_file_captured(
            &mut poll_cmd,
            FileCaptureOptions {
                scratch_dir: Some(&scratch),
                stdout: StreamCapture::Null,
                stderr: StreamCapture::Null,
                timeout: None,
                poll_interval: Duration::from_millis(20),
            },
            |_| {
                poll_ticks += 1;
            },
        )?;
        assert!(poll_out.status.success());
        assert!(!poll_out.timed_out);
        assert!(
            poll_ticks >= 1,
            "expected on_tick to fire when timeout=None and poll_interval > 0"
        );

        // 6. TempDirCleanupGuard removes directory on drop.
        {
            let guard = TempDirCleanupGuard::new(scratch.clone(), Some("TEST_GUARD"));
            assert_eq!(guard.path(), scratch.as_path());
            assert!(scratch.exists());
        }
        assert!(!scratch.exists());
        Ok(())
    }
}
