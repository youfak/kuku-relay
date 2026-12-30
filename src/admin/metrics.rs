use serde_json::{Value, json};
use std::sync::{Mutex, atomic::Ordering};
use std::time::{Duration, Instant};

/// 只在管理面板请求时采样；同一秒内的查询复用快照，不启动后台定时器。
#[derive(Default)]
pub(super) struct Metrics {
    previous: Mutex<Option<Snapshot>>,
}

struct Snapshot {
    at: Instant,
    rx: u64,
    tx: u64,
    cpu: Option<(u64, u64)>,
    value: Value,
}

impl Metrics {
    pub(super) fn sample(&self, state: &crate::RelayState) -> Value {
        let mut cache = self.previous.lock().unwrap_or_else(|e| e.into_inner());
        let at = Instant::now();
        if let Some(prev) = cache.as_ref()
            && at.duration_since(prev.at) < Duration::from_secs(1)
        {
            return prev.value.clone();
        }
        let rx = state.rx_bytes_total.load(Ordering::Relaxed);
        let tx = state.tx_bytes_total.load(Ordering::Relaxed);
        let (cpu, memory) = process_stats();
        let prev = cache.as_ref();
        let value = json!({
            "cpuPercent": prev.and_then(|p| cpu_percent(p.cpu?, cpu?)),
            "memoryBytes": memory,
            "rxBps": prev.and_then(|p| rate(p.rx, rx, at.duration_since(p.at))),
            "txBps": prev.and_then(|p| rate(p.tx, tx, at.duration_since(p.at))),
            "connections": state.tcp_connections.load(Ordering::Relaxed),
            "sessions": state.active_sessions.load(Ordering::Relaxed),
            "uptimeSecs": state.started_at.elapsed().as_secs(),
            "rxBytes": rx,
            "txBytes": tx,
        });
        *cache = Some(Snapshot {
            at,
            rx,
            tx,
            cpu,
            value: value.clone(),
        });
        value
    }
}

fn rate(old: u64, new: u64, elapsed: Duration) -> Option<u64> {
    let bytes = new.checked_sub(old)?;
    let bps = (u128::from(bytes) * 1_000_000_000).checked_div(elapsed.as_nanos())?;
    bps.try_into().ok()
}

// 进程 CPU 时间 / 全部逻辑 CPU 总时间。两者均为时钟滴答，无需假定 CLK_TCK。
fn cpu_percent(old: (u64, u64), new: (u64, u64)) -> Option<f64> {
    let process = new.0.checked_sub(old.0)?;
    let total = new.1.checked_sub(old.1)?;
    if total == 0 || process > total {
        return None;
    }
    Some(100.0 * process as f64 / total as f64)
}

#[cfg(not(target_os = "linux"))]
fn process_stats() -> (Option<(u64, u64)>, Option<u64>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn process_stats() -> (Option<(u64, u64)>, Option<u64>) {
    use std::fs::{File, read_to_string};
    use std::io::{BufRead, BufReader};

    let cpu = File::open("/proc/stat").ok().and_then(|file| {
        let total = BufReader::new(file).lines().next()?.ok()?;
        let process = read_to_string("/proc/self/stat").ok()?;
        ticks(&total, &process)
    });
    let memory = read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| rss(&s));
    (cpu, memory)
}

#[cfg(any(target_os = "linux", test))]
fn ticks(system: &str, process: &str) -> Option<(u64, u64)> {
    let mut fields = system.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // guest 和 guest_nice 已计入 user 和 nice。
    let total = (0..8).try_fold(0u64, |sum, _| sum.checked_add(fields.next()?.parse().ok()?))?;
    // comm 字段可含空格或右括号，取最后一个右括号之后的第 14、15 字段。
    let mut fields = process.rsplit_once(')')?.1.split_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?;
    let kernel = fields.next()?.parse().ok()?;
    Some((user.checked_add(kernel)?, total))
}

#[cfg(any(target_os = "linux", test))]
fn rss(status: &str) -> Option<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    line.trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_metrics_linux_proc_parsing() {
        let process = "1 (a name) here) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14";
        assert_eq!(ticks("cpu  1 2 3 4 5 6 7 8 9 10", process), Some((23, 36)));
        assert_eq!(ticks("cpu  1 2", process), None);
        assert_eq!(ticks("cpu 1 2 3 4 5 6 7 8", "bad"), None);
        assert_eq!(rss("Name: test\nVmRSS:\t   128 kB\n"), Some(131072));
        assert_eq!(rss("VmRSS: 10 bytes"), None);
    }

    #[test]
    fn native_metrics_deltas_reject_resets_and_zero_intervals() {
        assert_eq!(rate(100, 400, Duration::from_millis(1500)), Some(200));
        assert_eq!(rate(100, 0, Duration::from_secs(1)), None);
        assert_eq!(rate(1, 1, Duration::ZERO), None);
        assert_eq!(cpu_percent((10, 80), (15, 100)), Some(25.0));
        assert_eq!(cpu_percent((10, 80), (15, 80)), None);
        assert_eq!(cpu_percent((10, 80), (10, 80)), None);
        assert_eq!(cpu_percent((10, 80), (25, 90)), None);
        assert_eq!(cpu_percent((10, 80), (0, 90)), None);
    }
}
