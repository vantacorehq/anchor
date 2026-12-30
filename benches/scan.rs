use anchor::{diff, scan, IgnoreList};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const FILES: usize = 1_000;
const ROUNDS: usize = 31;

fn root() -> PathBuf {
    std::env::temp_dir().join(format!("anchor-bench-{}", std::process::id()))
}

fn percentile(samples: &mut [Duration], p: usize) -> Duration {
    samples.sort_unstable();
    samples[((samples.len() - 1) * p).div_ceil(100)]
}

fn main() -> std::io::Result<()> {
    let root = root();
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)?;
    for index in 0..FILES {
        let body = format!("anchor fixture {index:05}\n{}", "x".repeat(192));
        fs::write(root.join(format!("file-{index:05}.dat")), body)?;
    }
    let ignores = IgnoreList::from_defaults();
    let baseline = scan(&root, &ignores)?;
    assert_eq!(baseline.entries.len(), FILES);

    let mut scan_samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let live = scan(&root, &ignores)?;
        assert_eq!(live.entries.len(), FILES);
        scan_samples.push(started.elapsed());
        std::hint::black_box(live);
    }

    for index in 0..10 {
        fs::write(
            root.join(format!("file-{index:05}.dat")),
            format!("changed {index}\n"),
        )?;
    }
    let live = scan(&root, &ignores)?;
    let mut diff_samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let report = diff(&baseline, &live, &root, false);
        assert_eq!(report.changes.len(), 10);
        diff_samples.push(started.elapsed());
        std::hint::black_box(report);
    }

    let mut ordered = scan_samples.clone();
    let scan_p50 = percentile(&mut ordered, 50);
    let scan_p99 = percentile(&mut ordered, 99);
    let mut ordered = diff_samples.clone();
    let diff_p50 = percentile(&mut ordered, 50);
    let diff_p99 = percentile(&mut ordered, 99);
    println!("anchor benchmark: files={FILES} rounds={ROUNDS} bytes_per_file~208");
    println!(
        "parallel-scan: throughput_p50={:.0} files/s latency_p50={:.3} ms latency_p99={:.3} ms",
        FILES as f64 / scan_p50.as_secs_f64(),
        scan_p50.as_secs_f64() * 1e3,
        scan_p99.as_secs_f64() * 1e3,
    );
    println!(
        "baseline-diff: throughput_p50={:.0} files/s latency_p50={:.3} ms latency_p99={:.3} ms",
        FILES as f64 / diff_p50.as_secs_f64(),
        diff_p50.as_secs_f64() * 1e3,
        diff_p99.as_secs_f64() * 1e3,
    );
    fs::remove_dir_all(root)?;
    Ok(())
}
