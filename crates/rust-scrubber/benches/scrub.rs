//! Warm, single-threaded throughput of the public scrubber APIs.
use std::hint::black_box;
use std::time::{Duration, Instant};

use scrubber::{Scrubber, patterns};
use serde_json::json;

fn measure<T>(name: &str, call: impl Fn() -> T) {
    let batch = |count: usize| {
        let start = Instant::now();
        for _ in 0..count {
            black_box(call());
        }
        start.elapsed()
    };
    let mut count = 1;
    while batch(count) < Duration::from_millis(10) {
        count *= 2;
    }
    let mut samples = [Duration::ZERO; 9];
    for elapsed in &mut samples {
        *elapsed = batch(count);
    }
    samples.sort_unstable();
    let ns = samples[samples.len() / 2].as_nanos() as f64 / count as f64;
    println!("{name:<32} {ns:>12.1} ns/call");
}

fn main() {
    let sc = Scrubber::builder().with_defaults().build().unwrap();
    let clean = "INFO GET /api/orders status=ok duration=23ms request=alpha";
    let mixed = "client=192.168.0.1 email=sam@example.com key=AKIAB1VCNS1Q2EDZD6QZ";
    let masked = "client=***.***.***.*** email=**redacted** key=**redacted**";
    let dense = format!("{mixed}\n").repeat(256);
    let separators = "-".repeat(16_000);
    for (name, input, expected) in [
        ("clean", clean, clean),
        ("mixed", mixed, masked),
        ("mixed x256", &dense, &format!("{masked}\n").repeat(256)),
        ("separator", &separators, &separators),
    ] {
        assert_eq!(sc.scrub(input), expected);
        measure(name, || sc.scrub(black_box(input)));
    }
    let record =
        json!({"user":{"contact":{"email":"sam@example.com"},"ip":"192.168.0.1"},"ok":true});
    assert_eq!(
        sc.scrub_json(&record),
        json!({"user":{"contact":{"email":"**redacted**"},"ip":"***.***.***.***"},"ok":true})
    );
    measure("nested JSON", || sc.scrub_json(black_box(&record)));

    for pattern in patterns::all() {
        let input = pattern.testable_string().unwrap();
        let single = Scrubber::builder()
            .pattern(pattern.clone())
            .build()
            .unwrap();
        assert_ne!(single.scrub(input), input, "{}", pattern.name());
        measure(pattern.name(), || single.scrub(black_box(input)));
    }
}
