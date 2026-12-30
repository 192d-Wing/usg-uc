//! `SbcRouter::route` by number of route patterns:
//!
//! - without a CSS, where a call is compared with every blocked pattern: a
//!   miss (the full walk), a match on the last block, a miss of wildcards;
//! - with a CSS whose partition mixes routes and blocks, a miss.
//!
//! And the reload of a policy over the same ids.

#![allow(missing_docs, reason = "criterion_group! generates undocumented items")]

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use uc_routing::{CallingSearchSpace, DialPattern, RoutePattern, SbcRouter};

const SIZES: [u32; 3] = [10, 1_000, 10_000];

/// A router with `blocks` blocked eight-digit prefixes.
fn router(blocks: u32) -> SbcRouter {
    let mut router = SbcRouter::new();
    for i in 0..blocks {
        let pattern = DialPattern::prefix(format!("1{:07}", 9_000_000 + i));
        router.add_route_pattern(
            RoutePattern::new(format!("block-{i}"), pattern, "pt").with_block(true),
        );
    }
    router
}

fn bench_no_css(c: &mut Criterion) {
    let mut group = c.benchmark_group("sbc_route_no_css");
    for blocks in SIZES {
        let router = router(blocks);
        let last = format!("1{:07}5550100", 9_000_000 + blocks - 1);
        group.bench_with_input(BenchmarkId::new("miss", blocks), &router, |b, r| {
            b.iter(|| r.route(black_box("+12025550100"), None));
        });
        group.bench_with_input(BenchmarkId::new("last", blocks), &router, |b, r| {
            b.iter(|| r.route(black_box(&last), None));
        });
    }
    for blocks in SIZES {
        let router = loaded(patterns(blocks, wildcard, |_| true));
        group.bench_with_input(
            BenchmarkId::new("wildcard_miss", blocks),
            &router,
            |b, r| b.iter(|| r.route(black_box("+12025550100"), None)),
        );
    }
    group.finish();
}

fn wildcard(i: u32) -> DialPattern {
    DialPattern::Wildcard(format!("1XXX{:05}.", 90_000 + i))
}

/// `count` patterns in one partition.
fn patterns(
    count: u32,
    dial: impl Fn(u32) -> DialPattern,
    blocked: impl Fn(u32) -> bool,
) -> Vec<RoutePattern> {
    (0..count)
        .map(|i| {
            RoutePattern::new(format!("p-{i}"), dial(i), "pt")
                .with_route_group("tg")
                .with_block(blocked(i))
        })
        .collect()
}

/// A router with `patterns` and the CSS `css` of their partition.
fn loaded(patterns: Vec<RoutePattern>) -> SbcRouter {
    let mut router = SbcRouter::new();
    let mut css = CallingSearchSpace::new("css", "css");
    css.add_partition("pt");
    router.add_css(css);
    router.update_patterns(|update| {
        for pattern in patterns {
            drop(update.upsert(pattern));
        }
    });
    router
}

fn prefix(i: u32) -> DialPattern {
    DialPattern::prefix(format!("1{:07}", 9_000_000 + i))
}

fn bench_css(c: &mut Criterion) {
    let mut group = c.benchmark_group("sbc_route_css");
    for count in SIZES {
        let router = loaded(patterns(count, prefix, |i| i.is_multiple_of(2)));
        group.bench_with_input(BenchmarkId::new("mixed_miss", count), &router, |b, r| {
            b.iter(|| r.route(black_box("+12025550100"), Some("css")));
        });
    }
    group.finish();
}

/// Every pattern replaces one with the same id, and half of them change
/// between block and route, so the indices have to be rebuilt.
fn bench_reload(c: &mut Criterion) {
    let mut group = c.benchmark_group("sbc_policy_reload");
    for count in SIZES {
        let mut router = loaded(patterns(count, prefix, |_| true));
        let mut round = 0_u32;
        group.bench_function(BenchmarkId::new("same_ids", count), |b| {
            b.iter_batched(
                || {
                    round += 1;
                    let shift = round;
                    patterns(count, prefix, |i| (i + shift).is_multiple_of(2))
                },
                |new| {
                    router.update_patterns(|update| {
                        for pattern in new {
                            drop(update.upsert(pattern));
                        }
                    });
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_no_css, bench_css, bench_reload);
criterion_main!(benches);
