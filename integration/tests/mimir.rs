//! What the four agents stored in Mimir, compared against each other.
//! Prometheus is the reference: a difference between an rs agent and the
//! Prometheus agent on the same remote-write protocol is a bug in one of
//! them (in practice, in the rs agent).

use std::collections::BTreeSet;

use prometheus_scrape_rs_integration::{
    AGENTS,
    Env,
    JOBS,
    Labels,
    NATIVE_HISTOGRAM_JOBS,
    PAIRS,
    Report,
    missing_from,
    same_float,
    show,
};

/// Every target of every job is up for every agent, and all agents see the
/// same targets.
#[test]
fn targets_up() {
    let env = Env::get();
    let mut report = Report::default();
    let reference = env.mimir_series("prom-rw1", "up");
    for agent in AGENTS {
        let up = env.mimir_series(agent, "up");
        let jobs: BTreeSet<&str> = up
            .keys()
            .filter_map(|l| l.get("job").map(String::as_str))
            .collect();
        report.fail_with(
            &format!("{agent}: jobs without any `up` series"),
            JOBS.iter()
                .filter(|j| !jobs.contains(**j))
                .map(ToString::to_string),
        );
        report.fail_with(
            &format!("{agent}: targets down at the end of the window"),
            up.iter()
                .filter(|(l, _)| l.get("job").is_some_and(|j| JOBS.contains(&j.as_str())))
                .filter(|(_, s)| s.last_float() != Some(1.0))
                .map(|(l, _)| show(l)),
        );
        if agent != "prom-rw1" {
            report.fail_with(
                &format!("{agent}: targets prom-rw1 scrapes but {agent} does not"),
                missing_from(env, &reference, &up).into_iter().map(show),
            );
            report.fail_with(
                &format!("{agent}: targets {agent} scrapes but prom-rw1 does not"),
                missing_from(env, &up, &reference)
                    .into_iter()
                    .filter(|l| l.get("job").is_some_and(|j| JOBS.contains(&j.as_str())))
                    .map(show),
            );
        }
    }
    report.finish();
}

/// The same series exist for both agents of each pair, job by job. This is
/// the broad check: parsing, relabeling, label normalization, synthetic
/// series and both remote-write encoders all show up here.
#[test]
fn series_match() {
    let env = Env::get();
    let mut report = Report::default();
    for (a, b) in PAIRS {
        for job in JOBS {
            let sa = env.job(a, job);
            let sb = env.job(b, job);
            if sa.is_empty() && sb.is_empty() {
                report.fail(format!("job {job}: no series from {a} or {b}"));
                continue;
            }
            report.fail_with(
                &format!("job {job}: in {b}, missing from {a}"),
                missing_from(env, &sb, &sa).into_iter().map(show),
            );
            report.fail_with(
                &format!("job {job}: in {a}, missing from {b}"),
                missing_from(env, &sa, &sb).into_iter().map(show),
            );
        }
    }
    report.finish();
}

/// Native histograms arrive as native histograms (not as floats, and not
/// dropped) for the jobs that scrape them, over both protocols.
#[test]
fn native_histograms_match() {
    let env = Env::get();
    let mut report = Report::default();
    for job in NATIVE_HISTOGRAM_JOBS {
        let reference = env.job("prom-rw1", job);
        if !reference
            .values()
            .any(prometheus_scrape_rs_integration::Series::is_histogram)
        {
            report.fail(format!(
                "job {job}: Prometheus stored no native histograms; the test setup is broken"
            ));
        }
        for (a, b) in PAIRS {
            let sa = env.job(a, job);
            let sb = env.job(b, job);
            let kind_mismatch = sa.iter().filter_map(|(labels, series)| {
                let other = sb.get(labels)?;
                (series.is_histogram() != other.is_histogram()).then(|| {
                    let kind = |h: bool| if h { "native histogram" } else { "float" };
                    format!(
                        "{}: {a} has {}, {b} has {}",
                        show(labels),
                        kind(series.is_histogram()),
                        kind(other.is_histogram())
                    )
                })
            });
            report.fail_with(
                &format!("job {job}: sample type differs between {a} and {b}"),
                kind_mismatch,
            );
        }
    }
    report.finish();
}

/// Both agents of a pair stored the same number of samples per series:
/// nothing was dropped, duplicated, or rejected by Mimir in the window. A
/// difference of one is the scrape phase offset.
#[test]
fn sample_counts_match() {
    let env = Env::get();
    let mut report = Report::default();
    for (a, b) in PAIRS {
        for job in JOBS {
            let sa = env.job(a, job);
            let sb = env.job(b, job);
            let diffs = sa.iter().filter_map(|(labels, series)| {
                let other = sb.get(labels)?;
                let (na, nb) = (series.sample_count(), other.sample_count());
                (na.abs_diff(nb) > 1).then(|| format!("{}: {a}={na} {b}={nb}", show(labels)))
            });
            report.fail_with(&format!("job {job}: sample counts differ"), diffs);
        }
    }
    report.finish();
}

/// The fixture bodies never change, so every agent must have stored exactly
/// the same value for every series.
#[test]
fn fixture_values_match() {
    let env = Env::get();
    let mut report = Report::default();
    let reference = env.job("prom-rw1", "fixtures");
    assert!(
        reference.len() > 10_000,
        "expected the whole corpus from prom-rw1, got {} series",
        reference.len()
    );
    for agent in AGENTS.into_iter().filter(|a| *a != "prom-rw1") {
        let series = env.job(agent, "fixtures");
        // `up` and `scrape_*` vary per scrape; only the bodies' own series
        // are static.
        let differing = reference.iter().filter_map(|(labels, expected)| {
            if is_synthetic(labels) {
                return None;
            }
            let want = expected.last_float()?;
            let got = series.get(labels)?.last_float()?;
            (!same_float(want, got))
                .then(|| format!("{}: prom-rw1={want} {agent}={got}", show(labels)))
        });
        report.fail_with(
            &format!("{agent}: fixture values differ from prom-rw1"),
            differing,
        );
    }
    report.finish();
}

/// No agent dropped or failed to deliver anything during its lifetime,
/// read from the agents' own counters (scraped by prom-rw1's `agents` job).
/// This covers what the windowed tests cannot: start-up, before Mimir was
/// ready.
#[test]
fn no_remote_write_failures() {
    let env = Env::get();
    let mut report = Report::default();
    let query = r#"sum by (agent, __name__) ({job="agents", __name__=~"prometheus_scrape_rs_remote_write_(failed_batches|dropped_series)_total|prometheus_remote_storage_(samples|histograms|exemplars|metadata)_failed_total"}) > 0"#;
    match env.mimir_instant("prom-rw1", query, env.at_ms) {
        Ok(rows) => report.fail_with(
            "remote-write failures reported by the agents",
            rows.iter().map(|(l, v)| format!("{}: {v}", show(l))),
        ),
        Err(err) => report.fail(format!("query failed: {err}")),
    }
    report.finish();
}

fn is_synthetic(labels: &Labels) -> bool {
    labels
        .get("__name__")
        .is_some_and(|n| n == "up" || n.starts_with("scrape_"))
}
