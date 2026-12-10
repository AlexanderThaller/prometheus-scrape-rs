//! What the remote-write 1.0 agents stored in `ClickHouse`'s `TimeSeries`
//! tables, compared with Mimir and with each other.
//!
//! The `ClickHouse` endpoints have `send_native_histograms: false`, so only
//! float series are expected there.

use prometheus_scrape_rs_integration::{
    CLICKHOUSE_TABLES,
    Env,
    JOBS,
    Report,
    SeriesSet,
    missing_from,
    same_float,
    show,
};

/// One agent's float series in Mimir, over all compared jobs.
fn mimir_floats(env: &Env, tenant: &str) -> SeriesSet {
    JOBS.iter()
        .flat_map(|job| {
            env.job(tenant, job)
                .iter()
                .filter(|(_, s)| !s.floats.is_empty())
                .map(|(l, s)| (l.clone(), s.clone()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `ClickHouse` series of the compared jobs (the rs agents' self-metrics,
/// `job="prometheus-scrape-rs"`, only exist on one side).
fn clickhouse_floats(env: &Env, table: &str) -> SeriesSet {
    env.clickhouse_series(table)
        .into_iter()
        .filter(|(l, _)| l.get("job").is_some_and(|j| JOBS.contains(&j.as_str())))
        .collect()
}

/// An agent sends the same samples to both of its endpoints, so `ClickHouse`
/// and Mimir must hold exactly the same series, samples and values.
#[test]
fn clickhouse_matches_mimir() {
    let env = Env::get();
    let mut report = Report::default();
    for (agent, table) in CLICKHOUSE_TABLES {
        let mimir = mimir_floats(env, agent);
        let clickhouse = clickhouse_floats(env, table);
        if clickhouse.is_empty() {
            report.fail(format!("{table}: no samples in ClickHouse"));
            continue;
        }
        report.fail_with(
            &format!("{agent}: in Mimir, missing from ClickHouse {table}"),
            missing_from(env, &mimir, &clickhouse).into_iter().map(show),
        );
        report.fail_with(
            &format!("{agent}: in ClickHouse {table}, missing from Mimir"),
            missing_from(env, &clickhouse, &mimir).into_iter().map(show),
        );
        let differing = clickhouse.iter().filter_map(|(labels, ch)| {
            let m = mimir.get(labels)?;
            if ch.floats.len() != m.floats.len() {
                return Some(format!(
                    "{}: {} samples in ClickHouse, {} in Mimir",
                    show(labels),
                    ch.floats.len(),
                    m.floats.len()
                ));
            }
            let mismatch = ch
                .floats
                .iter()
                .zip(&m.floats)
                .find(|((tc, vc), (tm, vm))| tc != tm || !same_float(*vc, *vm))?;
            Some(format!(
                "{}: ClickHouse {:?} vs Mimir {:?}",
                show(labels),
                mismatch.0,
                mismatch.1
            ))
        });
        report.fail_with(
            &format!("{agent}: samples differ between ClickHouse {table} and Mimir"),
            differing,
        );
    }
    report.finish();
}

/// The rs and Prometheus agents' `ClickHouse` tables hold the same series.
#[test]
fn clickhouse_rs_matches_prometheus() {
    let env = Env::get();
    let mut report = Report::default();
    let rs = clickhouse_floats(env, "rs_rw1");
    let prom = clickhouse_floats(env, "prom_rw1");
    report.fail_with(
        "in prom_rw1, missing from rs_rw1",
        missing_from(env, &prom, &rs).into_iter().map(show),
    );
    report.fail_with(
        "in rs_rw1, missing from prom_rw1",
        missing_from(env, &rs, &prom).into_iter().map(show),
    );
    report.finish();
}
