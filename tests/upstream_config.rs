//! Runs the vendored upstream Prometheus config fixtures
//! (`tests/upstream/config`, see `tests/upstream/README.md`) through
//! [`config::parse_yaml`].
//!
//! Every `.bad.yml` is paired with a fragment of the error it must produce,
//! so a fixture rejected for an incidental reason (an unsupported field, a URL
//! check that fires before the rule under test) fails the test instead of
//! passing silently. Every other fixture must load.

use std::{
    collections::BTreeSet,
    path::Path,
};

use prometheus_scrape_rs::{
    config::{
        self,
        ScrapeProtocol,
    },
    model::{
        NameEscapingScheme,
        NameValidationScheme,
    },
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/upstream/config");

/// Upstream fixtures Prometheus rejects, with the error fragment we expect.
const BAD: &[(&str, &str)] = &[
    ("bearertoken.bad.yml", "at most one of basic_auth"),
    ("bearertoken_basicauth.bad.yml", "at most one of basic_auth"),
    ("dropequal.bad.yml", "DropEqual requires target_label"),
    (
        "dropequal1.bad.yml",
        "dropequal action requires only 'source_labels'",
    ),
    (
        "empty_metric_relabel_config.bad.yml",
        "expected mapping start",
    ),
    ("empty_rw_config.bad.yml", "expected mapping start"),
    ("empty_rw_relabel_config.bad.yml", "expected mapping start"),
    ("empty_scrape_config.bad.yml", "expected mapping start"),
    (
        "empty_scrape_config_action.bad.yml",
        "unknown variant `null`",
    ),
    ("empty_static_config.bad.yml", "expected mapping start"),
    (
        "empty_target_relabel_config.bad.yml",
        "expected mapping start",
    ),
    ("jobname.bad.yml", "cannot deserialize null into string"),
    ("keepequal.bad.yml", "KeepEqual requires target_label"),
    (
        "keepequal1.bad.yml",
        "keepequal action requires only 'source_labels'",
    ),
    (
        "labeldrop.bad.yml",
        "labeldrop action requires only 'regex'",
    ),
    (
        "labeldrop2.bad.yml",
        "labeldrop action requires only 'regex'",
    ),
    (
        "labeldrop3.bad.yml",
        "labeldrop action requires only 'regex'",
    ),
    (
        "labeldrop4.bad.yml",
        "labeldrop action requires only 'regex'",
    ),
    (
        "labeldrop5.bad.yml",
        "labeldrop action requires only 'regex'",
    ),
    (
        "labelkeep.bad.yml",
        "labelkeep action requires only 'regex'",
    ),
    (
        "labelkeep2.bad.yml",
        "labelkeep action requires only 'regex'",
    ),
    (
        "labelkeep3.bad.yml",
        "labelkeep action requires only 'regex'",
    ),
    (
        "labelkeep4.bad.yml",
        "labelkeep action requires only 'regex'",
    ),
    (
        "labelkeep5.bad.yml",
        "labelkeep action requires only 'regex'",
    ),
    ("labelmap.bad.yml", "invalid !!binary base64"),
    ("labelname.bad.yml", "!!binary scalar is not valid UTF-8"),
    ("labelvalue.bad.yml", "!!binary scalar is not valid UTF-8"),
    (
        "lowercase3.bad.yml",
        "'replacement' can not be set for lowercase",
    ),
    (
        "metric_name_validation_scheme.bad.yml",
        "unknown variant `invalid_scheme`",
    ),
    ("modulus_missing.bad.yml", "hashmod requires modulus > 0"),
    ("regex.bad.yml", "unclosed group"),
    (
        "remote_write_authorization_header.bad.yml",
        "authorization header must be set via",
    ),
    (
        "remote_write_dup.bad.yml",
        "multiple remote_write configs with name \"queue1\"",
    ),
    (
        "remote_write_header.bad.yml",
        "x-prometheus-remote-write-version is a reserved header",
    ),
    (
        "remote_write_queue_batch_send_deadline_zero.bad.yml",
        "batch_send_deadline must be greater than 0",
    ),
    (
        "remote_write_queue_capacity_zero.bad.yml",
        "capacity must be non-zero",
    ),
    (
        "remote_write_queue_max_backoff_less_than_min.bad.yml",
        "min_backoff (10s) must not exceed max_backoff",
    ),
    (
        "remote_write_queue_max_samples_per_send_zero.bad.yml",
        "max_samples_per_send must be non-zero",
    ),
    (
        "remote_write_queue_max_shards_zero.bad.yml",
        "max_shards must be non-zero",
    ),
    (
        "remote_write_queue_min_shards_greater_than_max.bad.yml",
        "max_shards must be >= min_shards",
    ),
    (
        "remote_write_queue_min_shards_zero.bad.yml",
        "min_shards must be non-zero",
    ),
    (
        "remote_write_url_missing.bad.yml",
        "cannot deserialize null into string",
    ),
    (
        "remote_write_wrong_msg.bad.yml",
        "unknown variant `io.prometheus.writet.v2.Request`",
    ),
    (
        "scrape_body_size_limit.bad.yml",
        "size \"100\" needs a unit",
    ),
    (
        "scrape_config_files.bad.yml",
        "scrape_timeout (20s) must not exceed scrape_interval (10s)",
    ),
    (
        "scrape_config_files_scrape_protocols.bad.yml",
        "unknown variant `prometheusproto`",
    ),
    (
        "scrape_config_files_scrape_protocols2.bad.yml",
        "scrape_protocols: duplicate OpenMetricsText1_0_0",
    ),
    (
        "scrape_config_utf8_conflicting.bad.yml",
        "allow-utf-8 requires metric_name_validation_scheme utf8",
    ),
    (
        "scrape_interval.bad.yml",
        "scrape_timeout (6s) must not exceed scrape_interval (5s)",
    ),
    (
        "section_key_dup.bad.yml",
        "duplicate mapping key: scrape_configs",
    ),
    (
        "target_label_hashmod_missing.bad.yml",
        "hashmod requires target_label",
    ),
    (
        "target_label_missing.bad.yml",
        "Replace requires target_label",
    ),
    ("uppercase.bad.yml", "Uppercase requires target_label"),
    (
        "uppercase3.bad.yml",
        "'replacement' can not be set for uppercase",
    ),
    (
        "url_in_targetgroup.bad.yml",
        "static target \"http://bad\" is not a valid hostname",
    ),
];

fn read(name: &str) -> String {
    let path = Path::new(FIXTURES).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()))
}

fn fixture_names() -> BTreeSet<String> {
    std::fs::read_dir(FIXTURES)
        .expect("fixture directory must exist")
        .map(|entry| {
            entry
                .expect("readable directory entry")
                .file_name()
                .into_string()
                .expect("UTF-8 file name")
        })
        .collect()
}

#[test]
fn upstream_bad_configs_are_rejected_for_the_intended_reason() {
    let mut failures = Vec::new();
    for (name, want) in BAD {
        match config::parse_yaml(&read(name)) {
            Ok(_) => failures.push(format!(
                "{name}: accepted, expected error containing {want:?}"
            )),
            Err(err) => {
                let err = format!("{err:#}");
                if !err.contains(want) {
                    failures.push(format!("{name}: expected {want:?}, got {err:?}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn upstream_good_configs_are_accepted() {
    let bad: BTreeSet<&str> = BAD.iter().map(|(name, _)| *name).collect();
    let mut failures = Vec::new();
    for name in fixture_names()
        .iter()
        .filter(|name| !bad.contains(name.as_str()))
    {
        if let Err(err) = config::parse_yaml(&read(name)) {
            failures.push(format!("{name}: {err:#}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_bad_fixture_has_an_expected_error() {
    let listed: BTreeSet<&str> = BAD.iter().map(|(name, _)| *name).collect();
    let names = fixture_names();
    let unlisted: Vec<_> = names
        .iter()
        .filter(|name| name.contains(".bad.") && !listed.contains(name.as_str()))
        .collect();
    assert!(unlisted.is_empty(), "add these to BAD: {unlisted:?}");
    let missing: Vec<_> = listed
        .iter()
        .filter(|name| !names.contains(**name))
        .collect();
    assert!(missing.is_empty(), "listed but not vendored: {missing:?}");
}

/// Upstream's `TestScrapeConfigNameValidationSettings`: the effective name
/// schemes of the first job of each fixture.
#[test]
fn upstream_name_scheme_resolution() {
    use NameEscapingScheme::{
        AllowUtf8,
        Dots,
        Underscores,
        Values,
    };
    use NameValidationScheme::{
        Legacy,
        Utf8,
    };
    for (name, validation, escaping) in [
        ("scrape_config_default_validation_mode.yml", Utf8, AllowUtf8),
        ("scrape_config_global_validation_mode.yml", Legacy, Dots),
        ("scrape_config_local_validation_mode.yml", Legacy, Values),
        ("scrape_config_local_global_validation_mode.yml", Utf8, Dots),
        (
            "scrape_config_local_infer_escaping.yml",
            Legacy,
            Underscores,
        ),
    ] {
        let config =
            config::parse_yaml(&read(name)).unwrap_or_else(|err| panic!("{name}: {err:#}"));
        let job = &config.scrape_configs[0];
        assert_eq!(job.name_validation(&config.global), validation, "{name}");
        assert_eq!(job.name_escaping(&config.global), escaping, "{name}");
    }
}

/// The native-histogram cases of upstream's `TestGetScrapeConfigs`: the
/// effective `scrape_protocols` of the first job, which follow upstream's
/// `DefaultScrapeProtocols` and `DefaultProtoFirstScrapeProtocols`.
#[test]
fn upstream_scrape_protocol_resolution() {
    use ScrapeProtocol::{
        OpenMetricsText0_0_1,
        OpenMetricsText1_0_0,
        PrometheusProto,
        PrometheusText0_0_4,
        PrometheusText1_0_0,
    };
    let default = [
        OpenMetricsText1_0_0,
        OpenMetricsText0_0_1,
        PrometheusText1_0_0,
        PrometheusText0_0_4,
    ];
    let proto_first = [
        PrometheusProto,
        OpenMetricsText1_0_0,
        OpenMetricsText0_0_1,
        PrometheusText1_0_0,
        PrometheusText0_0_4,
    ];
    for (name, expected) in [
        (
            "global_enable_scrape_native_hist.good.yml",
            &proto_first[..],
        ),
        (
            "global_enable_scrape_native_hist_and_scrape_protocols.good.yml",
            &[PrometheusText0_0_4],
        ),
        ("local_enable_scrape_native_hist.good.yml", &proto_first),
        (
            "local_enable_scrape_native_hist_and_scrape_protocols.good.yml",
            &[PrometheusText0_0_4],
        ),
        ("local_disable_scrape_native_hist.good.yml", &default),
        (
            "global_scrape_protocols_and_local_disable_scrape_native_hist.good.yml",
            &[PrometheusText0_0_4],
        ),
    ] {
        let config =
            config::parse_yaml(&read(name)).unwrap_or_else(|err| panic!("{name}: {err:#}"));
        assert_eq!(
            config.scrape_configs[0].protocols(&config.global),
            expected,
            "{name}"
        );
    }
}
