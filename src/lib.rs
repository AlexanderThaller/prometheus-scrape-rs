//! A lightweight Prometheus scraping agent: scrapes Prometheus exposition
//! endpoints and forwards samples via the remote-write 1.0 and 2.0 protocols,
//! driven by a standard `prometheus.yml` (agent-mode subset).

pub mod auth;
pub mod batch;
pub mod config;
#[doc(hidden)]
pub mod gunzip;
mod hash;
pub mod model;
mod openmetrics_float;
pub mod parser;
#[doc(hidden)]
pub mod pgo;
pub mod protobuf;
pub mod relabel;
pub mod remote_write;
pub mod scrape;
pub mod sd;
pub mod sd_k8s;
pub mod telemetry;
pub mod web;
mod wire;

#[cfg(test)]
mod prop_tests;
