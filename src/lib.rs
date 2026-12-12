#![forbid(unsafe_code)]

//! Fast, SSRF-pinned website auditor for HTTP, SEO, WCAG accessibility,
//! security headers, assets, AI readiness, tech/DNS intel, CSS theme hygiene,
//! and email DNS authentication.
//!
//! Every web audit fetches the target page once into a [`snapshot::SiteSnapshot`]
//! parsed with `scraper::Html`, runs deterministic passes over that snapshot,
//! and returns a unified [`audit::AuditReport`].

pub mod agent;
pub mod assets;
pub mod audit;
pub mod check;
pub mod config;
pub mod intel;
pub mod mail;
pub mod security;
pub mod snapshot;
pub mod theme;
pub mod web;
