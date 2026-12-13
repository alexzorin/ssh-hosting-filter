use std::collections::BTreeMap;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::Value;
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig},
};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RANGES: usize = 100_000;

#[derive(Deserialize)]
pub struct Networks {
    pub ipv4: Vec<[Ipv4Addr; 2]>,
    pub ipv6: Vec<[Ipv6Addr; 2]>,
}

impl Networks {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.ipv4.is_empty()
                && !self.ipv6.is_empty()
                && self.ipv4.len() <= MAX_RANGES
                && self.ipv6.len() <= MAX_RANGES,
            "feed has an empty or oversized address list"
        );
        ensure!(
            self.ipv4
                .iter()
                .all(|[lo, hi]| lo <= hi && *lo != Ipv4Addr::UNSPECIFIED)
                && self
                    .ipv6
                    .iter()
                    .all(|[lo, hi]| lo <= hi && *lo != Ipv6Addr::UNSPECIFIED),
            "feed contains a reversed range or a range starting at the unspecified address"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct Countries {
    #[serde(rename = "AU")]
    australia: Networks,
}

#[derive(Deserialize)]
pub struct Feed {
    schema_version: u32,
    pub generated_at: DateTime<Utc>,
    sources: BTreeMap<String, Value>,
    pub hosting: Networks,
    countries: Countries,
}

impl Feed {
    fn parse(body: &[u8], now: DateTime<Utc>) -> Result<Self> {
        let feed: Self = serde_json::from_slice(body).context("parse published feed")?;
        ensure!(
            feed.schema_version == 1 && !feed.sources.is_empty(),
            "unsupported feed schema or missing sources"
        );
        ensure!(
            feed.generated_at >= now - TimeDelta::days(7)
                && feed.generated_at <= now + TimeDelta::minutes(5),
            "feed timestamp falls outside the freshness window"
        );
        feed.hosting.validate().context("validate hosting ranges")?;
        feed.australia()
            .validate()
            .context("validate Australian ranges")?;
        Ok(feed)
    }

    pub fn australia(&self) -> &Networks {
        &self.countries.australia
    }
}

pub fn fetch() -> Result<Feed> {
    let repository =
        option_env!("SSH_HOSTING_FILTER_REPOSITORY").unwrap_or("alexzorin/ssh-hosting-filter");
    let url = format!("https://raw.githubusercontent.com/{repository}/generated/feed.json");
    let agent = Agent::config_builder()
        .https_only(true)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(90)))
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent();
    let mut response = agent
        .get(&url)
        .call()
        .with_context(|| format!("download {url}"))?;
    ensure!(
        response.status().as_u16() == 200,
        "unexpected response status {}",
        response.status()
    );
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut body)
        .context("read feed response")?;
    ensure!(
        body.len() as u64 <= MAX_BYTES,
        "feed exceeds the size limit"
    );
    Feed::parse(&body, Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_stale_missing_and_invalid_data() {
        let now = "2026-12-12T00:00:00Z".parse().unwrap();
        let networks = json!({"ipv4": [["1.1.1.1", "1.1.1.2"]], "ipv6": [["2404::1", "2404::2"]]});
        let valid = json!({
            "schema_version": 1, "generated_at": now, "sources": {"test": {}},
            "hosting": networks, "countries": {"AU": networks},
        });
        let parse = |data| Feed::parse(&serde_json::to_vec(&data).unwrap(), now);
        assert!(parse(valid.clone()).is_ok());
        for invalid in [
            json!([]),
            json!([["2404::1", "2404::2"]]),
            json!([["1.1.1.2", "1.1.1.1"]]),
            json!([["0.0.0.0", "255.255.255.255"]]),
        ] {
            let mut feed = valid.clone();
            feed["hosting"]["ipv4"] = invalid;
            assert!(parse(feed).is_err());
        }
        let mut stale = valid;
        stale["generated_at"] = json!("2026-11-30T00:00:00Z");
        assert!(parse(stale).is_err());
    }
}
