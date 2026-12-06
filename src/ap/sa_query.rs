// SPDX-License-Identifier: Apache-2.0

//! PMF association SA Query retry state.

use std::{collections::HashMap, time::Duration};

use tokio::time::Instant;

pub(crate) const SA_QUERY_RETRY_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const SA_QUERY_MAX_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SaQueryDue {
    Retry([u8; 6]),
    Expire([u8; 6]),
}

struct SaQueryEntry {
    txids: Vec<u16>,
    attempts: u8,
    deadline: Instant,
}

/// Outstanding SA Queries for one BSS.
#[derive(Default)]
pub(crate) struct SaQueryTracker {
    entries: HashMap<[u8; 6], SaQueryEntry>,
}

impl SaQueryTracker {
    /// Start or restart an SA Query procedure for a station.
    pub(crate) fn start(&mut self, mac: [u8; 6], txid: u16, now: Instant) {
        self.entries.insert(
            mac,
            SaQueryEntry {
                txids: vec![txid],
                attempts: 1,
                deadline: now + SA_QUERY_RETRY_INTERVAL,
            },
        );
    }

    /// Remove the procedure when a matching response arrives.
    pub(crate) fn answered(&mut self, mac: [u8; 6], txid: u16) -> bool {
        let Some(entry) = self.entries.get(&mac) else {
            return false;
        };
        if !entry.txids.contains(&txid) {
            return false;
        }
        self.entries.remove(&mac);
        true
    }

    /// Earliest deadline among all outstanding queries.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.entries.values().map(|entry| entry.deadline).min()
    }

    /// Queries whose retry deadline has elapsed.
    pub(crate) fn due(&self, now: Instant) -> Vec<SaQueryDue> {
        self.entries
            .iter()
            .filter_map(|(mac, entry)| {
                (entry.deadline <= now).then_some(
                    if entry.attempts >= SA_QUERY_MAX_ATTEMPTS {
                        SaQueryDue::Expire(*mac)
                    } else {
                        SaQueryDue::Retry(*mac)
                    },
                )
            })
            .collect()
    }

    /// Record a retransmission with a fresh transaction identifier.
    pub(crate) fn retry(
        &mut self,
        mac: [u8; 6],
        txid: u16,
        now: Instant,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(&mac) else {
            return false;
        };
        if entry.attempts >= SA_QUERY_MAX_ATTEMPTS {
            return false;
        }
        entry.attempts += 1;
        entry.txids.push(txid);
        entry.deadline = now + SA_QUERY_RETRY_INTERVAL;
        true
    }

    pub(crate) fn remove(&mut self, mac: [u8; 6]) -> bool {
        self.entries.remove(&mac).is_some()
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
#[path = "unit_tests/sa_query.rs"]
mod unit_tests;
