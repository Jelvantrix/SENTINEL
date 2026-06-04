//! Campaign tracking — cluster and track multi-incident campaigns.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignCluster {
    pub campaign_id: Uuid,
    pub name: String,
    pub incident_ids: Vec<Uuid>,
    pub shared_iocs: Vec<String>,
    pub shared_ttps: Vec<String>,
    pub affected_assets: HashSet<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: CampaignStatus,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CampaignStatus { Ongoing, Contained, Remediated, Unknown }

pub struct CampaignTracker {
    campaigns: Vec<CampaignCluster>,
}

impl CampaignTracker {
    pub fn new() -> Self { Self { campaigns: Vec::new() } }

    pub fn create_campaign(&mut self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.campaigns.push(CampaignCluster {
            campaign_id: id, name: name.to_string(),
            incident_ids: Vec::new(), shared_iocs: Vec::new(),
            shared_ttps: Vec::new(), affected_assets: HashSet::new(),
            first_seen: Utc::now(), last_seen: Utc::now(),
            status: CampaignStatus::Unknown, confidence: 0.5,
        });
        id
    }

    pub fn add_incident(&mut self, campaign_id: Uuid, incident_id: Uuid) {
        if let Some(c) = self.campaigns.iter_mut().find(|c| c.campaign_id == campaign_id) {
            c.incident_ids.push(incident_id);
            c.last_seen = Utc::now();
        }
    }

    pub fn campaign_count(&self) -> usize { self.campaigns.len() }
}

impl Default for CampaignTracker {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_campaign_tracker() {
        let mut tracker = CampaignTracker::new();
        let cid = tracker.create_campaign("APT Campaign");
        tracker.add_incident(cid, Uuid::new_v4());
        tracker.add_incident(cid, Uuid::new_v4());
        assert_eq!(tracker.campaign_count(), 1);
    }
}
