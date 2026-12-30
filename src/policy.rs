use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::warn;

use crate::config::{PolicyConfig, PolicyMode, PolicyProfile};

/// Outcome of evaluating an incoming ban signal against a policy profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// A threshold profile recorded a strike, but `max_strikes` has not been reached yet.
    StrikeRecorded {
        profile: String,
        strikes: u32,
        max_strikes: u32,
    },
    /// The IP should be banned immediately for `ttl` (either instant mode or threshold reached).
    Ban {
        profile: String,
        ttl: Duration,
        offense_count: u32,
    },
}

#[derive(Debug)]
struct StrikeBucket {
    hits: VecDeque<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Clone, Copy)]
struct OffenderRecord {
    offenses: u32,
    last_ban: Instant,
}

#[derive(Debug, Default)]
struct PolicyState {
    strikes: HashMap<(IpAddr, String), StrikeBucket>,
    offenders: HashMap<(IpAddr, String), OffenderRecord>,
}

/// Evaluates `instant` vs `threshold` (sliding strike window) policies and tracks
/// repeat-offender TTL escalations with bounded memory eviction.
#[derive(Debug)]
pub struct PolicyEngine {
    config: PolicyConfig,
    max_entries: usize,
    state: Mutex<PolicyState>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig, max_entries: usize) -> Self {
        Self {
            config,
            max_entries: max_entries.max(1),
            state: Mutex::new(PolicyState::default()),
        }
    }

    /// Returns `true` if `route_key` is explicitly mapped in `[policy.routes]`.
    pub fn has_route(&self, route_key: &str) -> bool {
        let trimmed = route_key.trim();
        !trimmed.is_empty() && self.config.routes.contains_key(trimmed)
    }

    /// Evaluates a signal for `ip` using the current monotonic timestamp.
    pub fn evaluate(
        &self,
        ip: IpAddr,
        requested_profile: Option<&str>,
        route: Option<&str>,
    ) -> PolicyDecision {
        self.evaluate_at(ip, requested_profile, route, Instant::now())
    }

    /// Evaluates a signal for `ip` at an explicit `now` timestamp (for deterministic tests).
    pub fn evaluate_at(
        &self,
        ip: IpAddr,
        requested_profile: Option<&str>,
        route: Option<&str>,
        now: Instant,
    ) -> PolicyDecision {
        let (profile_name, profile) = self.resolve_profile(requested_profile, route);
        let key = (ip, profile_name.to_string());

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        match profile.mode {
            PolicyMode::Instant => {
                let (ttl, offense_count) = self.record_offense(&mut state, key, profile, now);
                PolicyDecision::Ban {
                    profile: profile_name.to_string(),
                    ttl,
                    offense_count,
                }
            }
            PolicyMode::Threshold => {
                let max_strikes = profile.threshold.unwrap_or(1).max(1);
                let window = profile.window.unwrap_or(Duration::from_secs(60));

                self.ensure_strike_capacity(&mut state, &key, window, now);

                let bucket = state
                    .strikes
                    .entry(key.clone())
                    .or_insert_with(|| StrikeBucket {
                        hits: VecDeque::with_capacity(max_strikes as usize),
                        last_seen: now,
                    });

                while let Some(&oldest) = bucket.hits.front() {
                    if now.saturating_duration_since(oldest) >= window {
                        bucket.hits.pop_front();
                    } else {
                        break;
                    }
                }

                bucket.hits.push_back(now);
                bucket.last_seen = now;
                let strikes = bucket.hits.len() as u32;

                if strikes >= max_strikes {
                    state.strikes.remove(&key);
                    let (ttl, offense_count) = self.record_offense(&mut state, key, profile, now);
                    PolicyDecision::Ban {
                        profile: profile_name.to_string(),
                        ttl,
                        offense_count,
                    }
                } else {
                    PolicyDecision::StrikeRecorded {
                        profile: profile_name.to_string(),
                        strikes,
                        max_strikes,
                    }
                }
            }
        }
    }

    /// Clears all tracked strike and repeat-offender state for `ip`.
    pub fn clear_ip(&self, ip: IpAddr) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.strikes.retain(|(k_ip, _), _| *k_ip != ip);
        state.offenders.retain(|(k_ip, _), _| *k_ip != ip);
    }

    /// Resolves the active profile name and definition using precedence:
    /// 1. `X-Snared-Profile` header (falling back to `default_profile` if unknown)
    /// 2. `[policy.routes]` exact match on `X-Original-URI`
    /// 3. `policy.default_profile`
    fn resolve_profile<'a>(
        &'a self,
        requested_profile: Option<&str>,
        route: Option<&str>,
    ) -> (&'a str, &'a PolicyProfile) {
        if let Some(req) = requested_profile.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((name, profile)) = self.config.profiles.get_key_value(req) {
                return (name.as_str(), profile);
            }
            warn!(
                requested_profile = %req,
                fallback = %self.config.default_profile,
                "unknown X-Snared-Profile header; falling back to default_profile"
            );
        }

        if let Some(route_key) = route.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(mapped_name) = self.config.routes.get(route_key) {
                if let Some((name, profile)) = self.config.profiles.get_key_value(mapped_name) {
                    return (name.as_str(), profile);
                }
            }
        }

        let (name, profile) = self
            .config
            .profiles
            .get_key_value(&self.config.default_profile)
            .expect("validated PolicyConfig always contains default_profile");
        (name.as_str(), profile)
    }

    fn ensure_strike_capacity(
        &self,
        state: &mut PolicyState,
        incoming_key: &(IpAddr, String),
        window: Duration,
        now: Instant,
    ) {
        if state.strikes.len() < self.max_entries || state.strikes.contains_key(incoming_key) {
            return;
        }

        // First prune buckets whose newest hit has already expired.
        state
            .strikes
            .retain(|_, bucket| now.saturating_duration_since(bucket.last_seen) < window);

        // If still at capacity, evict the least-recently-seen strike bucket.
        if state.strikes.len() >= self.max_entries {
            if let Some(oldest_key) = state
                .strikes
                .iter()
                .min_by_key(|(_, bucket)| bucket.last_seen)
                .map(|(k, _)| k.clone())
            {
                state.strikes.remove(&oldest_key);
            }
        }
    }

    fn record_offense(
        &self,
        state: &mut PolicyState,
        key: (IpAddr, String),
        profile: &PolicyProfile,
        now: Instant,
    ) -> (Duration, u32) {
        if state.offenders.len() >= self.max_entries && !state.offenders.contains_key(&key) {
            if let Some(oldest_key) = state
                .offenders
                .iter()
                .min_by_key(|(_, rec)| rec.last_ban)
                .map(|(k, _)| k.clone())
            {
                state.offenders.remove(&oldest_key);
            }
        }

        let rec = state.offenders.entry(key).or_insert(OffenderRecord {
            offenses: 0,
            last_ban: now,
        });
        rec.offenses = rec.offenses.saturating_add(1);
        rec.last_ban = now;

        let ttl = if profile.escalations.is_empty() {
            profile.ban_ttl
        } else {
            let idx = (rec.offenses as usize)
                .saturating_sub(1)
                .min(profile.escalations.len() - 1);
            profile.escalations[idx]
        };

        (ttl, rec.offenses)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sample_policy_config() -> PolicyConfig {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "instant".to_string(),
            PolicyProfile {
                mode: PolicyMode::Instant,
                ban_ttl: Duration::from_secs(3600),
                threshold: None,
                window: None,
                escalations: vec![
                    Duration::from_secs(3600),
                    Duration::from_secs(86_400),
                    Duration::from_secs(604_800),
                ],
            },
        );
        profiles.insert(
            "bruteforce".to_string(),
            PolicyProfile {
                mode: PolicyMode::Threshold,
                ban_ttl: Duration::from_secs(900),
                threshold: Some(3),
                window: Some(Duration::from_secs(60)),
                escalations: vec![
                    Duration::from_secs(3600),
                    Duration::from_secs(86_400),
                    Duration::from_secs(604_800),
                ],
            },
        );

        let mut routes = BTreeMap::new();
        routes.insert("/wp-login.php".to_string(), "bruteforce".to_string());

        PolicyConfig {
            default_profile: "instant".to_string(),
            profiles,
            routes,
        }
    }

    #[test]
    fn instant_mode_bans_on_first_hit_and_escalates_for_repeat_offenders() {
        let engine = PolicyEngine::new(sample_policy_config(), 100);
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let t0 = Instant::now();

        assert_eq!(
            engine.evaluate_at(ip, Some("instant"), None, t0),
            PolicyDecision::Ban {
                profile: "instant".to_string(),
                ttl: Duration::from_secs(3600),
                offense_count: 1,
            }
        );
        assert_eq!(
            engine.evaluate_at(ip, Some("instant"), None, t0 + Duration::from_secs(4000)),
            PolicyDecision::Ban {
                profile: "instant".to_string(),
                ttl: Duration::from_secs(86_400),
                offense_count: 2,
            }
        );
        assert_eq!(
            engine.evaluate_at(ip, Some("instant"), None, t0 + Duration::from_secs(100_000)),
            PolicyDecision::Ban {
                profile: "instant".to_string(),
                ttl: Duration::from_secs(604_800),
                offense_count: 3,
            }
        );
        // Caps at the highest escalation tier on further offenses
        assert_eq!(
            engine.evaluate_at(ip, Some("instant"), None, t0 + Duration::from_secs(900_000)),
            PolicyDecision::Ban {
                profile: "instant".to_string(),
                ttl: Duration::from_secs(604_800),
                offense_count: 4,
            }
        );
    }

    #[test]
    fn threshold_mode_counts_strikes_and_expires_old_strikes_outside_window() {
        let engine = PolicyEngine::new(sample_policy_config(), 100);
        let ip: IpAddr = "198.51.100.20".parse().unwrap();
        let t0 = Instant::now();

        // Hit 1 & 2 within window -> still below threshold (3)
        assert_eq!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t0),
            PolicyDecision::StrikeRecorded {
                profile: "bruteforce".to_string(),
                strikes: 1,
                max_strikes: 3,
            }
        );
        assert_eq!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t0 + Duration::from_secs(20)),
            PolicyDecision::StrikeRecorded {
                profile: "bruteforce".to_string(),
                strikes: 2,
                max_strikes: 3,
            }
        );

        // At t0 + 65s, hit 1 (t0) has expired (> 60s), leaving hit 2 (t0+20s) + this hit = 2 strikes
        assert_eq!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t0 + Duration::from_secs(65)),
            PolicyDecision::StrikeRecorded {
                profile: "bruteforce".to_string(),
                strikes: 2,
                max_strikes: 3,
            }
        );

        // At t0 + 70s, hit 2 (t0+20s), hit 3 (t0+65s), and hit 4 (t0+70s) are all within 60s -> BAN!
        assert_eq!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t0 + Duration::from_secs(70)),
            PolicyDecision::Ban {
                profile: "bruteforce".to_string(),
                ttl: Duration::from_secs(3600),
                offense_count: 1,
            }
        );

        // Next wave of 3 strikes escalates to tier 2 (24h)
        let t2 = t0 + Duration::from_secs(4000);
        assert!(matches!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t2),
            PolicyDecision::StrikeRecorded { strikes: 1, .. }
        ));
        assert!(matches!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t2 + Duration::from_secs(1)),
            PolicyDecision::StrikeRecorded { strikes: 2, .. }
        ));
        assert_eq!(
            engine.evaluate_at(ip, Some("bruteforce"), None, t2 + Duration::from_secs(2)),
            PolicyDecision::Ban {
                profile: "bruteforce".to_string(),
                ttl: Duration::from_secs(86_400),
                offense_count: 2,
            }
        );
    }

    #[test]
    fn enforces_bounded_memory_eviction_on_strikes_and_offenders() {
        let engine = PolicyEngine::new(sample_policy_config(), 2);
        let t0 = Instant::now();

        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        let ip3: IpAddr = "203.0.113.3".parse().unwrap();

        // Offender table eviction (cap = 2)
        engine.evaluate_at(ip1, Some("instant"), None, t0);
        engine.evaluate_at(ip2, Some("instant"), None, t0 + Duration::from_secs(1));
        engine.evaluate_at(ip3, Some("instant"), None, t0 + Duration::from_secs(2));

        {
            let state = engine.state.lock().unwrap();
            assert_eq!(state.offenders.len(), 2);
            assert!(!state.offenders.contains_key(&(ip1, "instant".to_string())));
            assert!(state.offenders.contains_key(&(ip2, "instant".to_string())));
            assert!(state.offenders.contains_key(&(ip3, "instant".to_string())));
        }

        // Strike table eviction (cap = 2)
        engine.evaluate_at(ip1, Some("bruteforce"), None, t0);
        engine.evaluate_at(ip2, Some("bruteforce"), None, t0 + Duration::from_secs(1));
        engine.evaluate_at(ip3, Some("bruteforce"), None, t0 + Duration::from_secs(2));

        let state = engine.state.lock().unwrap();
        assert_eq!(state.strikes.len(), 2);
        assert!(!state.strikes.contains_key(&(ip1, "bruteforce".to_string())));
    }

    #[test]
    fn resolves_profile_by_header_then_route_then_default() {
        let engine = PolicyEngine::new(sample_policy_config(), 100);
        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        let t0 = Instant::now();

        // Route match picks bruteforce when no header is supplied
        assert!(matches!(
            engine.evaluate_at(ip, None, Some("/wp-login.php"), t0),
            PolicyDecision::StrikeRecorded {
                profile,
                strikes: 1,
                ..
            } if profile == "bruteforce"
        ));

        // Explicit header overrides route match
        assert!(matches!(
            engine.evaluate_at(ip, Some("instant"), Some("/wp-login.php"), t0),
            PolicyDecision::Ban { profile, .. } if profile == "instant"
        ));

        // Unknown header falls back to default_profile ("instant")
        assert!(matches!(
            engine.evaluate_at(ip, Some("nonexistent"), None, t0),
            PolicyDecision::Ban { profile, .. } if profile == "instant"
        ));
    }
}
