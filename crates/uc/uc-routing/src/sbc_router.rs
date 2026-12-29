//! SBC-compatible routing engine.
//!
//! Implements partition-based call routing: Calling Search Spaces select
//! partitions, partitions contain route patterns, and route patterns point
//! to route lists or route groups.

use crate::css::CallingSearchSpace;
use crate::partition::Partition;
use crate::route_list::RouteList;
use crate::route_pattern::RoutePattern;
use crate::trunk::TrunkGroup;
use std::collections::HashMap;

/// Result of the SBC routing algorithm.
#[derive(Debug, Clone)]
pub struct SbcRoutingResult {
    /// ID of the matched route pattern.
    pub pattern_id: String,
    /// ID of the partition the matched pattern belongs to.
    pub partition_id: String,
    /// Dialed digits after all transforms have been applied.
    pub transformed_number: String,
    /// Ordered route group (trunk group) IDs for failover.
    pub route_group_ids: Vec<String>,
    /// Human-readable descriptions of applied transforms.
    pub transforms_applied: Vec<String>,
}

/// Outcome of [`SbcRouter::route`].
///
/// Tri-state so that a blocked pattern can never be mistaken for "no
/// match" and fall through to the dial plan / default trunk group.
///
/// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
#[derive(Debug, Clone)]
pub enum SbcRouteOutcome {
    /// A pattern matched and resolved to route groups.
    Routed(SbcRoutingResult),
    /// A blocked pattern matched: the call must be refused (no fallback).
    Blocked {
        /// ID of the blocking route pattern.
        pattern_id: String,
        /// Partition the blocking pattern belongs to.
        partition_id: String,
    },
    /// No pattern that applies to the call matched (see [`SbcRouter::route`]
    /// for which ones apply).
    NoMatch,
}

impl SbcRouteOutcome {
    /// The routing result when [`Self::Routed`], else `None`.
    pub fn routed(self) -> Option<SbcRoutingResult> {
        match self {
            Self::Routed(r) => Some(r),
            Self::Blocked { .. } | Self::NoMatch => None,
        }
    }

    /// Whether a blocked pattern matched.
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

/// Outcome of [`SbcRouter::route_emergency`].
#[derive(Debug, Clone)]
pub struct EmergencyRouteOutcome {
    /// The route found, blocked patterns left out of the search.
    pub route: Option<SbcRoutingResult>,
    /// ID of the first blocked pattern [`SbcRouter::route`] would have
    /// refused the call for. The caller audits it; it never stops the call.
    pub ignored_block: Option<String>,
}

/// Whether the default CSS of an [`SbcRouter`] resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultCssState {
    /// No default CSS is configured.
    #[default]
    Unset,
    /// The configured default CSS exists.
    Known,
    /// The configured default CSS does not exist (yet). Calls that would
    /// use it are screened against the blocks of every partition.
    Unknown,
}

/// Counts of the loaded routing policy, for logs and gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SbcRouterStats {
    /// Route patterns loaded, blocked ones included.
    pub patterns: usize,
    /// Blocked route patterns loaded.
    pub blocked: usize,
    /// Calling search spaces loaded.
    pub css: usize,
    /// State of the default CSS.
    pub default_css: DefaultCssState,
}

/// Which patterns apply to a call.
enum RouteScope<'a> {
    /// Blocks and routes of this CSS, in partition order.
    Css(&'a CallingSearchSpace),
    /// Blocks of every partition and no routes: the call has no CSS, or
    /// names one that does not exist.
    AllBlocks,
}

/// A SBC-compatible routing engine.
///
/// Combines Partitions, Calling Search Spaces, Route Patterns, Route Lists,
/// and Route Groups (trunk groups) into a single routing decision.
#[derive(Debug)]
pub struct SbcRouter {
    /// Partitions indexed by ID.
    partitions: HashMap<String, Partition>,
    /// Calling Search Spaces indexed by ID.
    css_list: HashMap<String, CallingSearchSpace>,
    /// All route patterns, in insertion order (listing order).
    route_patterns: Vec<RoutePattern>,
    /// Indices into `route_patterns` per partition, in insertion order, so
    /// routing walks only the CSS partitions' own patterns (POA&M-192).
    /// Keyed by operator-configured partition ids, bounded by the pattern
    /// count; rebuilt on removal.
    ///
    /// NIST 800-53 Rev5: SC-5 (bounded per-call work)
    by_partition: HashMap<String, Vec<usize>>,
    /// Position in `route_patterns` per pattern id (ids are unique).
    by_id: HashMap<String, usize>,
    /// Indices of the blocked patterns, in insertion order, so a call
    /// without a CSS is compared with the blocks only.
    ///
    /// NIST 800-53 Rev5: SC-5 (bounded per-call work)
    blocked: Vec<usize>,
    /// Route lists indexed by ID.
    route_lists: HashMap<String, RouteList>,
    /// Route groups (trunk groups) indexed by ID.
    route_groups: HashMap<String, TrunkGroup>,
    /// Default CSS to use when none is specified.
    default_css: Option<String>,
}

/// Adds and replaces route patterns, see [`SbcRouter::update_patterns`].
#[derive(Debug)]
pub struct PatternUpdate<'a> {
    router: &'a mut SbcRouter,
    /// A replaced pattern moved between the indices.
    stale: bool,
}

impl PatternUpdate<'_> {
    /// Gets a route pattern by ID.
    pub fn get(&self, id: &str) -> Option<&RoutePattern> {
        self.router.get_route_pattern(id)
    }

    /// Adds a route pattern, or replaces the one with the same ID in place
    /// and returns that.
    pub fn upsert(&mut self, pattern: RoutePattern) -> Option<RoutePattern> {
        let router = &mut *self.router;
        let known = router.by_id.get(pattern.id()).copied();
        if let Some(slot) = known.and_then(|i| router.route_patterns.get_mut(i)) {
            self.stale |= slot.partition_id() != pattern.partition_id()
                || slot.is_blocked() != pattern.is_blocked();
            return Some(std::mem::replace(slot, pattern));
        }
        router.index_pattern(router.route_patterns.len(), &pattern);
        router.route_patterns.push(pattern);
        None
    }
}

impl SbcRouter {
    /// Creates a new empty router.
    pub fn new() -> Self {
        Self {
            partitions: HashMap::new(),
            css_list: HashMap::new(),
            route_patterns: Vec::new(),
            by_partition: HashMap::new(),
            by_id: HashMap::new(),
            blocked: Vec::new(),
            route_lists: HashMap::new(),
            route_groups: HashMap::new(),
            default_css: None,
        }
    }

    /// Sets the CSS used by calls that have none. It may name a CSS that is
    /// added later; until then such calls are screened against the blocks of
    /// every partition.
    pub fn set_default_css(&mut self, css_id: impl Into<String>) {
        self.default_css = Some(css_id.into());
    }

    /// The configured default CSS ID.
    pub fn default_css(&self) -> Option<&str> {
        self.default_css.as_deref()
    }

    /// Counts of what is loaded, and whether the default CSS exists.
    pub fn stats(&self) -> SbcRouterStats {
        let default_css = match self.default_css.as_deref() {
            None => DefaultCssState::Unset,
            Some(id) if self.css_list.contains_key(id) => DefaultCssState::Known,
            Some(_) => DefaultCssState::Unknown,
        };
        SbcRouterStats {
            patterns: self.route_patterns.len(),
            blocked: self.blocked.len(),
            css: self.css_list.len(),
            default_css,
        }
    }

    // ---- Partition CRUD ----

    /// Adds a partition.
    pub fn add_partition(&mut self, partition: Partition) {
        self.partitions
            .insert(partition.id().to_string(), partition);
    }

    /// Removes a partition by ID.
    pub fn remove_partition(&mut self, id: &str) -> Option<Partition> {
        self.partitions.remove(id)
    }

    /// Gets a partition by ID.
    pub fn get_partition(&self, id: &str) -> Option<&Partition> {
        self.partitions.get(id)
    }

    /// Lists all partitions.
    pub fn list_partitions(&self) -> Vec<&Partition> {
        self.partitions.values().collect()
    }

    // ---- CSS CRUD ----

    /// Adds a calling search space.
    pub fn add_css(&mut self, css: CallingSearchSpace) {
        self.css_list.insert(css.id().to_string(), css);
    }

    /// Removes a CSS by ID.
    pub fn remove_css(&mut self, id: &str) -> Option<CallingSearchSpace> {
        self.css_list.remove(id)
    }

    /// Gets a CSS by ID.
    pub fn get_css(&self, id: &str) -> Option<&CallingSearchSpace> {
        self.css_list.get(id)
    }

    /// Lists all CSSes.
    pub fn list_css(&self) -> Vec<&CallingSearchSpace> {
        self.css_list.values().collect()
    }

    // ---- Route Pattern CRUD ----

    /// Adds a route pattern, replacing one with the same ID.
    pub fn add_route_pattern(&mut self, pattern: RoutePattern) {
        drop(self.upsert_route_pattern(pattern));
    }

    /// Adds a route pattern, or replaces the one with the same ID in place.
    /// Returns the replaced pattern. Ids stay unique, so one removal is
    /// enough to remove a pattern.
    pub fn upsert_route_pattern(&mut self, pattern: RoutePattern) -> Option<RoutePattern> {
        self.update_patterns(|patterns| patterns.upsert(pattern))
    }

    /// Runs `update`, which may add and replace many patterns, and rebuilds
    /// the indices at most once, afterwards.
    pub fn update_patterns<T>(&mut self, update: impl FnOnce(&mut PatternUpdate<'_>) -> T) -> T {
        let mut patterns = PatternUpdate {
            router: self,
            stale: false,
        };
        let result = update(&mut patterns);
        if patterns.stale {
            self.rebuild_pattern_index();
        }
        result
    }

    /// Gets a route pattern by ID.
    pub fn get_route_pattern(&self, id: &str) -> Option<&RoutePattern> {
        self.by_id.get(id).and_then(|&i| self.route_patterns.get(i))
    }

    /// Removes a route pattern by ID. Returns it if found.
    ///
    /// O(n): the indices are rebuilt (control plane only).
    pub fn remove_route_pattern(&mut self, id: &str) -> Option<RoutePattern> {
        let pos = self.by_id.get(id).copied()?;
        if pos >= self.route_patterns.len() {
            return None;
        }
        let removed = self.route_patterns.remove(pos);
        self.rebuild_pattern_index();
        Some(removed)
    }

    /// Enters `pattern`, stored at `pos`, into the indices.
    fn index_pattern(&mut self, pos: usize, pattern: &RoutePattern) {
        self.by_partition
            .entry(pattern.partition_id().to_string())
            .or_default()
            .push(pos);
        self.by_id.insert(pattern.id().to_string(), pos);
        if pattern.is_blocked() {
            self.blocked.push(pos);
        }
    }

    fn rebuild_pattern_index(&mut self) {
        self.by_partition.clear();
        self.by_id.clear();
        self.blocked.clear();
        let patterns = std::mem::take(&mut self.route_patterns);
        for (i, rp) in patterns.iter().enumerate() {
            self.index_pattern(i, rp);
        }
        self.route_patterns = patterns;
    }

    /// Patterns of `partition_id`, in insertion order.
    fn patterns_in<'a>(&'a self, partition_id: &str) -> impl Iterator<Item = &'a RoutePattern> {
        self.by_partition
            .get(partition_id)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|&i| self.route_patterns.get(i))
    }

    /// Lists all route patterns.
    pub fn list_route_patterns(&self) -> Vec<&RoutePattern> {
        self.route_patterns.iter().collect()
    }

    /// Lists route patterns belonging to a specific partition.
    pub fn list_route_patterns_by_partition(&self, partition_id: &str) -> Vec<&RoutePattern> {
        self.patterns_in(partition_id).collect()
    }

    // ---- Route List CRUD ----

    /// Lists all route lists.
    pub fn list_route_lists(&self) -> Vec<&RouteList> {
        self.route_lists.values().collect()
    }

    /// Adds a route list.
    pub fn add_route_list(&mut self, list: RouteList) {
        self.route_lists.insert(list.id().to_string(), list);
    }

    /// Removes a route list by ID.
    pub fn remove_route_list(&mut self, id: &str) -> Option<RouteList> {
        self.route_lists.remove(id)
    }

    // ---- Route Group (TrunkGroup) CRUD ----

    /// Adds a route group (trunk group).
    pub fn add_route_group(&mut self, group: TrunkGroup) {
        self.route_groups.insert(group.id().to_string(), group);
    }

    /// Removes a route group by ID.
    pub fn remove_route_group(&mut self, id: &str) -> Option<TrunkGroup> {
        self.route_groups.remove(id)
    }

    // ---- Routing ----

    /// Routes dialed digits through the SBC algorithm.
    ///
    /// Which patterns apply depends on the call's CSS:
    ///
    /// | `css_id` | default CSS | Blocks from | Routes from |
    /// |---|---|---|---|
    /// | known | any | that CSS | that CSS |
    /// | none | not set | every partition | none |
    /// | none | known | the default CSS | the default CSS |
    /// | none | unknown | every partition | none |
    /// | unknown | any | every partition | none |
    ///
    /// Within a CSS the partitions are walked in order: a blocked match
    /// refuses the call, else the longest prefix, then the lowest priority
    /// value wins, and the first partition with a match ends the walk.
    ///
    /// [`SbcRouteOutcome::Blocked`]: the caller must refuse the call
    /// (RFC 3261 §21.4.4 403) rather than try other routing.
    ///
    /// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
    pub fn route(&self, dialed_digits: &str, css_id: Option<&str>) -> SbcRouteOutcome {
        let css = match self.resolve_scope(css_id) {
            RouteScope::Css(css) => css,
            RouteScope::AllBlocks => {
                return self
                    .blocked_anywhere(dialed_digits)
                    .map_or(SbcRouteOutcome::NoMatch, blocked_outcome);
            }
        };
        for partition_id in css.partitions() {
            // Blocked patterns reject the call outright: check first.
            if let Some(rp) = self.blocked_in_partition(partition_id, dialed_digits) {
                return blocked_outcome(rp);
            }
            if let Some(rp) = self.best_in_partition(partition_id, dialed_digits) {
                return SbcRouteOutcome::Routed(self.build_result(rp, dialed_digits, true));
            }
        }
        SbcRouteOutcome::NoMatch
    }

    /// Routes an emergency number: blocked patterns are left out of the
    /// search, so a block neither refuses the call nor hides the routes of
    /// its CSS. Transforms apply only for a [`DialPattern::Exact`] pattern,
    /// which was written for this number; a prefix or wildcard pattern that
    /// happens to cover it leaves the number unchanged.
    ///
    /// ## 47 CFR 9.16; NIST 800-53 Rev5: CP-8 (Telecommunications Services)
    ///
    /// [`DialPattern::Exact`]: crate::dialplan::DialPattern::Exact
    pub fn route_emergency(&self, digits: &str, css_id: Option<&str>) -> EmergencyRouteOutcome {
        let ignored_block = match self.route(digits, css_id) {
            SbcRouteOutcome::Routed(_) | SbcRouteOutcome::NoMatch => None,
            SbcRouteOutcome::Blocked { pattern_id, .. } => Some(pattern_id),
        };
        let route = match self.resolve_scope(css_id) {
            RouteScope::AllBlocks => None,
            RouteScope::Css(css) => css
                .partitions()
                .iter()
                .find_map(|p| self.best_in_partition(p, digits))
                .map(|rp| {
                    let exact = matches!(rp.pattern(), crate::dialplan::DialPattern::Exact(_));
                    self.build_result(rp, digits, exact)
                }),
        };
        EmergencyRouteOutcome {
            route,
            ignored_block,
        }
    }

    /// The CSS a call with `css_id` would use but that does not exist:
    /// `css_id` itself, else the default. `None` when it resolves, or when
    /// neither is set.
    pub fn unresolved_css<'a>(&'a self, css_id: Option<&'a str>) -> Option<&'a str> {
        css_id
            .or(self.default_css.as_deref())
            .filter(|key| !self.css_list.contains_key(*key))
    }

    /// Which patterns apply to a call with this CSS. A given but unknown CSS
    /// does not fall back to the default: that would apply a policy nobody
    /// chose, so it gets the strictest block scope.
    fn resolve_scope(&self, css_id: Option<&str>) -> RouteScope<'_> {
        css_id
            .or(self.default_css.as_deref())
            .and_then(|key| self.css_list.get(key))
            .map_or(RouteScope::AllBlocks, RouteScope::Css)
    }

    /// The most specific enabled pattern of one partition that matches; the
    /// lowest priority value breaks a tie, then the insertion order.
    fn best_in_partition(&self, partition_id: &str, digits: &str) -> Option<&RoutePattern> {
        let mut best: Option<(&RoutePattern, usize)> = None;
        for rp in self
            .patterns_in(partition_id)
            .filter(|rp| !rp.is_blocked() && rp.matches(digits))
        {
            let specificity = Self::pattern_specificity(rp, digits);
            let better = best.is_none_or(|(current, held)| match specificity.cmp(&held) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => rp.priority() < current.priority(),
                std::cmp::Ordering::Less => false,
            });
            if better {
                best = Some((rp, specificity));
            }
        }
        best.map(|(rp, _)| rp)
    }

    /// The routing result of `matched`: its route groups and, with
    /// `transform`, the number after the pattern and list-member transforms.
    fn build_result(
        &self,
        matched: &RoutePattern,
        dialed_digits: &str,
        transform: bool,
    ) -> SbcRoutingResult {
        let mut transforms_applied = Vec::new();
        let mut transformed = dialed_digits.to_string();
        if !matches!(matched.transform(), crate::dialplan::NumberTransform::None) {
            transformed = matched.transform_number(&transformed);
            transforms_applied.push(format!("pattern({})", matched.id()));
        }
        let route_group_ids =
            self.resolve_route_groups(matched, &mut transformed, &mut transforms_applied);
        if !transform {
            transformed = dialed_digits.to_string();
            transforms_applied.clear();
        }
        SbcRoutingResult {
            pattern_id: matched.id().to_string(),
            partition_id: matched.partition_id().to_string(),
            transformed_number: transformed,
            route_group_ids,
            transforms_applied,
        }
    }

    /// The first blocked pattern of any partition that matches `digits`,
    /// also one whose partition does not exist. Linear in the number of
    /// blocked patterns, no allocation.
    ///
    /// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
    fn blocked_anywhere(&self, digits: &str) -> Option<&RoutePattern> {
        self.blocked
            .iter()
            .filter_map(|&i| self.route_patterns.get(i))
            .find(|rp| is_block_for(rp, digits))
    }

    /// The first blocked pattern in `partition_id` that matches `digits`.
    ///
    /// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
    fn blocked_in_partition(&self, partition_id: &str, digits: &str) -> Option<&RoutePattern> {
        self.patterns_in(partition_id)
            .find(|rp| is_block_for(rp, digits))
    }

    /// Heuristic specificity score for tie-breaking: longer literal prefix = more specific.
    fn pattern_specificity(rp: &RoutePattern, _digits: &str) -> usize {
        match rp.pattern() {
            crate::dialplan::DialPattern::Exact(s) => s.len() * 2, // exact is most specific
            crate::dialplan::DialPattern::Prefix(s) => s.len(),
            crate::dialplan::DialPattern::Wildcard(s) => {
                // Count literal characters before first wildcard
                s.chars().take_while(|c| *c != 'X' && *c != '.').count()
            }
            crate::dialplan::DialPattern::Regex(_) => 0,
            crate::dialplan::DialPattern::Any => 0,
        }
    }

    /// Resolves route group IDs from the matched pattern.
    fn resolve_route_groups(
        &self,
        matched: &RoutePattern,
        transformed: &mut String,
        transforms_applied: &mut Vec<String>,
    ) -> Vec<String> {
        if let Some(rl_id) = matched.route_list_id()
            && let Some(rl) = self.route_lists.get(rl_id)
        {
            let ordered = rl.ordered_members();
            // Apply first member's transform if present (primary path)
            if let Some(first) = ordered.first()
                && let Some(t) = first.transform()
            {
                *transformed = t.apply(transformed);
                transforms_applied.push(format!("route_list_member({})", first.route_group_id()));
            }
            return ordered
                .iter()
                .map(|m| m.route_group_id().to_string())
                .collect();
        }

        if let Some(rg_id) = matched.route_group_id() {
            return vec![rg_id.to_string()];
        }

        Vec::new()
    }
}

/// Whether `rp` is a blocked pattern that matches `digits`.
///
/// Fail-closed for global numbers: `+19005551212` is also tested without its
/// `+`, so a block written `1900` catches it (the routing key keeps the `+`,
/// see `uc_types::DialedNumber`).
// POAM: POA&M-535 (AC-3, SI-10) a block must be written as the number is dialled; see DEPLOYING.md.
fn is_block_for(rp: &RoutePattern, digits: &str) -> bool {
    rp.is_blocked()
        && (rp.matches(digits) || digits.strip_prefix('+').is_some_and(|n| rp.matches(n)))
}

/// The refusal for blocked pattern `rp`.
fn blocked_outcome(rp: &RoutePattern) -> SbcRouteOutcome {
    SbcRouteOutcome::Blocked {
        pattern_id: rp.id().to_string(),
        partition_id: rp.partition_id().to_string(),
    }
}

impl Default for SbcRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialplan::{DialPattern, NumberTransform};
    use crate::route_list::{RouteList, RouteListMember};
    use crate::trunk::{Trunk, TrunkConfig, TrunkGroup};

    /// Helper: build a fully wired SBC router for testing.
    fn setup_sbc_router() -> SbcRouter {
        let mut router = SbcRouter::new();

        // Partitions
        router.add_partition(Partition::new("pt-emergency", "Emergency"));
        router.add_partition(Partition::new("pt-internal", "Internal"));
        router.add_partition(Partition::new("pt-local", "Local"));
        router.add_partition(Partition::new("pt-ld", "Long Distance"));
        router.add_partition(Partition::new("pt-intl", "International"));

        // CSS: standard phone gets emergency + internal + local + LD
        let mut css_phone = CallingSearchSpace::new("css-phone", "Phone CSS");
        css_phone.add_partition("pt-emergency");
        css_phone.add_partition("pt-internal");
        css_phone.add_partition("pt-local");
        css_phone.add_partition("pt-ld");
        router.add_css(css_phone);

        // CSS: lobby phone — emergency + internal only
        let mut css_lobby = CallingSearchSpace::new("css-lobby", "Lobby CSS");
        css_lobby.add_partition("pt-emergency");
        css_lobby.add_partition("pt-internal");
        router.add_css(css_lobby);

        router.set_default_css("css-phone");

        // Route groups (trunk groups)
        let mut tg_pstn = TrunkGroup::new("tg-pstn-primary", "PSTN Primary");
        tg_pstn.add_trunk(Trunk::new(
            TrunkConfig::new("t-pstn1", "pstn1.carrier.com").with_priority(10),
        ));
        router.add_route_group(tg_pstn);

        let mut tg_pstn_backup = TrunkGroup::new("tg-pstn-backup", "PSTN Backup");
        tg_pstn_backup.add_trunk(Trunk::new(
            TrunkConfig::new("t-pstn2", "pstn2.carrier.com").with_priority(10),
        ));
        router.add_route_group(tg_pstn_backup);

        // Route list: US PSTN with failover
        let mut rl_us = RouteList::new("rl-us-pstn", "US PSTN");
        rl_us.add_member(RouteListMember::new("tg-pstn-primary", 10));
        rl_us.add_member(RouteListMember::new("tg-pstn-backup", 20));
        router.add_route_list(rl_us);

        // Route patterns
        router.add_route_pattern(
            RoutePattern::new("rp-911", DialPattern::exact("911"), "pt-emergency")
                .with_route_group("tg-pstn-primary")
                .with_urgent(true)
                .with_priority(1),
        );

        router.add_route_pattern(
            RoutePattern::new("rp-ext", DialPattern::wildcard("XXXX"), "pt-internal")
                .with_route_group("tg-pstn-primary") // placeholder; internal extension
                .with_priority(10),
        );

        router.add_route_pattern(
            RoutePattern::new("rp-us-ld", DialPattern::prefix("+1"), "pt-ld")
                .with_route_list("rl-us-pstn")
                .with_transform(NumberTransform::strip_prefix(1))
                .with_priority(50),
        );

        router.add_route_pattern(
            RoutePattern::new("rp-local-7d", DialPattern::wildcard("XXXXXXX"), "pt-local")
                .with_route_list("rl-us-pstn")
                .with_priority(50),
        );

        // Blocked pattern: 1-900 premium numbers in LD partition
        router.add_route_pattern(
            RoutePattern::new("rp-900-block", DialPattern::prefix("+1900"), "pt-ld")
                .with_block(true)
                .with_priority(1),
        );

        router
    }

    #[test]
    fn test_route_emergency() {
        let router = setup_sbc_router();
        let result = router.route("911", Some("css-phone")).routed();
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.pattern_id, "rp-911");
        assert_eq!(r.partition_id, "pt-emergency");
        assert_eq!(r.route_group_ids, vec!["tg-pstn-primary"]);
    }

    #[test]
    fn test_route_us_long_distance() {
        let router = setup_sbc_router();
        let result = router.route("+15551234567", Some("css-phone")).routed();
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.pattern_id, "rp-us-ld");
        assert_eq!(r.partition_id, "pt-ld");
        // Transform: strip_prefix(1) removes "+"
        assert_eq!(r.transformed_number, "15551234567");
        // Route list resolved to two groups in priority order
        assert_eq!(r.route_group_ids, vec!["tg-pstn-primary", "tg-pstn-backup"]);
    }

    #[test]
    fn test_route_blocked_premium() {
        let router = setup_sbc_router();
        // +1900 is blocked — the call must be rejected outright.
        let result = router.route("+19005551234", Some("css-phone"));
        assert!(
            matches!(
                result,
                SbcRouteOutcome::Blocked { ref pattern_id, ref partition_id }
                    if pattern_id == "rp-900-block" && partition_id == "pt-ld"
            ),
            "blocked pattern should reject the call: {result:?}"
        );
    }

    fn qa_router(order: &[&str]) -> SbcRouter {
        let mut router = SbcRouter::new();
        router.add_partition(Partition::new("pt-block", "Block"));
        router.add_partition(Partition::new("pt-route", "Route"));
        router.add_partition(Partition::new("pt-outside", "Outside"));
        router.add_route_pattern(
            RoutePattern::new("rp-block", DialPattern::prefix("1900"), "pt-block").with_block(true),
        );
        router.add_route_pattern(
            RoutePattern::new("rp-900-route", DialPattern::prefix("19005"), "pt-route")
                .with_route_group("tg"),
        );
        router.add_route_pattern(
            RoutePattern::new("rp-outside", DialPattern::prefix("1"), "pt-outside")
                .with_block(true),
        );
        let mut css = CallingSearchSpace::new("css", "css");
        for p in order {
            css.add_partition(*p);
        }
        router.add_css(css);
        router
    }

    #[test]
    fn qa_blocked_vs_routed_vs_nomatch_tristate() {
        // Block partition first: Blocked, carrying ids, even though a more
        // specific routable pattern exists in a later partition.
        let r = qa_router(&["pt-block", "pt-route"]);
        let out = r.route("19005551212", Some("css"));
        assert!(out.is_blocked());
        assert!(
            matches!(out, SbcRouteOutcome::Blocked { ref pattern_id, ref partition_id }
            if pattern_id == "rp-block" && partition_id == "pt-block")
        );
        assert!(r.route("19005551212", Some("css")).routed().is_none());
        // Block in a partition not in the CSS never applies.
        assert!(matches!(
            r.route("12025551212", Some("css")),
            SbcRouteOutcome::NoMatch
        ));
        // Routable partition first: first-partition-wins, Routed.
        let r = qa_router(&["pt-route", "pt-block"]);
        let routed = r.route("19005551212", Some("css")).routed();
        assert_eq!(
            routed.map(|x| x.pattern_id),
            Some("rp-900-route".to_string())
        );
        // Non-matching number in the routable partition then the block one.
        assert!(r.route("19001111111", Some("css")).is_blocked());
        // Global form via `+` strip, but an opaque user never matches digits.
        assert!(r.route("+19001111111", Some("css")).is_blocked());
        assert!(matches!(
            r.route("alice", Some("css")),
            SbcRouteOutcome::NoMatch
        ));
    }

    #[test]
    fn blocked_wins_over_later_partition_match() {
        let mut router = SbcRouter::new();
        router.add_partition(Partition::new("pt-block", "Block"));
        router.add_partition(Partition::new("pt-any", "Any"));
        router.add_route_pattern(
            RoutePattern::new("rp-block", DialPattern::prefix("1900"), "pt-block").with_block(true),
        );
        router.add_route_pattern(
            RoutePattern::new("rp-any", DialPattern::Any, "pt-any").with_route_group("tg"),
        );
        let mut css = CallingSearchSpace::new("css", "css");
        css.add_partition("pt-block");
        css.add_partition("pt-any");
        router.add_css(css);
        assert!(matches!(
            router.route("19005551212", Some("css")),
            SbcRouteOutcome::Blocked { .. }
        ));
        assert!(matches!(
            router.route("12025551212", Some("css")),
            SbcRouteOutcome::Routed(ref r) if r.pattern_id == "rp-any"
        ));
        assert!(matches!(
            router.route("12025551212", Some("missing")),
            SbcRouteOutcome::NoMatch
        ));
        assert!(matches!(router.route("1", None), SbcRouteOutcome::NoMatch));
        // A `1900` block also catches the global form.
        assert!(matches!(
            router.route("+19005551212", Some("css")),
            SbcRouteOutcome::Blocked { .. }
        ));
    }

    #[test]
    fn test_css_filtering_lobby() {
        let router = setup_sbc_router();
        // Lobby CSS only has emergency + internal.
        // Long distance +1 should NOT match.
        let result = router.route("+15551234567", Some("css-lobby")).routed();
        assert!(result.is_none());
    }

    #[test]
    fn test_css_filtering_lobby_911() {
        let router = setup_sbc_router();
        // Lobby can still reach 911.
        let result = router.route("911", Some("css-lobby")).routed();
        assert!(result.is_some());
        assert_eq!(result.unwrap().pattern_id, "rp-911");
    }

    #[test]
    fn test_default_css() {
        let router = setup_sbc_router();
        // No explicit CSS — uses default (css-phone).
        let result = router.route("911", None).routed();
        assert!(result.is_some());
    }

    #[test]
    fn test_no_css_no_default() {
        let mut router = SbcRouter::new();
        // No CSS at all.
        let result = router.route("911", None).routed();
        assert!(result.is_none());

        // Even with a CSS ID that doesn't exist:
        router.set_default_css("nonexistent");
        let result = router.route("911", None).routed();
        assert!(result.is_none());
    }

    #[test]
    fn test_partition_crud() {
        let mut router = SbcRouter::new();
        router.add_partition(Partition::new("pt-1", "One"));
        assert!(router.get_partition("pt-1").is_some());
        assert_eq!(router.list_partitions().len(), 1);

        let removed = router.remove_partition("pt-1");
        assert!(removed.is_some());
        assert!(router.get_partition("pt-1").is_none());
    }

    #[test]
    fn test_css_crud() {
        let mut router = SbcRouter::new();
        router.add_css(CallingSearchSpace::new("css-1", "CSS One"));
        assert!(router.get_css("css-1").is_some());
        assert_eq!(router.list_css().len(), 1);

        let removed = router.remove_css("css-1");
        assert!(removed.is_some());
    }

    #[test]
    fn test_route_pattern_crud() {
        let mut router = SbcRouter::new();
        router.add_route_pattern(RoutePattern::new("rp-1", DialPattern::exact("100"), "pt-1"));
        assert_eq!(router.list_route_patterns().len(), 1);

        router.add_route_pattern(RoutePattern::new("rp-2", DialPattern::exact("200"), "pt-2"));
        assert_eq!(router.list_route_patterns_by_partition("pt-1").len(), 1);

        let removed = router.remove_route_pattern("rp-1");
        assert!(removed.is_some());
        assert_eq!(router.list_route_patterns().len(), 1);
    }

    #[test]
    fn test_route_list_crud() {
        let mut router = SbcRouter::new();
        router.add_route_list(RouteList::new("rl-1", "RL One"));
        let removed = router.remove_route_list("rl-1");
        assert!(removed.is_some());
    }

    #[test]
    fn test_internal_extension() {
        let router = setup_sbc_router();
        let result = router.route("1234", Some("css-phone")).routed();
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.pattern_id, "rp-ext");
        assert_eq!(r.partition_id, "pt-internal");
    }

    #[test]
    fn test_local_seven_digit() {
        let router = setup_sbc_router();
        let result = router.route("5551234", Some("css-phone")).routed();
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.pattern_id, "rp-local-7d");
        assert_eq!(r.partition_id, "pt-local");
    }

    #[test]
    fn test_partition_order_precedence() {
        // Verify that partition order in the CSS determines winner
        // when the same pattern exists in multiple partitions.
        let mut router = SbcRouter::new();

        router.add_partition(Partition::new("pt-a", "A"));
        router.add_partition(Partition::new("pt-b", "B"));

        // Same exact pattern in both partitions
        router.add_route_pattern(
            RoutePattern::new("rp-a", DialPattern::prefix("+1"), "pt-a")
                .with_route_group("tg-a")
                .with_priority(100),
        );
        router.add_route_pattern(
            RoutePattern::new("rp-b", DialPattern::prefix("+1"), "pt-b")
                .with_route_group("tg-b")
                .with_priority(1), // lower priority number = higher priority
        );

        // CSS lists pt-a first
        let mut css = CallingSearchSpace::new("css-ab", "A then B");
        css.add_partition("pt-a");
        css.add_partition("pt-b");
        router.add_css(css);

        let result = router.route("+15551234567", Some("css-ab")).routed();
        assert!(result.is_some());
        // pt-a is checked first; it has a match, so pt-b is never considered.
        assert_eq!(result.unwrap().partition_id, "pt-a");
    }

    /// Reference: the pre-index linear scan (POA&M-192 equivalence oracle).
    fn reference_route(router: &SbcRouter, digits: &str, css_id: &str) -> Option<(bool, String)> {
        let css = router.css_list.get(css_id)?;
        let national = digits.strip_prefix('+');
        for pt in css.partitions() {
            if let Some(rp) = router.route_patterns.iter().find(|rp| {
                rp.partition_id() == pt
                    && rp.is_blocked()
                    && (rp.matches(digits) || national.is_some_and(|n| rp.matches(n)))
            }) {
                return Some((true, rp.id().to_string()));
            }
            let mut best: Option<&RoutePattern> = None;
            let mut best_spec = 0;
            for rp in router
                .route_patterns
                .iter()
                .filter(|rp| rp.partition_id() == pt && !rp.is_blocked() && rp.matches(digits))
            {
                let spec = SbcRouter::pattern_specificity(rp, digits);
                let better = best.is_none_or(|c| match spec.cmp(&best_spec) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => rp.priority() < c.priority(),
                    std::cmp::Ordering::Less => false,
                });
                if better {
                    best = Some(rp);
                    best_spec = spec;
                }
            }
            if let Some(b) = best {
                return Some((false, b.id().to_string()));
            }
        }
        None
    }

    fn outcome_key(o: &SbcRouteOutcome) -> Option<(bool, String)> {
        match o {
            SbcRouteOutcome::Routed(r) => Some((false, r.pattern_id.clone())),
            SbcRouteOutcome::Blocked { pattern_id, .. } => Some((true, pattern_id.clone())),
            SbcRouteOutcome::NoMatch => None,
        }
    }

    /// POA&M-192: the partition-indexed router decides exactly like the
    /// linear scan over random patterns, partitions, CSS orders and
    /// numbers (incl. `+` strip and blocked-first ordering), across
    /// add/remove/re-add.
    #[test]
    fn partition_index_matches_linear_reference() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move |m: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % m
        };
        let prefixes = ["1", "19", "1900", "1202", "911", "011", "2", "20", "5"];
        for round in 0..40 {
            let mut router = SbcRouter::new();
            let parts = 1 + next(6);
            for p in 0..parts {
                router.add_partition(Partition::new(format!("pt{p}"), "p"));
            }
            let n = 1 + next(60);
            for k in 0..n {
                let pre = prefixes[usize::try_from(next(prefixes.len() as u64)).unwrap()];
                let pattern = match next(3) {
                    0 => DialPattern::prefix(pre),
                    1 => DialPattern::exact(format!("{pre}5551212")),
                    _ => DialPattern::Any,
                };
                let rp = RoutePattern::new(format!("rp{k}"), pattern, format!("pt{}", next(parts)))
                    .with_route_group("tg")
                    .with_priority(u32::try_from(next(5)).unwrap())
                    .with_block(next(4) == 0);
                router.add_route_pattern(rp);
            }
            // Remove and re-add some patterns to exercise index rebuild.
            for _ in 0..next(5) {
                let id = format!("rp{}", next(n));
                if let Some(rp) = router.remove_route_pattern(&id)
                    && next(2) == 0
                {
                    router.add_route_pattern(rp);
                }
            }
            let mut css = CallingSearchSpace::new("css", "css");
            for _ in 0..=next(parts + 1) {
                css.add_partition(format!("pt{}", next(parts + 1)));
            }
            router.add_css(css);
            for num in [
                "19005551212",
                "+19005551212",
                "12025551212",
                "911",
                "9115551212",
                "0115551212",
                "205551212",
                "55555",
                "alice",
            ] {
                assert_eq!(
                    outcome_key(&router.route(num, Some("css"))),
                    reference_route(&router, num, "css"),
                    "round {round} number {num}"
                );
                // Without a CSS: blocked exactly when any block matches.
                let national = num.strip_prefix('+');
                let any_block = router.route_patterns.iter().find(|rp| {
                    rp.is_blocked() && (rp.matches(num) || national.is_some_and(|n| rp.matches(n)))
                });
                assert_eq!(
                    outcome_key(&router.route(num, None)),
                    any_block.map(|rp| (true, rp.id().to_string())),
                    "round {round} number {num} without a CSS"
                );
            }
            // Listing by partition agrees with a filter over the full list.
            for p in 0..=parts {
                let pt = format!("pt{p}");
                let by: Vec<&str> = router
                    .list_route_patterns_by_partition(&pt)
                    .iter()
                    .map(|r| r.id())
                    .collect();
                let all: Vec<&str> = router
                    .list_route_patterns()
                    .iter()
                    .filter(|r| r.partition_id() == pt)
                    .map(|r| r.id())
                    .collect();
                assert_eq!(by, all);
            }
        }
    }

    /// Two partitions with a CSS each (`css-a`, `css-b`), a block in `pt-b`
    /// and one in a partition that does not exist.
    fn scope_router(default_css: Option<&str>) -> SbcRouter {
        let mut router = SbcRouter::new();
        for (css_id, pt) in [("css-a", "pt-a"), ("css-b", "pt-b")] {
            router.add_partition(Partition::new(pt, pt));
            let mut css = CallingSearchSpace::new(css_id, css_id);
            css.add_partition(pt);
            router.add_css(css);
        }
        router.add_route_pattern(
            RoutePattern::new("route-a", DialPattern::prefix("1"), "pt-a").with_route_group("tg-a"),
        );
        router.add_route_pattern(
            RoutePattern::new("block-b", DialPattern::prefix("1900"), "pt-b").with_block(true),
        );
        router.add_route_pattern(
            RoutePattern::new("block-orphan", DialPattern::prefix("1976"), "pt-gone")
                .with_block(true),
        );
        if let Some(id) = default_css {
            router.set_default_css(id);
        }
        router
    }

    #[test]
    fn css_and_default_css_select_blocks_and_routes() {
        const BLOCKED_IN_B: &str = "19005550100";
        const ORPHAN: &str = "19765550100";
        const PLAIN: &str = "12025550100";
        let blocked = |id: &str| Some((true, id.to_string()));
        let routed = || Some((false, "route-a".to_string()));
        // (default CSS, call CSS, number, outcome): the scope table of `route`.
        for (default, css, number, expected) in [
            // Known CSS: its own blocks and routes, whatever the default.
            (None, Some("css-a"), BLOCKED_IN_B, routed()),
            (Some("css-b"), Some("css-a"), BLOCKED_IN_B, routed()),
            (None, Some("css-b"), BLOCKED_IN_B, blocked("block-b")),
            // No CSS and no default: every block, no route.
            (None, None, BLOCKED_IN_B, blocked("block-b")),
            (None, None, ORPHAN, blocked("block-orphan")),
            (None, None, PLAIN, None),
            // No CSS, known default: that CSS.
            (Some("css-a"), None, BLOCKED_IN_B, routed()),
            (Some("css-b"), None, BLOCKED_IN_B, blocked("block-b")),
            // No CSS, unknown default: every block, no route.
            (Some("nope"), None, BLOCKED_IN_B, blocked("block-b")),
            (Some("nope"), None, PLAIN, None),
            // Unknown CSS never falls back to the default.
            (
                Some("css-a"),
                Some("nope"),
                BLOCKED_IN_B,
                blocked("block-b"),
            ),
            (Some("css-a"), Some("nope"), PLAIN, None),
        ] {
            let sbc = scope_router(default);
            assert_eq!(
                outcome_key(&sbc.route(number, css)),
                expected,
                "default {default:?} css {css:?} number {number}"
            );
        }
    }

    #[test]
    fn unresolved_css_and_default_state_are_reported_and_heal() {
        let mut router = scope_router(Some("later"));
        assert_eq!(router.unresolved_css(None), Some("later"));
        assert_eq!(router.unresolved_css(Some("css-a")), None);
        assert_eq!(router.unresolved_css(Some("nope")), Some("nope"));
        assert_eq!(router.stats().default_css, DefaultCssState::Unknown);
        router.add_css(CallingSearchSpace::new("later", "later"));
        assert_eq!(router.unresolved_css(None), None);
        let stats = router.stats();
        assert_eq!((stats.patterns, stats.blocked, stats.css), (3, 2, 3));
        assert_eq!(stats.default_css, DefaultCssState::Known);
        assert_eq!(SbcRouter::new().stats(), SbcRouterStats::default());
        assert_eq!(SbcRouter::new().unresolved_css(None), None);
    }

    #[test]
    fn upsert_replaces_in_place_and_keeps_ids_unique() {
        let mut router = scope_router(None);
        // The block becomes a route in another partition: index follows.
        let old = router.upsert_route_pattern(
            RoutePattern::new("block-b", DialPattern::prefix("1900"), "pt-a")
                .with_route_group("tg-b"),
        );
        assert!(old.is_some_and(|p| p.is_blocked()));
        assert_eq!(router.stats().patterns, 3);
        assert!(!router.route("19005550100", None).is_blocked());
        assert_eq!(
            outcome_key(&router.route("19005550100", Some("css-a"))),
            Some((false, "block-b".to_string()))
        );
        // Adding a known id twice leaves one copy, so one removal is enough.
        for _ in 0..2 {
            router.add_route_pattern(
                RoutePattern::new("block-b", DialPattern::prefix("1900"), "pt-b").with_block(true),
            );
        }
        assert!(router.get_route_pattern("block-b").is_some());
        assert!(router.remove_route_pattern("block-b").is_some());
        assert!(router.remove_route_pattern("block-b").is_none());
        assert!(!router.route("19005550100", None).is_blocked());
    }

    /// One update that adds, replaces and moves patterns leaves the same
    /// router as the same changes one at a time.
    #[test]
    fn a_batch_update_equals_single_updates() {
        let pattern = |id: usize, partition: &str, blocked| {
            let prefix = DialPattern::prefix(format!("19{id:02}"));
            RoutePattern::new(format!("p{id}"), prefix, partition)
                .with_route_group("tg")
                .with_block(blocked)
        };
        let changes = || {
            (0..40)
                .map(|i| pattern(i % 25, ["pt-a", "pt-b"][i % 2], i % 3 == 0))
                .collect::<Vec<_>>()
        };
        let (mut single, mut batch) = (scope_router(None), scope_router(None));
        for change in changes() {
            single.add_route_pattern(change);
        }
        let replaced = batch.update_patterns(|patterns| {
            let replaced = changes()
                .into_iter()
                .filter_map(|change| patterns.upsert(change))
                .count();
            assert!(patterns.get("p24").is_some());
            replaced
        });
        assert_eq!(replaced, 15);
        assert_eq!(single.by_id, batch.by_id);
        assert_eq!(single.blocked, batch.blocked);
        assert_eq!(single.by_partition, batch.by_partition);
        for i in 0..25 {
            let digits = format!("19{i:02}5550100");
            for css in [None, Some("css-a")] {
                assert_eq!(
                    outcome_key(&single.route(&digits, css)),
                    outcome_key(&batch.route(&digits, css)),
                    "{digits} {css:?}"
                );
            }
        }
    }

    #[test]
    fn emergency_route_skips_blocks_and_transforms_only_exact_patterns() {
        let strip = || NumberTransform::strip_prefix(1);
        let mut router = SbcRouter::new();
        router.add_route_pattern(
            RoutePattern::new("block-9", DialPattern::prefix("9"), "pt").with_block(true),
        );
        router.add_route_pattern(
            RoutePattern::new("route-9", DialPattern::prefix("9"), "pt")
                .with_route_group("tg")
                .with_transform(strip()),
        );
        let mut css = CallingSearchSpace::new("css", "css");
        css.add_partition("pt");
        router.add_css(css);
        let out = router.route_emergency("911", Some("css"));
        assert_eq!(out.ignored_block.as_deref(), Some("block-9"));
        let route = out.route.unwrap();
        assert_eq!(route.route_group_ids, vec!["tg"]);
        assert_eq!(route.transformed_number, "911");
        assert_eq!(route.transforms_applied.len(), 0);
        // An exact pattern was written for this number: transform applies.
        router.add_route_pattern(
            RoutePattern::new("route-911", DialPattern::exact("911"), "pt")
                .with_route_group("psap")
                .with_transform(NumberTransform::add_prefix("+1")),
        );
        let route = router.route_emergency("911", Some("css")).route.unwrap();
        assert_eq!(route.transformed_number, "+1911");
        // Without a CSS there is no route, and the block is still reported.
        let out = router.route_emergency("911", None);
        assert!(out.route.is_none());
        assert_eq!(out.ignored_block.as_deref(), Some("block-9"));
        assert!(router.route("911", Some("css")).is_blocked());
    }
}
