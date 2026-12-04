//! Wildcard permission matching.
//!
//! Rules:
//!
//! * a bare `*` matches everything;
//! * `posts.*` matches `posts.edit` but not `posts`;
//! * `posts*` matches `posts` and `posts.edit` but not `postsx`.

/// Check whether `permission` is matched by any wildcard in `held`.
#[must_use]
pub fn matches_wildcard(permission: &str, held: &[String]) -> bool {
    held.iter()
        .any(|wildcard| matches_one(permission, wildcard))
}

/// Check a single wildcard.
#[must_use]
pub fn matches_one(permission: &str, wildcard: &str) -> bool {
    if !wildcard.ends_with('*') {
        return false;
    }

    // Every trailing star is stripped, so `posts**` behaves like `posts*`.
    let prefix = wildcard.trim_end_matches('*');

    if prefix.is_empty() {
        return true;
    }

    if prefix.ends_with('.') {
        return permission.starts_with(prefix) && permission.len() > prefix.len();
    }

    permission == prefix || permission.starts_with(&format!("{prefix}."))
}

#[cfg(test)]
mod tests {
    use super::{matches_one, matches_wildcard};

    #[test]
    fn bare_star_matches_everything() {
        assert!(matches_one("anything.at.all", "*"));
    }

    #[test]
    fn dotted_wildcard_does_not_match_bare_prefix() {
        assert!(matches_one("posts.edit", "posts.*"));
        assert!(!matches_one("posts", "posts.*"));
        assert!(!matches_one("postsx.edit", "posts.*"));
    }

    #[test]
    fn undotted_wildcard_matches_prefix_and_dotted_children() {
        assert!(matches_one("posts", "posts*"));
        assert!(matches_one("posts.edit", "posts*"));
        assert!(!matches_one("postsx", "posts*"));
    }

    #[test]
    fn zero_segments_are_not_dropped() {
        let held = vec!["api.0.*".to_string()];
        assert!(matches_wildcard("api.0.read", &held));
        assert!(!matches_wildcard("api.1.read", &held));
    }

    #[test]
    fn non_wildcards_never_match() {
        assert!(!matches_one("posts.edit", "posts.edit"));
    }
}
