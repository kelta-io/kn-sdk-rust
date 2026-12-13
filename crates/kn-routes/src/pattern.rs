use std::cmp::Ordering;

/// One segment of a [`Pattern`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Segment {
    /// Matches exactly this text, byte for byte.
    Literal(String),
    /// `*`: any one segment.
    Any,
}

/// A route's path pattern: literal segments, `*` (one segment) and a final `**` (any rest, none
/// included). `/` alone matches only the empty rest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pattern {
    segments: Vec<Segment>,
    rest: bool,
}

/// The characters a literal segment may hold (the schema's pattern).
fn is_literal_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'+' | b',' | b'=' | b':' | b'@' | b'-'
        )
}

impl Pattern {
    /// Parses a pattern as the schema allows it, and refuses the dot segments `.` and `..`,
    /// which no request can carry (path hygiene).
    pub fn parse(path: &str) -> Result<Self, String> {
        if path.len() > 512 {
            return Err("path is longer than 512 characters".into());
        }
        if path == "/" {
            return Ok(Self {
                segments: Vec::new(),
                rest: false,
            });
        }
        let Some(body) = path.strip_prefix('/') else {
            return Err("path must start with /".into());
        };
        let parts: Vec<&str> = body.split('/').collect();
        let mut segments = Vec::with_capacity(parts.len());
        let mut rest = false;
        for (i, part) in parts.iter().enumerate() {
            match *part {
                "**" if i + 1 == parts.len() => rest = true,
                "**" => return Err("** may only be the last segment".into()),
                "*" => segments.push(Segment::Any),
                "" => return Err("path has an empty segment".into()),
                "." | ".." => return Err("path has a dot segment".into()),
                literal if literal.bytes().all(is_literal_byte) => segments.push(Segment::Literal(literal.to_owned())),
                _ => return Err("path segment holds a character outside the pattern grammar".into()),
            }
        }
        Ok(Self { segments, rest })
    }

    /// The segments before a final `**`.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// `true` when every segment is literal and there is no `**`: the pattern matches one path
    /// (kn-dev spec p8/07 C1: a resource has one URI).
    pub fn is_literal(&self) -> bool {
        !self.has_rest() && self.segments().iter().all(|s| matches!(s, Segment::Literal(_)))
    }

    /// `true` when the pattern ends with `**`.
    pub fn has_rest(&self) -> bool {
        self.rest
    }

    /// The number of literal segments.
    pub fn literal_count(&self) -> usize {
        self.segments
            .iter()
            .filter(|s| matches!(s, Segment::Literal(_)))
            .count()
    }

    /// The first segment, when it is a literal.
    pub fn first_literal(&self) -> Option<&str> {
        match self.segments.first() {
            Some(Segment::Literal(l)) => Some(l),
            _ => None,
        }
    }

    /// `true` when the pattern matches `path`, the raw segments after the base and the slug
    /// (an empty slice for the empty rest).
    pub fn matches(&self, path: &[&str]) -> bool {
        if path.len() < self.segments.len() || (!self.rest && path.len() != self.segments.len()) {
            return false;
        }
        self.segments.iter().zip(path).all(|(s, p)| match s {
            Segment::Literal(l) => l == p,
            Segment::Any => true,
        })
    }

    /// Orders two patterns that both match a path: `Greater` = `self` wins (Matching 5: more
    /// literal segments, then no `**` over `**`).
    pub fn specificity(&self, other: &Self) -> Ordering {
        self.literal_count()
            .cmp(&other.literal_count())
            .then_with(|| other.rest.cmp(&self.rest))
    }

    /// `true` when some path matches both patterns.
    pub fn overlaps(&self, other: &Self) -> bool {
        let (short, long) = if self.segments.len() <= other.segments.len() {
            (self, other)
        } else {
            (other, self)
        };
        if short.segments.len() != long.segments.len() && !short.rest {
            return false;
        }
        short.segments.iter().zip(&long.segments).all(|pair| match pair {
            (Segment::Literal(a), Segment::Literal(b)) => a == b,
            _ => true,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn p(s: &str) -> Pattern {
        Pattern::parse(s).unwrap()
    }

    #[test]
    fn grammar() {
        assert!(p("/").segments().is_empty());
        assert!(p("/**").has_rest());
        assert_eq!(p("/api/*/x").literal_count(), 2);
        assert_eq!(p("/robots.txt").first_literal(), Some("robots.txt"));
        for bad in [
            "", "api", "/api/", "//", "/a/**/b", "/a/./b", "/..", "/a b", "/a%2F", "/a;b", "/**x",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn matching() {
        assert!(p("/").matches(&[]));
        assert!(!p("/").matches(&["a"]));
        assert!(p("/**").matches(&[]));
        assert!(p("/**").matches(&["a", "b"]));
        assert!(p("/api/**").matches(&["api"]));
        assert!(p("/api/**").matches(&["api", "x", "y"]));
        assert!(!p("/api/**").matches(&["apix"]));
        assert!(p("/api/tenants/*").matches(&["api", "tenants", "t1"]));
        assert!(!p("/api/tenants/*").matches(&["api", "tenants"]));
        // Case-sensitive, byte for byte: an encoded slash stays in one segment.
        assert!(!p("/api/**").matches(&["API"]));
        assert!(!p("/api/admin/**").matches(&["api%2Fadmin"]));
    }

    #[test]
    fn specificity_and_overlap() {
        assert_eq!(p("/api/admin/**").specificity(&p("/api/**")), Ordering::Greater);
        assert_eq!(p("/api/tenants").specificity(&p("/api/**")), Ordering::Greater);
        assert_eq!(p("/a/*").specificity(&p("/a/**")), Ordering::Greater);
        assert_eq!(p("/a/*").specificity(&p("/*/b")), Ordering::Equal);
        assert!(p("/a/*").overlaps(&p("/*/b")));
        assert!(!p("/a/*").overlaps(&p("/b/*")));
        assert!(p("/a/**").overlaps(&p("/*/b/**")));
        assert!(!p("/a").overlaps(&p("/a/b")));
        assert!(p("/**").overlaps(&p("/")));
    }
}
