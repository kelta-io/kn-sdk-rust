use std::collections::{HashMap, VecDeque};

/// Drops an event older than one already applied for the same record (spec p1/05 C19): it
/// remembers the highest `Kelta-Outbox-Seq` per `(collection, recordId)` for at most
/// `events.stale-filter.max-records` records, forgetting the record it met first when full. A
/// forgotten record's next event is accepted, so the filter never drops a newer event.
#[derive(Debug)]
pub struct StaleFilter {
    capacity: usize,
    highest: HashMap<(String, String), i64>,
    order: VecDeque<(String, String)>,
}

/// `events.stale-filter.max-records`'s seeded default.
pub const DEFAULT_MAX_RECORDS: usize = 100_000;

impl Default for StaleFilter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RECORDS)
    }
}

impl StaleFilter {
    /// A filter remembering at most `max_records` records (at least one).
    pub fn new(max_records: usize) -> Self {
        Self {
            capacity: max_records.max(1),
            highest: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// `true` when the event is fresh (apply it): its `seq` is above every one seen for the
    /// record. Records the `seq` when fresh.
    pub fn admit(&mut self, collection: &str, record_id: &str, seq: i64) -> bool {
        let key = (collection.to_owned(), record_id.to_owned());
        match self.highest.get_mut(&key) {
            Some(highest) if seq <= *highest => false,
            Some(highest) => {
                *highest = seq;
                true
            }
            None => {
                if self.highest.len() >= self.capacity
                    && let Some(oldest) = self.order.pop_front()
                {
                    self.highest.remove(&oldest);
                }
                self.highest.insert(key.clone(), seq);
                self.order.push_back(key);
                true
            }
        }
    }

    /// Records remembered.
    pub fn len(&self) -> usize {
        self.highest.len()
    }

    /// `true` when it remembers none.
    pub fn is_empty(&self) -> bool {
        self.highest.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_older_seq_for_same_record() {
        let mut filter = StaleFilter::new(10);
        assert!(filter.admit("orders", "r1", 5));
        assert!(!filter.admit("orders", "r1", 4), "older");
        assert!(!filter.admit("orders", "r1", 5), "same");
        assert!(filter.admit("orders", "r1", 6));
        // Other records and collections are independent.
        assert!(filter.admit("orders", "r2", 1));
        assert!(filter.admit("invoices", "r1", 1));
    }

    #[test]
    fn capacity_from_setting() {
        let mut filter = StaleFilter::new(2);
        assert!(filter.admit("c", "a", 10));
        assert!(filter.admit("c", "b", 10));
        assert!(filter.admit("c", "a", 11));
        assert!(filter.admit("c", "c", 10), "evicts a, met first");
        assert_eq!(filter.len(), 2);
        assert!(filter.admit("c", "a", 1), "a forgotten record is accepted again");
        assert!(!filter.admit("c", "a", 1), "and remembered again");
        assert_eq!(StaleFilter::default().capacity, DEFAULT_MAX_RECORDS);
    }
}
