//! Small in-place sorts for firmware. The standard library's sorts are
//! fast but each element type gets its own copy of several KB; these are a
//! few hundred bytes each. Neither allocates.

/// Stable insertion sort by key: the order `sort_by_key` gives. Quadratic,
/// so only for short slices.
pub fn insertion_by_key<T, K: Ord>(v: &mut [T], mut key: impl FnMut(&T) -> K) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && key(&v[j - 1]) > key(&v[j]) {
            v.swap(j - 1, j);
            j -= 1;
        }
    }
}

/// Heapsort by key, O(n log n). Not stable, so the key must be unique: then
/// the order is the only one possible, the same as any other sort gives.
pub fn heap_by_key<T, K: Ord>(v: &mut [T], mut key: impl FnMut(&T) -> K) {
    let mut sift = |v: &mut [T], mut root: usize, end: usize| {
        loop {
            let mut child = 2 * root + 1;
            if child >= end {
                break;
            }
            if child + 1 < end && key(&v[child]) < key(&v[child + 1]) {
                child += 1;
            }
            if key(&v[root]) >= key(&v[child]) {
                break;
            }
            v.swap(root, child);
            root = child;
        }
    };
    let n = v.len();
    for i in (0..n / 2).rev() {
        sift(v, i, n);
    }
    for end in (1..n).rev() {
        v.swap(0, end);
        sift(v, 0, end);
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    /// A fixed pseudo-random sequence with many repeated keys.
    fn data(n: usize) -> alloc::vec::Vec<(u8, usize)> {
        let mut x: u32 = 0x1234_5678;
        (0..n)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                ((x % 7) as u8, i)
            })
            .collect()
    }

    #[test]
    fn insertion_matches_std_stable_sort() {
        for n in 0..40 {
            let mut a = data(n);
            let mut b = a.clone();
            insertion_by_key(&mut a, |e| e.0);
            b.sort_by_key(|e| e.0);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn heap_with_unique_key_matches_std_stable_sort() {
        for n in 0..200 {
            let mut a = data(n);
            let mut b = a.clone();
            heap_by_key(&mut a, |e| (core::cmp::Reverse(e.0), e.1));
            b.sort_by_key(|e| core::cmp::Reverse(e.0));
            assert_eq!(a, b);
        }
    }
}
