#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    #[ignore] // won't match hard-coded values when using a different hash function
    fn fast_hash_matches_ts() {
        assert_eq!(fast_hash("hello world"), 4173747013); // cross-checked with the TS implementation
        assert_eq!(fast_hash("ello worl"), 2759317833); // cross-checked with the TS implementation
        assert_eq!(fast_hash(&"hello world"[1..10]), fast_hash("ello worl"));
        assert_eq!(fast_hash(&"hello world"[1..5]), fast_hash("ello"));
    }

    fn t(tokens: &[&str]) -> Vec<Hash> {
        tokens.iter().map(|t| fast_hash(t)).collect()
    }

    #[test]
    fn tokenize_filter_works() {
        assert_eq!(
            tokenize_filter("", false, false).as_slice(),
            t(&[]).as_slice()
        );
        assert_eq!(
            tokenize_filter("", true, false).as_slice(),
            t(&[]).as_slice()
        );
        assert_eq!(
            tokenize_filter("", false, true).as_slice(),
            t(&[]).as_slice()
        );
        assert_eq!(
            tokenize_filter("", true, true).as_slice(),
            t(&[]).as_slice()
        );
        assert_eq!(
            tokenize_filter("", false, false).as_slice(),
            t(&[]).as_slice()
        );

        assert_eq!(
            tokenize_filter("foo/bar baz", false, false).as_slice(),
            t(&["foo", "bar", "baz"]).as_slice()
        );
        assert_eq!(
            tokenize_filter("foo/bar baz", true, false).as_slice(),
            t(&["bar", "baz"]).as_slice()
        );
        assert_eq!(
            tokenize_filter("foo/bar baz", true, true).as_slice(),
            t(&["bar"]).as_slice()
        );
        assert_eq!(
            tokenize_filter("foo/bar baz", false, true).as_slice(),
            t(&["foo", "bar"]).as_slice()
        );
        assert_eq!(
            tokenize_filter("foo////bar baz", false, true).as_slice(),
            t(&["foo", "bar"]).as_slice()
        );
    }

    #[test]
    fn bin_lookup_works() {
        assert!(!bin_lookup(&[][..], 42));
        assert!(bin_lookup(&[42][..], 42));
        let sorted: &[u32] = &[1, 2, 3, 4, 42];
        assert!(bin_lookup(sorted, 42));
        assert!(bin_lookup(sorted, 1));
        assert!(bin_lookup(sorted, 3));
        assert!(!bin_lookup(sorted, 43));
        assert!(!bin_lookup(sorted, 0));
        assert!(!bin_lookup(sorted, 5));
    }

    #[test]
    fn serialized_index_respects_numeric_order() {
        use crate::flatbuffers::unsafe_tools::fb_vector_to_index;
        use flatbuffers::{FlatBufferBuilder, Vector, root};

        // Reinterpreting little-endian bytes on a big-endian host reverses
        // the order of several adjacent values in this index.
        let keys = [1u32, 255, 256, 65_536, 0x1234_5678];
        let mut builder = FlatBufferBuilder::new();
        let offset = builder.create_vector(&keys);
        builder.finish(offset, None);
        let vector = root::<Vector<u32>>(builder.finished_data()).unwrap();
        for key in [0, 1, 254, 255, 256, 257, 65_536, 0x1234_5678, 0x7856_3412] {
            let expected = keys.contains(&key);
            assert_eq!(bin_lookup(vector, key), expected);
            assert_eq!(bin_lookup(fb_vector_to_index(vector), key), expected);
        }
    }
}
