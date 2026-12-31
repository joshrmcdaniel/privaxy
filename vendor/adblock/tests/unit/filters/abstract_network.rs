use super::*;

thread_local! {
    pub(super) static QUERY_SCAN_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn literal_query_assignments_scan_the_path_once() {
    let work = |n| {
        let path = "a".repeat(28 * n);
        let assignments = "&$removeparam=id$".repeat(n);
        let rule = format!("/{path}?{assignments}xhr");
        QUERY_SCAN_BYTES.set(0);
        let parsed = AbstractNetworkFilter::parse(&rule, Default::default(), &mut None).unwrap();
        assert_eq!(&rule[parsed.pattern.end..], "$xhr");
        let bytes = QUERY_SCAN_BYTES.take();
        assert_eq!(bytes, path.len() + 2);
        bytes
    };
    let small = work(256);
    assert!(work(512) <= 2 * small);

    // A later '?' cannot turn an ampersand in the path into a query boundary.
    let line = "/path&$removeparam=id$removeparam=/^key=ab?/";
    assert_eq!(modifier_options_index(line).map(|(i, _)| i), line.find('$'));
}

#[test]
fn parse_pipe_delimited_domains_works() {
    let values = parse_pipe_delimited_domains("google.*|gstatic.com|~example.it").unwrap();
    assert_eq!(values.len(), 3);
    assert_eq!(values[0], (true, "google.*"));
    assert_eq!(values[1], (true, "gstatic.com"));
    assert_eq!(values[2], (false, "example.it"));
}

#[test]
fn parse_pipe_delimited_domains_strips_regex() {
    assert!(parse_pipe_delimited_domains("/^foo/").is_err());
    let values = parse_pipe_delimited_domains("/^foo/|bar.com").unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0], (true, "bar.com"));
}
