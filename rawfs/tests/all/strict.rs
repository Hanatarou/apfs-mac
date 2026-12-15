//! A missing fixture normally skips its test. With `RAWFS_REQUIRE_FIXTURES=1`
//! (set it in CI and before a release) it fails the test instead, so a test
//! that checks nothing can no longer pass.

pub fn missing(what: &str) {
    if std::env::var_os("RAWFS_REQUIRE_FIXTURES").is_some_and(|v| v != "0") {
        panic!("required fixture missing: {what} (RAWFS_REQUIRE_FIXTURES is set)");
    }
}
