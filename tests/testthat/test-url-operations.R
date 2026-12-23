# URL Operations Tests

test_that("scan_url validates input correctly", {
  expect_error(scan_url(), "Assertion on 'url' failed")
  expect_error(scan_url(NULL), "Assertion on 'url' failed")
  expect_error(scan_url(123), "Assertion on 'url' failed")
  expect_error(
    scan_url(""),
    "All elements must have at least 1 characters"
  )
})

test_that("url_report validates input correctly", {
  expect_error(url_report(), "Assertion on 'url_id' failed")
  expect_error(url_report(NULL), "Assertion on 'url_id' failed")
  expect_error(url_report(123), "Assertion on 'url_id' failed")
  expect_error(
    url_report(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_url_comments validates input correctly", {
  expect_error(get_url_comments(), "Assertion on 'url_id' failed")
  expect_error(get_url_comments(NULL), "Assertion on 'url_id' failed")
  expect_error(get_url_comments(123), "Assertion on 'url_id' failed")
  expect_error(
    get_url_comments(""),
    "All elements must have at least 1 characters"
  )
})

test_that("post_url_comments validates input correctly", {
  expect_error(post_url_comments(), "Assertion on 'url_id' failed")
  expect_error(post_url_comments("validurl"), "Assertion on 'comment' failed")
  expect_error(
    post_url_comments("validurl", ""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_url_votes validates input correctly", {
  expect_error(get_url_votes(), "Assertion on 'url_id' failed")
  expect_error(get_url_votes(NULL), "Assertion on 'url_id' failed")
  expect_error(
    get_url_votes(""),
    "All elements must have at least 1 characters"
  )
})

test_that("post_url_votes validates input correctly", {
  expect_error(post_url_votes(), "Assertion on 'url_id' failed")
  expect_error(
    post_url_votes("validurl"),
    "Verdict must be either 'harmless' or 'malicious'"
  )
  expect_error(
    post_url_votes("validurl", "invalid"),
    "Verdict must be either 'harmless' or 'malicious'"
  )
})

test_that("get_url_relationships validates input correctly", {
  expect_error(get_url_relationships(), "Assertion on 'url_id' failed")
  expect_error(
    get_url_relationships("validurl"),
    "Assertion on 'relationship' failed"
  )
  expect_error(
    get_url_relationships("validurl", ""),
    "All elements must have at least 1 characters"
  )
})

test_that("rescan_url validates input correctly", {
  expect_error(rescan_url(), "Assertion on 'url_id' failed")
  expect_error(rescan_url(NULL), "Assertion on 'url_id' failed")
  expect_error(
    rescan_url(""),
    "All elements must have at least 1 characters"
  )
})

test_that("vt_url_id matches the documented identifier for a known URL", {
  # Fixed vocabulary from the v3 API docs: the identifier of
  # http://www.google.com is its unpadded URL-safe base64 encoding.
  expect_identical(
    vt_url_id("http://www.google.com"),
    "aHR0cDovL3d3dy5nb29nbGUuY29t"
  )
  expect_false(grepl("[=+/]", vt_url_id("https://example.org/a?b=c&d=e")))
})

test_that("url_report requests the identifier path and GET verb", {
  cap <- new_capture()
  use_capture(cap)

  url_report("http://www.google.com")
  expect_equal(cap$last()$verb, "GET")
  expect_equal(cap$last()$path, "urls/aHR0cDovL3d3dy5nb29nbGUuY29t")
})

test_that("URL identifiers are independent of the R string encoding", {
  url <- "https://example.com/\u00e9"
  latin1 <- iconv(url, "UTF-8", "latin1")
  expect_identical(vt_url_id(latin1), urlsafe_id(enc2utf8(url)))
})

test_that("blank URLs and identifiers never reach the request layer", {
  cap <- new_capture()
  use_capture(cap)

  blank <- " \t\r\n"
  expect_error(scan_url(blank), "must not be blank")
  expect_error(url_report(blank), "must not be blank")
  expect_error(rescan_url(blank), "must not be blank")
  expect_error(get_url_comments(blank), "must not be blank")
  expect_error(get_url_votes(blank), "must not be blank")
  expect_error(get_url_relationships(blank, "comments"), "must not be blank")
  expect_error(post_url_comments(blank, "example"), "must not be blank")
  expect_error(post_url_votes(blank, "harmless"), "must not be blank")
  expect_length(cap$calls, 0L)
})

test_that("URL validation preserves query text and existing identifiers", {
  cap <- new_capture()
  use_capture(cap)

  url <- "https://example.org/?note=data:info"
  scan_url(url)
  expect_identical(cap$last()$body$url, url)
  url_report("aB_c-D")
  expect_identical(cap$last()$path, "urls/aB_c-D")
  rescan_url(" aB_c-D ")
  expect_identical(cap$last()$path, "urls/aB_c-D/analyse")
})
