test_that("reports accept a per-call key without an environment key", {
  withr::local_envvar(c(VIRUSTOTAL_API_KEY = NA, VirustotalToken = NA))
  seen <- character()
  httr2::local_mocked_responses(function(req) {
    headers <- httr2::req_get_headers(req, redacted = "reveal")
    seen <<- c(seen, headers[["x-apikey"]])
    httr2::response(200, body = charToRaw('{"data":{"id":"fixture"}}'))
  })
  domain_report("example.org", key = "domain")
  file_report(strrep("a", 64), key = "file")
  ip_report("192.0.2.1", key = "ip")
  expect_identical(seen, c("domain", "file", "ip"))
  expect_false(has_vt_key())
})

test_that("pagination validates before sending a request", {
  cap <- new_capture()
  use_capture(cap)
  for (n in list(0, -1, 1.5, NA_integer_, Inf, "2", c(1, 2))) {
    expect_error(get_url_comments("id", limit = n), "limit")
  }
  for (token in list("", NA_character_, 1, c("a", "b"))) {
    expect_error(get_domain_votes("example.org", cursor = token), "cursor")
  }
  expect_length(cap$calls, 0L)
  get_file_comments(strrep("a", 40), limit = 2, cursor = "next")
  expect_equal(cap$last()$query, list(limit = 2, cursor = "next"))
})

test_that("all vote endpoints use the same named verdict", {
  cap <- new_capture()
  use_capture(cap)
  post_ip_votes("192.0.2.1", verdict = "harmless")
  post_domain_votes("example.org", verdict = "harmless")
  post_url_votes("id", verdict = "harmless")
  post_file_votes(strrep("a", 40), verdict = "harmless")
  expect_length(cap$calls, 4)
  for (call in cap$calls) {
    expect_identical(call$body$data$attributes$verdict, "harmless")
  }
})

test_that("the fifth request waits until the oldest request expires", {
  withr::local_options(virustotal.throttle = TRUE)
  init_rate_limit()
  withr::defer(init_rate_limit())
  now <- 100
  local_mocked_bindings(
    quota_time = function() now,
    quota_sleep = function(seconds) now <<- now + seconds
  )
  httr2::local_mocked_responses(function(req) {
    httr2::response(200, body = charToRaw('{"data":{}}'))
  })
  for (i in 1:4) vt_get("domains/example.org", key = "fake")
  expect_equal(now, 100)
  now <- 115
  vt_get("domains/example.org", key = "fake")
  expect_equal(now, 160)
  expect_equal(get_rate_limit_status()$requests_remaining, 3)
})

test_that("daily allowance resets at midnight UTC independently of the minute", {
  withr::local_options(virustotal.throttle = TRUE)
  init_rate_limit()
  withr::defer(init_rate_limit())
  now <- 86399
  httr2::local_mocked_responses(function(req) stop("unexpected HTTP request"))
  local_mocked_bindings(quota_time = function() now)
  for (i in 1:500) record_request()
  status <- get_rate_limit_status()
  expect_equal(status$requests_remaining, 0)
  expect_equal(status$daily_remaining, Inf)
  withr::local_options(virustotal.requests_per_day = 500)
  expect_equal(get_rate_limit_status()$daily_remaining, 0)
  expect_error(vt_get("domains/example.org", key = "fake"), class = "virustotal_rate_limit_error")
  now <- 86400
  expect_equal(get_rate_limit_status()$daily_remaining, 500)
  expect_equal(get_rate_limit_status()$requests_remaining, 0)
})

test_that("a retry after the fourth response waits for a slot", {
  init_rate_limit()
  withr::defer(init_rate_limit())
  withr::local_options(virustotal.throttle = TRUE, virustotal.max_tries = 2)
  .virustotal_state$requests <- c(55, 80, 90)
  local_mocked_bindings(
    quota_time = function() 100,
    req_perform = function(req) {
      busy <- httr2::response(503, headers = list("retry-after" = "1"))
      expect_true(req$policies$retry_is_transient(busy))
      expect_equal(req$policies$retry_after(busy), 15)
      httr2::response(200, body = charToRaw('{"data":{}}'))
    }
  )
  vt_get("domains/example.org", key = "fake")
})

test_that("numeric positions cannot select an upload encoding", {
  httr2::local_mocked_responses(function(req) stop("unexpected request"))
  for (encoding in list(1L, 3, NA_character_, "unknown", c("form", "json"))) {
    expect_error(
      vt_post("urls", body = list(url = "https://example.org"), key = "fake", encode = encoding),
      class = "virustotal_validation_error"
    )
  }
})
