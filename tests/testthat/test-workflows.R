test_that("batches validate before lookup and preserve input order and failures", {
  paths <- character()
  local_mocked_bindings(vt_get = function(path, ...) {
    paths <<- c(paths, path)
    if (path == "domains/missing.org") stop(virustotal_error("Not found", 404))
    list(data = list(id = "example.org", attributes = list(
      last_analysis_stats = list(malicious = 0L)
    )))
  })
  expect_error(domain_report(c("example.org", "invalid..org")))
  expect_error(file_report(c(strrep("a", 64), "123")))
  expect_error(ip_report(c("8.8.8.8", "123")))
  expect_error(url_report(c("https://example.org", " ")))
  expect_length(paths, 0L)
  inputs <- c("example.org", "missing.org", "https://EXAMPLE.org/path")
  reports <- domain_report(inputs)
  expect_identical(paths, c("domains/example.org", "domains/missing.org"))
  expect_identical(names(reports), inputs)
  expect_s3_class(reports[[2]], "virustotal_error")
  summary <- get_detection_summary(reports)
  expect_identical(summary$input, inputs)
  expect_identical(summary$error, c(NA_character_, "Not found", NA_character_))
  expect_identical(summary$malicious, c(0L, NA_integer_, 0L))
  expect_true(all(is.na(summary$failure)))
  expect_equal(nrow(get_engine_results(reports)), 0L)
})

test_that("report caches isolate keys, refresh and never store failures", {
  skip_if_not_installed("cachem")
  cache <- cachem::cache_mem(max_age = 60, evict = "fifo")
  calls <- 0L
  local_mocked_bindings(vt_get = function(...) {
    calls <<- calls + 1L
    if (calls == 1L) stop(virustotal_error("Unavailable"))
    list(data = list(id = as.character(calls)))
  })
  lookup <- function(key = "one", refresh = FALSE) {
    domain_report("example.org", cache = cache, key = key, refresh = refresh)
  }
  expect_error(lookup(), "Unavailable")
  expect_equal(lookup()$data$id, "2")
  expect_equal(lookup()$data$id, "2")
  expect_equal(lookup("two")$data$id, "3")
  expect_equal(lookup(refresh = TRUE)$data$id, "4")
  expect_equal(lookup()$data$id, "4")
  expect_length(cache$keys(), 2L)
})

test_that("collection requests only remaining rows and preserves the cursor", {
  queries <- list()
  local_mocked_bindings(vt_get = function(path, query, ...) {
    queries[[length(queries) + 1L]] <<- query
    ids <- if (is.null(query$cursor)) c("a", "b") else "c"
    list(
      data = lapply(ids, function(id) {
        list(id = id, type = "comment", attributes = list(date = 10, text = id))
      }),
      meta = list(cursor = if (length(ids) == 2) "second" else "third")
    )
  })
  comments <- get_domain_comments("example.org", limit = 2, max_results = 3, simplify = TRUE)
  expect_equal(queries, list(list(limit = 2, cursor = NULL), list(limit = 1, cursor = "second")))
  expect_equal(comments$text, letters[1:3])
  expect_s3_class(comments$date, "POSIXct")
  expect_true(all(is.na(comments$positive)))
  expect_identical(attr(comments, "pages_read"), 2L)
  expect_identical(attr(comments, "next_cursor"), "third")
  raw <- get_domain_comments("example.org", limit = 2, max_results = 3)
  expect_length(raw$data, 3L)
  expect_identical(raw$meta$cursor, "third")
})

test_that("fractional counts fail before a page request even near a whole number", {
  calls <- 0L
  local_mocked_bindings(vt_get = function(...) {
    calls <<- calls + 1L
    list(data = list())
  })
  expect_error(get_comments(limit = 2 - 1e-9), "limit")
  expect_error(get_comments(max_results = 2 + 1e-9), "max_results")
  expect_identical(calls, 0L)
})

test_that("collection catches token cycles, even on resume", {
  calls <- 0L
  local_mocked_bindings(vt_get = function(...) {
    calls <<- calls + 1L
    list(data = list(list(id = "vote")), meta = list(cursor = if (calls == 1) "b" else "a"))
  })
  expect_error(get_domain_votes("example.org", max_results = -1))
  expect_error(get_domain_votes("example.org", cursor = "a", max_results = 5), "repeated cursor")
  expect_equal(calls, 2L)
})

test_that("empty collections retain columns and do not need more requests", {
  capture <- new_capture(list(data = list()))
  use_capture(capture)
  votes <- get_ip_votes("8.8.8.8", max_results = Inf, simplify = TRUE)
  expect_named(votes, c("id", "type", "date", "verdict", "value"))
  expect_equal(nrow(votes), 0L)
  expect_named(get_file_behaviors(strrep("a", 32), simplify = TRUE), c("id", "type", "attributes"))
  expect_named(get_domain_relationship("example.org", simplify = TRUE), c("id", "type"))
  expect_length(capture$calls, 3L)
})

test_that("polling handles pending results and times out without resubmitting", {
  now <- 0
  calls <- 0L
  local_mocked_bindings(
    quota_time = function() now,
    quota_sleep = function(seconds) now <<- now + seconds,
    vt_perform = function(http_request) {
      calls <<- calls + 1L
      status <- c("queued", "in-progress", "completed")[[calls]]
      body <- list(data = list(
        id = "analysis-id", attributes = list(status = status, stats = list(harmless = 1))
      ))
      httr2::response(200, body = charToRaw(jsonlite::toJSON(body, auto_unbox = TRUE)))
    }
  )
  scan <- list(data = list(id = "analysis-id"))
  result <- wait_for_analysis(scan, interval = 5, key = "test")
  expect_identical(result$data$id, "analysis-id")
  expect_equal(get_detection_summary(result)$harmless, 1)
  expect_equal(now, 10)
  calls <- 0L
  error <- expect_error(
    wait_for_analysis("analysis-id", timeout = 3, interval = 5, key = "test"),
    class = "virustotal_analysis_timeout"
  )
  expect_identical(error$analysis_id, "analysis-id")
  expect_equal(calls, 1L)
})

test_that("two asynchronous polls share the same rolling quota", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  app <- webfakes::new_app()
  app$get("/api/v3/analyses/first", function(req, res) {
    res$send_json(list(data = list(id = "first", attributes = list(status = "completed"))),
                  auto_unbox = TRUE)
  })
  server <- webfakes::new_app_process(app)
  withr::defer(server$stop())
  local_mocked_bindings(vt_base_url = server$url("/api/v3"))
  withr::local_options(virustotal.throttle = TRUE, virustotal.requests_per_minute = 1)
  init_rate_limit()
  withr::defer(init_rate_limit())
  results <- new.env()
  later::with_temp_loop({
    first <- wait_for_analysis("first", async = TRUE, key = "test", timeout = 5)
    second <- wait_for_analysis("second", async = TRUE, key = "test", timeout = 5)
    expect_true(promises::is.promise(first))
    promises::then(first, function(value) results$first <- value)
    promises::catch(second, function(error) results$second <- error)
    deadline <- Sys.time() + 7
    while (length(results) < 2 && Sys.time() < deadline) later::run_now(0.1)
  })
  expect_identical(results$first$data$id, "first")
  expect_s3_class(results$second, "virustotal_analysis_timeout")
  expect_equal(get_quota_usage()$session_requests, 1L)
})

test_that("background polling waits through queued and in-progress responses", {
  skip_if_not_installed("promises")
  skip_if_not_installed("later")
  attempts <- 0L
  local_mocked_bindings(poll_async = function(request) {
    attempts <<- attempts + 1L
    status <- c("queued", "in-progress", "completed")[[attempts]]
    promises::promise_resolve(list(data = list(attributes = list(status = status))))
  })
  later::with_temp_loop({
    result <- new.env()
    pending <- wait_for_analysis("saved-id", key = "test", interval = 0.01, async = TRUE)
    expect_identical(attempts, 0L)
    promises::then(pending, function(value) result$value <- value)
    deadline <- Sys.time() + 3
    while (!length(result) && Sys.time() < deadline) later::run_now(0.05)
    expect_identical(result$value$data$attributes$status, "completed")
    expect_identical(attempts, 3L)
  })
})

test_that("all public collections support both simplification and resumable reads", {
  endpoints <- c(
    "get_domain_comments", "get_domain_votes", "get_domain_relationship",
    "get_file_comments", "get_file_votes", "get_file_relationships", "get_file_behaviors",
    "get_ip_comments", "get_ip_votes", "get_url_comments", "get_url_votes", "get_url_relationships"
  )
  for (name in endpoints) {
    endpoint <- getExportedValue("virustotal", name)
    expect_true(all(c("cursor", "max_results", "simplify") %in% names(formals(endpoint))))
  }
})

test_that("a single relationship descriptor counts as one row and stays intact in raw results", {
  descriptor <- list(type = "domain", id = "example.org", links = list(self = "x"))
  capture <- new_capture(list(data = descriptor))
  use_capture(capture)
  rows <- get_url_relationships("id", "network_location", simplify = TRUE)
  expect_equal(nrow(rows), 1L)
  expect_identical(rows$id, descriptor$id)
  expect_identical(rows$type, descriptor$type)
  raw <- get_url_relationships("id", "network_location", max_results = 1)
  expect_identical(raw$data, descriptor)
  expect_length(capture$calls, 2L)
})
