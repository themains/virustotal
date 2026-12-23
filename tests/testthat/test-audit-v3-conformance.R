# Offline tests for defects found by auditing the package against the
# VirusTotal API v3 reference. Nothing here touches the network.
# new_capture()/use_capture()/urlsafe_id() live in helper-capture.R.

test_that("URL identifiers use the URL-safe base64 alphabet", {
  # A standard-alphabet '/' inside the identifier becomes a path separator and
  # the request addresses an endpoint that does not exist.
  cap <- new_capture()
  use_capture(cap)
  urls <- c(
    "http://www.google.com",
    "https://shop.example.org/cart?sku=99&ref=abc",
    "https://en.wikipedia.org/wiki/Malware",
    "https://stackoverflow.com/questions/1732348/regex-match-open-tags"
  )
  for (u in urls) {
    url_report(u)
    expect_equal(sub("^urls/", "", cap$last()$path), urlsafe_id(u), info = u)
  }
  for (fn in c("get_url_comments", "get_url_votes")) {
    do.call(fn, list("https://shop.example.org/cart?sku=99&ref=abc"))
    expect_equal(sub("^urls/([^/]+)/.*$", "\\1", cap$last()$path),
      urlsafe_id("https://shop.example.org/cart?sku=99&ref=abc"),
      info = fn
    )
  }
})

test_that("no assembled path contains a stray slash in its identifier", {
  cap <- new_capture()
  use_capture(cap)
  url_report("https://shop.example.org/cart?sku=99&ref=abc")
  expect_equal(length(strsplit(cap$last()$path, "/", fixed = TRUE)[[1]]), 2)
})

test_that("rescan endpoints use the v3 /analyse verb", {
  # /rescan is the v2 path. rescan_file() already used /analyze.
  cap <- new_capture()
  use_capture(cap)
  rescan_domain("google.com")
  expect_equal(cap$last()$path, "domains/google.com/analyse")
  rescan_ip("8.8.8.8")
  expect_equal(cap$last()$path, "ip_addresses/8.8.8.8/analyse")
  rescan_file("99017f6eebbac24f351415dd410d522d")
  expect_equal(cap$last()$path, "files/99017f6eebbac24f351415dd410d522d/analyse")
})

test_that("rescan_url base64-encodes the identifier like its siblings", {
  cap <- new_capture()
  use_capture(cap)
  u <- "http://www.google.com"
  rescan_url(u)
  expect_equal(cap$last()$path, paste0("urls/", urlsafe_id(u), "/analyse"))
})

test_that("get_domain_votes strips an https:// scheme like its siblings", {
  cap <- new_capture()
  use_capture(cap)
  for (fn in c("get_domain_info", "get_domain_comments", "get_domain_votes")) {
    do.call(fn, list("https://www.google.com"))
    expect_false(grepl("//", sub("^[^/]*/", "", cap$last()$path)), info = fn)
    expect_true(startsWith(cap$last()$path, "domains/www.google.com"), info = fn)
  }
})

test_that("scan_file uploads as multipart/form-data", {
  # POST /files requires multipart with a binary part named 'file'. A JSON
  # encoder has no method for an httr form_file, so this failed before any I/O.
  cap <- new_capture()
  use_capture(cap)
  f <- tempfile()
  on.exit(unlink(f), add = TRUE)
  writeBin(as.raw(c(0x4d, 0x5a, 0x90, 0x00)), f)
  expect_no_error(scan_file(f))
  expect_equal(cap$last()$path, "files")
  expect_equal(cap$last()$dots$encode, "multipart")
})

test_that("scan_url posts a form-encoded url field", {
  # POST /urls declares only application/x-www-form-urlencoded.
  cap <- new_capture()
  use_capture(cap)
  scan_url("http://www.google.com")
  expect_equal(cap$last()$path, "urls")
  expect_equal(cap$last()$body$url, "http://www.google.com")
  expect_equal(cap$last()$dots$encode, "form")
})

test_that("comment and vote bodies are still JSON-encoded", {
  # Only the two scan endpoints change encoding; the rest stay JSON.
  cap <- new_capture()
  use_capture(cap)
  post_url_comments("http://www.google.com", "nice")
  encode <- cap$last()$dots$encode
  expect_true(is.null(encode) || identical(encode, "json"))
  expect_equal(cap$last()$body$data$type, "comment")
})

test_that("print and summary methods are registered for dispatch", {
  # Without S3method() entries in NAMESPACE these never run for a user, even
  # though the man pages document them.
  for (m in c(
    "print.virustotal_response", "print.virustotal_file_report",
    "print.virustotal_domain_report", "print.virustotal_error",
    "summary.virustotal_response"
  )) {
    parts <- strsplit(m, ".", fixed = TRUE)[[1]]
    expect_true(
      !is.null(utils::getS3method(parts[1], paste(parts[-1], collapse = "."),
        optional = TRUE
      )),
      info = m
    )
  }
})

test_that("print dispatches for a caller outside the package namespace", {
  # The existing suite passes because test code is evaluated in an environment
  # whose parent is the namespace, where dispatch finds the function anyway.
  # A real user's environment does not have that parent.
  user_env <- new.env(parent = globalenv())
  user_env$e <- virustotal_error("Test error", status_code = 404)
  out <- evalq(capture.output(print(e)), user_env)
  expect_true(any(grepl("VirusTotal API Error: Test error", out, fixed = TRUE)))
})

test_that("retry_after falls back to 60 when the header is absent", {
  # as.numeric(NULL) is numeric(0), not NULL, so a %||% fallback never fired
  # and a zero-length value propagated into the condition object.
  check <- get("virustotal_check", envir = asNamespace("virustotal"))
  e <- tryCatch(check(httr2::response(429)), error = function(e) e)
  expect_equal(e$retry_after, 60)
  e <- tryCatch(
    check(httr2::response(429, headers = list("retry-after" = "37"))),
    error = function(e) e
  )
  expect_equal(e$retry_after, 37)
})

test_that("URL operations accept mixed-case schemes and preserve the original URL bytes", {
  cap <- new_capture()
  use_capture(cap)
  url <- "HtTpS://www.example.com/Case"
  url_report(url)
  rescan_url(url)
  get_url_votes(url)
  post_url_votes(url, "harmless")
  get_url_comments(url)
  post_url_comments(url, "test")
  get_url_relationships(url, "graphs")
  paths <- vapply(cap$calls, `[[`, character(1), "path")
  expect_equal(paths, paste0("urls/", urlsafe_id(url), c(
    "", "/analyse", "/votes", "/votes", "/comments", "/comments", "/relationships/graphs"
  )))
})

test_that("relationship queries accept names added by the service", {
  cap <- new_capture()
  use_capture(cap)
  hash <- strrep("a", 64)
  get_file_relationships(hash, "graphs")
  expect_identical(cap$last()$path, paste0("files/", hash, "/relationships/graphs"))
  get_url_relationships("id", "related_comments")
  expect_identical(cap$last()$path, "urls/id/relationships/related_comments")
})

test_that("domain and IP votes reject unsupported verdicts before sending", {
  cap <- new_capture()
  use_capture(cap)
  expect_error(post_domain_votes("example.com", "unknown"), class = "virustotal_validation_error")
  expect_error(post_ip_votes("8.8.8.8", "unknown"), class = "virustotal_validation_error")
  expect_length(cap$calls, 0L)
})

test_that("single-object lookups warn on pagination options and omit them from the URL", {
  withr::local_envvar(c(VIRUSTOTAL_API_KEY = strrep("a", 64)))
  urls <- character()
  httr2::local_mocked_responses(function(req) {
    urls <<- c(urls, req$url)
    httr2::response(200, body = charToRaw('{"data":{}}'))
  })
  expect_warning(get_domain_info("example.com", 10, "next"), "Ignoring argument")
  expect_warning(get_ip_info("8.8.8.8", cursor = "next"), "Ignoring argument")
  expect_equal(urls, paste0(vt_base_url, c("/domains/example.com", "/ip_addresses/8.8.8.8")))
})
