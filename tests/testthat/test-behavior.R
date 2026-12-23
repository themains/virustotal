# Behavior Tests

test_that("get_file_behavior_summary validates input correctly", {
  expect_error(get_file_behavior_summary(), "Assertion on 'hash' failed")
  expect_error(get_file_behavior_summary(NULL), "Assertion on 'hash' failed")
  expect_error(get_file_behavior_summary(123), "Assertion on 'hash' failed")
  expect_error(
    get_file_behavior_summary(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_file_behavior_mitre_trees validates input correctly", {
  expect_error(get_file_behavior_mitre_trees(), "Assertion on 'hash' failed")
  expect_error(
    get_file_behavior_mitre_trees(NULL),
    "Assertion on 'hash' failed"
  )
  expect_error(
    get_file_behavior_mitre_trees(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_file_behaviors validates input correctly", {
  expect_error(get_file_behaviors(), "Assertion on 'hash' failed")
  expect_error(get_file_behaviors(NULL), "Assertion on 'hash' failed")
  expect_error(
    get_file_behaviors(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_behavior_report validates input correctly", {
  expect_error(get_behavior_report(), "Assertion on 'sandbox_id' failed")
  expect_error(get_behavior_report(NULL), "Assertion on 'sandbox_id' failed")
  expect_error(
    get_behavior_report(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_behavior_html validates input correctly", {
  expect_error(get_behavior_html(), "Assertion on 'sandbox_id' failed")
  expect_error(get_behavior_html(NULL), "Assertion on 'sandbox_id' failed")
  expect_error(
    get_behavior_html(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_behavior_evtx validates input correctly", {
  expect_error(get_behavior_evtx(), "Assertion on 'sandbox_id' failed")
  expect_error(get_behavior_evtx(NULL), "Assertion on 'sandbox_id' failed")
  expect_error(
    get_behavior_evtx(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_behavior_pcap validates input correctly", {
  expect_error(get_behavior_pcap(), "Assertion on 'sandbox_id' failed")
  expect_error(get_behavior_pcap(NULL), "Assertion on 'sandbox_id' failed")
  expect_error(
    get_behavior_pcap(""),
    "All elements must have at least 1 characters"
  )
})

test_that("get_behavior_memdump validates input correctly", {
  expect_error(get_behavior_memdump(), "Assertion on 'sandbox_id' failed")
  expect_error(get_behavior_memdump(NULL), "Assertion on 'sandbox_id' failed")
  expect_error(
    get_behavior_memdump(""),
    "All elements must have at least 1 characters"
  )
})

test_that("the eight sandbox functions are exported with American spelling", {
  exports <- getNamespaceExports("virustotal")
  expected <- c(
    "get_file_behavior_summary", "get_file_behavior_mitre_trees", "get_file_behaviors",
    "get_behavior_report", "get_behavior_html", "get_behavior_evtx",
    "get_behavior_pcap", "get_behavior_memdump"
  )
  expect_setequal(grep("^get_(file_)?behav", exports, value = TRUE), expected)
})

test_that("sandbox IDs use escaped paths for reports and binary artifacts", {
  withr::local_envvar(c(VIRUSTOTAL_API_KEY = strrep("a", 64)))
  id <- paste0(strrep("a", 64), "_VirusTotal Jujubox")
  seen <- character()
  httr2::local_mocked_responses(function(req) {
    seen <<- c(seen, req$url)
    httr2::response(200, body = charToRaw('{"data":{"id":"fixture"}}'))
  })
  get_behavior_report(id)
  for (suffix in c("html", "evtx", "pcap", "memdump")) {
    do.call(paste0("get_behavior_", suffix), list(id))
  }
  base <- paste0("https://www.virustotal.com/api/v3/file_behaviours/",
                 strrep("a", 64), "_VirusTotal%20Jujubox")
  expect_equal(seen, c(base, paste0(base, "/", c("html", "evtx", "pcap", "memdump"))))
})

test_that("path encoding preserves IPv6 and escapes literal reserved characters", {
  expect_equal(vt_request("ip_addresses/2001:db8::1", key = "fake")$url,
               "https://www.virustotal.com/api/v3/ip_addresses/2001:db8::1")
  expect_equal(vt_request("file_behaviours/id_%?#\u00e9", key = "fake")$url,
               "https://www.virustotal.com/api/v3/file_behaviours/id_%25%3F%23%C3%A9")
})

test_that("binary artifacts preserve bytes in memory and on disk", {
  payload <- as.raw(c(0, 255, 10, 128))
  httr2::local_mocked_responses(function(req) httr2::response(200, body = payload))
  out <- withr::local_tempdir()
  for (suffix in c("evtx", "html", "memdump", "pcap")) {
    download <- get(paste0("get_behavior_", suffix))
    expect_identical(download("id", key = "fake"), payload)
    dest <- file.path(out, suffix)
    saved <- withVisible(download("id", dest, key = "fake"))
    expect_identical(saved$value, dest)
    expect_false(saved$visible)
    expect_identical(readBin(dest, "raw", 10), payload)
  }
})

test_that("invalid output paths fail before making a request", {
  calls <- 0L
  httr2::local_mocked_responses(function(req) {
    calls <<- calls + 1L
    httr2::response(200, body = as.raw(1))
  })
  for (dest in list("", NA_character_, c("a", "b"), 1)) {
    expect_error(get_behavior_evtx("id", dest, key = "fake"), "output_path")
    expect_error(download_file("id", dest, key = "fake"), "output_path")
  }
  expect_identical(calls, 0L)
})
