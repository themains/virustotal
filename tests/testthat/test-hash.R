test_that("every file endpoint rejects malformed hashes before requesting data", {
  capture <- new_capture()
  use_capture(capture)
  local_mocked_bindings(vt_get_raw = capture$get, .package = "virustotal")

  endpoints <- list(
    download_file = list(),
    file_report = list(),
    get_file_behavior_mitre_trees = list(),
    get_file_behavior_summary = list(),
    get_file_behaviors = list(),
    get_file_comments = list(),
    get_file_download_url = list(),
    get_file_relationships = list(relationship = "graphs"),
    get_file_votes = list(),
    post_file_comments = list(comment = "example"),
    post_file_votes = list(verdict = "harmless"),
    rescan_file = list()
  )
  for (endpoint in names(endpoints)) {
    arguments <- endpoints[[endpoint]]
    expect_error(do.call(endpoint, arguments), class = "virustotal_validation_error")
    arguments$hash <- strrep("a", 33)
    error <- expect_error(do.call(endpoint, arguments), class = "virustotal_validation_error")
    expect_identical(error$parameter, "hash")
    expect_identical(error$value, arguments$hash)
  }
  expect_length(capture$calls, 0L)
})

test_that("file hashes require one hexadecimal string of a supported length", {
  invalid <- list(
    NULL, NA_character_, "", 123, character(), rep(strrep("a", 32), 2),
    paste0(strrep("f", 31), "g"), paste0("0x", strrep("a", 30))
  )
  for (hash in invalid) {
    expect_error(validate_hash(hash), class = "virustotal_validation_error")
  }
  for (size in c(32L, 40L, 64L)) {
    hash <- strrep("aB09", size / 4L)
    expect_identical(withVisible(validate_hash(hash)), list(value = hash, visible = FALSE))
    expect_error(validate_hash(substr(hash, 2, size)), class = "virustotal_validation_error")
    expect_error(validate_hash(paste0(hash, "0")), class = "virustotal_validation_error")
  }
})
