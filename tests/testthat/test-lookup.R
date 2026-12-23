test_that("lookups use the documented resource names and reject path fragments", {
  capture <- new_capture()
  use_capture(capture)
  for (lookup in list(get_operation, get_comment, get_submission)) {
    for (id in c("", "../x", "..", "a?b", "a%2fb")) expect_error(lookup(id))
  }
  expect_length(capture$calls, 0L)
  get_submission("s-1")
  get_operation("o-1")
  get_comment("c-1")
  get_threat_categories()
  expect_identical(vapply(capture$calls, "[[", "", "path"), c(
    "submission/s-1", "operations/o-1", "comments/c-1", "popular_threat_categories"
  ))
})

test_that("comment filters survive page changes", {
  queries <- list()
  local_mocked_bindings(vt_get = function(path, query, ...) {
    expect_identical(path, "comments")
    queries[[length(queries) + 1L]] <<- query
    list(data = list(list(id = "example")), meta = list(cursor = "second"))
  })
  get_comments("tag:malware", limit = 1, max_results = 2)
  expect_identical(queries[[1]]$filter, "tag:malware")
  expect_identical(queries[[2]]$filter, "tag:malware")
  expect_identical(queries[[2]]$cursor, "second")
})

test_that("missing detection counts do not print as zero", {
  data <- list(data = list(attributes = list(last_analysis_stats = list(harmless = 0L))))
  for (constructor in list(virustotal_file_report, virustotal_domain_report)) {
    output <- capture.output(print(constructor(data)))
    expect_true("  Malicious: NA" %in% output)
    expect_true("  Harmless: 0" %in% output)
  }
})

test_that("the coverage table names exported operations", {
  path <- system.file("api_coverage.csv", package = "virustotal")
  coverage <- utils::read.csv(path)
  functions <- unlist(strsplit(coverage$r_functions, "; ", fixed = TRUE))
  expect_false(anyDuplicated(coverage$reference) > 0L)
  expect_true(all(functions %in% getNamespaceExports("virustotal")))
  expect_true(all(nzchar(coverage$family) & nzchar(coverage$operation)))
})
