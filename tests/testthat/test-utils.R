test_that("virustotal_info prints without error", {
  expect_output(virustotal_info(), "VirusTotal R Package Information")
})
