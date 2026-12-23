#' Utility Functions for VirusTotal Package
#'
#' @description
#' Helper functions and utilities for the VirusTotal package.
#'
#' @name utilities
#' @keywords internal
#' @family utilities
NULL

assert_url_input <- function(input) {
  argument_name <- deparse(substitute(input))
  assert_character(input, len = 1, any.missing = FALSE, min.chars = 1, .var.name = argument_name)
  if (!nzchar(trimws(input, whitespace = "[\\h\\v]"))) {
    stop(virustotal_validation_error(
      message = paste(argument_name, "must not be blank"),
      parameter = argument_name,
      value = input
    ))
  }
  invisible(input)
}

#' Check if running in a safe environment
#'
#' Verifies that the package is running in an appropriate environment
#' for security analysis work.
#'
#' @return Logical indicating if environment is considered safe
#' @keywords internal
#' @family utilities
is_safe_environment <- function() {
  # CI environments are where file-handling caution matters most; being
  # non-interactive alone is not worth a warning (it fires in every
  # R CMD check run).
  ci_vars <- c("CI", "GITHUB_ACTIONS", "TRAVIS", "APPVEYOR", "GITLAB_CI")
  !any(Sys.getenv(ci_vars) != "")
}

#' Get package version information
#'
#' @return Character string with package version
#' @export
#' @family utilities
virustotal_version <- function() {
  desc <- packageDescription("virustotal")
  paste0("virustotal ", desc$Version)
}

#' Print package information and configuration status
#'
#' @return Invisible NULL
#' @export
#' @family utilities
virustotal_info <- function() {
  cat("VirusTotal R Package Information\n")
  cat("================================\n\n")

  # Version info
  cat("Version:", packageDescription("virustotal")$Version, "\n")
  cat("R Version:", R.version.string, "\n\n")

  # API key status
  cat("API Key Status: ")
  if (is_api_key_configured()) {
    cat("\u2713 Configured\n")
  } else {
    cat("\u2717 Not configured (use set_key())\n")
  }

  # Rate limiting status
  rate_status <- get_rate_limit_status()
  cat("Rate Limit Status:\n")
  cat(sprintf(
    "  Requests used: %d/%d\n",
    rate_status$requests_used, rate_status$max_requests
  ))
  cat(sprintf("  Requests remaining: %d\n", rate_status$requests_remaining))

  cat(sprintf("  Requests today (UTC): %d\n", rate_status$daily_used))

  # Environment info
  cat("\nEnvironment: ")
  if (is_safe_environment()) {
    cat("\u2713 Safe\n")
  } else {
    cat("\u26A0 CI/Non-interactive\n")
  }

  cat("\nFor help, see: ?virustotal or <https://docs.virustotal.com/reference>\n")

  invisible(NULL)
}

validate_hash <- function(hash) {
  if (!is_hex(hash) || !nchar(hash) %in% c(32L, 40L, 64L)) {
    stop(virustotal_validation_error(
      message = "Expected an MD5, SHA-1, or SHA-256 hash.",
      parameter = "hash",
      value = hash
    ))
  }

  invisible(hash)
}

validate_relationship <- function(relationship) {
  assert_character(relationship, len = 1, any.missing = FALSE, min.chars = 1)
  if (!grepl("^[a-z][a-z0-9_]*$", relationship)) {
    stop(virustotal_validation_error("Invalid relationship type", "relationship", relationship))
  }
}

validate_verdict <- function(verdict) {
  if (!test_string(verdict) || !verdict %in% c("harmless", "malicious")) {
    stop(virustotal_validation_error(
      message = "Verdict must be either 'harmless' or 'malicious'",
      parameter = "verdict",
      value = verdict
    ))
  }
  invisible(verdict)
}

page_query <- function(limit, cursor) {
  assert_count(limit, positive = TRUE, null.ok = TRUE, tol = 0)
  assert_string(cursor, min.chars = 1, null.ok = TRUE)
  list(limit = limit, cursor = cursor)
}
