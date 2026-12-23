#' Utility Functions for VirusTotal Package
#'
#' @description
#' Helper functions and utilities for the VirusTotal package.
#'
#' @name utilities
#' @keywords internal
#' @family utilities
NULL

#' Simple input validation
#'
#' Basic input validation and sanitization for VirusTotal API calls.
#' Replaces over-engineered security functions with simpler checks.
#'
#' @param input Character string to validate
#' @return Cleaned input string
#' @keywords internal
validate_input <- function(input) {
  # Use checkmate for consistent validation
  tryCatch(
    {
      assert_character(input, len = 1, any.missing = FALSE, min.chars = 1)
    },
    error = function(e) {
      stop(virustotal_validation_error(
        message = "Input must be a single non-empty character string",
        parameter = "input",
        value = input
      ))
    }
  )

  # Basic cleanup - remove leading/trailing whitespace
  input <- trimws(input)

  input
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

validate_relationship <- function(relationship) {
  assert_character(relationship, len = 1, any.missing = FALSE, min.chars = 1)
  if (!grepl("^[a-z][a-z0-9_]*$", relationship)) {
    stop(virustotal_validation_error("Invalid relationship type", "relationship", relationship))
  }
}

validate_verdict <- function(verdict, parameter = "verdict") {
  if (!checkmate::test_string(verdict) || !verdict %in% c("harmless", "malicious")) {
    stop(virustotal_validation_error(
      message = "Verdict must be either 'harmless' or 'malicious'",
      parameter = parameter,
      value = verdict
    ))
  }
  invisible(verdict)
}
