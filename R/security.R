#' Security Utilities for VirusTotal Package
#'
#' @description
#' Security functions for input sanitization and validation to prevent
#' common security issues when working with potentially malicious inputs.
#'
#' @name security-utilities
#' @keywords internal
#' @family security
NULL

#' Sanitize domain input
#'
#' Validates and sanitizes domain names to prevent injection attacks
#' while allowing legitimate domain analysis.
#'
#' @param domain Character string representing a domain name
#' @return Sanitized domain or throws error if invalid
#' @keywords internal
#' @family security
sanitize_domain <- function(domain) {
  assert_character(domain, len = 1, any.missing = FALSE, min.chars = 1)

  input <- trimws(domain)
  if (grepl("^(https?|ftp)://[^/?#]", input, ignore.case = TRUE)) {
    host <- tryCatch(url_parse(input)$hostname, error = function(e) "")
  } else {
    host <- sub("[/?#].*$", "", input)
  }
  host <- sub("\\.$", "", tolower(host))
  label <- "[[:alnum:]]([[:alnum:]-]*[[:alnum:]])?"
  if (!grepl(paste0("^", label, "(\\.", label, ")*$"), host)) {
    stop(virustotal_validation_error("Invalid domain format", "domain", domain))
  }
  host
}

#' Sanitize IP address input
#'
#' Validates IPv4 and IPv6 addresses using checkstring.
#' Private and reserved addresses are allowed.
#'
#' @param ip Character string representing an IP address
#' @return Sanitized IP address or throws error if invalid
#' @keywords internal
#' @family security
sanitize_ip <- function(ip) {
  assert_character(ip, len = 1, any.missing = FALSE, min.chars = 1)

  # Remove whitespace
  ip <- trimws(ip)

  if (!checkstring::is_ipv4(ip) && !checkstring::is_ipv6(ip)) {
    stop(virustotal_validation_error(
      message = "Invalid IP address format",
      parameter = "ip",
      value = ip
    ))
  }

  # Allow private/reserved IPs for enterprise environments

  ip
}

#' Check if API key is properly configured
#'
#' Verifies that the API key is set and appears to be valid format.
#'
#' @return Logical indicating if API key is configured
#' @keywords internal
#' @export
#' @family security
is_api_key_configured <- function() {
  has_vt_key() && valid_vt_key(vt_key())
}

valid_vt_key <- function(key) {
  grepl("^[a-zA-Z0-9]{32,}$", key)
}
