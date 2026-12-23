#' Get Domain Report
#'
#' Retrieves comprehensive analysis report for a given domain, including
#' WHOIS information, DNS resolutions, detected URLs, and threat intelligence
#' data.
#'
#' @param domain Hostname or HTTP(S) URL. The full hostname, including any subdomain,
#'   identifies the VirusTotal domain object.
#' @param key API key for this request. Defaults to the configured key.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}
#'
#' @return For multiple inputs, a named list in input order. For one input,
#'   A \code{virustotal_domain_report} object containing domain analysis
#'   results including WHOIS data, DNS resolutions, detected URLs, categories,
#'   and threat intelligence
#'
#' @inheritParams report_options
#' @details Supply a vector for a batch. See [report_options] for caching
#'   and batch error handling.
#' @export
#' @family domain operations
#'
#' @references \url{https://docs.virustotal.com/reference/domains}
#'
#' @seealso \code{\link{set_key}} for setting the API key
#'
#' @examples \dontrun{
#' # Set API key first
#' set_key('your_api_key_here')
#'
#' # Get domain reports
#' report1 <- domain_report("google.com")
#' report2 <- domain_report("https://www.example.com/path")
#'
#' print(report1)
#' summary(report1)
#' }
domain_report <- function(domain = NULL, ..., key = vt_key(), cache = NULL, refresh = FALSE) {
  if (!is.character(domain) || !length(domain) || anyNA(domain) || any(!nzchar(domain))) {
    stop(virustotal_validation_error("Expected nonempty domain names.", "domain", domain))
  }
  fetch_reports(
    domain, "domains", sanitize_domain, virustotal_domain_report,
    key, cache, refresh, ...
  )
}
