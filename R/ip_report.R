#' Get IP Address Report
#'
#' Retrieves comprehensive analysis report for an IP address, including
#' geolocation, ASN information, DNS resolutions, and detected URLs.
#'
#' @param ip a valid IPv4 or IPv6 address. Required.
#' @param key API key for this request. Defaults to the configured key.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return For multiple inputs, a named list in input order. For one input,
#'   list containing IP analysis results including geolocation,
#' ASN information, DNS resolutions, detected URLs, and threat intelligence
#'
#' @inheritParams report_options
#' @details Supply a vector for a batch. See [report_options] for caching
#'   and batch error handling.
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' ip_report(ip = "8.8.8.8")
#' ip_report(ip = "2001:4860:4860::8888")
#' }
ip_report <- function(ip = NULL, ..., key = vt_key(), cache = NULL, refresh = FALSE) {
  assert_character(ip, min.len = 1, any.missing = FALSE, min.chars = 1)
  fetch_reports(
    ip, "ip_addresses", sanitize_ip, virustotal_ip_report,
    key, cache, refresh, ...
  )
}
