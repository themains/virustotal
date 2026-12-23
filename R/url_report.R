#' Get URL Report
#'
#' Retrieve a scan report for a given URL or URL ID from VirusTotal.
#'
#' @param url_id URL or URL ID from VirusTotal. String. Required.
#' @param key API key for this request.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return For multiple inputs, a named list in input order. For one input,
#'   list containing URL analysis results including scan details,
#' detection information, and metadata
#'
#' @inheritParams report_options
#' @details Supply a vector for a batch. See [report_options] for caching
#'   and batch error handling.
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{scan_url}} for submitting URLs
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' # Get report using URL
#' url_report("http://www.google.com")
#'
#' # Get report using URL ID (base64 encoded URL without padding)
#' url_report("aHR0cDovL3d3dy5nb29nbGUuY29tLw")
#' }
url_report <- function(url_id = NULL, ..., key = vt_key(), cache = NULL, refresh = FALSE) {
  assert_character(url_id, min.len = 1, any.missing = FALSE, min.chars = 1)
  normalize_url <- function(url_id) {
    assert_url_input(url_id)
    vt_url_id(url_id)
  }
  fetch_reports(
    url_id, "urls", normalize_url, virustotal_url_report,
    key, cache, refresh, ...
  )
}
