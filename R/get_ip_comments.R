#' Retrieve comments for an IP address
#'
#' @param ip IP Address. String. Required.
#' @param limit Page size (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @inheritParams pagination
#' @return A response list or, with `simplify = TRUE`, a data frame.
#'   See [pagination] for row limits and resuming.
#'
#' @export
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' get_ip_comments("64.233.160.0")
#' }
get_ip_comments <- function(ip = NULL, limit = NULL, cursor = NULL, ...,
                            max_results = NULL, simplify = FALSE) {
  ip <- sanitize_ip(ip)

  collect_pages(
    path = paste0("ip_addresses/", ip, "/comments"),
    kind = "comments", limit, cursor, max_results, simplify, ...
  )
}
