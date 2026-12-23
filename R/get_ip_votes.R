#' Retrieve votes for an IP address
#'
#' @param ip IP address. String. Required.
#' @param limit Maximum number of results (positive integer). Omit to use the API default.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return named list
#'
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
#' get_ip_votes("64.233.160.0")
#' }
get_ip_votes <- function(ip = NULL, limit = NULL, cursor = NULL, ...) {
  ip <- sanitize_ip(ip)

  res <- vt_get(
    path = paste0("ip_addresses/", ip, "/votes"),
    query = page_query(limit, cursor), ...
  )

  res
}
