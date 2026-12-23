#' Retrieve comments for a URL
#'
#' @param url_id URL or URL ID from VirusTotal
#' @param limit Page size (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @inheritParams pagination
#' @return A response list or, with `simplify = TRUE`, a data frame.
#'   See [pagination] for row limits and resuming.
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
#' get_url_comments(url_id = 'http://www.google.com')
#' }
get_url_comments <- function(url_id = NULL, limit = NULL, cursor = NULL, ...,
                             max_results = NULL, simplify = FALSE) {
  assert_url_input(url_id)

  url_id <- vt_url_id(url_id)

  collect_pages(
    path = paste0("urls/", url_id, "/comments"),
    kind = "comments", limit, cursor, max_results, simplify, ...
  )
}
