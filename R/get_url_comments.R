#' Retrieve comments for a URL
#'
#' @param url_id URL or URL ID from VirusTotal
#' @param limit Maximum number of results (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return list containing URL comments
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
get_url_comments <- function(url_id = NULL, limit = NULL, cursor = NULL, ...) {
  assert_url_input(url_id)

  url_id <- vt_url_id(url_id)

  res <- vt_get(
    path = paste0("urls/", url_id, "/comments"),
    query = page_query(limit, cursor), ...
  )

  res
}
