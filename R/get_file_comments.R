#' Retrieve comments for a file
#'
#' @param hash File hash (MD5, SHA1, or SHA256)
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
#' get_file_comments(hash = '99017f6eebbac24f351415dd410d522d')
#' }
get_file_comments <- function(hash = NULL, limit = NULL, cursor = NULL, ...,
                              max_results = NULL, simplify = FALSE) {
  validate_hash(hash)

  collect_pages(
    path = paste0("files/", hash, "/comments"),
    kind = "comments", limit, cursor, max_results, simplify, ...
  )
}
